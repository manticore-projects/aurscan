// Command aurscan is a Claude-powered pre-build malware scanner for AUR
// packages. It scans PKGBUILDs, .install scriptlets and helper scripts with a
// Claude model BEFORE makepkg runs, and fails closed on any error.
//
// Invocation modes (by binary name / subcommand):
//
//	aurscan <pkgname|./dir> [...]   scan AUR package(s) / local build dir(s)
//	aurscan --update-check          scan pending AUR updates (yay/paru -Qua)
//	aurscan --gen-file              write pending AUR updates to aurscan.paclist
//	aurscan --scan-file             scan packages listed in ./aurscan.paclist
//	aurscan --edit-hook <files...>  $EDITOR-replacement gate for yay
//	syay <yay args...>              transparent yay wrapper (symlink)
//	aurscan-edit <files...>         edit-hook (symlink; what syay points yay at)
//
// See README.md for auth, environment variables and exit codes.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/manticore-projects/aurscan/internal/aur"
	"github.com/manticore-projects/aurscan/internal/config"
	"github.com/manticore-projects/aurscan/internal/decision"
	"github.com/manticore-projects/aurscan/internal/pipeline"
	"github.com/manticore-projects/aurscan/internal/scan"
	"github.com/manticore-projects/aurscan/internal/skip"
	"github.com/manticore-projects/aurscan/internal/ui"
	"github.com/manticore-projects/aurscan/internal/version"
	"github.com/manticore-projects/aurscan/internal/yay"
)

const usage = `usage:
  aurscan <pkgname|./dir> [...]    scan AUR package(s) / local build dir(s)
  aurscan --update-check           scan pending AUR updates (yay/paru -Qua)
  aurscan --gen-file               write pending AUR updates to ./aurscan.paclist
  aurscan --scan-file              scan packages listed in ./aurscan.paclist
  aurscan --rules-only <...>       static rules only, no LLM call (free, offline)
  aurscan --decision=MODE <...>    advisory mode for manual scans (off, static, local, hybrid)
  aurscan --decision-protocols      list decision protocols and options
  aurscan --decision-check          validate decision settings offline
  --decision-profile=NAME           read decisions/NAME.conf
  --decision-provider=NAME          identify the provider for reporting
  --decision-protocol=PROTOCOL      select the wire format
  --decision-url=URL                full HTTP endpoint for this request
  --decision-model=ID               request an explicit model
  aurscan --score <file|dir|->     print 0-100 trust score; exit=score, 255=fail
  aurscan --json <file|dir|->      print the full result as JSON on stdout
  aurscan --edit-hook <files...>   gate mode (yay/paru invoke this as their editor)
  aurscan --prebuild <dir>         gate mode (paru PreBuildCommand / yay v13 hook)
  aurscan --install-paru-hook      enable scanning in paru.conf (no wrapper)
  aurscan --install-yay-hook       enable scanning in yay v13 init.lua (no wrapper)
  aurscan --uninstall-paru-hook    remove aurscan hook from paru.conf
  aurscan --uninstall-yay-hook     remove aurscan hook from yay init.lua
  aurscan --skipped                list packages left out of yay upgrades
  aurscan --unskip <pkgbase...>    stop leaving these packages out
  aurscan --debug ...              trace LLM request/response to stderr
  aurscan --refresh ...            ignore any cached verdict; re-scan and re-store
  aurscan --no-cache ...           disable the verdict cache for this run
  aurscan --version                print version and exit
  syay <yay args...>               transparent yay wrapper (symlink)
  sparu <paru args...>             transparent paru wrapper (symlink)`

func main() {
	config.LoadEnvFile()
	scan.ExtraInstructions = config.ExtraInstructions()
	scan.ExtraBackends = scan.BackendsFromConfig(config.LLMConfigs())
	argv0 := os.Args[0]
	args := os.Args[1:]

	// A contradictory environment is an operational error in every mode,
	// including the hooks: guessing which of two explicit settings the user
	// meant is how a gate ends up weaker than configured (#98).
	if msg := pipeline.ConfigError(); msg != "" {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+msg)
		os.Exit(3)
	}

	// --debug may appear anywhere; strip it and enable tracing (issue #17).
	args = stripDebug(args)

	// --version works regardless of invocation name (syay --version too).
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-v" || args[0] == "version") {
		fmt.Println(version.String())
		return
	}

	// Dispatch by how we were invoked.
	if filepath.Base(argv0) == "syay" {
		yay.Wrapper(args)
		return
	}
	if filepath.Base(argv0) == "sparu" {
		yay.ParuWrapper(args)
		return
	}
	editHook := yay.IsEditHook(argv0)
	if hookDecisionConflict(editHook, args) {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+"--decision is only supported for manual scans")
		os.Exit(3)
	}
	if editHook {
		yay.EditHook(args)
		return
	}
	if len(args) > 0 && args[0] == "--edit-hook" {
		yay.EditHook(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "--prebuild" {
		yay.PrebuildHook(args[1:])
		return
	}
	if len(args) > 0 && args[0] == "--upgrade-select" {
		os.Exit(yay.UpgradeSelect(args[1:]))
	}
	if len(args) > 0 && args[0] == "--skipped" {
		os.Exit(listSkipped())
	}
	if len(args) > 0 && args[0] == "--unskip" {
		os.Exit(unskip(args[1:]))
	}
	if len(args) > 0 && args[0] == "--install-paru-hook" {
		res, err := yay.InstallParuHook()
		if err != nil {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
			os.Exit(3)
		}
		if res.Already {
			fmt.Println("aurscan paru hook already enabled in " + res.Path + "; nothing changed")
			return
		}
		fmt.Println("aurscan paru hook installed in " + res.Path)
		if res.Chained != "" {
			// paru runs only one PreBuildCommand (#79); say what happened to theirs.
			fmt.Println(ui.WrapLine(
				"Your existing PreBuildCommand still runs, after a passing scan: "+res.Chained,
				ui.TerminalWidth()-len(ui.IndentBody), ui.IndentBody))
		}
		fmt.Println(ui.WrapLine(
			"Plain `paru` will now scan AUR packages before building.",
			ui.TerminalWidth()-len(ui.IndentBody), ui.IndentBody))
		if p, found := yay.DetectWrapperAlias("paru", "sparu"); found {
			fmt.Println(ui.IndentReport + ui.Red("note: ") + ui.WrapLine(
				"an `alias paru=sparu` looks set in "+p+".",
				ui.TerminalWidth()-ui.PrefixNote, ui.IndentReport))
			fmt.Println("      With the native PreBuildCommand hook it is redundant; you can remove it.")
		}
		return
	}
	if len(args) > 0 && args[0] == "--uninstall-paru-hook" {
		path, changed, err := yay.UninstallParuHook()
		if err != nil {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
			os.Exit(3)
		}
		if changed {
			fmt.Println("Removed aurscan hook from " + path)
		} else {
			fmt.Println("No aurscan hook found in paru.conf")
		}
		return
	}
	if len(args) > 0 && args[0] == "--install-yay-hook" {
		path, major, err := yay.InstallYayHook()
		if err != nil {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
			os.Exit(3)
		}
		fmt.Println("aurscan yay hook installed in " + path)
		if major >= 13 {
			fmt.Println(ui.WrapLine(
				"Plain `yay` (v"+fmt.Sprint(major)+") will now scan AUR packages after download, before build.",
				ui.TerminalWidth()-len(ui.IndentBody), ui.IndentBody))
			if p, found := yay.DetectWrapperAlias("yay", "syay"); found {
				fmt.Println(ui.IndentReport + ui.Red("note: ") + ui.WrapLine(
					"an `alias yay=syay` looks set in "+p+".",
					ui.TerminalWidth()-ui.PrefixNote, ui.IndentReport))
				fmt.Println("      With the native v13 hook it is redundant — and on v13 it only adds a forced edit prompt.")
				fmt.Println("      Remove it — fish: `functions -e yay; funcsave yay`  ·  bash/zsh: delete the alias line.")
			}
		} else {
			fmt.Println(ui.IndentReport + ui.Red("note: ") + ui.WrapLine(
				"yay v13+ is required for Lua hooks; this hook stays dormant on older yay.",
				ui.TerminalWidth()-ui.PrefixNote, ui.IndentReport))
			fmt.Println("      For yay < 13, use the `syay` wrapper instead (see README).")
		}
		return
	}
	if len(args) > 0 && args[0] == "--uninstall-yay-hook" {
		path, changed, err := yay.UninstallYayHook()
		if err != nil {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
			os.Exit(3)
		}
		if changed {
			fmt.Println("Removed aurscan hook from " + path)
		} else {
			fmt.Println("No aurscan hook found in init.lua")
		}
		return
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Println(usage)
		return
	}

	rest, scanner, err := manualOptions(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
		if slices.Contains(args, "--score") || slices.Contains(args, "--json") {
			os.Exit(255)
		}
		os.Exit(3)
	}
	args = rest
	if len(args) == 0 {
		fmt.Println(usage)
		return
	}
	ctx := context.Background()
	var stop context.CancelFunc
	if scanner.Decider != nil {
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt)
		defer stop()
		// Restore default interrupt handling after the first cancellation.
		context.AfterFunc(ctx, stop)
	}
	var results []scan.Result
	switch args[0] {
	case "--decision-protocols":
		fmt.Println("Choose a provider label, protocol and model. Set the full HTTP URL or executable path.")
		for _, protocol := range decision.Protocols() {
			fmt.Printf("  %-18s %s\n", protocol.Name, protocol.Description)
		}
		fmt.Println("Options")
		for _, k := range decision.OptionNames() {
			if k != "mode" {
				fmt.Println("  --decision-" + strings.ReplaceAll(k, "_", "-") + "=VALUE")
			}
		}
		return
	case "--decision-check":
		fmt.Printf("Decision settings valid (%s, %s, %s). No inference performed.\n", scanner.Config.Provider, scanner.Config.Protocol, scanner.Config.Mode)
		return
	case "--score":
		os.Exit(scoreMode(args[1:], scanner))
	case "--json":
		os.Exit(jsonMode(ctx, args[1:], scanner))
	case "--update-check":
		results = updateCheck(ctx, scanner)
	case "--gen-file":
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+"--gen-file does not accept arguments")
			os.Exit(3)
		}
		n, err := writePaclistFromYay()
		if err != nil {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
			os.Exit(3)
		}
		fmt.Printf("%s wrote %d pending AUR update(s) to %s\n", ui.Green("OK:"), n, paclistFile)
		return
	case "--scan-file":
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+"--scan-file does not accept arguments")
			os.Exit(3)
		}
		names, err := readPaclistPackages()
		if err != nil {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
			os.Exit(3)
		}
		if len(names) == 0 {
			fmt.Println(ui.Green("No pending AUR updates in ") + paclistFile + ".")
			return
		}
		results = aur.ScanRecursive(ctx, names, ui.Progress, scanner)
	default:
		results = scanArgs(ctx, args, scanner)
	}
	if stop != nil {
		interrupted := ctx.Err() != nil
		stop()
		if interrupted {
			os.Exit(130)
		}
	}
	if len(results) == 0 {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+"nothing scanned")
		os.Exit(3)
	}
	// Every target was a name the AUR does not know (#68): nothing was
	// scanned, which is an operational error (exit 3), not a verdict. A miss
	// among other packages stays in the list and blocks the gate.
	if allNotFound(results) {
		for _, r := range results {
			fmt.Fprintln(os.Stderr, ui.Red("error: ")+r.Pkg+": not found in the AUR; nothing was scanned")
		}
		os.Exit(3)
	}
	if ui.Gate(results, false) {
		os.Exit(0)
	}
	os.Exit(maxInt(1, ui.WorstExit(results)))
}

func updateCheck(ctx context.Context, scanner pipeline.Scanner) []scan.Result {
	out, err := runAllowExit1("yay", "-Qua")
	if err != nil {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+"yay/paru -Qua failed: "+err.Error())
		os.Exit(3)
	}
	var pending []string
	for _, line := range splitLines(out) {
		if f := fields(line); len(f) > 0 {
			pending = append(pending, f[0])
		}
	}
	if len(pending) == 0 {
		fmt.Println(ui.Green("No pending AUR updates."))
		os.Exit(0)
	}
	return aur.ScanRecursive(ctx, pending, ui.Progress, scanner)
}

func allNotFound(results []scan.Result) bool {
	for _, r := range results {
		if !r.NotFound {
			return false
		}
	}
	return len(results) > 0
}

func scanArgs(ctx context.Context, args []string, scanner pipeline.Scanner) []scan.Result {
	var results []scan.Result
	var names []string
	for _, a := range args {
		if ctx.Err() != nil {
			break
		}
		fi, statErr := os.Stat(a)
		if statErr == nil && fi.Mode().IsRegular() {
			// An existing file is a path, never an AUR name (#68). A file named
			// PKGBUILD means its package directory, so .install scriptlets and
			// patches next to it are scanned too; any other file is read as a
			// PKGBUILD on its own, like --score.
			if filepath.Base(a) == "PKGBUILD" {
				a = filepath.Dir(a)
				fi, statErr = os.Stat(a)
			} else {
				name, files, err := collectOne(a)
				if err != nil {
					results = append(results, scan.Result{Pkg: name, Failed: true,
						V: scan.Verdict{Verdict: "SUSPICIOUS", Summary: err.Error() + " (fail-closed)"}})
					continue
				}
				ui.Progress(name, len(files))
				results = append(results, scanner.RunContext(ctx, name, files, ""))
				continue
			}
		}
		if statErr == nil && fi.IsDir() {
			abs, _ := filepath.Abs(a)
			name := filepath.Base(abs)
			files, err := scan.CollectDir(a)
			if err != nil {
				results = append(results, scan.Result{
					Pkg: name,
					V:   scan.Verdict{Verdict: "SUSPICIOUS", Summary: err.Error() + " (fail-closed)"},
				})
				continue
			}
			ui.Progress(name, len(files))
			results = append(results, scanner.RunContext(ctx, name, files, ""))
		} else {
			names = append(names, a)
		}
	}
	if len(names) > 0 {
		results = append(results, aur.ScanRecursive(ctx, names, ui.Progress, scanner)...)
	}
	return results
}

// printResultStderr writes a concise verdict + findings to stderr so it does
// not pollute the score on stdout in --score mode.
func printResultStderr(r scan.Result) {
	w := ui.TerminalWidth()
	fmt.Fprintf(os.Stderr, "[%s] %s (%s)\n", ui.VerdictBadge(r.V.Verdict), r.Pkg, ui.VerdictMeta(r))
	if r.V.Summary != "" {
		fmt.Fprintf(os.Stderr, "  %s\n", ui.WrapLine(r.V.Summary, w-len(ui.IndentBody), ui.IndentBody))
	}
	for _, f := range r.V.Findings {
		prefixLen := ui.FindingPrefixLen(f.Severity, f.File)
		fmt.Fprintf(os.Stderr, "  %s %s: %s\n", ui.SevColor(f.Severity, "["+f.Severity+"]"), f.File,
			ui.WrapLine(f.Why, w-prefixLen, ui.IndentBody))
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// stripDebug removes --debug/--refresh/--no-cache from anywhere in args and
// applies their effects. --refresh forces a fresh model verdict (skips the
// cache read but still updates the stored entry); --no-cache disables the
// verdict cache entirely for this run (discussion #56).
func stripDebug(args []string) []string {
	out := args[:0:0]
	for _, a := range args {
		switch a {
		case "--debug":
			scan.Debug = true
		case "--refresh", "--no-cache-read":
			scan.CacheBypass = true
		case "--no-cache":
			os.Setenv("AURSCAN_NO_CACHE", "1")
		default:
			out = append(out, a)
		}
	}
	return out
}

// collectOne resolves a single scan target for script integration (issue #18):
// "-" reads a PKGBUILD from stdin, a regular file is read directly, a directory
// is collected as usual. Returns the display name and files.
func collectOne(target string) (string, scan.Files, error) {
	switch {
	case target == "-":
		f, err := scan.CollectStdin(os.Stdin)
		return "(stdin)", f, err
	default:
		fi, err := os.Stat(target)
		if err != nil {
			return target, nil, err
		}
		if fi.IsDir() {
			abs, _ := filepath.Abs(target)
			f, err := scan.CollectDir(target)
			return filepath.Base(abs), f, err
		}
		f, err := scan.CollectFile(target)
		return filepath.Base(target), f, err
	}
}

// jsonMode prints the complete result — verdict, confidence, summary, findings
// and the checklist the verdict was derived from — as one JSON object.
//
// The verdict LABEL and the CHECK IDS answer different questions, and a sweep
// needs the second. At an install prompt, fail-safe is right: a package that
// pipes an unpinned script into a shell should say MALICIOUS and let the user
// decide. But reporting that package to a mailing list as malware would be an
// accusation resting on a label that is genuinely ambiguous on borderline cases
// — whether a download host "belongs to" a project is a judgement, and the
// model lands either side of it on the same package.
//
// The check ids are not ambiguous in the same way. install_scriptlet_worm,
// credential_access and exfiltration have no benign form; unpinned_upstream_-
// installer and privilege_persistence do. Filtering a sweep on ids lets a
// report say what a package DOES rather than what a scanner called it.
func jsonMode(ctx context.Context, rest []string, scanner pipeline.Scanner) int {
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+"--json takes exactly one target (a PKGBUILD file, a dir, or - for stdin)")
		return 255
	}
	name, files, err := collectOne(rest[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
		return 255
	}
	res := scanner.RunContext(ctx, name, files, "")

	if ctx.Err() != nil {
		return 130
	}
	out := struct {
		Decision   *decision.Result `json:"decision,omitempty"`
		Package    string           `json:"package"`
		Verdict    string           `json:"verdict"`
		Confidence float64          `json:"confidence"`
		Score      int              `json:"score"`
		Summary    string           `json:"summary"`
		Failed     bool             `json:"failed"`
		Cached     bool             `json:"cached"`
		Model      string           `json:"model,omitempty"`
		CheckIDs   []string         `json:"check_ids"`
		Checks     []scan.Check     `json:"checks,omitempty"`
		Findings   []scan.Finding   `json:"findings,omitempty"`
	}{
		Decision:   res.Decision,
		Package:    name,
		Verdict:    res.V.Verdict,
		Confidence: res.V.Confidence,
		Score:      scan.TrustScore(res.V),
		Summary:    res.V.Summary,
		Failed:     res.Failed,
		Cached:     res.Cached,
		Model:      res.Model,
		CheckIDs:   checkIDs(res.V.Checks),
		Checks:     res.V.Checks,
		Findings:   res.V.Findings,
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
		return 255
	}
	if res.Failed {
		return 255
	}
	return 0
}

// checkIDs lists the distinct triggered check ids, sorted — the field a sweep
// filters on.
func checkIDs(checks []scan.Check) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, c := range checks {
		if !c.Triggered || c.ID == "" || seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		out = append(out, c.ID)
	}
	sort.Strings(out)
	return out
}

// scoreMode scans exactly one target and maps the result to an exit code for
// scripting (issue #18): the 0-100 trust score on success, or 255 ("-1") if the
// scan could not be completed. The trust score is also printed to stdout; the
// human-readable verdict goes to stderr so `score=$(aurscan --score -)` is clean.
func scoreMode(rest []string, scanner pipeline.Scanner) int {
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+"--score takes exactly one target (a PKGBUILD file, a dir, or - for stdin)")
		return 255
	}
	name, files, err := collectOne(rest[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
		return 255
	}
	res := scanner.Run(name, files, "")
	// Show the verdict + findings on stderr (does not pollute the score stdout).
	printResultStderr(res)
	if res.Failed {
		fmt.Fprintln(os.Stderr, ui.Red("scan failed — exit 255"))
		return 255
	}
	score := scan.TrustScore(res.V)
	fmt.Println(score) // machine-readable: just the number on stdout
	return score
}

// listSkipped prints the skip ledger (#94).
func listSkipped() int {
	m := skip.Load()
	if len(m) == 0 {
		fmt.Println("No packages are being left out of upgrades.")
		return 0
	}
	bases := make([]string, 0, len(m))
	for b := range m {
		bases = append(bases, b)
	}
	sort.Strings(bases)
	for _, b := range bases {
		e := m[b]
		when := ""
		if !e.Time.IsZero() {
			when = ui.Dim("  skipped " + e.Time.Local().Format("2006-01-02"))
		}
		fmt.Printf("%s %s%s\n", b, e.Version, when)
	}
	fmt.Println(ui.Dim("ledger: " + skip.Path()))
	return 0
}

// unskip removes entries from the skip ledger.
func unskip(bases []string) int {
	if len(bases) == 0 {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+"--unskip takes one or more package bases (see --skipped)")
		return 3
	}
	removed, err := skip.Remove(bases...)
	if err != nil {
		fmt.Fprintln(os.Stderr, ui.Red("error: ")+err.Error())
		return 3
	}
	if len(removed) == 0 {
		fmt.Println("None of those were being skipped.")
		return 0
	}
	fmt.Println("No longer skipped: " + strings.Join(removed, " "))
	return 0
}
