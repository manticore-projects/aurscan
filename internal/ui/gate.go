package ui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/manticore-projects/aurscan/internal/scan"
)

// Progress prints the "scanning ..." line before a model call.
func Progress(pkg string, nfiles int) {
	fmt.Println(Dim(fmt.Sprintf("  scanning %s (%d files) ...", pkg, nfiles)))
}

func SevColor(sev, s string) string {
	switch sev {
	case "critical":
		return Red(s)
	case "warning":
		return Yellow(s)
	case "info":
		return White(s)
	}
	return Dim(s)
}

func VerdictBadge(verdict string) string {
	switch verdict {
	case "OK":
		return Green("  OK  ")
	case "SUSPICIOUS":
		return Yellow(" SUSP ")
	case "MALICIOUS":
		return Red(" MAL! ")
	default:
		return verdict
	}
}

// showDerivedSummary reports whether the deterministic count line adds anything
// the reader cannot already see.
//
// For a non-OK verdict it does: it carries the imperative ("do not build",
// "warrant review before building"). For an OK verdict with a synopsis it does
// not — "No suspicious behaviour; 2 informational items noted for context" is a
// restatement of the green badge plus a count of the two lines printed directly
// beneath it. Printing both cost three lines to say nothing, and crowded out the
// one line that described the package.
func showDerivedSummary(v scan.Verdict) bool {
	return v.Verdict != "OK" || v.Synopsis == ""
}

// printFindings renders findings as a head line (severity, catalog label, file)
// with the auditor's package-specific note wrapped underneath, then the evidence
// snippet. The catalog's long canonical description is deliberately NOT printed
// here — it is identical for every hit of the same check and belongs in the
// drafted report, where the reader has no catalog to consult.
func printFindings(out io.Writer, findings []scan.Finding, w int, quotes bool) {
	for _, f := range findings {
		label := f.Label
		if label == "" {
			label = f.ID
		}
		head := SevColor(f.Severity, "["+f.Severity+"]")
		if label != "" {
			fmt.Fprintf(out, "  %s %s %s\n", head, label, Dim("("+f.File+")"))
		} else {
			fmt.Fprintf(out, "  %s %s\n", head, Dim("("+f.File+")"))
		}
		body := f.Note
		if strings.TrimSpace(body) == "" {
			body = f.Why // legacy/fallback findings carry no split note
		}
		if strings.TrimSpace(body) != "" {
			fmt.Fprintf(out, "%s%s\n", IndentBlock,
				WrapLine(body, w-len(IndentBlock), IndentBlock))
		}
		if quotes && f.Quote != "" {
			wrapped := WrapLine(f.Quote, w-len(IndentQuote), IndentQuote)
			lines := strings.Split(wrapped, "\n")
			lines[0] = IndentQuote + lines[0]
			for _, line := range lines {
				// A source=() URL is one unbreakable token, so the wrapper can
				// emit a line holding nothing but the quote marker before it.
				// Printing that is noise: it reads as an empty quote.
				if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), ">")) == "" {
					continue
				}
				fmt.Fprintln(out, Dim(line))
			}
		}
	}
}

// VerdictMeta is the line of metadata printed after a verdict badge.
//
// For a blocking verdict it is the confidence: how strongly the findings
// point at a problem. For OK there is no percentage. A number next to OK reads
// as "the chance this package is fine", and nothing here is calibrated to say
// that; what OK does establish is that the packaging was reviewed, so the
// meta line says how much of it.
func VerdictMeta(r scan.Result) string {
	var parts []string
	if r.V.Verdict == "OK" {
		if r.Reviewed > 0 {
			m := fmt.Sprintf("packaging reviewed: %d repository files", r.Reviewed)
			if r.Data > 0 {
				m += fmt.Sprintf(" + %d binary data", r.Data)
			}
			if r.Unread > 0 {
				m += fmt.Sprintf(", %d not read", r.Unread)
			}
			parts = append(parts, m)
		}
	} else if r.NotFound {
		parts = append(parts, "not scanned")
	} else if r.Failed && len(r.V.Checks) == 0 {
		// A scan that did not complete has no evidence to grade; "confidence
		// 0%" next to a blocked build read as a contradiction.
		parts = append(parts, "scan incomplete")
	} else {
		parts = append(parts, fmt.Sprintf("confidence %.0f%%", r.V.Confidence))
	}
	if r.Cached {
		parts = append(parts, "cached")
	}
	return strings.Join(parts, ", ")
}

func printVerdict(r scan.Result) {
	badge := VerdictBadge(r.V.Verdict)
	fmt.Printf("[%s] %s  %s\n", badge, Bold(r.Pkg), Dim(VerdictMeta(r)))
	w := TerminalWidth()
	if r.V.Synopsis != "" {
		fmt.Printf("  %s\n", WrapLine(r.V.Synopsis, w-len(IndentBody), IndentBody))
	}
	if r.V.Summary != "" && (r.Fallback || showDerivedSummary(r.V)) {
		fmt.Printf("  %s\n", WrapLine(r.V.Summary, w-len(IndentBody), IndentBody))
	}
	printFindings(os.Stdout, r.V.Findings, w, true)
}

// autoPass reports whether results may proceed without any prompt. A non-OK
// verdict never auto-passes. In strict mode (the unattended build-hook path) a
// fallback-produced OK does not auto-pass either: the primary scanner was
// unavailable, so a degraded clean verdict still requires confirmation.
func autoPass(results []scan.Result, strict bool) bool {
	for _, r := range results {
		if r.V.Verdict != "OK" {
			return false
		}
		if strict && r.Fallback {
			return false
		}
	}
	return true
}

// flaggedSet is the set of results that block an auto-pass: every non-OK
// verdict, plus (in strict mode) any fallback-produced OK.
func flaggedSet(results []scan.Result, strict bool) []scan.Result {
	var out []scan.Result
	for _, r := range results {
		if r.V.Verdict != "OK" || (strict && r.Fallback) {
			out = append(out, r)
		}
	}
	return out
}

// blockLine describes why a build was blocked, distinguishing a genuine adverse
// verdict from a degraded (fallback-only) clean scan.
func blockLine(results []scan.Result, strict bool) string {
	worst := "OK"
	for _, r := range results {
		if scan.Rank[r.V.Verdict] > scan.Rank[worst] {
			worst = r.V.Verdict
		}
	}
	n := len(flaggedSet(results, strict))
	if worst == "OK" {
		return fmt.Sprintf("%d package(s) approved only by a fallback backend "+
			"(primary scanner unavailable).", n)
	}
	return fmt.Sprintf("%d package(s) flagged %s.", n, worst)
}

// WorstExit maps the worst verdict across results to an exit code
// (0 OK, 1 SUSPICIOUS, 2 MALICIOUS).
func WorstExit(results []scan.Result) int {
	w := 0
	for _, r := range results {
		if scan.Rank[r.V.Verdict] > w {
			w = scan.Rank[r.V.Verdict]
		}
	}
	return w
}

// summarize prints every verdict plus the session usage line and returns the
// worst verdict string. Shared by Gate (interactive) and Decide (hook).
func summarize(results []scan.Result) string {
	worst := "OK"
	var session scan.Usage
	calls := 0
	advisories := map[string]int{}
	w := TerminalWidth()
	fmt.Println()
	for _, r := range results {
		printVerdict(r)
		if d := r.Decision; d != nil {
			advisories[d.Status]++
			if len(d.Answers) > 0 || advisories[d.Status] == 1 {
				printAdvisory(os.Stdout, *d, w)
			}
		}
		if r.Usage.In > 0 || r.Usage.Out > 0 || r.Usage.HaveCost {
			fmt.Println(Dim(IndentBody + WrapLine("↳ "+r.Usage.String(), w-len(IndentUsage), IndentUsage)))
			session.Add(r.Usage)
			calls++
		}
		if scan.Rank[r.V.Verdict] > scan.Rank[worst] {
			worst = r.V.Verdict
		}
	}

	if summary := advisorySummary(advisories); summary != "" {
		fmt.Println(Dim(WrapLine(summary, w, "")))
	}
	fmt.Println()
	if calls > 0 {
		fmt.Println(Dim(WrapLine(
			fmt.Sprintf("scanner usage: %d call(s) · %s", calls, session.String()),
			w, "")))
	}
	return worst
}

// Decide prints verdicts and usage, then returns whether it is safe to proceed
// WITHOUT any interactive prompt. Used by the paru PreBuildCommand hook, whose
// stdio may not be a usable TTY: any non-OK verdict blocks (fail-closed).
func Decide(results []scan.Result, strict bool) bool {
	summarize(results)
	w := TerminalWidth()
	if autoPass(results, strict) {
		fmt.Println(Green("All scanned packages look clean.") +
			Dim("  (heuristic scan — not a guarantee)"))
		return true
	}
	fmt.Printf("%s%s\n", Red(Bold("!! aurscan blocked this build: ")),
		WrapLine(blockLine(results, strict), w-prefixBlockDecide, IndentBlock))
	return false
}

// Decision is the outcome of an interactive gate.
type Decision int

const (
	Abort   Decision = iota // stop: the build must not proceed
	Approve                 // the user typed INSTALL: build this package
	Skip                    // the user chose to leave this package out (#94)
)

// GateVia is GateViaChoice without the skip option. Returns true only if the
// user approves the build.
func GateVia(results []scan.Result, in io.Reader, out io.Writer, strict bool) bool {
	return GateViaChoice(results, in, out, strict, false) == Approve
}

// GateViaChoice is the interactive core of the build-hook gate, operating over
// an explicit reader/writer rather than os.Stdin/os.Stdout. The paru
// PreBuildCommand and yay AURPostDownload hooks use it with /dev/tty so the
// user can still decide even though the helper runs the hook with redirected
// stdio.
//
// INSTALL approves this package only. The hook runs once per package, so the
// next package is scanned and, if flagged, asked about on its own (#94).
//
// allowSkip adds [s]kip, for callers that can record the choice. A skip is not
// an approval: the caller still has to stop the current build, because neither
// helper can drop one package from a running transaction.
//
// End of input (the terminal went away) aborts. It used to re-prompt forever.
func GateViaChoice(results []scan.Result, in io.Reader, out io.Writer, strict, allowSkip bool) Decision {
	w := TerminalWidth()
	for _, r := range results {
		fmt.Fprintf(out, "[%s] %s (%s)\n", VerdictBadge(r.V.Verdict), r.Pkg, VerdictMeta(r))
		if r.V.Synopsis != "" {
			fmt.Fprintf(out, "  %s\n", WrapLine(r.V.Synopsis, w-len(IndentBody), IndentBody))
		}
		if r.V.Summary != "" && (r.Fallback || showDerivedSummary(r.V)) {
			fmt.Fprintf(out, "  %s\n", WrapLine(r.V.Summary, w-len(IndentBody), IndentBody))
		}
		printFindings(out, r.V.Findings, w, false)
	}
	if autoPass(results, strict) {
		return Approve
	}
	fmt.Fprintf(out, "%s%s\n", "!! Build blocked: ",
		WrapLine(blockLine(results, strict), w-prefixBlockGateVia, IndentBlock))

	br := bufio.NewReader(in)
	tty, _ := in.(*os.File) // for input flushing when reading from /dev/tty
	ask := func(p string) (string, bool) {
		DrainInput(tty) // discard keystrokes buffered before this prompt
		fmt.Fprint(out, p)
		line, err := br.ReadString('\n')
		if err != nil && line == "" {
			return "", false
		}
		return strings.TrimSpace(line), true
	}
	choices := "[q]uit to exit"
	if allowSkip {
		choices = "[s]kip this package, or [q]uit to exit"
	}
	prompt := White("  Type INSTALL to override the scanner, " + choices + ": ")
	for {
		resp, ok := ask(prompt)
		switch {
		case !ok:
			fmt.Fprintln(out)
			return Abort
		case strings.EqualFold(resp, "INSTALL"):
			return Approve
		case strings.EqualFold(resp, "q"), strings.EqualFold(resp, "quit"):
			return Abort
		case allowSkip && (strings.EqualFold(resp, "s") || strings.EqualFold(resp, "skip")):
			return Skip
		}
		prompt = Red("  (mis-spelled) type INSTALL to override, " + choices + ": ")
	}
}

// SelectChoice is the prompt for a package flagged before download, at yay's
// upgrade-selection step (AURSCAN_SELECT_SCAN=1). There is no INSTALL here:
// the package has not been downloaded, its sources have not been scanned, and
// the build-time gate will look at it again either way. The choice is only
// whether it stays in this run. Returns Skip, Approve (keep it for the
// build-time check) or Abort. End of input aborts.
func SelectChoice(r scan.Result, in io.Reader, out io.Writer) Decision {
	w := TerminalWidth()
	fmt.Fprintf(out, "[%s] %s (%s)\n", VerdictBadge(r.V.Verdict), r.Pkg, VerdictMeta(r))
	if r.V.Synopsis != "" {
		fmt.Fprintf(out, "  %s\n", WrapLine(r.V.Synopsis, w-len(IndentBody), IndentBody))
	}
	if r.V.Summary != "" && (r.Fallback || showDerivedSummary(r.V)) {
		fmt.Fprintf(out, "  %s\n", WrapLine(r.V.Summary, w-len(IndentBody), IndentBody))
	}
	printFindings(out, r.V.Findings, w, false)

	br := bufio.NewReader(in)
	tty, _ := in.(*os.File)
	prompt := White("  [s]kip this upgrade, [k]eep it for the build-time check, or [q]uit: ")
	for {
		DrainInput(tty)
		fmt.Fprint(out, prompt)
		line, err := br.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(out)
			return Abort
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "s", "skip":
			return Skip
		case "k", "keep":
			return Approve
		case "q", "quit":
			return Abort
		}
		prompt = Red("  type s to skip, k to keep, or q to quit: ")
	}
}

// Gate prints every verdict, the accumulated session usage/cost, and — if any
// package is non-OK — blocks. On a TTY it offers abort / report / override;
// off a TTY (scripts, the editor hook in a non-interactive yay) it always
// blocks. Returns true only if it is safe/approved to proceed.
func Gate(results []scan.Result, strict bool) bool {
	summarize(results)

	w := TerminalWidth()
	if autoPass(results, strict) {
		for _, r := range results {
			if r.Decision != nil {
				fmt.Println("Primary scan passed. Review advisory evidence separately.")
				return true
			}
		}
		fmt.Println(Green("All scanned packages look clean.") +
			Dim("  (heuristic scan — not a guarantee)"))
		return true
	}

	flagged := flaggedSet(results, strict)
	fmt.Printf("%s%s\n", Red(Bold("!! Installation blocked: ")),
		WrapLine(blockLine(results, strict), w-prefixBlockGate, IndentBlock))

	if !IsTTY(os.Stdin) {
		return false
	}
	in := bufio.NewReader(os.Stdin)
	ask := func(p string) string {
		DrainInput(os.Stdin) // discard keystrokes buffered before this prompt
		fmt.Print(p)
		line, _ := in.ReadString('\n')
		return line
	}
	for {
		switch strings.TrimSpace(strings.ToLower(ask(
			"  [A]bort (default) / [r]eport to mailing list & abort / [c]ontinue anyway: "))) {
		case "", "a":
			return false
		case "r":
			for _, r := range flagged {
				if r.V.Verdict != "OK" { // never "report" a clean (fallback) verdict
					offerReport(r, ask)
				}
			}
			return false
		case "c":
			if strings.TrimSpace(ask(Red("  Type the word INSTALL to override the scanner: "))) == "INSTALL" {
				return true
			}
			return false
		}
	}
}
