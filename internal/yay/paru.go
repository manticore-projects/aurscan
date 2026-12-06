package yay

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/manticore-projects/aurscan/internal/pipeline"
	"github.com/manticore-projects/aurscan/internal/scan"
	"github.com/manticore-projects/aurscan/internal/skip"
	"github.com/manticore-projects/aurscan/internal/ui"
)

// paru exposes the scanner through paru's native PreBuildCommand hook, which
// runs once per package in the PKGBUILD directory, after download and before
// build — regardless of whether the package came from -S, a bare interactive
// search, or -Syu, and including AUR dependencies. This is cleaner than yay's
// editor trick, but PreBuildCommand is a config-file setting (paru has no
// equivalent CLI flag), so we either inject an ephemeral config (the sparu
// wrapper) or write it into paru.conf once (--install-paru-hook).

const hookMarker = "# added by aurscan"

// systemParuConf is the system-wide paru config we Include when creating a
// fresh user config, so its settings are not shadowed. Overridable in tests.
var systemParuConf = "/etc/paru.conf"

func prebuildLine() string {
	// cwd is the PKGBUILD dir when paru runs this, so "." scans the package.
	return fmt.Sprintf("PreBuildCommand = %s --prebuild .", selfPath())
}

// ParuWrapper is the `sparu` entrypoint. It writes a throwaway paru.conf that
// Includes the configs paru would have loaded and then sets the PreBuildCommand
// in a fresh [bin] section (so it wins regardless of where the included files
// end), chained in front of the user's own PreBuildCommand if there is one
// (#79), points paru at it via PARU_CONF, and execs the real paru. The user's
// own config is never modified.
func ParuWrapper(argv []string) {
	paruPath, err := exec.LookPath("paru")
	if err != nil {
		die("real `paru` binary not found in PATH")
	}
	self, _ := os.Executable()
	if rp, _ := filepath.EvalSymlinks(paruPath); rp == self {
		die("`paru` in PATH resolves to aurscan itself — fix your PATH/symlinks")
	}

	// The files paru itself would have loaded. Under PARU_CONF paru reads that
	// file only; otherwise the system and then the user config — both, so the
	// temp config Includes both rather than whichever exists first.
	var load []string
	if p := os.Getenv("PARU_CONF"); p != "" {
		load = []string{p}
	} else {
		load = paruLoadOrder()
	}

	// The user's own PreBuildCommand must keep running (#79): chain onto it.
	// If it already runs the aurscan gate (the native hook is installed),
	// injecting a second one would scan every package twice — hand off as is.
	line := prebuildLine()
	if site, ok := effectivePreBuild(load...); ok {
		if isAurscanHook(site.Cmd) {
			execParu(paruPath, argv, os.Environ())
		}
		chained := chainedPreBuild(self, site.Cmd)
		if err := checkShellSyntax(chained); err != nil {
			die("sparu: cannot chain your PreBuildCommand from " + site.File + ": " + err.Error())
		}
		line = "PreBuildCommand = " + chained
	}

	var b strings.Builder
	b.WriteString("[options]\n")
	for _, f := range load {
		fmt.Fprintf(&b, "Include = %s\n", f)
	}
	b.WriteString("[bin]\n")
	b.WriteString(line + "\n")

	tmp, err := os.CreateTemp("", "aurscan-paru-*.conf")
	if err != nil {
		die("could not create temp paru config: " + err.Error())
	}
	tmp.WriteString(b.String())
	tmp.Close()

	env := append(os.Environ(), "PARU_CONF="+tmp.Name())
	// Best-effort cleanup: paru replaces this process, so schedule removal by
	// leaving it in TMPDIR (the OS clears it); we cannot defer past Exec.
	if err := syscall.Exec(paruPath, append([]string{paruPath}, argv...), env); err != nil {
		os.Remove(tmp.Name())
		die("exec paru failed: " + err.Error())
	}
}

func execParu(paruPath string, argv, env []string) {
	if err := syscall.Exec(paruPath, append([]string{paruPath}, argv...), env); err != nil {
		die("exec paru failed: " + err.Error())
	}
}

// userParuConf returns the per-user paru.conf path we install the hook into
// (XDG_CONFIG_HOME/paru/paru.conf, else ~/.config/paru/paru.conf). This is
// always writable without root and is the file paru prefers over /etc.
func userParuConf() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "paru", "paru.conf")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "paru", "paru.conf")
	}
	return ""
}

// InstallParuHook enables scanning by adding the PreBuildCommand to paru's
// config, without a wrapper. It always targets the user config
// (~/.config/paru/paru.conf or $XDG_CONFIG_HOME/paru/paru.conf) so it never
// needs root. When creating a new user config while /etc/paru.conf exists, it
// `Include`s the system file first: older paru reads only the first config it
// finds, so the system settings would otherwise be shadowed (issue #3, rynti).
//
// paru runs exactly one PreBuildCommand, the last one assigned (#79). If the
// user already has one, the scan is chained in front of it rather than
// replacing it:
//   - assigned in the user config itself: that line is rewritten in place and
//     the original kept as a comment, so uninstalling restores it exactly;
//   - assigned in /etc/paru.conf or an Included file, which we do not edit: a
//     new [bin] section at the end of the user config carries the chained
//     command, and removing it lets the original apply again.
//
// Idempotent: a second run is a no-op.
func InstallParuHook() (ParuHookResult, error) {
	path, chained, already, err := installParuHook()
	return ParuHookResult{Path: path, Chained: chained, Already: already}, err
}

// ParuHookResult reports what InstallParuHook did.
type ParuHookResult struct {
	Path    string // file written, or the file that already holds a gate
	Chained string // the user's own PreBuildCommand now run after the scan, if any
	Already bool   // nothing written: a PreBuildCommand already runs the gate
}

func installParuHook() (path, chained string, already bool, err error) {
	userConf := userParuConf()
	if userConf == "" {
		return "", "", false, fmt.Errorf("cannot determine user config dir")
	}

	// Already installed?
	if data, err := os.ReadFile(userConf); err == nil && strings.Contains(string(data), hookMarker) {
		return userConf, "", true, nil
	}

	site, has := effectivePreBuild(paruLoadOrder()...)
	if has && isAurscanHook(site.Cmd) {
		// A hand-written hook already runs the gate; adding ours would scan twice.
		return site.File, "", true, nil
	}

	line := prebuildLine()
	if has {
		cmd := chainedPreBuild(selfPath(), site.Cmd)
		if err := checkShellSyntax(cmd); err != nil {
			return "", "", false, fmt.Errorf("existing PreBuildCommand in %s:%d cannot be chained (%v); "+
				"left unchanged — combine it with `%s --prebuild .` by hand", site.File, site.Line+1, err, selfPath())
		}
		line = "PreBuildCommand = " + cmd
		chained = site.Cmd
	}

	if has && site.File == userConf {
		data, err := os.ReadFile(userConf)
		if err != nil {
			return "", "", false, err
		}
		lines := strings.Split(string(data), "\n")
		orig := lines[site.Line]
		lines[site.Line] = origMarker + orig + "\n" + hookMarker + "\n" + line
		if err := os.WriteFile(userConf, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			return "", "", false, err
		}
		return userConf, chained, false, nil
	}

	if fileExists(userConf) {
		// Append in place; the user's settings are preserved untouched.
		f, err := os.OpenFile(userConf, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return "", "", false, err
		}
		defer f.Close()
		_, err = fmt.Fprintf(f, "\n[bin]\n%s\n%s\n", hookMarker, line)
		return userConf, chained, false, err
	}

	// No user config yet. Create one, but if a system config exists, Include it
	// first so paru still honours those settings (older paru reads only one).
	if err := os.MkdirAll(filepath.Dir(userConf), 0o755); err != nil {
		return "", "", false, err
	}
	var b strings.Builder
	b.WriteString(hookMarker + "\n")
	if fileExists(systemParuConf) {
		fmt.Fprintf(&b, "[options]\nInclude = %s\n", systemParuConf)
	}
	b.WriteString("[bin]\n" + line + "\n")
	if err := os.WriteFile(userConf, []byte(b.String()), 0o644); err != nil {
		return "", "", false, err
	}
	return userConf, chained, false, nil
}

// UninstallParuHook removes aurscan's lines from paru.conf. Returns true if it
// changed anything.
func UninstallParuHook() (string, bool, error) {
	path := userParuConf()
	if path == "" {
		return "", false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return path, false, err
	}
	s := string(data)
	// Only touch a file aurscan wrote to. A hand-written `--prebuild` hook in a
	// file without the marker is the user's, not ours to remove.
	if !strings.Contains(s, hookMarker) {
		return path, false, nil
	}
	lines := strings.Split(s, "\n")
	var out []string
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		switch {
		case t == hookMarker:
			continue
		case strings.HasPrefix(t, "PreBuildCommand") && strings.Contains(t, "--prebuild ."):
			continue
		case strings.HasPrefix(t, origMarker):
			// A user hook the installer chained in place (#79): restore it.
			out = append(out, strings.TrimPrefix(t, origMarker))
			continue
		case t == "[bin]" && i+1 < len(lines) && strings.TrimSpace(lines[i+1]) == hookMarker:
			// The [bin] header the installer appended along with the hook.
			continue
		}
		out = append(out, ln)
	}
	return path, true, os.WriteFile(path, []byte(strings.Join(out, "\n")), 0o644)
}

// PrebuildHook is the `aurscan --prebuild <dir>` entrypoint paru invokes via
// PreBuildCommand. It scans the directory and, on a non-OK verdict, lets the
// user decide interactively. Because paru runs PreBuildCommand with redirected
// stdio, the prompt is done over /dev/tty (the controlling terminal) rather
// than stdin/stdout — this is what makes the interactive build decision work
// under paru (issue #3). With no controlling terminal (CI, non-interactive),
// it fails closed: any non-OK verdict aborts the build via a non-zero exit.
func PrebuildHook(args []string) {
	dir := "."
	if len(args) > 0 {
		dir = args[0]
	}
	abs, _ := filepath.Abs(dir)
	name := filepath.Base(abs)
	files, err := scan.CollectDir(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, ui.Red("aurscan: ")+err.Error()+" (fail-closed)")
		os.Exit(2)
	}
	ui.Progress(name, len(files))
	res := pipeline.Run(name, files, "")
	results := []scan.Result{res}

	if res.V.Verdict == "OK" && !res.Fallback {
		ui.Decide(results, true) // prints the clean line
		os.Exit(0)
	}

	// Non-OK, or a degraded fallback-OK: try to prompt on the controlling terminal.
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		defer tty.Close()
		switch ui.GateViaChoice(results, tty, tty, true, true) {
		case ui.Approve:
			fmt.Fprintln(tty, "Proceeding at your request — be careful.")
			os.Exit(0)
		case ui.Skip:
			recordSkip(tty, abs)
		default:
			fmt.Fprintln(tty, "Build aborted by aurscan.")
		}
		os.Exit(maxInt(1, ui.WorstExit(results)))
	}

	// No controlling terminal: fail closed.
	ui.Decide(results, true)
	os.Exit(maxInt(1, ui.WorstExit(results)))
}

// envHelper is set by aurscan's own yay hook block so --prebuild knows the
// UpgradeSelect half of the skip mechanism is installed alongside it. paru
// identifies itself by the PKGBASE it exports to PreBuildCommand.
const envHelper = "AURSCAN_HELPER"

// recordSkip handles [s]kip at the build-time prompt (#94). The current run
// stops either way — yay and paru both abort the whole transaction when the
// hook fails, and neither can drop one package from it — so what differs is
// what happens next time, and the message has to say so plainly.
func recordSkip(out io.Writer, dir string) {
	w := ui.TerminalWidth() - len(ui.IndentBody)
	say := func(msg string) { fmt.Fprintln(out, ui.IndentBody+ui.WrapLine(msg, w, ui.IndentBody)) }

	base, version, err := skip.SrcinfoVersion(dir)
	if err != nil {
		base, version = os.Getenv("PKGBASE"), os.Getenv("VERSION") // paru exports both
	}

	if os.Getenv(envHelper) != "yay" && os.Getenv("PKGBASE") != "" {
		// paru: nothing would read the ledger, so do not pretend it helps.
		fmt.Fprintln(out, "Build stopped; "+base+" not built.")
		say("paru cannot leave out one package from a run already under way, and has no hook " +
			"to exclude it next time. To update everything else now:")
		fmt.Fprintln(out, ui.IndentBody+"  paru -Syu --ignore "+base)
		return
	}

	if base == "" || version == "" {
		fmt.Fprintln(out, "Build stopped. The skip could not be recorded: no readable .SRCINFO in "+dir+".")
		return
	}
	if err := skip.Add(base, version); err != nil {
		fmt.Fprintln(out, "Build stopped. The skip could not be recorded: "+err.Error())
		return
	}
	fmt.Fprintf(out, "Skipped %s %s.\n", base, version)
	say("yay cannot drop a package from a run already under way, so this run stops here. " +
		"Run `yay -Syu` again: " + base + " will be left out until a new version is published, " +
		"and that version will be scanned like any other. Undo with `aurscan --unskip " + base + "`.")
	if os.Getenv(envHelper) != "yay" {
		say("Your yay hook predates skip support and will not apply it: run `aurscan --install-yay-hook` once to update it.")
	}
}
