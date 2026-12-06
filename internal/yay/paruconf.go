package yay

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// paru keeps a single PreBuildCommand: its config parser overwrites the value
// on every assignment, a repeated [bin] section is accepted without complaint,
// and the last assignment loaded is the one that runs. Appending our own [bin]
// section therefore silently disabled any hook the user already had (#79).
// The functions here find the command paru would actually run and chain the
// scan in front of it instead of replacing it.

// origMarker prefixes a user's PreBuildCommand line that the installer
// rewrote in place, so the uninstaller can restore it byte for byte.
const origMarker = "# aurscan-original: "

// maxIncludeDepth bounds Include recursion; paru itself has no cycle check, so
// a loop there is a broken config, but it must not hang the installer.
const maxIncludeDepth = 10

// preBuildSite is where the effective PreBuildCommand was assigned.
type preBuildSite struct {
	Cmd  string // the command, value of the key, trimmed
	File string // the file holding the assignment
	Line int    // 0-based line index in File
}

// effectivePreBuild returns the PreBuildCommand paru would run after loading
// files in order, following Include directives the way paru does: an included
// file inherits the current section, and the section it ends in carries on in
// the including file. ok is false when no file assigns the key. Unreadable
// files are skipped: paru would refuse to start on them, and the installer's
// job is not to diagnose that.
func effectivePreBuild(files ...string) (site preBuildSite, ok bool) {
	section := ""
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if depth > maxIncludeDepth {
			return
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return
		}
		for i, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.TrimSpace(line[1 : len(line)-1])
				continue
			}
			key, value, _ := strings.Cut(line, "=")
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			switch {
			case key == "Include" && value != "":
				walk(value, depth+1)
			case key == "PreBuildCommand" && section == "bin":
				site, ok = preBuildSite{Cmd: value, File: path, Line: i}, true
			}
		}
	}
	for _, f := range files {
		if f == "" {
			continue
		}
		section = "" // paru resets the section per top-level file
		walk(f, 0)
	}
	return site, ok
}

// paruLoadOrder lists the files paru reads without PARU_CONF, in order:
// the system config, then the user config. (Current paru reads both; older
// releases read only the first that exists, which is why a freshly created
// user config Includes the system one.)
func paruLoadOrder() []string {
	var out []string
	if fileExists(systemParuConf) {
		out = append(out, systemParuConf)
	}
	if u := userParuConf(); u != "" && fileExists(u) && u != systemParuConf {
		out = append(out, u)
	}
	return out
}

// isAurscanHook reports whether a PreBuildCommand already runs aurscan's gate,
// installed by us or written by hand. Chaining onto it would scan twice.
func isAurscanHook(cmd string) bool {
	return strings.Contains(cmd, "--prebuild")
}

// chainedPreBuild returns a command that runs the aurscan gate and, only if it
// approves, the user's existing hook.
//
// The existing command goes in a subshell. Without the parentheses a user hook
// of "a; b" becomes "scan && a; b": b runs even when the scan blocks, and
// because paru only looks at the exit status of the whole line, a successful b
// would let a blocked package build. The scan runs first so nothing of the
// user's executes in a package directory the gate has not approved yet.
func chainedPreBuild(self, existing string) string {
	return fmt.Sprintf("%s --prebuild . && ( %s )", self, existing)
}

// checkShellSyntax parses cmd with sh -n, the shell paru runs PreBuildCommand
// under. A user hook containing a '#' comment or unbalanced quotes would
// swallow the closing parenthesis; this catches that at install time instead
// of on the next upgrade. sh being unavailable is not an error here — paru
// could not run any hook either.
func checkShellSyntax(cmd string) error {
	sh, err := exec.LookPath("sh")
	if err != nil {
		return nil
	}
	if out, err := exec.Command(sh, "-n", "-c", cmd).CombinedOutput(); err != nil {
		return fmt.Errorf("chained PreBuildCommand does not parse: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func selfPath() string {
	self, _ := os.Executable()
	if self == "" {
		self = "aurscan"
	}
	return self
}
