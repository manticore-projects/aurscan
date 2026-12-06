package yay

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallParuHookIdempotent(t *testing.T) {
	// Hermetic: the real /etc/paru.conf may already run a gate or a hook.
	conf, _ := paruTestEnv(t)
	os.WriteFile(conf, []byte("[options]\nBottomUp\n"), 0o644)

	for i := 0; i < 2; i++ {
		if _, err := InstallParuHook(); err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
	}
	data, _ := os.ReadFile(conf)
	if n := strings.Count(string(data), "PreBuildCommand"); n != 1 {
		t.Fatalf("PreBuildCommand appears %d times, want 1", n)
	}
	if !strings.Contains(string(data), "BottomUp") {
		t.Fatal("user setting BottomUp was lost")
	}

	_, changed, err := UninstallParuHook()
	if err != nil || !changed {
		t.Fatalf("uninstall: changed=%v err=%v", changed, err)
	}
	data, _ = os.ReadFile(conf)
	if strings.Contains(string(data), "PreBuildCommand") {
		t.Fatal("PreBuildCommand not removed")
	}
	if !strings.Contains(string(data), "BottomUp") {
		t.Fatal("uninstall clobbered user setting")
	}
}

func TestInstallParuHookPreservesSystemConfigViaInclude(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("PARU_CONF", "")
	sysConf := filepath.Join(dir, "etc-paru.conf")
	os.WriteFile(sysConf, []byte("[options]\nBottomUp\n"), 0o644)
	old := systemParuConf
	systemParuConf = sysConf
	defer func() { systemParuConf = old }()

	res, err := InstallParuHook()
	if err != nil {
		t.Fatal(err)
	}
	path := res.Path
	data, _ := os.ReadFile(path)
	s := string(data)
	if !strings.Contains(s, "PreBuildCommand") {
		t.Fatal("hook not written")
	}
	// Hermetic: point systemParuConf at a temp file so the Include branch runs.
	if !strings.Contains(s, "Include = "+sysConf) {
		t.Fatalf("system config not preserved via Include:\n%s", s)
	}
	// Idempotent.
	if _, err := InstallParuHook(); err != nil {
		t.Fatal(err)
	}
	data2, _ := os.ReadFile(path)
	if strings.Count(string(data2), "PreBuildCommand") != 1 {
		t.Fatal("hook duplicated on second install")
	}
}

// paruTestEnv isolates the user config and points the system config at a file
// that does not exist unless a test writes it.
func paruTestEnv(t *testing.T) (userConf, sysConf string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("PARU_CONF", "")
	userConf = filepath.Join(dir, "paru", "paru.conf")
	sysConf = filepath.Join(dir, "etc-paru.conf")
	old := systemParuConf
	systemParuConf = sysConf
	t.Cleanup(func() { systemParuConf = old })
	os.MkdirAll(filepath.Dir(userConf), 0o755)
	return userConf, sysConf
}

// #79: a PreBuildCommand already in the user config keeps running, chained
// after the scan, and uninstall restores the original line exactly.
func TestInstallParuHookChainsUserPreBuildInPlace(t *testing.T) {
	userConf, _ := paruTestEnv(t)
	orig := "[options]\nBottomUp\n\n[bin]\nPreBuildCommand = /home/ravi/bin/hook $PKGBASE $VERSION\n"
	os.WriteFile(userConf, []byte(orig), 0o644)

	res, err := InstallParuHook()
	if err != nil {
		t.Fatal(err)
	}
	if chained := res.Chained; chained != "/home/ravi/bin/hook $PKGBASE $VERSION" {
		t.Fatalf("chained = %q", res.Chained)
	}
	site, ok := effectivePreBuild(paruLoadOrder()...)
	if !ok {
		t.Fatal("no effective PreBuildCommand after install")
	}
	if !strings.Contains(site.Cmd, "--prebuild . && ( /home/ravi/bin/hook $PKGBASE $VERSION )") {
		t.Fatalf("effective command does not chain the user hook: %q", site.Cmd)
	}
	data, _ := os.ReadFile(userConf)
	if n := strings.Count(string(data), "[bin]"); n != 1 {
		t.Fatalf("[bin] appears %d times; in-place rewrite should not add a section:\n%s", n, data)
	}

	if _, err := InstallParuHook(); err != nil { // idempotent
		t.Fatal(err)
	}
	if _, changed, err := UninstallParuHook(); err != nil || !changed {
		t.Fatalf("uninstall: changed=%v err=%v", changed, err)
	}
	data, _ = os.ReadFile(userConf)
	if string(data) != orig {
		t.Fatalf("uninstall did not restore the original config:\n%q\nwant\n%q", data, orig)
	}
}

// #79: a PreBuildCommand in a file we do not edit (the system config) is
// chained from a new [bin] section in the user config, which is loaded last.
func TestInstallParuHookChainsSystemPreBuild(t *testing.T) {
	userConf, sysConf := paruTestEnv(t)
	os.WriteFile(sysConf, []byte("[bin]\nPreBuildCommand = notify-send built\n"), 0o644)
	os.WriteFile(userConf, []byte("[options]\nBottomUp\n"), 0o644)

	if _, err := InstallParuHook(); err != nil {
		t.Fatal(err)
	}
	site, _ := effectivePreBuild(paruLoadOrder()...)
	if site.File != userConf || !strings.HasSuffix(site.Cmd, "&& ( notify-send built )") {
		t.Fatalf("effective = %+v, want the chained command in the user config", site)
	}
	sys, _ := os.ReadFile(sysConf)
	if string(sys) != "[bin]\nPreBuildCommand = notify-send built\n" {
		t.Fatal("system config was modified")
	}
	UninstallParuHook()
	site, _ = effectivePreBuild(paruLoadOrder()...)
	if site.Cmd != "notify-send built" {
		t.Fatalf("after uninstall effective = %q, want the system hook back", site.Cmd)
	}
}

// The chained user hook must not be able to override a blocking scan: with a
// bare "a; b", b would run and its exit status would decide.
func TestChainedPreBuildBlockedScanStopsUserHook(t *testing.T) {
	cmd := chainedPreBuild("false", "true; true")
	// "false --prebuild ." exits non-zero (false ignores args).
	if err := exec.Command("sh", "-c", cmd).Run(); err == nil {
		t.Fatalf("%q exited 0; a blocking scan must fail the whole PreBuildCommand", cmd)
	}
}

// A user hook ending in a '#' comment would swallow the closing parenthesis;
// install must refuse rather than write a hook that never parses.
func TestInstallParuHookRefusesUnchainable(t *testing.T) {
	userConf, _ := paruTestEnv(t)
	orig := "[bin]\nPreBuildCommand = /usr/bin/hook # my notifier\n"
	os.WriteFile(userConf, []byte(orig), 0o644)
	if _, err := InstallParuHook(); err == nil {
		t.Fatal("expected an error for a hook that cannot be chained")
	}
	data, _ := os.ReadFile(userConf)
	if string(data) != orig {
		t.Fatal("config modified despite the error")
	}
}

// Include is followed, and the included file inherits the current section.
func TestEffectivePreBuildFollowsInclude(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "inc.conf")
	main := filepath.Join(dir, "main.conf")
	os.WriteFile(inc, []byte("PreBuildCommand = from-include\n"), 0o644)
	os.WriteFile(main, []byte("[bin]\nPreBuildCommand = first\nInclude = "+inc+"\n"), 0o644)
	site, ok := effectivePreBuild(main)
	if !ok || site.Cmd != "from-include" || site.File != inc {
		t.Fatalf("effective = %+v ok=%v, want from-include in %s", site, ok, inc)
	}
}

// A gate already configured system-wide: nothing is written, and the result
// says so instead of claiming an install into /etc/paru.conf.
func TestInstallParuHookAlreadyInSystemConfig(t *testing.T) {
	userConf, sysConf := paruTestEnv(t)
	os.WriteFile(sysConf, []byte("[bin]\nPreBuildCommand = /usr/bin/aurscan --prebuild .\n"), 0o644)
	res, err := InstallParuHook()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Already || res.Path != sysConf {
		t.Fatalf("res = %+v, want Already in %s", res, sysConf)
	}
	if fileExists(userConf) {
		t.Fatal("wrote a user config although the gate was already active")
	}
}
