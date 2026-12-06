package yay

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/skip"
)

// #94: a recorded skip excludes every package name of that base, at that
// version only; a new version clears the entry and is not excluded.
func TestSelectExclusionsFromLedger(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	skip.Add("split", "1.0-1")
	skip.Add("old", "1.0-1")
	skip.Add("vcs-git", "r10.abc-1")

	ups := []upgrade{
		{"split-a", "split", "1.0-1"},
		{"split-b", "split", "1.0-1"},
		{"old", "old", "1.1-1"}, // new version published
		{"vcs-git", "vcs-git", skip.DevelVersion},
		{"other", "other", "3-1"},
	}
	exclude, quit := selectExclusions(ups, false)
	sort.Strings(exclude)
	if quit {
		t.Fatal("quit without a prompt")
	}
	if strings.Join(exclude, ",") != "split-a,split-b,vcs-git" {
		t.Fatalf("exclude = %v", exclude)
	}
	if _, ok := skip.Load()["old"]; ok {
		t.Fatal("entry for a superseded version was not cleared")
	}
}

// Malformed arguments exclude nothing and do not stop the upgrade: the
// build-time gate still scans everything.
func TestUpgradeSelectMalformedArgsFailOpenToGate(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	out := filepath.Join(t.TempDir(), "x")
	if rc := UpgradeSelect([]string{out, "only-two", "args"}); rc != 0 {
		t.Fatalf("rc = %d, want 0", rc)
	}
	if rc := UpgradeSelect(nil); rc != 0 {
		t.Fatalf("rc = %d, want 0", rc)
	}
}

func TestUpgradeSelectWritesExclusions(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(envSelectScan, "")
	skip.Add("foo", "1-1")
	out := filepath.Join(t.TempDir(), "x")
	if rc := UpgradeSelect([]string{out, "foo", "foo", "1-1", "bar", "bar", "2-1"}); rc != 0 {
		t.Fatalf("rc = %d", rc)
	}
	data, _ := os.ReadFile(out)
	if strings.TrimSpace(string(data)) != "foo" {
		t.Fatalf("outfile = %q, want foo", data)
	}
}

func srcinfoDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".SRCINFO"),
		[]byte("pkgbase = openssl-1.1\n\tpkgver = 1.1.1.w\n\tpkgrel = 5\n"), 0o644)
	return dir
}

// Under the yay hook, [s]kip records base@version for the next UpgradeSelect.
func TestRecordSkipYay(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(envHelper, "yay")
	t.Setenv("PKGBASE", "")
	var out strings.Builder
	recordSkip(&out, srcinfoDir(t))
	if e := skip.Load()["openssl-1.1"]; e.Version != "1.1.1.w-5" {
		t.Fatalf("ledger entry = %+v", e)
	}
	if !strings.Contains(out.String(), "yay -Syu") || strings.Contains(out.String(), "predates") {
		t.Fatalf("message:\n%s", out.String())
	}
}

// Under paru nothing reads the ledger, so nothing is recorded and the message
// gives the --ignore command instead of promising a skip.
func TestRecordSkipParu(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(envHelper, "")
	t.Setenv("PKGBASE", "openssl-1.1")
	var out strings.Builder
	recordSkip(&out, srcinfoDir(t))
	if len(skip.Load()) != 0 {
		t.Fatal("recorded a skip paru will never apply")
	}
	if !strings.Contains(out.String(), "paru -Syu --ignore openssl-1.1") {
		t.Fatalf("message:\n%s", out.String())
	}
}

// An old yay hook block (no AURSCAN_HELPER) still records, and says the hook
// must be reinstalled before the skip takes effect.
func TestRecordSkipOldYayHook(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(envHelper, "")
	t.Setenv("PKGBASE", "")
	var out strings.Builder
	recordSkip(&out, srcinfoDir(t))
	if !strings.Contains(out.String(), "--install-yay-hook") {
		t.Fatalf("message:\n%s", out.String())
	}
}
