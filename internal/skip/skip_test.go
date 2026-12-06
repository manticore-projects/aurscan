package skip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLedgerRoundTrip(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if len(Load()) != 0 {
		t.Fatal("fresh ledger not empty")
	}
	if err := Add("openssl-1.1", "1.1.1.w-5"); err != nil {
		t.Fatal(err)
	}
	if err := Add("foo", "2:1.0-1"); err != nil {
		t.Fatal(err)
	}
	m := Load()
	if m["openssl-1.1"].Version != "1.1.1.w-5" || m["foo"].Version != "2:1.0-1" {
		t.Fatalf("ledger = %+v", m)
	}
	if m["foo"].Time.IsZero() {
		t.Fatal("time not recorded")
	}
	removed, err := Remove("foo", "absent")
	if err != nil || len(removed) != 1 || removed[0] != "foo" {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	if _, ok := Load()["foo"]; ok {
		t.Fatal("foo still present")
	}
}

func TestAddRejectsWhitespace(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if Add("a b", "1-1") == nil || Add("a", "") == nil {
		t.Fatal("malformed entries must be refused, not written")
	}
}

func TestCorruptLedgerIsEmptyNotFatal(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	os.MkdirAll(filepath.Dir(Path()), 0o755)
	os.WriteFile(Path(), []byte("garbage\n\x00\nok 1-1 not-a-time\n"), 0o644)
	m := Load()
	if m["ok"].Version != "1-1" || len(m) != 1 {
		t.Fatalf("ledger = %+v, want only the well-formed entry", m)
	}
}

func TestMatches(t *testing.T) {
	e := Entry{Base: "x", Version: "1.0-1"}
	if !e.Matches("1.0-1") || e.Matches("1.0-2") {
		t.Fatal("version pinning broken")
	}
	if !e.Matches(DevelVersion) {
		t.Fatal("VCS upgrades carry no version and must match by base")
	}
}

func TestSrcinfoVersion(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".SRCINFO"), []byte(
		"pkgbase = openssl-1.1\n\tpkgver = 1.1.1.w\n\tpkgrel = 5\n\tepoch = 2\n\npkgname = openssl-1.1\n"), 0o644)
	base, v, err := SrcinfoVersion(dir)
	if err != nil || base != "openssl-1.1" || v != "2:1.1.1.w-5" {
		t.Fatalf("got %q %q %v", base, v, err)
	}
	os.WriteFile(filepath.Join(dir, ".SRCINFO"), []byte("pkgbase = a\npkgver = 1\npkgrel = 1\nepoch = 0\n"), 0o644)
	if _, v, _ := SrcinfoVersion(dir); v != "1-1" {
		t.Fatalf("epoch 0 must be omitted, as the AUR does: %q", v)
	}
}
