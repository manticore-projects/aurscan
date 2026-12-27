package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/manticore-projects/aurscan/internal/pipeline"
	"github.com/manticore-projects/aurscan/internal/scan"
	"github.com/manticore-projects/aurscan/internal/ui"
)

// #68: an existing file named PKGBUILD is its package directory, not an AUR
// name — so the .install next to it is scanned too.
func TestScanArgsPKGBUILDFileIsItsDirectory(t *testing.T) {
	t.Setenv("AURSCAN_RULES_ONLY", "1")
	dir := filepath.Join(t.TempDir(), "mypkg")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "PKGBUILD"), []byte("pkgname=mypkg\ninstall=mypkg.install\npackage(){ :; }\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "mypkg.install"), []byte("post_install() { :; }\n"), 0o644)

	res := scanArgs(t.Context(), []string{filepath.Join(dir, "PKGBUILD")}, pipeline.Scanner{})
	if len(res) != 1 || res[0].Pkg != "mypkg" || res[0].NotFound {
		t.Fatalf("results = %+v", res)
	}
	if res[0].Reviewed < 2 {
		t.Fatalf("reviewed %d files, want PKGBUILD and the .install", res[0].Reviewed)
	}
}

// #68: a miss is never a clean result.
func TestNotFoundNeverPasses(t *testing.T) {
	miss := scan.Result{Pkg: "no-such-pkg", NotFound: true, Failed: true,
		V: scan.Verdict{Verdict: "SUSPICIOUS", Summary: "not found in the AUR: nothing was scanned (fail-closed)"}}
	if !allNotFound([]scan.Result{miss}) {
		t.Fatal("a lone miss must be an operational error")
	}
	ok := scan.Result{Pkg: "real", V: scan.Verdict{Verdict: "OK"}}
	if allNotFound([]scan.Result{miss, ok}) {
		t.Fatal("a mixed run is not all-missing")
	}
	if ui.WorstExit([]scan.Result{miss, ok}) == 0 {
		t.Fatal("a miss among clean results must not exit 0")
	}
	if m := ui.VerdictMeta(miss); m != "not scanned" {
		t.Fatalf("meta = %q", m)
	}
}

func TestOnlyTriggeredIDs(t *testing.T) {
	got := checkIDs([]scan.Check{{ID: "inactive"}, {ID: "yes", Triggered: true}, {ID: "yes", Triggered: true}})
	if len(got) != 1 || got[0] != "yes" {
		t.Fatal(got)
	}
}
