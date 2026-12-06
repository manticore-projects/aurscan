package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/rules"
)

// #70: a populated makepkg directory for llama.cpp-cuda after a yay
// post-download scan. The old build output and the renamed source tarball
// must be described as makepkg artifacts, never as repository files the scan
// failed to read, and an incomplete_scan the model raises about them must not
// block.
func TestIssue70BuildDirArtifactsDoNotBlock(t *testing.T) {
	dir := t.TempDir()
	pkgbuild := `pkgname=llama.cpp-cuda
_pkgname=llama.cpp
pkgver=b10549
pkgrel=1
source=("${pkgname}-${pkgver}.tar.gz::https://github.com/ggml-org/${_pkgname}/archive/refs/tags/${pkgver}.tar.gz"
        llama.cpp.service)
sha256sums=('0000' '1111')
`
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("PKGBUILD", []byte(pkgbuild))
	write("llama.cpp.service", []byte("[Service]\nExecStart=/usr/bin/llama-server\n"))
	big := make([]byte, 200*1024)
	big[0], big[1] = 0x1f, 0x8b
	write("llama.cpp-cuda-b10549.tar.gz", big)                                          // remote source download
	write("llama.cpp-cuda-b10549-1-x86_64.pkg.tar.zst", []byte("\x28\xb5\x2f\xfd\x00")) // old build output

	files, err := CollectDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"llama.cpp-cuda-b10549.tar.gz", "llama.cpp-cuda-b10549-1-x86_64.pkg.tar.zst"} {
		if !rules.IsArtifact(files[n]) {
			t.Errorf("%s not recorded as a makepkg artifact: %q", n, files[n])
		}
	}
	p := buildPrompt("llama.cpp-cuda", files, Signals{})
	if strings.Contains(p, "FILES PRESENT BUT NOT SUPPLIED") {
		t.Errorf("prompt tells the model its review is incomplete:\n%s", section(p, "FILES PRESENT BUT NOT SUPPLIED"))
	}

	// Even if the model raises incomplete_scan about them anyway, it is
	// remapped to the info-tier remote_source_unreviewed and does not block.
	checks := []Check{
		{ID: "incomplete_scan", Triggered: true, File: "llama.cpp-cuda-b10549.tar.gz", Evidence: "source archive not supplied"},
		{ID: "incomplete_scan", Triggered: true, File: "llama.cpp-cuda-b10549-1-x86_64.pkg.tar.zst", Evidence: "built package not supplied"},
	}
	if v := VerdictFromChecks(checks); v.Verdict != "OK" {
		t.Fatalf("verdict = %s, want OK (%v)", v.Verdict, v.Findings)
	}
}
