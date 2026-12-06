package scan

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/rules"
)

func mkTar(t *testing.T, members map[string]struct {
	body string
	mode int64
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, m := range members {
		tw.WriteHeader(&tar.Header{Name: name, Mode: m.mode, Size: int64(len(m.body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(m.body))
	}
	tw.Close()
	return buf.Bytes()
}

type member = struct {
	body string
	mode int64
}

// openssl-1.1: committed tars of DER test vectors are expanded; the vectors are
// inert data, the archive is not "present but not supplied", and nothing in
// the prompt tells the model the review is incomplete.
func TestCollectDirExpandsCommittedTarOfTestVectors(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "PKGBUILD"), []byte(
		"source=(CVE-2026-9076.tar)\nnoextract=(CVE-2026-9076.tar)\nprepare() { find ../CVE-*.tar | xargs -n 1 tar xvf; }\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "CVE-2026-9076.tar"), mkTar(t, map[string]member{
		"test/cms-msg/missing-kdf.der":           {"0\x81\xbb\x06\x09*\x86H\x86\xf7\x00\x01", 0o664},
		"test/recipes/80-test_cms_data/note.txt": {"plain text member\n", 0o644},
	}), 0o644)

	files, err := CollectDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !rules.IsArchive(files["CVE-2026-9076.tar"]) {
		t.Fatalf("archive not expanded: %q", files["CVE-2026-9076.tar"])
	}
	der := "CVE-2026-9076.tar!/test/cms-msg/missing-kdf.der"
	if !rules.IsBinaryData(files[der]) {
		t.Fatalf("DER vector not inert data: %q", files[der])
	}
	if files["CVE-2026-9076.tar!/test/recipes/80-test_cms_data/note.txt"] != "plain text member\n" {
		t.Fatal("text member not supplied")
	}
	p := buildPrompt("openssl-1.1", files, Signals{})
	if strings.Contains(p, "FILES PRESENT BUT NOT SUPPLIED") {
		t.Errorf("prompt still reports an incomplete review:\n%s", section(p, "FILES PRESENT BUT NOT SUPPLIED"))
	}
	if !strings.Contains(section(p, "BINARY DATA FILES"), der) {
		t.Error("DER vector missing from the binary data section")
	}
}

// Anything that could run stays omitted, inside an archive or not.
func TestArchiveMembersThatCouldRunStayOmitted(t *testing.T) {
	budget := 1 << 20
	members, ok := rules.ExpandArchive("x.tar", mkTar(t, map[string]member{
		"bin/tool":       {"\x7fELF\x02\x01\x01\x00", 0o644}, // program signature
		"data/blob.bin":  {"\x00\x01\x02", 0o755},            // executable bit
		"nested.zip":     {"PK\x03\x04\x00\x00", 0o644},      // container
		"../../PKGBUILD": {"pkgname=evil\n", 0o644},          // traversal label
	}), 64*1024, &budget)
	if !ok {
		t.Fatal("archive not read")
	}
	for _, k := range []string{"x.tar!/bin/tool", "x.tar!/data/blob.bin", "x.tar!/nested.zip"} {
		if members[k] != rules.OmittedContent {
			t.Errorf("%s = %q, want omitted", k, members[k])
		}
	}
	if _, ok := members["x.tar!/PKGBUILD"]; !ok {
		t.Errorf("traversal member not confined under the archive: %v", members)
	}
}

// A member never satisfies install= or a local source=() reference.
func TestArchiveMemberDoesNotSatisfyInstallReference(t *testing.T) {
	files := map[string]string{
		"PKGBUILD":              "pkgname=x\ninstall=x.install\n",
		"bundle.tar":            rules.ArchiveContent,
		"bundle.tar!/x.install": "post_install() { :; }\n",
	}
	found := false
	for _, h := range rules.Scan(files) {
		found = found || h.Code == "REF-001"
	}
	if !found {
		t.Fatal("REF-001 silenced by an archive member of the same name")
	}
}

func dataFiles() Files {
	return Files{
		"PKGBUILD":            "prepare() { tar xvf ../vec.tar; }\n",
		"vec.tar":             rules.ArchiveContent,
		"vec.tar!/test/a.der": rules.ClassifyBinary([]byte{0x30, 0x03, 0x02, 0x01, 0x00}, 0o644),
		"helper.so":           rules.OmittedContent,
	}
}

func TestConfineBinaryDataRemapsDataOnly(t *testing.T) {
	checks := []Check{{ID: "incomplete_scan", Triggered: true, File: ".SRCINFO",
		Evidence: "vec.tar is listed in source=() and noextract=()"}}
	got := confineBinaryData(checks, dataFiles())
	if got[0].ID != "binary_data_unreviewed" {
		t.Fatalf("id = %s, want binary_data_unreviewed", got[0].ID)
	}
	if VerdictFromChecks(got).Verdict != "OK" {
		t.Fatal("inert data alone must not block OK")
	}
}

func TestConfineBinaryDataKeepsRealGaps(t *testing.T) {
	// Also names an unreadable shared object: stays a blocking gap.
	checks := []Check{{ID: "incomplete_scan", Triggered: true, File: "PKGBUILD",
		Evidence: "vec.tar and helper.so were not supplied"}}
	if got := confineBinaryData(checks, dataFiles()); got[0].ID != "incomplete_scan" {
		t.Fatalf("real gap remapped to %s", got[0].ID)
	}
	// Data the PKGBUILD installs executable: the prompt's exception, enforced.
	f := dataFiles()
	f["PKGBUILD"] = "package() { install -Dm755 test/a.der \"$pkgdir/usr/bin/a\"; }\n"
	checks = []Check{{ID: "incomplete_scan", Triggered: true, File: "PKGBUILD", Evidence: "a.der installed as /usr/bin/a"}}
	if got := confineBinaryData(checks, f); got[0].ID != "incomplete_scan" {
		t.Fatalf("data installed executable remapped to %s", got[0].ID)
	}
}
