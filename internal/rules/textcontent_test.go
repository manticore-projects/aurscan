package rules

import (
	"strings"
	"testing"
)

// openssl-1.1's CVE-2024-0727-2.patch: a unified diff carrying raw fixture
// bytes. It must be read, with NULs made visible, not reported as unread.
func TestTextContentPatchWithNUL(t *testing.T) {
	patch := "From: Matt Caswell <matt@openssl.org>\nSubject: Add tests\n\n" +
		"--- /dev/null\n+++ b/test/recipes/80-test_pkcs12_data/bad1.p12\n" +
		"@@ -0,0 +1 @@\n+0\x82\x00\x0f\x02\x01\x03\x00\x00\n"
	text, ok := TextContent("CVE-2024-0727-2.patch", []byte(patch))
	if !ok {
		t.Fatal("diff with embedded NULs reported as binary")
	}
	if strings.Contains(text, "\x00") || !strings.Contains(text, nulMark) {
		t.Fatalf("NULs not replaced: %q", text)
	}
	if IsOmitted(text) {
		t.Fatal("kept text collides with an omission marker")
	}
}

// The exemption needs both a patch name and diff content.
func TestTextContentStillRejectsBinary(t *testing.T) {
	cases := map[string]string{
		"cms_pwri_kek_oob.der": "0\x82\x00\xbd\x06\x09*\x86H",                  // real binary
		"notadiff.patch":       "just bytes \x00\x01\x02",                      // patch name, no diff
		"helper.sh":            "--- a\n+++ b\n\x00",                           // diff shape, wrong name
		"blob.diff":            "\x7fELF\x02\x01\x01\x00\x00\x00 no diff here", // ELF named .diff
	}
	for name, body := range cases {
		if _, ok := TextContent(name, []byte(body)); ok {
			t.Errorf("%s: binary content accepted as text", name)
		}
	}
}

func TestTextContentPlainText(t *testing.T) {
	text, ok := TextContent("PKGBUILD", []byte("pkgname=x\n"))
	if !ok || text != "pkgname=x\n" {
		t.Fatalf("got %q %v", text, ok)
	}
	// NUL past 4 KB in a non-patch: kept, but never raw.
	body := strings.Repeat("a", 5000) + "\x00tail"
	text, ok = TextContent("notes.txt", []byte(body))
	if !ok || strings.Contains(text, "\x00") {
		t.Fatalf("late NUL: ok=%v raw NUL present=%v", ok, strings.Contains(text, "\x00"))
	}
}
