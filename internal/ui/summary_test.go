package ui

import (
	"bytes"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/scan"
)

// On an OK verdict the derived count line restates the green badge and counts
// the findings printed two lines below it. With a synopsis present it is pure
// redundancy and is dropped.
func TestDerivedSummaryDroppedOnCleanOKWithSynopsis(t *testing.T) {
	v := scan.Verdict{
		Verdict:    "OK",
		Confidence: 80,
		Summary:    "No suspicious behaviour; 2 informational items noted for context.",
		Synopsis:   "Installs a prebuilt logalize binary from GitHub releases.",
	}
	if showDerivedSummary(v) {
		t.Error("the count line must be suppressed on a clean OK with a synopsis")
	}
}

// Without a synopsis the count line is the only body text there is, so it stays.
func TestDerivedSummaryKeptWhenThereIsNoSynopsis(t *testing.T) {
	v := scan.Verdict{Verdict: "OK", Summary: "No suspicious behaviour found."}
	if !showDerivedSummary(v) {
		t.Error("with no synopsis the count line is the only body text; keep it")
	}
}

// A non-OK verdict's summary carries the imperative ("do not build"), which the
// badge does not. It stays regardless of the synopsis.
func TestDerivedSummaryKeptOnAdverseVerdict(t *testing.T) {
	for _, verdict := range []string{"SUSPICIOUS", "MALICIOUS"} {
		v := scan.Verdict{Verdict: verdict, Summary: "…do not build.", Synopsis: "Builds x."}
		if !showDerivedSummary(v) {
			t.Errorf("%s: the imperative must survive", verdict)
		}
	}
}

// The catalog description is printed once, in the drafted report — never once
// per finding in the terminal.
func TestTerminalPrintsNoteNotCatalogDescription(t *testing.T) {
	findings := []scan.Finding{
		{
			File: "PKGBUILD", Severity: "info", ID: "remote_source_unreviewed",
			Label: "remote source archive not reviewed",
			Note:  "A pre-compiled binary tarball from GitHub releases.",
			Why: "A remote source=() archive's contents were not inspected — checksum-pinned " +
				"but unreviewed, so build hooks inside it (setup.py, build.rs, configure) were " +
				"not seen — A pre-compiled binary tarball from GitHub releases.",
		},
	}
	var buf bytes.Buffer
	printFindings(&buf, findings, 100, false)
	out := buf.String()
	if strings.Contains(out, "checksum-pinned") {
		t.Errorf("the catalog description leaked into terminal output:\n%s", out)
	}
	for _, want := range []string{"remote source archive not reviewed", "PKGBUILD",
		"pre-compiled binary tarball"} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
}

// Legacy and fallback findings carry no split Note. They must still print
// something rather than an empty line.
func TestTerminalFallsBackToWhyWhenNoteIsEmpty(t *testing.T) {
	var buf bytes.Buffer
	printFindings(&buf, []scan.Finding{
		{File: "PKGBUILD", Severity: "warning", Why: "legacy free-text finding"},
	}, 100, false)
	if !strings.Contains(buf.String(), "legacy free-text finding") {
		t.Errorf("a finding with no Note printed nothing useful:\n%s", buf.String())
	}
}

// A long evidence quote wraps as one aligned block: every line, the first and
// the continuations, starts with the same "    > " prefix. Continuations used
// to start two columns left of the first line (openssl-1.1 output).
func TestQuoteContinuationLinesAlign(t *testing.T) {
	quote := "dh-malformed.der (558 bytes), ecdh-malformed.der (275 bytes), rsa-malformed.der (526 bytes); " +
		"CVE-2026-42766.tar!/test/cms-msg/missing-kdf.der (190 bytes); " +
		"CVE-2026-9076.tar!/test/recipes/80-test_cmsapi_data/cms_pwri_kek_oob.der (193 bytes)"
	var buf bytes.Buffer
	printFindings(&buf, []scan.Finding{{File: "x", Severity: "info", Label: "l", Note: "n", Quote: quote}}, 80, true)
	var quoteLines []string
	for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		plain := ansiRe.ReplaceAllString(line, "")
		if strings.Contains(plain, ">") {
			quoteLines = append(quoteLines, plain)
		}
	}
	if len(quoteLines) < 2 {
		t.Fatalf("quote did not wrap at width 80:\n%s", buf.String())
	}
	for _, l := range quoteLines {
		if !strings.HasPrefix(l, IndentQuote) {
			t.Errorf("misaligned quote line %q (want prefix %q)", l, IndentQuote)
		}
		if len([]rune(l)) > 80 {
			t.Errorf("quote line exceeds width: %d runes", len([]rune(l)))
		}
	}
}

// OK carries coverage, not a percentage; blocking verdicts keep confidence.
func TestVerdictMeta(t *testing.T) {
	ok := scan.Result{V: scan.Verdict{Verdict: "OK", Confidence: 95}, Reviewed: 58, Data: 5}
	if m := VerdictMeta(ok); strings.Contains(m, "%") || !strings.Contains(m, "58 repository files + 5 binary data") {
		t.Errorf("OK meta = %q", m)
	}
	susp := scan.Result{V: scan.Verdict{Verdict: "SUSPICIOUS", Confidence: 65}, Cached: true}
	if m := VerdictMeta(susp); m != "confidence 65%, cached" {
		t.Errorf("SUSPICIOUS meta = %q", m)
	}
}

func TestSynopsisKeepsFallback(t *testing.T) {
	r := scan.Result{V: scan.Verdict{Verdict: "OK", Synopsis: "Builds a package.", Summary: "Review from fallback backend."}, Fallback: true}
	var b bytes.Buffer
	GateVia([]scan.Result{r}, strings.NewReader(""), &b, false)
	if !strings.Contains(b.String(), "fallback backend") {
		t.Fatal(b.String())
	}
}
