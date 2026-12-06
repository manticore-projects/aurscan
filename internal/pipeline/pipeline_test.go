package pipeline

import (
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/scan"
)

func TestRulesOnlyMalicious(t *testing.T) {
	files := scan.Files{"PKGBUILD": `build() { npm install atomic-lockfile; }`}
	r := RunRulesOnly("evil", files)
	if r.V.Verdict != "MALICIOUS" {
		t.Fatalf("verdict = %q, want MALICIOUS", r.V.Verdict)
	}
	if len(r.V.Findings) == 0 {
		t.Fatal("expected findings from static rules")
	}
}

func TestRulesOnlyClean(t *testing.T) {
	files := scan.Files{"PKGBUILD": `build() { make; }
package() { make DESTDIR="$pkgdir" install; }`}
	r := RunRulesOnly("hello", files)
	if r.V.Verdict != "OK" {
		t.Fatalf("verdict = %q, want OK", r.V.Verdict)
	}
}

// TestRunNoBackendNote pins down the unchanged State A: with no backend
// configured at all (no env backend, no llmN.conf), Run returns the static-rules
// verdict carrying the original "no LLM backend configured" note — NOT the
// chain-exhaustion path.
func TestRunNoBackendNote(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no claude/codex
	t.Setenv("AURSCAN_BACKEND", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("AURSCAN_OPENAI_URL", "")
	t.Setenv("AURSCAN_RULES_ONLY", "")
	t.Setenv("AURSCAN_CONFIG_DIR", t.TempDir()) // empty: no llmN.conf
	scan.ExtraBackends = nil
	t.Cleanup(func() { scan.ExtraBackends = nil })

	files := scan.Files{"PKGBUILD": `build() { make; }`}
	r := Run("hello", files, "")
	if r.V.Verdict != "OK" {
		t.Fatalf("verdict = %q, want OK", r.V.Verdict)
	}
	if !strings.Contains(r.V.Summary, "no LLM backend configured") {
		t.Fatalf("summary = %q, want the 'no LLM backend configured' note", r.V.Summary)
	}
}

// noBackendEnv strips every way a backend could be found, for the #98 tests.
func noBackendEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PATH", t.TempDir()) // no claude/codex
	t.Setenv("AURSCAN_BACKEND", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("AURSCAN_OPENAI_URL", "")
	t.Setenv("AURSCAN_RULES_ONLY", "")
	t.Setenv("AURSCAN_CONFIG_DIR", t.TempDir())
	scan.ExtraBackends = nil
	t.Cleanup(func() { scan.ExtraBackends = nil })
}

// #98: with AURSCAN_REQUIRE_LLM=1, a clean package scanned without any backend
// must not come back OK — that is the confidence-40 pass the option exists to
// prevent.
func TestRequireLLMNoBackendIsNotOK(t *testing.T) {
	noBackendEnv(t)
	t.Setenv("AURSCAN_REQUIRE_LLM", "1")
	r := Run("hello", scan.Files{"PKGBUILD": `build() { make; }`}, "")
	if r.V.Verdict == "OK" {
		t.Fatalf("verdict = OK, want non-OK under AURSCAN_REQUIRE_LLM=1")
	}
	if !r.Failed {
		t.Fatal("Failed = false; the configured scan did not happen")
	}
	if !strings.Contains(r.V.Summary, "AURSCAN_REQUIRE_LLM=1") {
		t.Fatalf("summary = %q, want it to name AURSCAN_REQUIRE_LLM=1", r.V.Summary)
	}
}

// #98: the option never weakens a verdict — a MALICIOUS floor stays MALICIOUS.
func TestRequireLLMKeepsMaliciousFloor(t *testing.T) {
	noBackendEnv(t)
	t.Setenv("AURSCAN_REQUIRE_LLM", "1")
	r := Run("evil", scan.Files{"PKGBUILD": `build() { npm install atomic-lockfile; }`}, "")
	if r.V.Verdict != "MALICIOUS" {
		t.Fatalf("verdict = %q, want MALICIOUS", r.V.Verdict)
	}
	if len(r.V.Findings) == 0 {
		t.Fatal("static findings dropped; they should be kept")
	}
}

// #98: default unchanged — no backend and no REQUIRE still gives today's OK.
func TestRequireLLMUnsetKeepsDefault(t *testing.T) {
	noBackendEnv(t)
	t.Setenv("AURSCAN_REQUIRE_LLM", "")
	r := Run("hello", scan.Files{"PKGBUILD": `build() { make; }`}, "")
	if r.V.Verdict != "OK" || r.Failed {
		t.Fatalf("verdict = %q failed=%v, want OK/false", r.V.Verdict, r.Failed)
	}
}

func TestConfigErrorRulesOnlyAndRequire(t *testing.T) {
	t.Setenv("AURSCAN_RULES_ONLY", "1")
	t.Setenv("AURSCAN_REQUIRE_LLM", "1")
	if ConfigError() == "" {
		t.Fatal("RULES_ONLY + REQUIRE_LLM must be a config error")
	}
	t.Setenv("AURSCAN_RULES_ONLY", "")
	if ConfigError() != "" {
		t.Fatal("REQUIRE_LLM alone must be valid")
	}
}
