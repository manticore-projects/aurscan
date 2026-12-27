package pipeline

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manticore-projects/aurscan/internal/decision"
	"github.com/manticore-projects/aurscan/internal/scan"
)

type fakeProvider struct {
	calls int
	err   error
}

func (p *fakeProvider) Decide(ctx context.Context, req decision.Request) (decision.Response, error) {
	p.calls++
	return decision.Response{Answers: map[string]decision.Answer{
		"dependency_relationship": {Type: "choice", Choice: "unrelated", Probabilities: map[string]float64{"unrelated": .9}, Confidence: new(0.99)},
	}, Usage: decision.Usage{InputTokens: 120}}, p.err
}

func testScanner(mode string, provider decision.Decider) Scanner {
	return Scanner{Config: decision.Config{Mode: mode, Provider: "ollaya", Model: "d1:3b", Timeout: time.Second}, Decider: provider}
}

const demoBuild = "pkgname=demo\nbuild(){ npm ci; }"

func TestAmbiguousProviderResponseLeavesPrimaryIntact(t *testing.T) {
	stubBackend(t, "broken.sh")
	files := scan.Files{"PKGBUILD": demoBuild}
	for _, tc := range []struct {
		protocol, path, body string
	}{
		{"gemini", "/models/{model}:generateContent", `{
			"modelVersion":"demo","candidates":[{"finishReason":"STOP","content":{"parts":[
				{"functionCall":{"name":"unused"},"text":"{\"dependency_relationship\":\"unrelated\"}"}
			]}}]}`},
		{"openai-responses", "/responses", `{
			"model":"demo","status":"completed","output":[
				{"type":"reasoning","status":"in_progress"},
				{"type":"message","content":[{"type":"output_text","text":"{\"dependency_relationship\":\"unrelated\"}"}]}
			]}`},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			s := Scanner{Config: decision.Config{
				Mode: "local", Provider: "fixture", Model: "demo", Protocol: tc.protocol,
				URL: srv.URL + tc.path, Timeout: 3 * time.Second,
			}}
			base := s.Run("demo", files, "")
			client, err := decision.NewClient(s.Config)
			if err != nil {
				t.Fatal(err)
			}
			s.Decider = client
			got := s.Run("demo", files, "")
			if calls.Load() != 1 || got.Decision == nil || got.Decision.Status != "invalid_response" || len(got.Decision.Answers) != 0 {
				t.Fatalf("%d requests, advisory %+v", calls.Load(), got.Decision)
			}
			got.Decision = nil
			if !reflect.DeepEqual(got, base) {
				t.Fatalf("primary changed: %+v vs %+v", got, base)
			}
		})
	}
}

func TestLocalOnlyUsesRulesAndDecision(t *testing.T) {
	stubBackend(t, "broken.sh")
	p := &fakeProvider{}
	s := testScanner("local", p)
	files := scan.Files{"PKGBUILD": demoBuild}
	r := s.Run("demo", files, "")
	base := RunRulesOnly("demo", files)
	if p.calls != 1 || r.Failed || r.Model != "" || r.V.Verdict != base.V.Verdict || scan.TrustScore(r.V) != scan.TrustScore(base.V) || r.Decision == nil || r.Decision.Status != "completed" || r.Usage.In != 0 {
		t.Fatalf("%+v", r)
	}
	t.Setenv("AURSCAN_RULES_ONLY", "1")
	if res := s.Run("demo", files, ""); res.Decision != nil || p.calls != 1 {
		t.Fatal(res)
	}
}

func TestDecisionCannotChangePrimary(t *testing.T) {
	for _, backend := range []string{"checks_ok.sh", "broken.sh"} {
		t.Run(backend, func(t *testing.T) {
			stubBackend(t, backend)
			files := scan.Files{"PKGBUILD": demoBuild}
			t.Setenv("AURSCAN_DECISION_MODE", "local")
			base := Run("demo", files, "")
			if base.Decision != nil || base.Failed != (backend == "broken.sh") {
				t.Fatal(base)
			}
			for _, err := range []error{nil, decision.ErrUnavailable, decision.ErrTimeout, decision.ErrInvalidResponse} {
				p := &fakeProvider{err: err}
				r := testScanner("hybrid", p).Run("demo", files, "")
				if p.calls != 1 || r.Decision == nil {
					t.Fatal(r)
				}
				r.Decision = nil
				if !reflect.DeepEqual(r, base) {
					t.Fatalf("decision changed primary result: %+v vs %+v", r, base)
				}
			}
		})
	}
}

func TestAvoidUnneededDecision(t *testing.T) {
	stubBackend(t, "broken.sh")
	p := &fakeProvider{}
	s := testScanner("local", p)
	worm := wormFiles(t)
	worm["PKGBUILD"] += "\nbuild(){ npm ci; }"
	for _, tc := range []struct {
		files  scan.Files
		status string
	}{
		{worm, "skipped"},
		{scan.Files{"PKGBUILD": "pkgname=demo\n"}, "skipped"},
		{scan.Files{"PKGBUILD": demoBuild + "\n#" + strings.Repeat("a", 64<<10)}, "incomplete"},
	} {
		r := s.Run("demo", tc.files, "")
		if r.Decision == nil || r.Decision.Status != tc.status || p.calls != 0 {
			t.Fatalf("%+v", r.Decision)
		}
	}
}

func BenchmarkDecisionPipeline(b *testing.B) {
	files := scan.Files{"PKGBUILD": demoBuild}
	for _, mode := range []string{"rules", "local"} {
		b.Run(mode, func(b *testing.B) {
			s := testScanner(mode, &fakeProvider{})
			if mode == "rules" {
				b.Setenv("AURSCAN_RULES_ONLY", "1")
			} else {
				b.Setenv("AURSCAN_RULES_ONLY", "")
			}
			b.ReportAllocs()
			for b.Loop() {
				s.Run("demo", files, "")
			}
		})
	}
}

func TestCachedVerdictGetsFreshAdvisory(t *testing.T) {
	stubBackend(t, "checks_ok.sh")
	scan.CacheBypass = false
	t.Setenv("AURSCAN_NO_CACHE", "")
	p := &fakeProvider{}
	s := testScanner("hybrid", p)
	files := scan.Files{"PKGBUILD": demoBuild}
	first := s.Run("demo", files, "")
	if first.Cached || first.Decision == nil || first.Decision.Status != "completed" {
		t.Fatal(first)
	}
	p.err = decision.ErrTimeout
	second := s.Run("demo", files, "")
	if !second.Cached || p.calls != 2 || second.Decision == nil || second.Decision.Status != "timeout" || scan.TrustScore(second.V) != scan.TrustScore(first.V) {
		t.Fatal(second)
	}
	plain := Run("demo", files, "")
	if !plain.Cached || plain.Decision != nil || p.calls != 2 {
		t.Fatal(plain)
	}
}

func TestHybridFallbackRetainsDiagnosticAndFloor(t *testing.T) {
	stubBackend(t, "broken.sh")
	scan.ExtraBackends = []scan.Backend{{Kind: "cmd", Cmd: "../../testdata/backends/checks_ok.sh"}}
	p := &fakeProvider{}
	s := testScanner("hybrid", p)
	files := wormFiles(t)
	r := s.Run("worm", files, "")
	if r.Failed || !r.Fallback || r.V.Verdict != "MALICIOUS" || !strings.Contains(r.V.Summary, "fallback backend") || len(r.V.Checks) == 0 || p.calls != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestHybridMissingRequiredBackend(t *testing.T) {
	stubBackend(t, "checks_ok.sh")
	t.Setenv("AURSCAN_REQUIRE_LLM", "1")
	t.Setenv("AURSCAN_BACKEND", "")
	t.Setenv("PATH", t.TempDir())
	for _, key := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AURSCAN_OPENAI_URL", "AURSCAN_OPENAI_API_KEY", "AURSCAN_ANTHROPIC_API_KEY"} {
		t.Setenv(key, "")
	}
	p := &fakeProvider{}
	r := testScanner("hybrid", p).Run("demo", scan.Files{"PKGBUILD": demoBuild}, "")
	if !r.Failed || r.V.Verdict == "OK" || r.Decision == nil || r.Decision.Status != "completed" {
		t.Fatal(r)
	}
}

func TestDecisionNeverChangesHooksOrStaticFloor(t *testing.T) {
	stubBackend(t, "checks_ok.sh")
	t.Setenv("AURSCAN_DECISION_MODE", "hybrid")
	t.Setenv("AURSCAN_DECISION_PROVIDER", "invalid")
	files := wormFiles(t)
	hook := Run("worm", files, "")
	if hook.Decision != nil || hook.V.Verdict != "MALICIOUS" {
		t.Fatal(hook)
	}
	for _, mode := range []string{"static", "local", "hybrid"} {
		p := &fakeProvider{}
		r := testScanner(mode, p).Run("worm", files, "")
		if r.V.Verdict != "MALICIOUS" || p.calls != 0 {
			t.Fatal(r)
		}
	}
}

func TestCanceledScanDoesNotStartReview(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := &fakeProvider{}
	r := testScanner("hybrid", p).RunContext(ctx, "demo", scan.Files{"PKGBUILD": demoBuild}, "")
	if !r.Failed || r.V.Verdict == "OK" || p.calls != 0 || r.Decision != nil {
		t.Fatal(r)
	}
}
