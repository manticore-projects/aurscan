package pipeline

import (
	"context"
	"reflect"
	"strings"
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
