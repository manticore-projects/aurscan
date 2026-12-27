package ui

import (
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/decision"
	"github.com/manticore-projects/aurscan/internal/scan"
)

func TestAdvisory(t *testing.T) {
	d := decision.NewResult(decision.Config{Provider: "ollaya", Model: "d1:3b", Mode: "local"}, "completed")
	d.Answers = []decision.Finding{{ID: "dependency_relationship", Answer: decision.Answer{Type: "choice", Choice: "unrelated", Probabilities: map[string]float64{"unrelated": .9}, Confidence: new(.92)}, Evidence: []decision.Evidence{{File: "helper\x1b[31m.sh", Line: 7, Snippet: "secret"}}}}
	var out strings.Builder
	printAdvisory(&out, d, 120)
	for _, want := range []string{"Advisory", "d1:3b", "unrelated", "model confidence", "7"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %q", want, out.String())
		}
	}
	if strings.ContainsAny(out.String(), "\x1b") || strings.Contains(out.String(), "secret") {
		t.Fatal(out.String())
	}
	results := []scan.Result{{V: scan.Verdict{Verdict: "OK"}, Decision: &d}}
	if !autoPass(results, true) || WorstExit(results) != 0 {
		t.Fatal("advisory affected gate")
	}
	d.Answers[0].Confidence = nil
	out.Reset()
	printAdvisory(&out, d, 120)
	if strings.Contains(out.String(), "%") || !strings.Contains(out.String(), "unrelated") {
		t.Fatal(out.String())
	}
	d.Answers[0].Inconclusive = true
	d.Status = "inconclusive"
	d.Answers[0].Confidence = new(.54)
	out.Reset()
	printAdvisory(&out, d, 120)
	if strings.Contains(out.String(), "unrelated") || !strings.Contains(out.String(), "inconclusive") {
		t.Fatal(out.String())
	}
}

func TestAdvisorySummary(t *testing.T) {
	if got := advisorySummary(map[string]int{"unauthorized": 1}); got != "" {
		t.Fatal(got)
	}
	got := advisorySummary(map[string]int{"completed": 1, "budget_exhausted": 3, "rate_limited": 4})
	if got != "Advisories — 3 budget exhausted, 1 completed, 4 rate limited" {
		t.Fatal(got)
	}
}
