package main

import (
	"math"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/decision"
	"github.com/manticore-projects/aurscan/internal/rules"
)

func TestCorpus(t *testing.T) {
	cases, err := loadCorpus("../../testdata/decision")
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 200 {
		t.Fatalf("got %d cases", len(cases))
	}
	counts := map[string]int{}
	for _, c := range cases {
		counts[c.Split]++
		candidates, err := decision.Candidates(c.Files, rules.Scan(c.Files))
		if err != nil || len(candidates) != 1 || candidates[0].ID != c.Question || candidates[0].Question.Criteria[c.Expected] == "" {
			t.Errorf("%s: expected one %s candidate supporting %q, got %v (%v)", c.ID, c.Question, c.Expected, candidates, err)
		}
	}
	if counts["calibration"] != 40 || counts["evaluation"] != 160 {
		t.Fatal(counts)
	}
}

func TestValidateCases(t *testing.T) {
	good := example{ID: "a", Family: "widget", Split: "evaluation", Question: "source_relationship", Expected: "upstream", Files: map[string]string{"PKGBUILD": "sample"}}
	for _, tc := range []struct {
		name   string
		modify func(*example)
	}{
		{"duplicate", func(c *example) { c.ID = good.ID }},
		{"family crosses split", func(c *example) { c.Split = "calibration" }},
		{"unexpected choice", func(c *example) { c.Expected = "unrelated" }},
		{"missing PKGBUILD", func(c *example) { c.Files = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := good
			next.ID = "b"
			next.Files = map[string]string{"PKGBUILD": "another"}
			tc.modify(&next)
			if err := validateCases([]example{good, next}); err == nil {
				t.Error("accepted invalid case")
			}
		})
	}
}

func TestMetrics(t *testing.T) {
	cases := []observation{
		{Expected: "upstream", Choice: "upstream", Status: "completed", Probabilities: map[string]float64{"upstream": 0.9, "third_party": 0.1}, Millis: 1},
		{Expected: "third_party", Choice: "third_party", Status: "completed", Probabilities: map[string]float64{"third_party": 0.9, "upstream": 0.1}, Millis: 2},
		{Expected: "upstream", Choice: "third_party", Status: "completed", Probabilities: map[string]float64{"upstream": 0.1, "third_party": 0.9}, Millis: 3},
		{Expected: "third_party", Choice: "third_party", Status: "inconclusive", Probabilities: map[string]float64{"upstream": 0.4, "third_party": 0.6}, Millis: 4},
		{Expected: "upstream", Status: "timeout", Millis: 10},
	}
	m := summarize(cases)
	if m.Total != 5 || m.Accepted != 3 || m.Abstained != 1 || m.Errors != 1 || m.P50 != 3 || m.P95 != 10 {
		t.Fatal(m)
	}
	for name, pair := range map[string][2]float64{
		"precision": {*m.Precision, 0.5}, "recall": {*m.Recall, 0.5}, "false positive": {*m.FalsePositive, 1.0 / 3}, "false negative": {*m.FalseNegative, 0.5},
		"brier":       {*m.Brier, (0.02 + 0.02 + 1.62 + 0.32) / 4},
		"calibration": {*m.Calibration, (math.Abs(2-2.7) + 0.4) / 4},
	} {
		if math.Abs(pair[0]-pair[1]) > 1e-8 {
			t.Errorf("%s: %v", name, pair)
		}
	}
}

func TestNoObservations(t *testing.T) {
	m := summarize([]observation{{Status: "skipped"}})
	if m.Precision != nil || m.Calibration != nil || m.Brier != nil || m.Abstained != 1 {
		t.Fatal(m)
	}
}

func TestCorpusRejectsMalformedJSON(t *testing.T) {
	if _, err := readCases(strings.NewReader("{wrong")); err == nil {
		t.Fatal("accepted invalid JSON")
	}
}
