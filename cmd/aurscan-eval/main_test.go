package main

import (
	"context"
	"flag"
	"io"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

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
		{Expected: "upstream", Choice: "upstream", Status: "completed", ConfidenceKind: "native", Probabilities: map[string]float64{"upstream": 0.9, "third_party": 0.1}, Millis: 1},
		{Expected: "third_party", Choice: "third_party", Status: "completed", ConfidenceKind: "native", Probabilities: map[string]float64{"third_party": 0.9, "upstream": 0.1}, Millis: 2},
		{Expected: "upstream", Choice: "third_party", Status: "completed", ConfidenceKind: "native", Probabilities: map[string]float64{"upstream": 0.1, "third_party": 0.9}, Millis: 3},
		{Expected: "third_party", Choice: "third_party", Status: "inconclusive", ConfidenceKind: "native", Probabilities: map[string]float64{"upstream": 0.4, "third_party": 0.6}, Millis: 4},
		{Expected: "upstream", Status: "timeout", Millis: 10},
	}
	m := summarize(cases)
	if m.Total != 5 || m.Accepted != 3 || m.Abstained != 1 || m.Errors != 1 || m.P50 == nil || *m.P50 != 3 || m.P95 == nil || *m.P95 != 10 {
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
	if m.Precision != nil || m.Calibration != nil || m.Brier != nil || m.Unevaluated != 1 || m.P50 != nil || m.P95 != nil {
		t.Fatal(m)
	}
}

func TestProviderOutcomes(t *testing.T) {
	m := summarize([]observation{
		{Status: "incomplete", Reason: "evidence_incomplete"},
		{Status: "incomplete", Reason: "provider_incomplete", Millis: 12},
		{Status: "inconclusive", Millis: 10},
		{Status: "budget_exhausted"},
		{Status: "invalid_response", Reason: "model_mismatch", Millis: 11, Usage: decision.Usage{InputTokens: 43, Complete: true}},
	})
	if m.Abstained != 1 || m.Unevaluated != 1 || m.Errors != 3 || m.Outcomes["provider_incomplete"] != 1 ||
		m.TimedCases != 3 || m.P50 == nil || *m.P50 != 11 || m.InputTokens != 43 || m.CompleteUsage != 1 {
		t.Fatal(m)
	}
}

func TestCorpusRejectsMalformedJSON(t *testing.T) {
	if _, err := readCases(strings.NewReader("{wrong")); err == nil {
		t.Fatal("accepted invalid JSON")
	}
}

func TestOptions(t *testing.T) {
	parse := func(args ...string) (options, error) {
		fs := flag.NewFlagSet("aurscan-eval", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		return parseFlags(fs, args)
	}
	opts, err := parse("-profile", "test", "--model=demo", "-model-selection=explicit", "-limit", "2", "-revision=abc", "-corpus", "fixtures")
	want := map[string]string{"profile": "test", "model": "demo", "model_selection": "explicit"}
	if err != nil || !maps.Equal(opts.provider, want) || opts.limit != 2 || opts.revision != "abc" || opts.dir != "fixtures" {
		t.Fatalf("%+v: %v", opts, err)
	}
	for _, args := range [][]string{
		{"-model=x", "--model=y"}, {"-profile=p", "-profile=p"}, {"-limit=1", "-limit=2"},
		{"-mode=off"}, {"-limit=-1"}, {"-limit=abc"}, {"unexpected"}, {"-unknown=1"},
	} {
		if _, err := parse(args...); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

type fakeProvider func(decision.Request) decision.Response

func (f fakeProvider) Decide(_ context.Context, req decision.Request) (decision.Response, error) {
	return f(req), nil
}

func TestEvaluate(t *testing.T) {
	const source = "source_relationship"
	const dependency = "dependency_relationship"
	files := map[string]string{"PKGBUILD": "pkgname=example\nsource=('https://example.org/fix.patch')\nprepare(){ npm ci; }"}
	cases := []example{
		{ID: "1", Question: source, Split: "evaluation", Expected: "third_party", Files: files},
		{ID: "2", Question: dependency, Split: "evaluation", Expected: "project_dependency", Files: files},
		{ID: "3", Question: source, Split: "evaluation", Expected: "third_party", Files: files},
	}
	models := []string{"demo-b", "demo-a", "demo-b"}
	cfg := decision.Config{Provider: "example", Protocol: "exec", Model: "demo", ModelPolicy: "alias", Timeout: time.Second}
	provider := fakeProvider(func(req decision.Request) decision.Response {
		if req.Model != "demo" || len(req.Questions) != 2 {
			t.Fatalf("wrong request: %+v", req)
		}
		model := models[0]
		models = models[1:]
		return decision.Response{
			Model: model,
			Answers: map[string]decision.Answer{
				source:     {Type: "choice", Choice: "third_party", ConfidenceKind: "self_reported", Confidence: new(0.9), Probabilities: map[string]float64{"third_party": .9, "upstream": .1, "unclear": 0}},
				dependency: {Type: "choice", Choice: "unclear", ConfidenceKind: "unavailable"},
			},
			Usage: decision.Usage{InputTokens: 10, OutputTokens: 5},
		}
	})
	got, err := evaluate(t.Context(), cfg, provider, cases)
	if err != nil || got.Protocol != "exec" || got.RequestedModel != "demo" || !slices.Equal(got.ResolvedModels, []string{"demo-a", "demo-b"}) || len(got.Cases) != 3 {
		t.Fatalf("report %+v: %v", got, err)
	}
	if o := got.Cases[0]; o.Status != "completed" || o.RequestedModel != "demo" || o.ResolvedModel != "demo-b" || o.ConfidenceKind != "self_reported" || o.Confidence == nil || *o.Confidence != .9 {
		t.Errorf("first observation: %+v", o)
	}
	if o := got.Cases[1]; o.Status != "inconclusive" || o.ConfidenceKind != "unavailable" || o.Confidence != nil {
		t.Errorf("second observation: %+v", o)
	}
	m := got.Summary["evaluation/"+source]
	if got.ByModel["demo-b"]["evaluation/"+source].Accepted != 2 || got.ByModel["demo-a"]["evaluation/"+dependency].Abstained != 1 || got.ModelPolicy != "alias" {
		t.Fatal(got.ByModel)
	}
	if m.Accepted != 2 || m.InputTokens != 20 || m.OutputTokens != 10 || m.Calibration != nil || m.Brier != nil {
		t.Fatalf("summary: %+v", m)
	}
}

func TestEvaluateServerSelection(t *testing.T) {
	cfg := decision.Config{Provider: "test", Protocol: "openai-chat", ModelSelection: "server", Timeout: time.Second}
	cases := []example{
		{ID: "empty", Question: "source_relationship", Files: map[string]string{"PKGBUILD": "pkgname=demo"}},
		{ID: "wrong-question", Question: "source_relationship", Files: map[string]string{"PKGBUILD": "pkgname=demo\nbuild(){ npm ci; }"}},
	}
	provider := fakeProvider(func(req decision.Request) decision.Response {
		if req.Model != "" {
			t.Fatal("unexpected explicit model", req.Model)
		}
		return decision.Response{
			Model: "server-chosen",
			Answers: map[string]decision.Answer{
				"dependency_relationship": {Type: "choice", Choice: "project_dependency", ConfidenceKind: "unavailable"},
			},
		}
	})
	got, err := evaluate(t.Context(), cfg, provider, cases)
	if err != nil || got.RequestedModel != "" || !slices.Equal(got.ResolvedModels, []string{"server-chosen"}) || len(got.Cases) != 2 {
		t.Fatalf("report %+v: %v", got, err)
	}
	if got.Cases[0].Status != "skipped" || got.Cases[0].ResolvedModel != "" || got.Cases[1].Status != "missing_answer" {
		t.Errorf("unexpected cases: %+v", got.Cases)
	}
}

func TestEvaluateFinalCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	provider := fakeProvider(func(req decision.Request) decision.Response { cancel(); return decision.Response{} })
	_, err := evaluate(ctx, decision.Config{Timeout: time.Second}, provider, []example{{Files: map[string]string{"PKGBUILD": "pkgname=demo\nbuild(){ npm ci; }"}}})
	if err != context.Canceled {
		t.Fatal(err)
	}
}

func TestEvaluationSelection(t *testing.T) {
	cfg := decision.Config{Protocol: "systemone", MinConfidence: new(.7), Timeout: 3 * time.Second, MaxRequests: 2}
	cases := []example{
		{ID: "one", Files: map[string]string{"PKGBUILD": "pkgname=one"}},
		{ID: "two", Files: map[string]string{"PKGBUILD": "pkgname=two"}},
	}
	run := func(rows []example) string {
		t.Helper()
		got, err := evaluate(t.Context(), cfg, nil, rows)
		if err != nil || got.MinConfidence == nil || *got.MinConfidence != .7 || got.MinProbability == nil ||
			*got.MinProbability != .5 || got.TimeoutSeconds != 3 || got.MaxRequests != 2 || len(got.CasesSHA256) != 64 {
			t.Fatal(got, err)
		}
		return got.CasesSHA256
	}
	full := run(cases)
	if full != run(cases) || full == run(cases[:1]) {
		t.Fatal("digest must identify the selected cases")
	}
	cases[0].Files["PKGBUILD"] = "pkgname=changed"
	if full == run(cases) {
		t.Fatal("digest ignored package content")
	}
}
