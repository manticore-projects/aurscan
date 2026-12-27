package decision

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/manticore-projects/aurscan/internal/rules"
)

type fakeDecider func(context.Context, Request) (Response, error)

func (f fakeDecider) Decide(ctx context.Context, r Request) (Response, error) { return f(ctx, r) }

func TestAnalysisDiagnostics(t *testing.T) {
	cfg := Config{Model: "requested", Timeout: time.Second}
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{ErrModelMismatch, "model_mismatch"},
		{ErrIncomplete, "provider_incomplete"},
	} {
		d := fakeDecider(func(context.Context, Request) (Response, error) {
			return Response{Model: "actual", Usage: Usage{InputTokens: 8}}, tc.err
		})
		r := Analyze(t.Context(), cfg, d, map[string]string{"PKGBUILD": "pkgname=demo\nbuild(){ npm ci; }"}, nil)
		if r.Reason != tc.reason || len(r.Answers) != 0 || r.Model != "requested" {
			t.Fatal(r)
		}
		if tc.err == ErrModelMismatch && (r.ResolvedModel != "actual" || r.Usage.InputTokens != 8) {
			t.Fatal(r)
		}
	}
	r := Analyze(t.Context(), cfg, nil, map[string]string{"PKGBUILD": "depends=(nodejs)\nbuild(){ npm ci; }"}, nil)
	if r.Reason != "evidence_incomplete" {
		t.Fatal(r)
	}
}

func TestAnalysisStates(t *testing.T) {
	cfg := Config{Mode: "local", Provider: "ollaya", Model: "d1:3b", Timeout: time.Second}
	files := map[string]string{"PKGBUILD": "pkgname=demo\nbuild(){ npm ci; }"}
	for _, tc := range []struct {
		err        error
		confidence float64
		status     string
	}{
		{ErrBudget, 0, "budget_exhausted"}, {ErrUnauthorized, 0, "unauthorized"}, {ErrForbidden, 0, "forbidden"}, {ErrUnsupported, 0, "unsupported"}, {ErrRateLimited, 0, "rate_limited"}, {ErrModelNotFound, 0, "model_not_found"},
		{nil, .9, "completed"}, {nil, .5, "inconclusive"}, {ErrTimeout, 0, "timeout"}, {ErrIncomplete, 0, "incomplete"}, {ErrInvalidResponse, 0, "invalid_response"}, {errors.New("private"), 0, "unavailable"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			d := fakeDecider(func(ctx context.Context, r Request) (Response, error) {
				if _, ok := ctx.Deadline(); !ok || r.Model != "d1:3b" || len(r.Questions) != 1 {
					t.Fatal("missing deadline or unexpected request", r)
				}
				return Response{Answers: map[string]Answer{"dependency_relationship": {Type: "choice", Choice: "project_dependency", Confidence: &tc.confidence, Probabilities: map[string]float64{"project_dependency": .9}}}}, tc.err
			})
			result := Analyze(t.Context(), cfg, d, files, rules.Scan(files))
			if !result.Advisory || result.Status != tc.status || (tc.err == nil) != (len(result.Answers) == 1) {
				t.Fatalf("%+v", result)
			}
		})
	}
}
