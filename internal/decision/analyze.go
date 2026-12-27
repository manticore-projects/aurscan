package decision

import (
	"context"
	"errors"

	"github.com/manticore-projects/aurscan/internal/rules"
)

// Only a successful call returns answers. Strict model mismatches may
// return validated model and usage metadata for diagnostics.
type Decider interface {
	Decide(context.Context, Request) (Response, error)
}

func NewResult(cfg Config, status string) Result {
	return Result{SchemaVersion: 2, Protocol: cfg.Protocol, RequestedModel: cfg.Model, Provider: cfg.Provider, Model: cfg.Model, Mode: cfg.Mode, Advisory: true, QuestionVersion: QuestionVersion, Status: status}
}

func Analyze(ctx context.Context, cfg Config, d Decider, files map[string]string, hits []rules.Hit) Result {
	result := NewResult(cfg, "skipped")
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	candidates, err := Candidates(files, hits)
	if err != nil {
		result.Status = "incomplete"
		result.Reason = "evidence_incomplete"
		return result
	}
	if len(candidates) == 0 {
		return result
	}

	state := make(map[string]any, len(candidates))
	questions := make(map[string]Question, len(candidates))
	for _, c := range candidates {
		state[c.ID] = c.State
		questions[c.ID] = c.Question
	}
	resp, err := d.Decide(ctx, Request{Model: cfg.Model, State: state, Questions: questions})
	if err != nil {
		switch {
		case errors.Is(err, ErrBudget):
			result.Status = "budget_exhausted"
		case errors.Is(err, ErrUnauthorized):
			result.Status = "unauthorized"
		case errors.Is(err, ErrForbidden):
			result.Status = "forbidden"
		case errors.Is(err, ErrRateLimited):
			result.Status = "rate_limited"
		case errors.Is(err, ErrModelNotFound):
			result.Status = "model_not_found"
		case errors.Is(err, ErrUnsupported):
			result.Status = "unsupported"
		case errors.Is(err, ErrIncomplete):
			result.Status = "incomplete"
			result.Reason = "provider_incomplete"
		case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
			result.Status = "timeout"
		case errors.Is(err, ErrModelMismatch):
			result.Status = "invalid_response"
			result.Reason = "model_mismatch"
			result.ResolvedModel = resp.Model
			result.Usage = resp.Usage
		case errors.Is(err, ErrInvalidResponse):
			result.Status = "invalid_response"
		default:
			result.Status = "unavailable"
		}
		return result
	}
	result.ResolvedModel = resp.Model
	if resp.Model != "" {
		result.Model = resp.Model
	}
	result.Usage = resp.Usage
	result.Status = "completed"
	for _, c := range candidates {
		a := resp.Answers[c.ID]
		inconclusive := !a.accepted(cfg)
		if inconclusive {
			result.Status = "inconclusive"
		}
		result.Answers = append(result.Answers, Finding{ID: c.ID, Inconclusive: inconclusive, Answer: a, Evidence: c.Evidence})
	}
	return result
}
