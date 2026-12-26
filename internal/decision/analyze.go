package decision

import (
	"context"
	"errors"

	"github.com/manticore-projects/aurscan/internal/rules"
)

// Decider returns a complete, validated set of answers or an error.
type Decider interface {
	Decide(context.Context, Request) (Response, error)
}

func NewResult(cfg Config, status string) Result {
	return Result{Provider: cfg.Provider, Model: cfg.Model, Mode: cfg.Mode, Advisory: true, QuestionVersion: QuestionVersion, Status: status}
}

func Analyze(ctx context.Context, cfg Config, d Decider, files map[string]string, hits []rules.Hit) Result {
	result := NewResult(cfg, "skipped")
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	candidates, err := Candidates(files, hits)
	if err != nil {
		result.Status = "incomplete"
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
		case errors.Is(err, ErrIncomplete):
			result.Status = "incomplete"
		case errors.Is(err, ErrTimeout), errors.Is(err, context.DeadlineExceeded):
			result.Status = "timeout"
		case errors.Is(err, ErrInvalidResponse):
			result.Status = "invalid_response"
		default:
			result.Status = "unavailable"
		}
		return result
	}
	result.Usage = resp.Usage
	result.Status = "completed"
	for _, c := range candidates {
		a := resp.Answers[c.ID]
		inconclusive := !a.Conclusive()
		if inconclusive {
			result.Status = "inconclusive"
		}
		result.Answers = append(result.Answers, Finding{ID: c.ID, Inconclusive: inconclusive, Answer: a, Evidence: c.Evidence})
	}
	return result
}
