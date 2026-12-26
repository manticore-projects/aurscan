// Package decision classifies selected evidence independently of scanner policy.
package decision

import (
	"errors"
	"time"
)

const (
	DefaultURL      = "http://127.0.0.1:11435/v1/systemone"
	QuestionVersion = "v1"
)

var (
	ErrUnavailable     = errors.New("decision provider unavailable")
	ErrTimeout         = errors.New("decision deadline exceeded")
	ErrInvalidResponse = errors.New("invalid decision response")
	ErrIncomplete      = errors.New("incomplete decision evidence")
)

type Config struct {
	Mode, Provider, Model, URL string
	Timeout                    time.Duration
}

type Request struct {
	Model     string              `json:"model"`
	State     any                 `json:"state"`
	Questions map[string]Question `json:"questions"`
}

type Question struct {
	Type         string            `json:"type"`
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria,omitempty"`
}

type Response struct {
	Model   string            `json:"model"`
	Answers map[string]Answer `json:"answers"`
	Usage   Usage             `json:"usage"`
}

type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

type Answer struct {
	Type          string             `json:"type"`
	Choice        string             `json:"choice,omitempty"`
	Confidence    *float64           `json:"confidence,omitempty"`
	Noul          *float64           `json:"noul,omitempty"`
	Probabilities map[string]float64 `json:"probabilities,omitempty"`
}

type Candidate struct {
	ID       string
	Question Question
	Evidence []Evidence
	State    any
}

type Evidence struct {
	File    string `json:"file"`
	Line    int    `json:"line,omitzero"`
	Snippet string `json:"snippet"`
}

type Finding struct {
	ID           string `json:"id"`
	Inconclusive bool   `json:"inconclusive"`
	Answer
	Evidence []Evidence `json:"evidence"`
}

type Result struct {
	Provider        string    `json:"provider"`
	Model           string    `json:"model"`
	Mode            string    `json:"mode"`
	Status          string    `json:"status"`
	Advisory        bool      `json:"advisory"`
	QuestionVersion string    `json:"question_version"`
	Answers         []Finding `json:"answers,omitempty"`
	Usage           Usage     `json:"usage,omitzero"`
}

// Conclusive applies presentation thresholds. It does not measure package safety.
func (a Answer) Conclusive() bool {
	switch a.Type {
	case "choice":
		return a.Choice != "unclear" && a.Confidence != nil && *a.Confidence >= 0.8 && a.Probabilities[a.Choice] > 0.5
	case "noul":
		return a.Noul != nil && (*a.Noul <= 0.2 || *a.Noul >= 0.8)
	}
	return false
}
