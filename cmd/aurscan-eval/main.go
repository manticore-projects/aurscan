// Command aurscan-eval compares local decision models on labeled examples.
// It bypasses verdict gating so fatal fixtures exercise the model too.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/manticore-projects/aurscan/internal/decision"
	"github.com/manticore-projects/aurscan/internal/rules"
)

const corpusFile = "cases-v1.jsonl"

type example struct {
	ID       string            `json:"id"`
	Family   string            `json:"family"`
	Split    string            `json:"split"`
	Question string            `json:"question"`
	Expected string            `json:"expected"`
	Files    map[string]string `json:"files"`
}

func loadCorpus(dir string) ([]example, error) {
	file, err := os.Open(filepath.Join(dir, corpusFile))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readCases(file)
}

func readCases(r io.Reader) ([]example, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var cases []example
	for {
		var c example
		err := dec.Decode(&c)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("case %d: %w", len(cases)+1, err)
		}
		cases = append(cases, c)
	}
	return cases, validateCases(cases)
}

func validateCases(cases []example) error {
	if len(cases) == 0 {
		return fmt.Errorf("empty evaluation corpus")
	}
	seen := make(map[string]bool)
	split := make(map[string]string)
	for i, c := range cases {
		if c.ID == "" || seen[c.ID] || c.Family == "" || c.Files["PKGBUILD"] == "" || (c.Split != "calibration" && c.Split != "evaluation") {
			return fmt.Errorf("case %d has missing data, invalid split or duplicate ID", i+1)
		}
		if prev := split[c.Family]; prev != "" && prev != c.Split {
			return fmt.Errorf("family %s appears in both splits", c.Family)
		}
		split[c.Family] = c.Split
		seen[c.ID] = true
		switch c.Question {
		case "source_relationship":
			if c.Expected == "upstream" || c.Expected == "third_party" || c.Expected == "unclear" {
				continue
			}
		case "dependency_relationship":
			if c.Expected == "project_dependency" || c.Expected == "unrelated" || c.Expected == "unclear" {
				continue
			}
		}
		return fmt.Errorf("case %s has invalid question or label", c.ID)
	}
	return nil
}

type observation struct {
	ID            string             `json:"id"`
	Split         string             `json:"split"`
	Question      string             `json:"question"`
	Expected      string             `json:"expected"`
	Status        string             `json:"status"`
	Choice        string             `json:"choice,omitempty"`
	Confidence    *float64           `json:"confidence,omitempty"`
	Probabilities map[string]float64 `json:"probabilities,omitempty"`
	Millis        int64              `json:"elapsed_ms"`
	Usage         decision.Usage     `json:"usage"`
}

type report struct {
	Provider        string             `json:"provider"`
	Model           string             `json:"model"`
	Revision        string             `json:"revision,omitempty"`
	Corpus          string             `json:"corpus"`
	QuestionVersion string             `json:"question_version"`
	Summary         map[string]metrics `json:"summary"`
	Cases           []observation      `json:"cases"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	provider := flag.String("provider", "ollaya", "local decision provider")
	model := flag.String("model", "d1:3b", "installed model ID, including tag")
	revision := flag.String("revision", "", "optional local model digest for the report")
	dir := flag.String("corpus", "testdata/decision", "directory containing "+corpusFile)
	limit := flag.Int("limit", 0, "first N cases only (0 for all)")
	flag.Parse()
	if *provider != "ollaya" || *model == "" || *limit < 0 || flag.NArg() != 0 {
		return fmt.Errorf("expected -provider ollaya, a model ID, and a nonnegative limit")
	}
	cases, err := loadCorpus(*dir)
	if err != nil {
		return err
	}
	if *limit > 0 && *limit < len(cases) {
		cases = cases[:*limit]
	}
	cfg := decision.Config{Mode: "local", Provider: *provider, Model: *model, URL: decision.DefaultURL, Timeout: 15 * time.Second}
	client, err := decision.NewClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	out := report{Provider: cfg.Provider, Model: cfg.Model, Revision: *revision, Corpus: corpusFile, QuestionVersion: decision.QuestionVersion, Summary: make(map[string]metrics)}
	groups := make(map[string][]observation)
	for _, c := range cases {
		if err := ctx.Err(); err != nil {
			return err
		}
		hits := rules.Scan(c.Files)
		start := time.Now()
		result := decision.Analyze(ctx, cfg, client, c.Files, hits)
		o := observation{ID: c.ID, Split: c.Split, Question: c.Question, Expected: c.Expected, Status: result.Status, Millis: time.Since(start).Milliseconds(), Usage: result.Usage}
		for _, a := range result.Answers {
			if a.ID == c.Question {
				o.Choice, o.Confidence, o.Probabilities = a.Choice, a.Confidence, a.Probabilities
			}
		}
		if o.Choice == "" && (o.Status == "completed" || o.Status == "inconclusive") {
			o.Status = "missing_answer"
		}
		out.Cases = append(out.Cases, o)
		key := c.Split + "/" + c.Question
		groups[key] = append(groups[key], o)
	}
	for k, rows := range groups {
		out.Summary[k] = summarize(rows)
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
