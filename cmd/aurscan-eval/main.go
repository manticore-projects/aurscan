// Command aurscan-eval compares decision models on labeled examples.
// It bypasses verdict gating so fatal fixtures exercise the model too.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/manticore-projects/aurscan/internal/config"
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
	RequestedModel string             `json:"requested_model"`
	ResolvedModel  string             `json:"resolved_model,omitempty"`
	ConfidenceKind string             `json:"confidence_kind,omitempty"`
	ID             string             `json:"id"`
	Split          string             `json:"split"`
	Question       string             `json:"question"`
	Expected       string             `json:"expected"`
	Status         string             `json:"status"`
	Reason         string             `json:"reason,omitempty"`
	Choice         string             `json:"choice,omitempty"`
	Confidence     *float64           `json:"confidence,omitempty"`
	Probabilities  map[string]float64 `json:"probabilities,omitempty"`
	Millis         int64              `json:"elapsed_ms"`
	Usage          decision.Usage     `json:"usage"`
}

type report struct {
	Protocol            string                        `json:"protocol"`
	RequestedModel      string                        `json:"requested_model"`
	ResolvedModels      []string                      `json:"resolved_models"`
	Provider            string                        `json:"provider"`
	Model               string                        `json:"model"`
	Revision            string                        `json:"revision,omitempty"`
	Corpus              string                        `json:"corpus"`
	CasesSHA256         string                        `json:"cases_sha256"`
	ModelSelection      string                        `json:"model_selection"`
	ModelPolicy         string                        `json:"model_policy"`
	Format              string                        `json:"format,omitempty"`
	MinConfidence       *float64                      `json:"min_confidence,omitempty"`
	MinProbability      *float64                      `json:"min_probability,omitempty"`
	TimeoutSeconds      int64                         `json:"timeout_seconds"`
	TotalTimeoutSeconds int64                         `json:"total_timeout_seconds,omitempty"`
	MaxRequests         int                           `json:"max_requests,omitempty"`
	QuestionVersion     string                        `json:"question_version"`
	Summary             map[string]metrics            `json:"summary"`
	ByModel             map[string]map[string]metrics `json:"by_model,omitempty"`
	Cases               []observation                 `json:"cases"`
}

type options struct {
	provider map[string]string
	revision string
	dir      string
	limit    int
}

func parseFlags(fs *flag.FlagSet, args []string) (options, error) {
	values := make(map[string]string)
	var duplicate string
	register := func(key, usage string) {
		name := strings.ReplaceAll(key, "_", "-")
		fs.Func(name, usage, func(value string) error {
			if _, exists := values[key]; exists {
				// Returning an error here would make flag echo the value.
				duplicate = name
			}
			values[key] = value
			return nil
		})
	}
	for _, key := range decision.OptionNames() {
		register(key, "override AURSCAN_DECISION_"+strings.ToUpper(key))
	}
	register("revision", "optional model digest for the report")
	register("corpus", "directory containing "+corpusFile+" (default testdata/decision)")
	register("limit", "first N cases only (0 for all)")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if duplicate != "" {
		return options{}, fmt.Errorf("duplicate flag -%s", duplicate)
	}
	if values["mode"] == "off" {
		return options{}, fmt.Errorf("evaluation requires an active decision mode")
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional argument")
	}
	opts := options{revision: values["revision"], dir: "testdata/decision"}
	if dir, ok := values["corpus"]; ok {
		opts.dir = dir
	}
	if n, ok := values["limit"]; ok {
		limit, err := strconv.Atoi(n)
		if err != nil || limit < 0 {
			return options{}, fmt.Errorf("-limit requires a nonnegative integer")
		}
		opts.limit = limit
	}
	delete(values, "revision")
	delete(values, "corpus")
	delete(values, "limit")
	opts.provider = values
	return opts, nil
}

func main() {
	config.LoadEnvFile()
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	opts, err := parseFlags(flag.CommandLine, os.Args[1:])
	if err != nil {
		return err
	}
	cfg, err := decision.Resolve(opts.provider, true, false)
	if err != nil {
		return err
	}
	cases, err := loadCorpus(opts.dir)
	if err != nil {
		return err
	}
	if opts.limit > 0 && opts.limit < len(cases) {
		cases = cases[:opts.limit]
	}
	client, err := decision.NewClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	out, err := evaluate(ctx, cfg, client, cases)
	if err != nil {
		return err
	}
	out.Revision = opts.revision
	return json.NewEncoder(os.Stdout).Encode(out)
}

func evaluate(ctx context.Context, cfg decision.Config, client decision.Decider, cases []example) (report, error) {
	out := report{
		Provider: cfg.Provider, Protocol: cfg.Protocol, Model: cfg.Model, RequestedModel: cfg.Model,
		Corpus: corpusFile, QuestionVersion: decision.QuestionVersion, Summary: make(map[string]metrics),
		ModelSelection: cfg.ModelSelection, ModelPolicy: cfg.ModelPolicy, Format: cfg.Format,
		TimeoutSeconds: int64(cfg.Timeout / time.Second), TotalTimeoutSeconds: int64(cfg.TotalTimeout / time.Second), MaxRequests: cfg.MaxRequests,
	}
	if cfg.Protocol == "systemone" {
		conf, prob := cfg.NativeThresholds()
		out.MinConfidence, out.MinProbability = &conf, &prob
	}
	// Identify the actual selection, including order and -limit, without
	// publishing the corpus path or package text.
	digest := sha256.New()
	enc := json.NewEncoder(digest)
	var input, output int
	resolved := make(map[string]bool)
	groups := make(map[string][]observation)
	for _, c := range cases {
		if err := ctx.Err(); err != nil {
			return report{}, err
		}
		if err := enc.Encode(c); err != nil {
			return report{}, err
		}
		hits := rules.Scan(c.Files)
		start := time.Now()
		result := decision.Analyze(ctx, cfg, client, c.Files, hits)
		if err := ctx.Err(); err != nil {
			return report{}, err
		}
		o := observation{
			ID: c.ID, Split: c.Split, Question: c.Question, Expected: c.Expected,
			Status: result.Status, Reason: result.Reason, Millis: time.Since(start).Milliseconds(), Usage: result.Usage,
			RequestedModel: result.RequestedModel, ResolvedModel: result.ResolvedModel,
		}
		if o.Usage.InputTokens > math.MaxInt-input || o.Usage.OutputTokens > math.MaxInt-output {
			return report{}, fmt.Errorf("evaluation token totals overflow")
		}
		input += o.Usage.InputTokens
		output += o.Usage.OutputTokens
		if result.ResolvedModel != "" {
			resolved[result.ResolvedModel] = true
		}
		// Only the labeled question contributes to the metrics. A different
		// question may have caused the whole package to be inconclusive.
		if result.Status == "completed" || result.Status == "inconclusive" {
			o.Status = "missing_answer"
			for _, a := range result.Answers {
				if a.ID != c.Question || a.Choice == "" {
					continue
				}
				o.Choice, o.Confidence, o.Probabilities = a.Choice, a.Confidence, a.Probabilities
				o.ConfidenceKind = a.ConfidenceKind
				o.Status = "completed"
				if a.Inconclusive {
					o.Status = "inconclusive"
				}
				break
			}
		}
		out.Cases = append(out.Cases, o)
		key := c.Split + "/" + c.Question
		groups[key] = append(groups[key], o)
	}
	out.CasesSHA256 = fmt.Sprintf("%x", digest.Sum(nil))
	if len(resolved) > 1 {
		out.ByModel = make(map[string]map[string]metrics)
	}
	for k, rows := range groups {
		out.Summary[k] = summarize(rows)
		if out.ByModel != nil {
			byModel := make(map[string][]observation)
			for _, row := range rows {
				if row.ResolvedModel != "" {
					byModel[row.ResolvedModel] = append(byModel[row.ResolvedModel], row)
				}
			}
			for model, subset := range byModel {
				if out.ByModel[model] == nil {
					out.ByModel[model] = make(map[string]metrics)
				}
				out.ByModel[model][k] = summarize(subset)
			}
		}
	}
	out.ResolvedModels = slices.AppendSeq([]string{}, maps.Keys(resolved))
	slices.Sort(out.ResolvedModels)
	return out, nil
}
