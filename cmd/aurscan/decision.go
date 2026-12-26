package main

import (
	"errors"
	"os"
	"strings"

	"github.com/manticore-projects/aurscan/internal/decision"
	"github.com/manticore-projects/aurscan/internal/pipeline"
)

// Only called after wrapper and hook dispatch. No model is discovered or
// contacted while parsing options.
func manualOptions(args []string) ([]string, pipeline.Scanner, error) {
	var s pipeline.Scanner
	var mode string
	var rest []string
	for _, arg := range args {
		switch {
		case arg == "--rules-only":
			if err := os.Setenv("AURSCAN_RULES_ONLY", "1"); err != nil {
				return nil, s, err
			}
		case strings.HasPrefix(arg, "--decision"):
			value, ok := strings.CutPrefix(arg, "--decision=")
			if !ok || value == "" || mode != "" {
				return nil, s, errors.New("use --decision=off, --decision=local or --decision=hybrid once")
			}
			mode = value
		default:
			rest = append(rest, arg)
		}
	}
	if msg := pipeline.ConfigError(); msg != "" {
		return nil, s, errors.New(msg)
	}
	if pipeline.AllowRulesOnly() || (len(rest) > 0 && rest[0] == "--gen-file") {
		mode = "off"
	}
	cfg, err := decision.LoadConfig(mode)
	if err != nil {
		return nil, s, err
	}
	if cfg.Mode == "local" && pipeline.RequireLLM() {
		return nil, s, errors.New("local decision mode cannot satisfy AURSCAN_REQUIRE_LLM=1")
	}
	s.Config = cfg
	// A score only needs the primary verdict. Keep the local privacy boundary.
	if len(rest) > 0 && cfg.Mode != "off" && rest[0] != "--score" {
		client, err := decision.NewClient(cfg)
		if err != nil {
			return nil, s, err
		}
		s.Decider = client
	}
	return rest, s, nil
}
