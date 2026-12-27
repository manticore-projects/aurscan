package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"slices"
	"strings"

	"github.com/manticore-projects/aurscan/internal/decision"
	"github.com/manticore-projects/aurscan/internal/pipeline"
)

// Explicit manual-only flags must never silently fall through to a hook
// with a different (potentially remote) backend.
func hookDecisionConflict(editHook bool, args []string) bool {
	hook, flag := editHook, false
	for _, arg := range args {
		switch arg {
		case "--prebuild", "--edit-hook", "--upgrade-select":
			hook = true
		default:
			flag = flag || strings.HasPrefix(arg, "--decision")
		}
	}
	return hook && flag
}

// Only called after wrapper and hook dispatch. No model is discovered or
// contacted while parsing options.
func manualOptions(args []string) ([]string, pipeline.Scanner, error) {
	var s pipeline.Scanner
	flags := map[string]string{}
	var rest []string
	for _, arg := range args {
		switch {
		case arg == "--rules-only":
			if err := os.Setenv("AURSCAN_RULES_ONLY", "1"); err != nil {
				return nil, s, err
			}
		case arg == "--decision-check" || arg == "--decision-protocols":
			rest = append(rest, arg)
		case strings.HasPrefix(arg, "--decision"):
			name, value, ok := strings.Cut(arg, "=")
			key := strings.ReplaceAll(strings.TrimPrefix(name, "--decision-"), "-", "_")
			if name == "--decision" {
				key = "mode"
			}
			_, duplicate := flags[key]
			clearable := slices.Contains([]string{"model", "key_env", "auth_header", "cert_file", "key_file", "ca_file"}, key)
			if !ok || value == "" && !clearable || !slices.Contains(decision.OptionNames(), key) || duplicate {
				return nil, s, errors.New("invalid or duplicate decision flag (use --decision=MODE and --decision-OPTION=VALUE)")
			}
			flags[key] = value
		default:
			rest = append(rest, arg)
		}
	}
	if msg := pipeline.ConfigError(); msg != "" {
		return nil, s, errors.New(msg)
	}
	check := slices.Contains(rest, "--decision-check")
	list := slices.Contains(rest, "--decision-protocols")
	if (check || list) && len(rest) != 1 {
		return nil, s, errors.New("decision diagnostics do not accept scan targets")
	}
	if list {
		return rest, s, nil
	}
	if !check && (pipeline.AllowRulesOnly() || len(rest) > 0 && rest[0] == "--gen-file") {
		flags["mode"] = "off"
	}
	score := len(rest) > 0 && rest[0] == "--score"
	cfg, err := decision.Resolve(flags, check, score)
	if err != nil {
		return nil, s, err
	}
	if (cfg.Mode == "local" || cfg.Mode == "static") && pipeline.RequireLLM() {
		return nil, s, errors.New("static and local decision modes cannot satisfy AURSCAN_REQUIRE_LLM=1")
	}
	s.Config = cfg
	if len(rest) > 0 && cfg.Mode != "off" && !score {
		client, err := decision.NewClient(cfg)
		if err != nil {
			return nil, s, err
		}
		s.Decider = client
	}
	return rest, s, nil
}

// Intercept Ctrl-C only while an advisory needs to release its transport
// or stop a child process. Preserve normal interrupts during input collection,
// primary scans and prompts.
type interruptibleDecider struct {
	decision.Decider
	cancelScan context.CancelFunc
}

func (d interruptibleDecider) Decide(ctx context.Context, req decision.Request) (decision.Response, error) {
	active, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	result, err := d.Decider.Decide(active, req)
	if active.Err() == context.Canceled {
		d.cancelScan()
	}
	return result, err
}
