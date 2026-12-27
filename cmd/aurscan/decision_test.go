package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/decision"
)

func clearDecisionSettings(t *testing.T) {
	t.Helper()
	t.Setenv("AURSCAN_CONFIG_DIR", t.TempDir())
	t.Setenv("AURSCAN_RULES_ONLY", "")
	t.Setenv("AURSCAN_REQUIRE_LLM", "")
	for _, key := range decision.OptionNames() {
		t.Setenv("AURSCAN_DECISION_"+strings.ToUpper(key), "")
	}
}

func TestManualOptions(t *testing.T) {
	clearDecisionSettings(t)
	t.Setenv("AURSCAN_DECISION_MODE", "hybrid")
	t.Setenv("AURSCAN_DECISION_PROVIDER", "custom")
	t.Setenv("AURSCAN_DECISION_PROTOCOL", "systemone")
	t.Setenv("AURSCAN_DECISION_MODEL", "abc")
	t.Setenv("AURSCAN_DECISION_URL", "http://localhost/test")
	for _, tc := range []struct {
		args       []string
		mode       string
		wantClient bool
		invalid    bool
	}{
		{[]string{"--json", "-"}, "hybrid", true, false},
		{[]string{"--decision=local", "--json", "-"}, "local", true, false},
		{[]string{"--json", "-", "--decision=off"}, "off", false, false},
		{[]string{"--decision=local", "--score", "-"}, "local", false, false},
		{[]string{"--decision=invalid"}, "", false, true},
		{[]string{"--decision="}, "", false, true},
		{[]string{"--decision", "local"}, "", false, true},
		{[]string{"--decision=local", "--decision=off"}, "", false, true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			args, s, err := manualOptions(tc.args)
			if (err != nil) != tc.invalid {
				t.Fatalf("%v: %v", tc.args, err)
			}
			if tc.invalid {
				return
			}
			if s.Config.Mode != tc.mode || (s.Decider != nil) != tc.wantClient || !reflect.DeepEqual(args, []string{"--json", "-"}) && !reflect.DeepEqual(args, []string{"--score", "-"}) {
				t.Fatal(args, s)
			}
		})
	}
	t.Setenv("AURSCAN_REQUIRE_LLM", "1")
	if _, _, err := manualOptions([]string{"--decision=local", "."}); err == nil {
		t.Fatal("local mode bypassed require-LLM")
	}
	t.Setenv("AURSCAN_REQUIRE_LLM", "")
	t.Setenv("AURSCAN_DECISION_URL", "https://example.org")
	if _, _, err := manualOptions([]string{"."}); err == nil {
		t.Fatal("accepted a remote decision endpoint")
	}
	args, s, err := manualOptions([]string{"--rules-only", "--json", "-", "--decision=local"})
	if err != nil || s.Decider != nil || s.Config.Mode != "off" || !reflect.DeepEqual(args, []string{"--json", "-"}) {
		t.Fatal(args, s, err)
	}
}

func TestRejectAdvisoryInHooks(t *testing.T) {
	for _, cmd := range []string{"--edit-hook", "--prebuild", "--upgrade-select"} {
		for _, args := range [][]string{{cmd, ".", "--decision=local"}, {"--decision=local", cmd, "."}} {
			if !hookDecisionConflict(false, args) {
				t.Errorf("accepted %v", args)
			}
		}
		if hookDecisionConflict(false, []string{cmd, "."}) {
			t.Error("rejected normal hook")
		}
	}
	if !hookDecisionConflict(true, []string{"--decision=hybrid", "."}) {
		t.Error("accepted aurscan-edit")
	}
}

func TestScoreIgnoresAdvisoryOnlyOptions(t *testing.T) {
	t.Setenv("AURSCAN_DECISION_TIMEOUT", "invalid")
	t.Setenv("AURSCAN_RULES_ONLY", "")
	t.Setenv("AURSCAN_REQUIRE_LLM", "")
	_, s, err := manualOptions([]string{"--decision=local", "--score", "-"})
	if err != nil || s.Decider != nil || s.Config.Mode != "local" {
		t.Fatal(s, err)
	}
}

func TestIndependentDecisionFlags(t *testing.T) {
	clearDecisionSettings(t)
	inputs := []string{"--decision=static", "--decision-provider=internal", "--decision-protocol=openai-chat", "--decision-model-selection=server", "--decision-url=https://api.example.org/route", "--decision-network=remote", "--decision-format=json", "--decision-check"}
	args, s, err := manualOptions(inputs)
	if err != nil || !reflect.DeepEqual(args, []string{"--decision-check"}) || s.Decider == nil || s.Config.Mode != "static" || s.Config.Model != "" || s.Config.Provider != "internal" || s.Config.Format != "json" {
		t.Fatal(args, s, err)
	}
	for _, option := range []string{"--decision-provider=again", "--decision-api-key=secret", "--decision-check", "--decision-model=conflict", "--decision-protocols", "target"} {
		if _, _, err := manualOptions(append(inputs, option)); err == nil {
			t.Error("accepted", option)
		}
	}
	t.Setenv("AURSCAN_DECISION_MODEL", "inherited")
	if _, _, err := manualOptions(append(inputs, "--decision-model=")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manualOptions(append(inputs, "--decision-model=", "--decision-model=")); err == nil {
		t.Fatal("accepted duplicate clear")
	}
	t.Setenv("AURSCAN_DECISION_MODEL", "")
	t.Setenv("AURSCAN_REQUIRE_LLM", "1")
	if _, _, err := manualOptions(inputs); err == nil {
		t.Fatal("allowed a static scan with required LLM")
	}
}

func TestSwitchDecisionProtocols(t *testing.T) {
	clearDecisionSettings(t)
	t.Setenv("AURSCAN_DECISION_MODE", "static")
	t.Setenv("AURSCAN_DECISION_PROVIDER", "fixture")
	t.Setenv("AURSCAN_DECISION_MODEL", "demo")
	t.Setenv("AURSCAN_DECISION_URL", "http://localhost/test")
	t.Setenv("AURSCAN_DECISION_NETWORK", "local")
	t.Setenv("AURSCAN_DECISION_AUTH", "none")
	t.Setenv("AURSCAN_DECISION_FORMAT", "json")
	args := []string{"--decision-check", "--decision-protocol=exec", "--decision-command=/bin/true"}
	if _, _, err := manualOptions(args); err == nil {
		t.Fatal("silently ignored inherited HTTP settings")
	}
	args = append(args, "--decision-url=", "--decision-network=", "--decision-auth=", "--decision-format=")
	if _, s, err := manualOptions(args); err != nil || s.Config.Command != "/bin/true" || s.Config.URL != "" {
		t.Fatal(s.Config, err)
	}
	t.Setenv("AURSCAN_DECISION_COMMAND", "/bin/true")
	t.Setenv("AURSCAN_DECISION_MIN_CONFIDENCE", "0.7")
	t.Setenv("AURSCAN_DECISION_MIN_PROBABILITY", "0.6")
	args = []string{"--decision-check", "--decision-protocol=openai-chat", "--decision-command=", "--decision-min-confidence=", "--decision-min-probability="}
	if _, s, err := manualOptions(args); err != nil || s.Config.Command != "" || s.Config.Format != "json" {
		t.Fatal(s.Config, err)
	}
}
