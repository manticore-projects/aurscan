package main

import (
	"reflect"
	"testing"
)

func TestManualOptions(t *testing.T) {
	for _, key := range []string{"DECISION_MODE", "DECISION_PROVIDER", "DECISION_URL", "DECISION_TIMEOUT", "DECISION_MODEL", "RULES_ONLY", "REQUIRE_LLM"} {
		t.Setenv("AURSCAN_"+key, "")
	}
	t.Setenv("AURSCAN_DECISION_MODE", "hybrid")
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
