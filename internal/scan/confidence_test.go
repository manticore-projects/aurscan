package scan

import "testing"

// The number for a blocking verdict grades the kind of evidence.
func TestConfidenceBands(t *testing.T) {
	crit := Check{ID: "obfuscated_payload", Triggered: true, File: "PKGBUILD", Evidence: "x"}
	floor := crit
	floor.Static = true
	warn := Check{ID: "incomplete_scan", Triggered: true, File: "PKGBUILD", Evidence: "y"}

	cases := []struct {
		name   string
		checks []Check
		want   float64
	}{
		{"non-overridable rule", []Check{floor}, 99},
		{"model critical", []Check{crit}, 85},
		{"one warning", []Check{warn}, 55},
		{"no findings", nil, 95},
	}
	for _, c := range cases {
		if got := VerdictFromChecks(c.checks).Confidence; got != c.want {
			t.Errorf("%s: confidence %.0f, want %.0f", c.name, got, c.want)
		}
	}
	// Warnings never reach the critical bands, however many there are.
	many := []Check{}
	for _, ev := range []string{"a", "b", "c", "d", "e", "f"} {
		w := warn
		w.Evidence = ev
		many = append(many, w)
	}
	if got := VerdictFromChecks(many).Confidence; got != 80 {
		t.Errorf("six warnings: %.0f, want capped at 80", got)
	}
}

// A package cannot promote its own finding to "non-overridable": whatever the
// model returns, Static is cleared.
func TestModelCannotSetStatic(t *testing.T) {
	raw := `{"checks":[{"id":"obfuscated_payload","triggered":true,"file":"PKGBUILD","evidence":"x","static":true}]}`
	v, ok := parseVerdictResult(raw)
	if !ok || v.Checks[0].Static || v.Confidence == 99 {
		t.Fatalf("model-supplied static honoured: static=%v confidence=%.0f", v.Checks[0].Static, v.Confidence)
	}
}

// Model and rule reporting the same behaviour: one finding, still static.
func TestMergeKeepsStatic(t *testing.T) {
	model := Check{ID: "obfuscated_payload", Triggered: true, File: "PKGBUILD", Evidence: "x"}
	rule := model
	rule.Static = true
	v := MergeStaticChecks(VerdictFromChecks([]Check{model}), []Check{rule})
	if len(v.Findings) != 1 || v.Confidence != 99 {
		t.Fatalf("findings=%d confidence=%.0f, want 1 and 99", len(v.Findings), v.Confidence)
	}
}
