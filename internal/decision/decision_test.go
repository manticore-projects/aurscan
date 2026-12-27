package decision

import "testing"

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		a    Answer
		want bool
	}{
		{Answer{Type: "choice", Choice: "unclear", Confidence: new(0.99)}, false},
		{Answer{Type: "choice", Choice: "upstream", Confidence: new(0.8), Probabilities: map[string]float64{"upstream": 0.9}}, true},
		{Answer{Type: "choice", Choice: "upstream", Confidence: new(0.799)}, false},
		{Answer{Type: "choice", Choice: "upstream", Confidence: new(0.99), Probabilities: map[string]float64{"upstream": 0.5, "other": 0.5}}, false},
		{Answer{Type: "noul", Noul: new(0.2)}, true},
		{Answer{Type: "noul", Noul: new(0.21)}, false},
		{Answer{Type: "noul", Noul: new(0.8)}, true},
	} {
		if tc.a.Conclusive() != tc.want {
			t.Error(tc.a)
		}
	}
}

func TestCategoricalAdvisory(t *testing.T) {
	a := Answer{Type: "choice", Choice: "upstream", ConfidenceKind: "unavailable"}
	if !a.Conclusive() || a.Confidence != nil {
		t.Fatal(a)
	}
	a.Choice = "unclear"
	if a.Conclusive() {
		t.Fatal("unclear classification accepted")
	}
}
