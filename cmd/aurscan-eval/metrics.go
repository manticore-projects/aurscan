package main

import (
	"math"
	"slices"
)

type metrics struct {
	Total          int            `json:"total"`
	Accepted       int            `json:"accepted"`
	Abstained      int            `json:"abstained"`
	Unevaluated    int            `json:"unevaluated"`
	Outcomes       map[string]int `json:"outcomes"`
	Errors         int            `json:"errors"`
	AbstentionRate float64        `json:"abstention_rate"`
	ErrorRate      float64        `json:"error_rate"`
	Precision      *float64       `json:"precision"`
	Recall         *float64       `json:"recall"`
	FalsePositive  *float64       `json:"false_positive_rate"`
	FalseNegative  *float64       `json:"false_negative_rate"`
	Calibration    *float64       `json:"expected_calibration_error"`
	Brier          *float64       `json:"brier_score"`
	TimedCases     int            `json:"timed_cases"`
	P50            *int64         `json:"p50_ms"`
	P95            *int64         `json:"p95_ms"`
	CompleteUsage  int            `json:"complete_usage_cases"`
	InputTokens    int            `json:"input_tokens"`
	OutputTokens   int            `json:"output_tokens"`
}

// An undefined metric (e.g. precision with no alerts) is JSON null, never 0%.
func ratio(n, d int) *float64 {
	if d == 0 {
		return nil
	}
	return new(float64(n) / float64(d))
}

func positive(label string) bool { return label == "third_party" || label == "unrelated" }

// Measure delivered advisories end to end. Errors and abstentions still count
// in the recall denominator. Unclear ground truth is excluded from binary rates.
// Multiclass scores use every native distribution, even on abstained examples.
func summarize(rows []observation) metrics {
	m := metrics{Total: len(rows), Outcomes: make(map[string]int)}
	if len(rows) == 0 {
		return m
	}
	var tp, fp, pos, neg, scored int
	var bins [10]float64
	var brier float64
	times := make([]int64, 0, len(rows))
	for _, o := range rows {
		outcome := o.Status
		if o.Reason != "" {
			outcome = o.Reason
		}
		m.Outcomes[outcome]++
		if o.Usage.Complete {
			m.CompleteUsage++
		}
		m.InputTokens += o.Usage.InputTokens
		m.OutputTokens += o.Usage.OutputTokens
		switch outcome {
		case "completed":
			m.Accepted++
		case "inconclusive":
			m.Abstained++
		case "skipped", "evidence_incomplete":
			m.Unevaluated++
		default:
			m.Errors++
		}
		// A budget can expire before dispatch or during a call. Exclude
		// both so fast local rejections cannot skew provider comparisons.
		if outcome != "skipped" && outcome != "evidence_incomplete" && outcome != "budget_exhausted" {
			times = append(times, o.Millis)
		}
		if o.Expected != "unclear" {
			alert := o.Status == "completed" && positive(o.Choice)
			if positive(o.Expected) {
				pos++
				if alert {
					tp++
				}
			} else {
				neg++
				if alert {
					fp++
				}
			}
		}
		if o.ConfidenceKind != "native" || len(o.Probabilities) == 0 {
			continue
		}
		scored++
		p := o.Probabilities[o.Choice]
		bin := min(int(10*p), 9)
		bins[bin] += p
		if o.Expected == o.Choice {
			bins[bin]--
		}
		for label, prob := range o.Probabilities {
			if label == o.Expected {
				prob--
			}
			brier += prob * prob
		}
	}
	m.AbstentionRate = float64(m.Abstained) / float64(m.Total)
	m.ErrorRate = float64(m.Errors) / float64(m.Total)
	m.Precision = ratio(tp, tp+fp)
	m.Recall = ratio(tp, pos)
	m.FalsePositive = ratio(fp, neg)
	m.FalseNegative = ratio(pos-tp, pos)
	if scored > 0 {
		var err float64
		for _, delta := range bins {
			err += math.Abs(delta)
		}
		m.Calibration = new(err / float64(scored))
		m.Brier = new(brier / float64(scored))
	}
	m.TimedCases = len(times)
	if len(times) > 0 {
		slices.Sort(times)
		m.P50 = new(times[(len(times)-1)/2])
		m.P95 = new(times[(95*len(times)-1)/100])
	}
	return m
}
