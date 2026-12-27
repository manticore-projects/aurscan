package ui

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/manticore-projects/aurscan/internal/decision"
)

// Only show fixed labels and escaped source locations. Raw model scores and
// package excerpts are available separately in --json.
func printAdvisory(out io.Writer, d decision.Result, w int) {
	line := func(text string) {
		fmt.Fprintln(out, IndentBody+WrapLine(text, w-len(IndentBody), IndentBody))
	}
	model := d.Model
	if model == "" {
		model = "server-selected"
	}
	if d.RequestedModel != "" && d.RequestedModel != model {
		model = d.RequestedModel + " → " + model
	}
	label := fmt.Sprintf("Advisory (%s, %s, %s, %s)", d.Provider, d.Protocol, model, d.Mode)
	if len(d.Answers) == 0 {
		line(label + " — " + strings.ReplaceAll(d.Status, "_", " "))
		return
	}
	line(label + " — no effect on verdict or score")
	for _, a := range d.Answers {
		subject := "Source origin"
		if a.ID == "dependency_relationship" {
			subject = "Dependency relationship"
		}
		result := "inconclusive"
		if !a.Inconclusive && a.Type == "choice" {
			result = strings.ReplaceAll(a.Choice, "_", " ")
			if a.Confidence != nil {
				kind := "model confidence"
				if a.ConfidenceKind == "self_reported" {
					kind = "self-reported confidence"
				}
				result += fmt.Sprintf(" (%.0f%% %s)", 100**a.Confidence, kind)
			}
		}
		var refs []string
		for _, e := range a.Evidence {
			refs = append(refs, fmt.Sprintf("%s:%d", strconv.QuoteToASCII(e.File), e.Line))
		}
		line(subject + " — " + result + " · " + strings.Join(refs, ", "))
	}
}

func advisorySummary(counts map[string]int) string {
	var total int
	for _, n := range counts {
		total += n
	}
	if total < 2 {
		return ""
	}
	parts := make([]string, 0, len(counts))
	for _, status := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%d %s", counts[status], strings.ReplaceAll(status, "_", " ")))
	}
	return "Advisories — " + strings.Join(parts, ", ")
}
