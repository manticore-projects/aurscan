package ui

import (
	"fmt"
	"io"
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
	label := fmt.Sprintf("Advisory (%s, %s, %s)", d.Provider, d.Model, d.Mode)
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
		if a.Conclusive() && a.Type == "choice" {
			result = fmt.Sprintf("%s (%.0f%% model confidence)", strings.ReplaceAll(a.Choice, "_", " "), 100**a.Confidence)
		}
		var refs []string
		for _, e := range a.Evidence {
			refs = append(refs, fmt.Sprintf("%s:%d", strconv.QuoteToASCII(e.File), e.Line))
		}
		line(subject + " — " + result + " · " + strings.Join(refs, ", "))
	}
}
