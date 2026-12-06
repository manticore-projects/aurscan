package scan

import (
	"path"
	"regexp"
	"strings"

	"github.com/manticore-projects/aurscan/internal/rules"
)

// confineBinaryData remaps an incomplete_scan the model raised about binary
// data to the info-tier binary_data_unreviewed — the guarantee behind the
// prompt's instruction, for the same reason confineIncompleteScan exists:
// instructions are advice.
//
// It remaps only when every unread file the check names is inert data or an
// expanded archive. A check that also names a genuinely omitted file (an
// unreadable script, an executable, a nested archive) stays incomplete_scan.
// And it never remaps for a data file that a supplied shell file runs,
// sources or installs executable: that is the exception the prompt carves out,
// and it is decided here from the text, not from the model's wording.
func confineBinaryData(checks []Check, files Files) []Check {
	data := map[string]bool{}
	var omitted []string
	for n, c := range files {
		switch {
		case rules.IsBinaryData(c), rules.IsArchive(c):
			data[n] = true
		case rules.IsArtifact(c):
		case rules.IsOmitted(c):
			omitted = append(omitted, n)
		}
	}
	if len(data) == 0 {
		return checks
	}
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		if c.ID == "incomplete_scan" && c.Triggered && namesOnlyData(c, data, omitted, files) {
			c.ID = "binary_data_unreviewed"
		}
		out = append(out, c)
	}
	return out
}

func namesOnlyData(c Check, data map[string]bool, omitted []string, files Files) bool {
	text := c.File + "\n" + c.Evidence + "\n" + c.Note
	for _, n := range omitted {
		if mentions(text, n) {
			return false
		}
	}
	hit := data[c.File]
	for n := range data {
		if !mentions(text, n) {
			continue
		}
		hit = true
		if usedAsCode(files, n) {
			return false
		}
	}
	return hit
}

// mentions reports whether text names a file by its key, its base name, or —
// for an archive member — the archive it sits in.
func mentions(text, name string) bool {
	if strings.Contains(text, name) {
		return true
	}
	member := name
	if i := strings.Index(name, rules.ArchiveSep); i >= 0 {
		if strings.Contains(text, name[:i]) {
			return true
		}
		member = name[i+len(rules.ArchiveSep):]
	}
	base := path.Base(member)
	return len(base) > 3 && strings.Contains(text, base)
}

// codeUse matches a shell line that turns a file into something that runs.
var codeUse = regexp.MustCompile(`(?i)\bchmod\b|\binstall\b[^\n]*-[a-z]*m\s*0?[0-7]?[1357][0-7][0-7]|/s?bin/|/lib(?:exec|32|64)?/|(^|[;&|]\s*)(\.|source)\s|\bexec\b|\b(?:ba|z|da)?sh\s|LD_PRELOAD|\beval\b`)

// usedAsCode reports whether a supplied shell file mentions the data file on a
// line that executes it, sources it or installs it executable.
func usedAsCode(files Files, name string) bool {
	member := name
	if i := strings.Index(name, rules.ArchiveSep); i >= 0 {
		member = name[i+len(rules.ArchiveSep):]
	}
	base := path.Base(member)
	for fn, content := range files {
		if rules.IsOmitted(content) || !isShellName(fn) {
			continue
		}
		for _, line := range strings.Split(content, "\n") {
			if strings.Contains(line, base) && codeUse.MatchString(line) {
				return true
			}
		}
	}
	return false
}

func isShellName(name string) bool {
	if rules.IsArchiveMember(name) {
		return false
	}
	b := path.Base(name)
	return b == "PKGBUILD" || strings.HasSuffix(b, ".install") || strings.HasSuffix(b, ".sh") || strings.HasSuffix(b, ".bash")
}
