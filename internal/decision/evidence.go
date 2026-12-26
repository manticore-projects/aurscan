package decision

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/manticore-projects/aurscan/internal/rules"
)

const (
	maxObservations  = 8
	maxEvidenceBytes = 16 << 10
)

type observation struct {
	Evidence
	Stage string `json:"stage,omitempty"`
}

type observations []observation

// Keep at most one overflow item so a large array cannot grow the state
// unboundedly and an oversized group never looks complete.
func (o *observations) add(step observation) {
	if len(*o) <= maxObservations && !slices.Contains(*o, step) {
		*o = append(*o, step)
	}
}

type state struct {
	Package []string      `json:"package"`
	Steps   []observation `json:"steps"`
}

type selection struct {
	scripts               map[string]bool
	unresolvedOrigin      bool
	metadata              []string
	sources, dependencies observations
	reviewSource          bool
	hasIdentity           bool
	invalid               bool
}

// Candidates selects two narrow, independently answerable questions. Static
// hits guide selection but their labels and verdict never enter the model state.
func Candidates(files map[string]string, hits []rules.Hit) ([]Candidate, error) {
	var s selection
	for _, h := range hits {
		switch h.Code {
		case "REF-001", "REF-003", "REF-004":
			return nil, ErrIncomplete
		case "SRC-001", "SRC-002", "SRC-003", "CHK-005":
			if h.File == "PKGBUILD" {
				s.reviewSource = true
			}
		}
	}
	if files["PKGBUILD"] == "" || rules.IsOmitted(files["PKGBUILD"]) {
		return nil, ErrIncomplete
	}
	s.scripts = rules.InstallScripts(files)
	// Read the package first so only helpers it references can contribute steps.
	names := []string{"PKGBUILD"}
	for name := range files {
		if name != "PKGBUILD" {
			names = append(names, name)
		}
	}
	slices.Sort(names[1:])
	for _, name := range names {
		src := files[name]
		if strings.HasPrefix(name, "remote-fetch/") || rules.IsArchiveMember(name) || rules.IsArtifact(src) || rules.IsBinaryData(src) || rules.IsArchive(src) {
			continue
		}
		switch name {
		case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "Cargo.lock", "go.sum":
			s.metadata = append(s.metadata, "lockfile present: "+name)
			continue
		}
		if name != "PKGBUILD" && name != ".INSTALL" && !s.scripts[name] {
			continue
		}
		if rules.IsOmitted(src) || !utf8.ValidString(src) || strings.ContainsRune(src, 0) {
			return nil, ErrIncomplete
		}
		file, err := syntax.NewParser().Parse(strings.NewReader(src), name)
		if err != nil {
			return nil, ErrIncomplete
		}
		s.collect(name, src, file, "")
		if s.invalid {
			return nil, ErrIncomplete
		}
	}

	if !s.reviewSource {
		s.sources = nil
	}
	if len(s.sources)+len(s.dependencies) > maxObservations || (s.reviewSource && (s.unresolvedOrigin || len(s.sources) == 0)) {
		return nil, ErrIncomplete
	}
	if len(s.sources)+len(s.dependencies) == 0 {
		return nil, nil
	}
	if !s.hasIdentity {
		return nil, ErrIncomplete
	}
	var out []Candidate
	payload := make(map[string]state, 2)
	add := func(id string, q Question, steps observations) {
		input := state{Package: s.metadata, Steps: steps}
		payload[id] = input
		evidence := make([]Evidence, len(steps))
		for i, step := range steps {
			evidence[i] = step.Evidence
		}
		out = append(out, Candidate{ID: id, Question: q, Evidence: evidence, State: input})
	}
	if len(s.sources) > 0 {
		add("source_relationship", sourceQuestion(), s.sources)
	}
	if len(s.dependencies) > 0 {
		add("dependency_relationship", dependencyQuestion(), s.dependencies)
	}
	if body, err := json.Marshal(payload); err != nil || len(body) > maxEvidenceBytes {
		return nil, ErrIncomplete
	}
	return out, nil
}

// Walk syntax rather than scanning lines. Quoted examples in echo commands,
// commented commands and fixture annotations are not executable steps.
func (s *selection) collect(name, src string, root syntax.Node, stage string) {
	snippet := func(n syntax.Node) string { return src[n.Pos().Offset():n.End().Offset()] }
	observe := func(n syntax.Node) observation {
		return observation{Evidence: Evidence{File: name, Line: int(n.Pos().Line()), Snippet: snippet(n)}, Stage: stage}
	}
	var dir observation
	syntax.Walk(root, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.FuncDecl:
			// Bash syntax also accepts unnamed functions, which cannot identify a package stage.
			if n.Name == nil || n.Body == nil {
				s.invalid = true
				return false
			}
			s.collect(name, src, n.Body, n.Name.Value)
			return false
		case *syntax.Assign:
			if stage != "" || name != "PKGBUILD" || n.Name == nil {
				break
			}
			key := n.Name.Value
			switch key {
			case "pkgname", "pkgdesc", "url":
				if n.Array != nil && len(n.Array.Elems) > 0 || n.Value != nil && strings.Trim(snippet(n.Value), "'\" ") != "" {
					s.hasIdentity = true
				}
				s.metadata = append(s.metadata, snippet(n))
			case "depends", "makedepends":
				s.metadata = append(s.metadata, snippet(n))
			default:
				if n.Array == nil || (key != "source" && !strings.HasPrefix(key, "source_")) {
					break
				}
				for _, elem := range n.Array.Elems {
					if elem.Value == nil {
						continue
					}
					step := observe(elem.Value)
					// A variable in the origin can hide the host the rule flagged.
					// A variable in a release filename leaves that host visible.
					origin := strings.Trim(step.Snippet, "'\"")
					if _, v, ok := strings.Cut(origin, "::"); ok {
						origin = v
					}
					if _, v, ok := strings.Cut(origin, "://"); ok {
						origin = v
					}
					host, _, _ := strings.Cut(origin, "/")
					if strings.ContainsAny(host, "$`") {
						s.unresolvedOrigin = true
					}

					if strings.Contains(step.Snippet, ".patch") || strings.Contains(step.Snippet, ".diff") {
						s.reviewSource = true
					}
					s.sources.add(step)
				}
			}
		case *syntax.Stmt:
			call, ok := n.Cmd.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				break
			}
			first := call.Args[0]
			command := rules.LiteralWord(first)
			if command == "" {
				break
			}
			cmd := path.Base(command)
			step := observe(first)
			// Keep patch input redirections, but exclude environment assignments
			// and here-doc bodies that are unrelated to attribution.
			end := call.End().Offset()
			for _, r := range n.Redirs {
				if r.Op == syntax.RdrIn {
					end = max(end, r.End().Offset())
				}
			}
			step.Snippet = src[first.Pos().Offset():end]
			switch {
			case dependencyCommand(cmd, call.Args[1:]):
				if dir.File != "" {
					s.dependencies.add(dir)
				}
				s.dependencies.add(step)
			case cmd == "cd":
				dir = step
			case cmd == "curl" || cmd == "wget":
				s.sources.add(step)
			case cmd == "patch" || strings.HasSuffix(cmd, ".sh") || strings.HasSuffix(cmd, ".bash") ||
				((cmd == "bash" || cmd == "sh" || cmd == "source" || cmd == ".") && len(call.Args) > 1):
				s.reviewSource = true
				if name == "PKGBUILD" {
					script := first
					if cmd == "bash" || cmd == "sh" || cmd == "." || cmd == "source" {
						script = call.Args[1]
					}
					if helper := strings.TrimPrefix(strings.Trim(snippet(script), "'\""), "./"); strings.HasSuffix(helper, ".sh") || strings.HasSuffix(helper, ".bash") {
						s.scripts[helper] = true
					}
				}
				if dir.File != "" {
					s.sources.add(dir)
				}
				s.sources.add(step)
			}
		}
		return true
	})
}

func dependencyCommand(cmd string, args []*syntax.Word) bool {
	switch cmd {
	case "python", "python3":
		if len(args) < 3 || rules.LiteralWord(args[0]) != "-m" || rules.LiteralWord(args[1]) != "pip" {
			return false
		}
		cmd, args = "pip", args[2:]
	case "npm", "pnpm", "yarn", "bun", "npx", "cargo", "pip", "pip3", "go":
	default:
		return false
	}
	for len(args) > 0 {
		verb := rules.LiteralWord(args[0])
		args = args[1:]
		if verb == "--prefix" && len(args) > 0 {
			args = args[1:]
			continue
		}
		if strings.HasPrefix(verb, "-") {
			continue
		}
		if verb == "" {
			return false
		}
		switch cmd {
		case "npx":
			return true
		case "go":
			switch verb {
			case "get", "install", "build", "run", "test":
				return true
			case "mod":
				return len(args) > 0 && rules.LiteralWord(args[0]) == "download"
			}
		case "cargo":
			return verb == "build" || verb == "fetch" || verb == "install"
		case "pip", "pip3":
			return verb == "install"
		default:
			switch verb {
			case "install", "i", "add", "ci", "exec", "x":
				return true
			}
		}
		return false
	}
	return false
}
