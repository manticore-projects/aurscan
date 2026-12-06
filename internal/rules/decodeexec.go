package rules

// OBF-005: decoded content executed.
//
// OBF-001 (base64 -d), OBF-002 (eval) and OBF-003 (\xNN runs) are each
// legitimate on their own: printf '\x1b[1;32m' colours an install message,
// base64 -d unpacks an embedded icon, eval sets up a toolchain. Reported
// alone they stay overridable, and #94 showed what a broad hex rule does to a
// security update. The COMBINATION has no honest form: text turned back from
// an encoding and handed straight to an interpreter exists only to keep the
// reader from seeing the command. That combination is this rule, and it is
// non-overridable.
//
// It walks the parsed tree, not the rendered command view, because the view
// drops printf/echo arguments (that is what keeps `echo "sudo …"` from
// matching) — and those arguments are exactly where a hex payload sits.
//
// Matched forms:
//   decoder | … | interpreter          printf '\x63…' | sh, base64 -d | bash
//   eval / sh -c / source  $(decoder)  eval "$(echo … | base64 -d)"
//   interpreter <(decoder)             bash <(base64 -d <<< …)
//   interpreter <<< "$(decoder)"       sh <<< "$(xxd -r -p …)"
// Decoders: base64 -d/--decode/-D, xxd -r, openssl base64|enc -d, rev, and
// printf / echo -e with at least two \xNN or \NNN escapes.
// Interpreters: sh-family shells, `source`/`.` of /dev/stdin, and
// python/perl/ruby/node/php/lua reading stdin.

import (
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

var (
	escRun   = regexp.MustCompile(`(\\x[0-9a-fA-F]{2}|\\[0-7]{3})`)
	shellRun = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "mksh": true, "ash": true, "busybox": true}
	langRun  = map[string]bool{"python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "node": true, "php": true, "lua": true}
)

// rawWord renders a word with escapes left as written: $'…' and quoted text
// keep their backslashes, so printf's escape run is visible.
func rawWord(w *syntax.Word) string {
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, dp := range x.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					b.WriteString(lit.Value)
				}
			}
		}
	}
	return b.String()
}

func callName(ce *syntax.CallExpr) string {
	if ce == nil || len(ce.Args) == 0 {
		return ""
	}
	return baseName(firstWord(ce.Args[0]))
}

func callArgs(ce *syntax.CallExpr) []string {
	if ce == nil || len(ce.Args) < 2 {
		return nil // no arguments, or an assignment-only statement (FOO=bar)
	}
	var out []string
	for _, a := range ce.Args[1:] {
		out = append(out, firstWord(a))
	}
	return out
}

func hasFlag(args []string, long string, short byte) bool {
	for _, a := range args {
		if a == long {
			return true
		}
		if short != 0 && len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a[1:], short) >= 0 {
			return true
		}
	}
	return false
}

func isDecoder(ce *syntax.CallExpr) bool {
	args := callArgs(ce)
	switch callName(ce) {
	case "base64":
		return hasFlag(args, "--decode", 'd') || hasFlag(args, "", 'D')
	case "xxd":
		return hasFlag(args, "--revert", 'r')
	case "openssl":
		dec := false
		for _, a := range args {
			if a == "-d" || a == "-base64" || a == "base64" {
				dec = dec || a == "-d"
			}
		}
		joined := " " + strings.Join(args, " ") + " "
		return dec && (strings.Contains(joined, " base64 ") || strings.Contains(joined, " -base64 ") || strings.Contains(joined, " -a "))
	case "rev":
		return true
	case "printf":
		return escapeArgs(ce) >= 2
	case "echo":
		return hasFlag(args, "", 'e') && escapeArgs(ce) >= 2
	}
	return false
}

func escapeArgs(ce *syntax.CallExpr) int {
	if len(ce.Args) < 2 {
		return 0
	}
	n := 0
	for _, a := range ce.Args[1:] {
		n += len(escRun.FindAllString(rawWord(a), -1))
	}
	return n
}

// isStdinInterpreter: a shell or language runtime that will run what arrives
// on stdin.
func isStdinInterpreter(ce *syntax.CallExpr) bool {
	name := callName(ce)
	args := callArgs(ce)
	switch {
	case shellRun[name]:
		// `bash script.sh` runs a file, not stdin; `bash`, `bash -s`, `bash -` do.
		for _, a := range args {
			if a == "-" || a == "-s" {
				return true
			}
			if !strings.HasPrefix(a, "-") {
				return false
			}
		}
		return true
	case langRun[name]:
		for _, a := range args {
			if a == "-" {
				return true
			}
			if !strings.HasPrefix(a, "-") {
				return false
			}
		}
		return true
	case name == "source" || name == ".":
		return len(args) > 0 && (args[0] == "/dev/stdin" || args[0] == "/proc/self/fd/0")
	}
	return false
}

// runsArgument: a command that executes the text of one of its arguments.
func runsArgument(ce *syntax.CallExpr) bool {
	name := callName(ce)
	switch {
	case name == "eval", name == "source", name == ".":
		return true
	case shellRun[name], langRun[name]:
		return true // sh -c "$(…)", bash <(…), python -c "$(…)"
	}
	return false
}

// containsDecoder reports a decoder anywhere inside a command or process
// substitution of node.
func containsDecoder(node syntax.Node) bool {
	found := false
	syntax.Walk(node, func(n syntax.Node) bool {
		if found {
			return false
		}
		var stmts []*syntax.Stmt
		switch x := n.(type) {
		case *syntax.CmdSubst:
			stmts = x.Stmts
		case *syntax.ProcSubst:
			stmts = x.Stmts
		default:
			return true
		}
		for _, st := range stmts {
			syntax.Walk(st, func(m syntax.Node) bool {
				if ce, ok := m.(*syntax.CallExpr); ok && isDecoder(ce) {
					found = true
				}
				if bc, ok := m.(*syntax.BinaryCmd); ok && pipeHasDecoder(bc) {
					found = true
				}
				return !found
			})
		}
		return false
	})
	return found
}

func pipeStages(bc *syntax.BinaryCmd) []*syntax.CallExpr {
	var out []*syntax.CallExpr
	var walk func(n syntax.Command)
	walk = func(n syntax.Command) {
		switch x := n.(type) {
		case *syntax.BinaryCmd:
			if x.Op == syntax.Pipe || x.Op == syntax.PipeAll {
				walk(x.X.Cmd)
				walk(x.Y.Cmd)
				return
			}
		case *syntax.CallExpr:
			out = append(out, x)
		}
	}
	walk(bc)
	return out
}

func pipeHasDecoder(bc *syntax.BinaryCmd) bool {
	for _, ce := range pipeStages(bc) {
		if isDecoder(ce) {
			return true
		}
	}
	return false
}

// decodeExecLines returns the source lines where decoded content is executed.
func decodeExecLines(src string) []int {
	f, err := syntax.NewParser().Parse(strings.NewReader(src), "")
	if err != nil {
		return nil
	}
	var lines []int
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.BinaryCmd:
			if x.Op != syntax.Pipe && x.Op != syntax.PipeAll {
				return true
			}
			decoded := false
			for _, ce := range pipeStages(x) {
				if isDecoder(ce) {
					decoded = true
				} else if decoded && isStdinInterpreter(ce) {
					lines = append(lines, int(x.Pos().Line()))
					return false
				}
			}
		case *syntax.Stmt:
			ce, ok := x.Cmd.(*syntax.CallExpr)
			if !ok {
				return true
			}
			if runsArgument(ce) && len(ce.Args) > 1 {
				for _, a := range ce.Args[1:] {
					if containsDecoder(a) {
						lines = append(lines, int(x.Pos().Line()))
						return true
					}
				}
			}
			if isStdinInterpreter(ce) || shellRun[callName(ce)] {
				for _, r := range x.Redirs {
					if r.Word != nil && containsDecoder(r.Word) {
						lines = append(lines, int(x.Pos().Line()))
						return true
					}
				}
			}
		}
		return true
	})
	return lines
}

// sourceLine returns line n (1-based) of text, trimmed and capped like
// lineAround, for use as a finding snippet.
func sourceLine(text string, n int) string {
	lines := strings.Split(text, "\n")
	if n < 1 || n > len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[n-1])
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
