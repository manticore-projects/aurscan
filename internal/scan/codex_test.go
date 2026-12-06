package scan

import (
	"os"
	"path/filepath"
	"testing"
)

// The event stream `codex exec --json` writes, in the shape exec_events.rs
// defines: a final agent_message item and turn.completed carrying usage.
const codexStream = `{"type":"thread.started","thread_id":"t1"}
{"type":"turn.started"}
{"type":"item.completed","item":{"id":"i0","type":"reasoning","text":"thinking"}}
{"type":"item.completed","item":{"id":"i1","type":"agent_message","text":"{\"checks\":[]}"}}
{"type":"turn.completed","usage":{"input_tokens":12000,"cached_input_tokens":8000,"cache_write_input_tokens":0,"output_tokens":300,"reasoning_output_tokens":120}}
`

// #52: real token counts from the stream, cached share split out, priced.
func TestParseCodexJSONL(t *testing.T) {
	text, u, ok := parseCodexJSONL(codexStream)
	if !ok || text != `{"checks":[]}` {
		t.Fatalf("text=%q ok=%v", text, ok)
	}
	if u.Estimated || u.In != 4000 || u.CacheRead != 8000 || u.Out != 300 {
		t.Fatalf("usage = %+v, want In 4000 / CacheRead 8000 / Out 300, not estimated", u)
	}
	p := priceUsage(u, "gpt-5.4")
	if !p.HaveCost || p.CostUSD <= 0 {
		t.Fatalf("not priced: %+v", p)
	}
}

// A plain transcript (old CLI, wrapper script) is not an event stream.
func TestParseCodexJSONLRejectsPlainText(t *testing.T) {
	if _, _, ok := parseCodexJSONL(`{"verdict":"OK","confidence":80}`); ok {
		t.Fatal("a bare verdict object was taken for an event stream")
	}
}

// #52: an unpinned Codex is priced from the model in its own config.toml.
func TestCodexModelFromConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CODEX_HOME", home)
	t.Setenv("AURSCAN_CODEX_MODEL", "")
	os.WriteFile(filepath.Join(home, "config.toml"), []byte(
		"# comment\nmodel = \"gpt-5.4\"  # default\napproval_policy = \"never\"\n\n[profiles.fast]\nmodel = \"gpt-5.4-mini\"\n"), 0o644)
	if m := codexModel(Backend{Kind: "codex"}); m != "gpt-5.4" {
		t.Fatalf("model = %q, want gpt-5.4 (top-level, not the profile)", m)
	}
	if m := codexModel(Backend{Kind: "codex", Model: "gpt-5.5"}); m != "gpt-5.5" {
		t.Fatalf("pinned model not preferred: %q", m)
	}
}

func fakeCodex(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "codex"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	t.Setenv("CODEX_HOME", t.TempDir())
	t.Setenv("AURSCAN_CODEX_MODEL", "gpt-5.4")
}

// Current CLI: --json gives exact, priced usage.
func TestCallCodexCLIJSON(t *testing.T) {
	fakeCodex(t, `case " $* " in *" --json "*) cat <<'EOF'
`+codexStream+`EOF
;; *) echo plain ;; esac
`)
	text, u, err := CallBackend(Backend{Kind: "codex"}, "instr", "content")
	if err != nil || text != `{"checks":[]}` || u.Estimated || !u.HaveCost {
		t.Fatalf("text=%q usage=%+v err=%v", text, u, err)
	}
}

// Old CLI rejects --json: retried in plain mode, estimated as before.
func TestCallCodexCLIOldCLIFallback(t *testing.T) {
	fakeCodex(t, `case " $* " in *" --json "*) echo "error: unexpected argument '--json' found" >&2; exit 2 ;; esac
printf '{"verdict":"OK","confidence":80}\n'
`)
	text, u, err := CallBackend(Backend{Kind: "codex"}, "instr", "content")
	if err != nil || text == "" || !u.Estimated {
		t.Fatalf("text=%q usage=%+v err=%v", text, u, err)
	}
}
