package decision

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

const commandReply = `{"version":1,"model":"d1:3b","answers":{"linked":{"type":"noul","noul":0},"repo":{"type":"choice","choice":"other"}}}`

func commandConfig(t *testing.T, script string) Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "provider ; false")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\ndir=${0%/*}\n"+script+"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return Config{Command: path, Protocol: "exec", Provider: "custom", Mode: "hybrid", Model: "d1:3b", Timeout: 5 * time.Second}
}

func TestValidateCommand(t *testing.T) {
	cfg := commandConfig(t, "exit 0")
	if err := validateCommand(cfg); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "sh", "./secret", filepath.Dir(cfg.Command), cfg.Command + " --secret"} {
		if err := validateCommand(Config{Command: path}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid command %q: %v", path, err)
		}
	}
	for _, mode := range []os.FileMode{0600, 0770, 0702} {
		if err := os.Chmod(cfg.Command, mode); err != nil {
			t.Fatal(err)
		}
		if err := validateCommand(cfg); err == nil {
			t.Errorf("accepted mode %o", mode)
		}
	}
}

func TestRunCommand(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "unrelated-secret")
	t.Setenv("CUSTOM_TOKEN", "selected-secret")
	for _, key := range []string{"", "CUSTOM_TOKEN"} {
		cfg := commandConfig(t, `
test "$#" -eq 0
/bin/cat > "$dir/request"
/bin/cat /proc/$$/environ > "$dir/env"
pwd > "$dir/cwd"
printf '%s\n' '`+commandReply+`'`)
		cfg.KeyEnv = key
		want := clientRequest()
		got, err := runCommand(t.Context(), cfg, want)
		if err != nil {
			t.Fatal(err)
		}
		a := got.Answers["repo"]
		if a.Choice != "other" || a.ConfidenceKind != "unavailable" || a.Confidence != nil || a.Probabilities != nil || got.Usage != (Usage{}) {
			t.Fatalf("unexpected response %+v", got)
		}
		read := func(name string) []byte {
			t.Helper()
			b, err := os.ReadFile(filepath.Join(filepath.Dir(cfg.Command), name))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		env := ""
		if key != "" {
			env = key + "=selected-secret\x00"
		}
		if string(read("env")) != env {
			t.Error("unexpected environment")
		}
		if _, err := os.Stat(strings.TrimSpace(string(read("cwd")))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("temporary working directory left behind: %v", err)
		}
		var wire struct {
			Version  int    `json:"version"`
			Provider string `json:"provider"`
			Request
		}
		d := json.NewDecoder(strings.NewReader(string(read("request"))))
		d.DisallowUnknownFields()
		if err := d.Decode(&wire); err != nil || wire.Version != 1 || wire.Provider != cfg.Provider || !reflect.DeepEqual(wire.Request, want) {
			t.Fatalf("unexpected request %+v, error %v", wire, err)
		}
	}
}

func TestCommandFailures(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		want         error
	}{
		{"exit", "echo secret >&2; exit 1", ErrUnavailable},
		{"invalid", "echo secret", ErrInvalidResponse},
		{"stdout overflow", "/bin/cat /dev/zero", ErrInvalidResponse},
		{"stderr overflow", "/bin/cat /dev/zero >&2", ErrInvalidResponse},
		{"truncated", `echo '{"version":1,"state_truncated":true}'`, ErrIncomplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := commandConfig(t, tc.script)
			ctx, cancel := context.WithTimeout(t.Context(), cfg.Timeout)
			defer cancel()
			if _, err := runCommand(ctx, cfg, clientRequest()); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	cfg := commandConfig(t, "exit 1")
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	if _, err := runCommand(ctx, cfg, clientRequest()); !errors.Is(err, ErrTimeout) {
		t.Fatalf("expired deadline: %v", err)
	}
	cfg.KeyEnv = "CUSTOM_TOKEN"
	t.Setenv(cfg.KeyEnv, "")
	if _, err := runCommand(t.Context(), cfg, clientRequest()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("missing key: %v", err)
	}
}

// The grandchild holds both the output pipes and a test FIFO open. Observing
// EOF on the FIFO distinguishes killing the group from closing our own pipes.
func TestCommandProcessGroup(t *testing.T) {
	for _, action := range []string{"wait", "exit 0"} {
		t.Run(action, func(t *testing.T) {
			cfg := commandConfig(t, `
exec 3>"$dir/ready"
(printf x >&3; read -r line < "$dir/block") &
`+action)
			dir := filepath.Dir(cfg.Command)
			ready := filepath.Join(dir, "ready")
			for _, path := range []string{ready, filepath.Join(dir, "block")} {
				if err := syscall.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			}
			r, err := os.OpenFile(ready, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			// Prevent early EOF until the grandchild has signaled readiness.
			w, err := os.OpenFile(ready, os.O_WRONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(cfg.Timeout)
			if err := r.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := runCommand(ctx, cfg, clientRequest())
				done <- err
			}()
			var b [1]byte
			_, err = io.ReadFull(r, b[:])
			if closeErr := w.Close(); closeErr != nil || err != nil {
				t.Fatalf("waiting for child: %v, close: %v", err, closeErr)
			}
			want := ErrUnavailable
			if action == "wait" {
				cancel()
				want = context.Canceled
			}
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			if _, err := r.Read(b[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("grandchild still holds the FIFO: %v", err)
			}
		})
	}
}

func TestCommandConfidence(t *testing.T) {
	for _, body := range []string{
		strings.Replace(commandReply, `"choice":"other"`, `"choice":"other","confidence":0.9`, 1),
		`{"version":1,` + clientReply[1:],
	} {
		resp, err := decodeCommandResponse([]byte(body), clientRequest())
		a := resp.Answers["repo"]
		if err != nil || a.ConfidenceKind != "self_reported" || a.Confidence == nil || *a.Confidence != 0.9 || (a.Probabilities != nil) != strings.Contains(body, "probabilities") {
			t.Fatalf("response %+v, error %v", resp, err)
		}
	}
}

func TestInvalidCommandResponse(t *testing.T) {
	for _, tc := range []struct{ old, new string }{
		{`"version":1,`, ""},
		{`"version":1`, `"version":2`},
		{`"version":1`, `"version":0,"version":1`},
		{`"version":1`, `"Version":1`},
		{`"version":1`, `"version":1,"usage":{"output_tokens":-1}`},
		{`"model":"d1:3b",`, ""},
		{`"linked":`, `"unknown":`},
		{`"noul":0`, `"noul":null`},
		{`"noul":0`, `"noul":1.1`},
		{`"choice":"other"`, `"choice":"missing"`},
		{`"choice":"other"`, `"choice":"other","confidence":2`},
		{`"choice":"other"`, `"choice":"other","confidence_kind":"native"`},
		{`"choice":"other"`, `"choice":"other","probabilities":{}`},
		{`"choice":"other"`, `"choice":"other","choice":"own"`},
		{`"choice":"other"`, `"choice":"other","noul":0`},
		{commandReply, commandReply + "{}"},
	} {
		body := strings.Replace(commandReply, tc.old, tc.new, 1)
		if _, err := decodeCommandResponse([]byte(body), clientRequest()); !errors.Is(err, ErrInvalidResponse) {
			t.Errorf("accepted %q, error %v", body, err)
		}
	}
}

func FuzzCommandResponse(f *testing.F) {
	f.Add(commandReply)
	f.Add(`{"version":1,` + clientReply[1:])
	f.Add(`{"version":1,"version":1,"answers":null}`)
	f.Fuzz(func(t *testing.T, body string) {
		resp, err := decodeCommandResponse([]byte(body), clientRequest())
		if err != nil {
			return
		}
		a := resp.Answers["repo"]
		if resp.Model == "" || len(resp.Answers) != 2 || a.Choice != "own" && a.Choice != "other" || (a.Confidence == nil) != (a.ConfidenceKind == "unavailable") {
			t.Fatalf("invalid response %+v", resp)
		}
	})
}
