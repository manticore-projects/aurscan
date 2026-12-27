package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/manticore-projects/aurscan/internal/decision"
)

func TestDecisionCLI(t *testing.T) {
	if os.Getenv("AURSCAN_TEST_CLI") == "1" {
		os.Args = append([]string{"aurscan"}, os.Args[slices.Index(os.Args, "--")+1:]...)
		main()
		return
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"model":"d1:3b","answers":{"dependency_relationship":{"type":"choice","choice":"unrelated","confidence":0.92,"probabilities":{"unrelated":0.95,"project_dependency":0.04,"unclear":0.01}}},"usage":{"input_tokens":78}}`)
	}))
	defer srv.Close()
	run := func(args ...string) (string, int) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestDecisionCLI$", "--"}, args...)...)
		cmd.Env = []string{"AURSCAN_TEST_CLI=1", "AURSCAN_DECISION_PROTOCOL=systemone", "AURSCAN_DECISION_MODEL=d1:3b", "AURSCAN_DECISION_PROVIDER=arbitrary", "AURSCAN_DECISION_URL=" + srv.URL, "AURSCAN_CONFIG_DIR=" + t.TempDir(), "AURSCAN_BACKEND=../../testdata/backends/broken.sh", "AURSCAN_NO_CACHE=1", "PATH=" + os.Getenv("PATH")}
		cmd.Stdin = strings.NewReader("pkgname=demo\nbuild(){ npm ci; }\n")
		data, err := cmd.Output()
		if err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return string(data), cmd.ProcessState.ExitCode()
	}
	for _, arg := range []string{"--decision-check", "--decision-protocols"} {
		if data, code := run(arg); code != 0 || !strings.Contains(data, "systemone") || strings.Contains(data, srv.URL) || calls.Load() != 0 {
			t.Fatal(code, data, calls.Load())
		}
	}
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{nil, []string{"Decisions off", "validated for static", "primary discovery enabled", "model=d1:3b"}},
		{[]string{"--decision=local"}, []string{"Decisions local", "network=local", "primary discovery disabled"}},
		{[]string{"--decision=hybrid", "--rules-only"}, []string{"Decisions off", "rules-only", "primary discovery disabled"}},
		{[]string{"--decision=static", "--decision-protocol=openai-chat", "--decision-model-selection=server", "--decision-model="}, []string{"Decisions static", "server-selected"}},
	} {
		data, code := run(append(tc.args, "--decision-check")...)
		for _, want := range tc.want {
			if code != 0 || !strings.Contains(data, want) || strings.Contains(data, srv.URL) || calls.Load() != 0 {
				t.Fatalf("check %v: exit %d, output %q, want %q", tc.args, code, data, want)
			}
		}
	}
	for _, arg := range []string{"--decision-profile=lab", "--decision-model=demo"} {
		if data, code := run(arg, "--json", "-"); code != 255 || data != "" || calls.Load() != 0 {
			t.Fatal(code, data, calls.Load())
		}
	}
	for _, arg := range []string{"--decision-api-key=secret", "--decision-protocol=bad", "--decision-url=http://example.org", "--decision-provider=first"} {
		if data, code := run("--decision=local", "--decision-provider=demo", arg, "--json", "-"); code != 255 || data != "" || calls.Load() != 0 {
			t.Fatal(code, data, calls.Load())
		}
	}
	var out struct {
		Decision *decision.Result
		Score    int
		Failed   bool
	}
	for _, scriptMode := range []string{"--json", "--score"} {
		if data, code := run(scriptMode, "-", "--decision=invalid"); code != 255 || data != "" {
			t.Fatal(code, data)
		}
	}
	data, code := run("--json", "-", "--decision=local")
	if err := json.Unmarshal([]byte(data), &out); err != nil || code != 0 || out.Failed || out.Decision == nil || out.Decision.SchemaVersion != 2 || out.Decision.Provider != "arbitrary" || out.Decision.Protocol != "systemone" || out.Decision.RequestedModel != "d1:3b" || out.Decision.ResolvedModel != "d1:3b" || out.Decision.Status != "completed" || out.Decision.Usage.InputTokens != 78 || len(out.Decision.Answers) != 1 || out.Decision.Answers[0].Evidence[0].Line != 2 {
		t.Fatalf("exit %d: %s", code, data)
	}
	score, code := run("--decision=local", "--score", "-")
	if code != out.Score || strings.TrimSpace(score) != strconv.Itoa(out.Score) {
		t.Fatal(code, score)
	}
	data, code = run("--rules-only", "--decision=hybrid", "--json", "-")
	if code != 0 || strings.Contains(data, `"decision":`) || calls.Load() != 1 {
		t.Fatal(code, data, calls.Load())
	}
	data, code = run("--decision=hybrid", "--json", "-")
	if code != 255 || !strings.Contains(data, `"failed": true`) || calls.Load() != 2 {
		t.Fatal(code, data, calls.Load())
	}
}

func TestInterruptDecisionRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	defer srv.Close()
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDecisionCLI$", "--", "--decision=static", "--json", "-")
	cmd.Env = []string{"AURSCAN_TEST_CLI=1", "AURSCAN_CONFIG_DIR=" + t.TempDir(), "AURSCAN_DECISION_PROTOCOL=systemone", "AURSCAN_DECISION_MODEL=demo", "AURSCAN_DECISION_PROVIDER=arbitrary", "AURSCAN_DECISION_URL=" + srv.URL}
	cmd.Stdin = strings.NewReader("pkgname=demo\nbuild(){ npm ci; }\n")
	var output strings.Builder
	cmd.Stdout = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Error(err)
		}
	case <-ctx.Done():
		t.Error("no decision request")
	}
	err := cmd.Wait()
	if err == nil || cmd.ProcessState.ExitCode() != 130 || output.Len() != 0 {
		t.Fatalf("interrupt returned %v, stdout %q", err, output.String())
	}
}
