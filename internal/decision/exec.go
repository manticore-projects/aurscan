package decision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	commandVersion = 1
	maxStderrBytes = 64 << 10
)

// The user must trust the executable and its location. A private working
// directory and a minimal environment do not sandbox the program.
func validateCommand(cfg Config) error {
	if !filepath.IsAbs(cfg.Command) {
		return errors.New("decision command must be an absolute executable path")
	}
	info, err := os.Stat(cfg.Command)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&0111 == 0 || info.Mode()&0022 != 0 {
		return errors.New("decision command must be an executable file without group or world write permission")
	}
	if uid := info.Sys().(*syscall.Stat_t).Uid; uid != 0 && int(uid) != os.Geteuid() {
		return errors.New("decision command must be owned by the current user or root")
	}
	return nil
}

// Stop the process even if it ignores a broken pipe or keeps another stream open.
type commandOutput struct {
	dst       io.Writer
	remaining int
	cancel    context.CancelCauseFunc
}

func (w *commandOutput) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		w.cancel(ErrInvalidResponse)
		return 0, ErrInvalidResponse
	}
	w.remaining -= len(p)
	return w.dst.Write(p)
}

func runCommand(ctx context.Context, cfg Config, req Request) (Response, error) {
	if validateCommand(cfg) != nil {
		return Response{}, ErrUnavailable
	}
	body, err := json.Marshal(struct {
		Version  int    `json:"version"`
		Provider string `json:"provider"`
		Request
	}{commandVersion, cfg.Provider, req})
	if err != nil {
		return Response{}, ErrIncomplete
	}
	child, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	cmd := exec.CommandContext(child, cfg.Command)
	cmd.Env = []string{}
	if cfg.KeyEnv != "" {
		key, err := authKey(cfg)
		if err != nil {
			return Response{}, err
		}
		cmd.Env = append(cmd.Env, cfg.KeyEnv+"="+key)
	}
	dir, err := os.MkdirTemp("", "aurscan-decision-*")
	if err != nil {
		return Response{}, ErrUnavailable
	}
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdin = bytes.NewReader(append(body, '\n'))
	cmd.Stdout = &commandOutput{&out, maxResponseBytes, cancel}
	cmd.Stderr = &commandOutput{io.Discard, maxStderrBytes, cancel}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	// A child can outlive its parent while holding the pipes open. Bound
	// Wait's I/O drain and clean up the group even on a normal parent exit.
	cmd.WaitDelay = 100 * time.Millisecond
	err = cmd.Run()
	if cmd.Process != nil {
		if killErr := cmd.Cancel(); killErr != nil && !errors.Is(killErr, syscall.ESRCH) {
			err = killErr
		}
	}
	if removeErr := os.RemoveAll(dir); removeErr != nil {
		err = removeErr
	}
	if ctx.Err() != nil {
		return Response{}, transportError(ctx)
	}
	if errors.Is(context.Cause(child), ErrInvalidResponse) {
		return Response{}, ErrInvalidResponse
	}
	if err != nil {
		return Response{}, ErrUnavailable
	}
	return decodeCommandResponse(out.Bytes(), req)
}

func decodeCommandResponse(raw []byte, req Request) (Response, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') || !utf8.Valid(raw) || !validObject(d, 1) {
		return Response{}, ErrInvalidResponse
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return Response{}, ErrInvalidResponse
	}
	// Keep the wire schema separate from Answer. Only the scanner can set
	// confidence_kind or add other presentation fields.
	var result struct {
		Version   int       `json:"version"`
		Model     string    `json:"model"`
		Usage     wireUsage `json:"usage"`
		Truncated bool      `json:"state_truncated"`
		Answers   map[string]struct {
			Type          string             `json:"type"`
			Choice        string             `json:"choice"`
			Confidence    *float64           `json:"confidence"`
			Noul          *float64           `json:"noul"`
			Probabilities map[string]float64 `json:"probabilities"`
		} `json:"answers"`
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&result); err != nil || result.Version != commandVersion {
		return Response{}, ErrInvalidResponse
	}
	if result.Truncated {
		return Response{}, ErrIncomplete
	}
	usage := result.Usage.counts()
	if result.Model == "" || len(result.Answers) != len(req.Questions) || usage.InputTokens < 0 || usage.OutputTokens < 0 {
		return Response{}, ErrInvalidResponse
	}
	resp := Response{Model: result.Model, Usage: usage, Answers: make(map[string]Answer, len(req.Questions))}
	for id, q := range req.Questions {
		v := result.Answers[id]
		a := Answer{Type: v.Type, Choice: v.Choice, Confidence: v.Confidence, Noul: v.Noul, Probabilities: v.Probabilities}
		if !validCommandAnswer(q, a) {
			return Response{}, ErrInvalidResponse
		}
		a.ConfidenceKind = "unavailable"
		if a.Confidence != nil {
			a.ConfidenceKind = "self_reported"
		}
		resp.Answers[id] = a
	}
	return resp, nil
}

func validCommandAnswer(q Question, a Answer) bool {
	if q.Type != "choice" || a.Probabilities != nil {
		return validAnswer(q, a)
	}
	_, listed := q.Criteria[a.Choice]
	return listed && a.Type == q.Type && a.Noul == nil &&
		(a.Confidence == nil || *a.Confidence >= 0 && *a.Confidence <= 1)
}
