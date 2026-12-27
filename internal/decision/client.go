package decision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const maxResponseBytes = 1 << 20

// Client shares one transport and budget across all packages in a scan.
type Client struct {
	cfg      Config
	http     *http.Client
	requests atomic.Int64
	deadline time.Time
}

func NewClient(cfg Config) (*Client, error) {
	if err := validate(cfg); err != nil {
		return nil, err
	}
	if err := validateAuth(cfg); err != nil {
		return nil, err
	}
	if cfg.Protocol == "gemini" {
		model := strings.TrimPrefix(cfg.Model, "models/")
		if model == "" || model == "." || model == ".." || strings.ContainsAny(model, "/\\?#%") {
			return nil, errors.New("invalid Gemini model path segment")
		}
		const suffix = "/{model}:generateContent"
		if prefix, ok := strings.CutSuffix(cfg.URL, suffix); ok && !strings.ContainsAny(prefix, "{}") {
			cfg.URL = prefix + "/" + url.PathEscape(model) + ":generateContent"
		}
		u, err := url.Parse(cfg.URL)
		if err != nil || strings.ContainsAny(cfg.URL, "{}") || !strings.HasSuffix(u.Path, "/"+model+":generateContent") {
			return nil, errors.New("Gemini URL must end in /{model}:generateContent or the matching model path")
		}
	}
	c := &Client{cfg: cfg}
	var err error
	if cfg.Protocol == "exec" {
		err = validateCommand(cfg)
	} else {
		c.http, err = newTransport(cfg)
	}
	if err != nil {
		return nil, err
	}
	if cfg.TotalTimeout > 0 {
		c.deadline = time.Now().Add(cfg.TotalTimeout)
	}
	return c, nil
}

// Decide never retries, discovers models or falls back to another destination.
func (c *Client) Decide(ctx context.Context, req Request) (Response, error) {
	if req.Model != c.cfg.Model || len(req.Questions) == 0 || req.State == nil {
		return Response{}, ErrIncomplete
	}
	if ctx.Err() != nil {
		return Response{}, transportError(ctx)
	}
	if !c.deadline.IsZero() {
		if !time.Now().Before(c.deadline) {
			return Response{}, ErrBudget
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadlineCause(ctx, c.deadline, ErrBudget)
		defer cancel()
	}
	if c.cfg.MaxRequests > 0 && c.requests.Add(1) > int64(c.cfg.MaxRequests) {
		return Response{}, ErrBudget
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	var result Response
	var err error
	if c.cfg.Protocol == "exec" {
		result, err = runCommand(ctx, c.cfg, req)
	} else {
		result, err = c.post(ctx, req)
	}
	if ctx.Err() != nil {
		return Response{}, transportError(ctx)
	}
	if err != nil {
		return Response{}, err
	}
	requested := req.Model
	if c.cfg.Protocol == "gemini" {
		requested = strings.TrimPrefix(requested, "models/")
	}
	if !validIdentity(result.Model) {
		return Response{}, ErrInvalidResponse
	}
	if c.cfg.ModelSelection != "server" && c.cfg.ModelPolicy != "alias" && result.Model != requested {
		return Response{Model: result.Model, Usage: result.Usage}, ErrModelMismatch
	}
	return result, nil
}

func (c *Client) post(ctx context.Context, req Request) (Response, error) {
	var body []byte
	var err error
	if c.cfg.Protocol == "systemone" {
		body, err = json.Marshal(req)
		if err != nil {
			return Response{}, ErrIncomplete
		}
	} else {
		body, err = encodeGenerative(c.cfg, req)
		if err != nil {
			return Response{}, err
		}
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return Response{}, ErrUnavailable
	}
	r.Header.Set("Content-Type", "application/json")
	if c.cfg.Protocol == "anthropic" {
		r.Header.Set("Anthropic-Version", "2023-06-01")
	}
	if err := setAuth(r, c.cfg); err != nil {
		return Response{}, err
	}
	resp, err := c.http.Do(r)
	if err != nil {
		return Response{}, transportError(ctx)
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		return Response{}, transportError(ctx)
	}
	if len(raw) > maxResponseBytes {
		return Response{}, ErrInvalidResponse
	}
	if resp.StatusCode != http.StatusOK {
		return Response{}, statusError(resp.StatusCode, raw)
	}
	if typ := resp.Header.Get("Content-Type"); typ != "" {
		media, _, err := mime.ParseMediaType(typ)
		if err != nil || media != "application/json" && media != "text/plain" && !strings.HasSuffix(media, "+json") {
			return Response{}, ErrInvalidResponse
		}
	}
	if c.cfg.Protocol == "systemone" {
		return decodeNative(raw, req)
	}
	return decodeGenerative(c.cfg, req, raw)
}

func statusError(status int, body []byte) error {
	switch status {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusTooManyRequests:
		return ErrRateLimited
	case http.StatusNotImplemented, http.StatusUnsupportedMediaType:
		return ErrUnsupported
	case http.StatusNotFound, http.StatusBadRequest, http.StatusUnprocessableEntity:
		var failure struct {
			Code  string          `json:"code"`
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(body, &failure) == nil {
			if failure.Code == "STATE_TRUNCATED" || failure.Code == "INPUT_TOO_LONG" {
				return ErrIncomplete
			}
			var detail struct {
				Code string `json:"code"`
			}
			if strings.EqualFold(failure.Code, "model_not_found") || json.Unmarshal(failure.Error, &detail) == nil && strings.EqualFold(detail.Code, "model_not_found") {
				return ErrModelNotFound
			}
		}
	}
	return ErrUnavailable
}

func transportError(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), ErrBudget) {
		return ErrBudget
	}
	switch ctx.Err() {
	case context.Canceled:
		return context.Canceled
	case context.DeadlineExceeded:
		return ErrTimeout
	default:
		return ErrUnavailable
	}
}

// encoding/json normally accepts duplicate keys and silently decodes null as
// zero in a map of probabilities. The decision schema contains only objects
// and non-null scalars. Check these invariants before typed decoding.
func validObject(d *json.Decoder, depth int) bool {
	if depth > 4 {
		return false
	}
	keys := make(map[string]bool)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		// The protocol fields and our question and choice IDs use lowercase
		// ASCII. Reject case-folding aliases accepted by encoding/json.
		if err != nil || !ok || keys[name] || !validKey(name) {
			return false
		}
		keys[name] = true
		value, err := d.Token()
		if err != nil || value == nil {
			return false
		}
		if delim, ok := value.(json.Delim); ok && (delim != '{' || !validObject(d, depth+1)) {
			return false
		}
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}')
}

func validKey(name string) bool {
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return name != ""
}

func decodeNative(raw []byte, req Request) (Response, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') || !utf8.Valid(raw) || !validObject(d, 1) {
		return Response{}, ErrInvalidResponse
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return Response{}, ErrInvalidResponse
	}
	var result struct {
		Model     string            `json:"model"`
		Answers   map[string]Answer `json:"answers"`
		Usage     wireUsage         `json:"usage"`
		Truncated bool              `json:"state_truncated"`
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&result); err != nil {
		return Response{}, ErrInvalidResponse
	}
	if result.Truncated {
		return Response{}, ErrIncomplete
	}
	usage := result.Usage.counts()
	if result.Model == "" || len(result.Answers) != len(req.Questions) || usage.InputTokens < 0 || usage.OutputTokens < 0 {
		return Response{}, ErrInvalidResponse
	}
	for id, q := range req.Questions {
		a := result.Answers[id]
		if a.ConfidenceKind != "" || !validAnswer(q, a) {
			return Response{}, ErrInvalidResponse
		}
		a.ConfidenceKind = "native"
		result.Answers[id] = a
	}
	return Response{Model: result.Model, Answers: result.Answers, Usage: usage}, nil
}

func validAnswer(q Question, a Answer) bool {
	if a.Type != q.Type {
		return false
	}
	switch q.Type {
	case "noul":
		return a.Noul != nil && *a.Noul >= 0 && *a.Noul <= 1 && a.Confidence == nil && a.Choice == "" && a.Probabilities == nil
	case "choice":
		if a.Noul != nil || a.Confidence == nil || *a.Confidence < 0 || *a.Confidence > 1 || len(a.Probabilities) != len(q.Criteria) {
			return false
		}
		best, ok := a.Probabilities[a.Choice]
		if !ok {
			return false
		}
		var total float64
		for name := range q.Criteria {
			p, ok := a.Probabilities[name]
			if !ok || p < 0 || p > 1 || p > best {
				return false
			}
			total += p
		}
		return math.Abs(total-1) <= 0.001
	default:
		return false
	}
}
