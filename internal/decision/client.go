package decision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxResponseBytes = 1 << 20

// Client only talks to a local, already running System One endpoint.
type Client struct {
	cfg  Config
	http *http.Client
}

func NewClient(cfg Config) (*Client, error) {
	if !localEndpoint(cfg.URL) {
		return nil, errors.New("decision URL must use HTTP(S) with a literal loopback IP and no credentials, query or fragment")
	}
	if cfg.Timeout <= 0 || cfg.Model == "" || cfg.Provider != "ollaya" {
		return nil, errors.New("invalid Ollaya configuration")
	}
	// Use a dedicated transport with no environment proxy, cookies or credentials.
	return &Client{cfg: cfg, http: &http.Client{
		Transport:     &http.Transport{IdleConnTimeout: cfg.Timeout, MaxResponseHeaderBytes: 64 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func localEndpoint(s string) bool {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || strings.ContainsAny(s, "?#") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
			return false
		}
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.IsLoopback() && ip.Zone() == ""
}

// Decide sends a single request. Errors never include provider bodies, URLs or
// package data, even when the transport returns a detailed error.
func (c *Client) Decide(ctx context.Context, req Request) (Response, error) {
	if req.Model != c.cfg.Model || len(req.Questions) == 0 || req.State == nil {
		return Response{}, ErrIncomplete
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	body, err := json.Marshal(req)
	if err != nil {
		return Response{}, ErrIncomplete
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return Response{}, ErrUnavailable
	}
	r.Header.Set("Content-Type", "application/json")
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
		if resp.StatusCode == http.StatusUnprocessableEntity {
			var failure struct {
				Code string `json:"code"`
			}
			if json.Unmarshal(raw, &failure) == nil && (failure.Code == "STATE_TRUNCATED" || failure.Code == "INPUT_TOO_LONG") {
				return Response{}, ErrIncomplete
			}
		}
		return Response{}, ErrUnavailable
	}
	return decodeResponse(raw, req)
}

func transportError(ctx context.Context) error {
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

func decodeResponse(raw []byte, req Request) (Response, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if first, err := d.Token(); err != nil || first != json.Delim('{') || !utf8.Valid(raw) || !validObject(d, 1) {
		return Response{}, ErrInvalidResponse
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return Response{}, ErrInvalidResponse
	}
	var result struct {
		Response
		Truncated bool `json:"state_truncated"`
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&result); err != nil {
		return Response{}, ErrInvalidResponse
	}
	if result.Truncated {
		return Response{}, ErrIncomplete
	}
	if result.Model != req.Model || len(result.Answers) != len(req.Questions) || result.Usage.InputTokens < 0 || result.Usage.OutputTokens < 0 {
		return Response{}, ErrInvalidResponse
	}
	for id, q := range req.Questions {
		if !validAnswer(q, result.Answers[id]) {
			return Response{}, ErrInvalidResponse
		}
	}
	return result.Response, nil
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
