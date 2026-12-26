package decision

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const clientReply = `{"model":"d1:3b","answers":{"linked":{"type":"noul","noul":0},"repo":{"type":"choice","choice":"other","confidence":0.9,"probabilities":{"own":0.05,"other":0.95}}},"usage":{"input_tokens":71,"output_tokens":0}}`

func clientRequest() Request {
	return Request{
		Model: "d1:3b",
		State: map[string]any{"file": "example"},
		Questions: map[string]Question{
			"linked": {Type: "noul", Instructions: "Is the source related?"},
			"repo":   {Type: "choice", Instructions: "Which repository?", Criteria: map[string]string{"own": "same", "other": "different"}},
		},
	}
}

func testClient(t *testing.T, url string) *Client {
	t.Helper()
	c, err := NewClient(Config{Provider: "ollaya", URL: url, Model: "d1:3b", Timeout: 15 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLocalClientEndpoint(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:11435/v1/systemone", "http://[::1]:11435/v1/systemone"} {
		testClient(t, u)
	}
	for _, u := range []string{"", "file:///etc/passwd", "http://example.org", "http://127.0.0.1.example.org", "https://192.168.0.1:11435", "http://127.0.0.1:99999", "http://localhost:11435", "http://127.0.0.1?token=secret", "http://127.0.0.1#secret", "http://u:secret@127.0.0.1", "http://127.0.0.1:secret", "http://[::1%25zone]"} {
		if _, err := NewClient(Config{Provider: "ollaya", URL: u, Model: "d1:3b", Timeout: time.Second}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid endpoint %q: %v", u, err)
		}
	}
}

func TestLocalClientPost(t *testing.T) {
	for _, key := range []string{"OPENAI_API_KEY", "AURSCAN_OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OLLAYA_API_KEY"} {
		t.Setenv(key, "secret")
	}
	want := clientRequest()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/systemone" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request %s %s %v", r.Method, r.URL, r.Header)
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != "" {
			t.Error("sent credentials")
		}
		var got Request
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("request %#v, error %v", got, err)
		}
		if _, err := io.WriteString(w, clientReply); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	c := testClient(t, srv.URL+"/v1/systemone")
	out, err := c.Decide(t.Context(), want)
	if err != nil || out.Answers["repo"].Choice != "other" || out.Answers["linked"].Noul == nil || *out.Answers["linked"].Noul != 0 || out.Usage.InputTokens != 71 {
		t.Fatalf("response %#v, error %v", out, err)
	}
}

func TestLocalClientBadResponses(t *testing.T) {
	for _, tc := range []struct{ old, new string }{
		{"d1:3b", "wrong"},
		{`"answers":`, `"anſwers":{}, "answers":`},
		{`"answers":`, `"ANSWERS":{}, "answers":`},
		{`"noul":0`, `"noul":-0.1`},
		{`"noul":0`, `"noul":1.01`},
		{`"noul":0`, `"noul":null`},
		{`"type":"noul"`, `"type":"choice"`},
		{`"linked":`, `"unknown":`},
		{`"linked":`, `"linked":{}, "linked":`},
		{`"linked":`, `"extra":{}, "linked":`},
		{`"linked":{"type":"noul","noul":0},`, ""},
		{`"choice":"other"`, `"choice":"unknown"`},
		{`"choice":"other"`, `"choice":"own"`},
		{`"confidence":0.9,`, ""},
		{`"confidence":0.9`, `"confidence":2`},
		{`"own":0.05,`, ""},
		{`"own":0.05`, `"own":null`},
		{`"own":0.05`, `"own":0.4`},
		{`"own":0.05`, `"bad":0.05`},
		{`"own":0.05`, `"own":0.1,"own":0.05`},
		{`"input_tokens":71`, `"input_tokens":-1`},
	} {
		body := strings.Replace(clientReply, tc.old, tc.new, 1)
		if _, err := decodeResponse([]byte(body), clientRequest()); !errors.Is(err, ErrInvalidResponse) {
			t.Errorf("%q -> %q: %v", tc.old, tc.new, err)
		}
	}
	for _, body := range []string{"", `{}`, `null`, `{bad}`, clientReply + "{}", clientReply + " trailing"} {
		if _, err := decodeResponse([]byte(body), clientRequest()); !errors.Is(err, ErrInvalidResponse) {
			t.Errorf("%q: %v", body, err)
		}
	}
}

func TestLocalClientFailures(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
		want error
	}{
		{422, `{"code":"STATE_TRUNCATED"}`, ErrIncomplete},
		{422, `{"code":"INPUT_TOO_LONG"}`, ErrIncomplete},
		{404, "secret", ErrUnavailable},
		{429, "secret", ErrUnavailable},
		{503, "secret", ErrUnavailable},
		{200, `{"state_truncated":true}`, ErrIncomplete},
		{200, clientReply + strings.Repeat(" ", 1<<20), ErrInvalidResponse},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			// The client can close the connection before an oversized write completes.
			_, _ = io.WriteString(w, tc.body)
		}))
		c := testClient(t, srv.URL+"/v1/systemone")
		_, err := c.Decide(t.Context(), clientRequest())
		srv.Close()
		if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "secret") {
			t.Errorf("status %d: %v, want %v", tc.code, err, tc.want)
		}
	}
}

func TestLocalClientRejectsRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			t.Error("redirect followed")
			return
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if _, err := testClient(t, srv.URL+"/v1/systemone").Decide(t.Context(), clientRequest()); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
}

type blockedTransport struct{}

func (blockedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestLocalClientCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := testClient(t, "http://127.0.0.1:11435/v1/systemone")
		c.http.Transport = blockedTransport{}
		start := time.Now()
		if _, err := c.Decide(t.Context(), clientRequest()); !errors.Is(err, ErrTimeout) || time.Since(start) != 15*time.Second {
			t.Fatalf("deadline %v: %v", time.Since(start), err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := c.Decide(ctx, clientRequest()); !errors.Is(err, context.Canceled) {
			t.Errorf("cancel: %v", err)
		}
	})
}

func FuzzDecisionResponse(f *testing.F) {
	f.Add(clientReply)
	f.Add(`{"answers":null}`)
	f.Add(`{"answers":{},"answers":{}}`)
	f.Fuzz(func(t *testing.T, body string) {
		resp, err := decodeResponse([]byte(body), clientRequest())
		if err == nil && (resp.Model != "d1:3b" || len(resp.Answers) != 2) {
			t.Fatalf("invalid success %#v", resp)
		}
	})
}
