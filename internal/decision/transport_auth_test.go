package decision

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDecisionAuth(t *testing.T) {
	const env = "DECISION_TEST_KEY"
	t.Setenv("OPENAI_API_KEY", "unrelated")
	t.Setenv("ANTHROPIC_API_KEY", "unrelated")
	for _, tc := range []struct {
		cfg          Config
		name, prefix string
	}{
		{Config{Auth: "none"}, "", ""},
		{Config{Auth: "bearer", KeyEnv: env}, "Authorization", "Bearer "},
		{Config{Auth: "header", AuthHeader: "x-api-key", KeyEnv: env}, "X-Api-Key", ""},
		{Config{Auth: "header", AuthHeader: "x-goog-api-key", KeyEnv: env}, "X-Goog-Api-Key", ""},
		{Config{Auth: "header", AuthHeader: "Private-Token", KeyEnv: env}, "Private-Token", ""},
	} {
		t.Run(tc.cfg.Auth+tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for _, name := range []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Private-Token"} {
					want := ""
					if name == tc.name {
						want = tc.prefix + "rotated"
					}
					if r.Header.Get(name) != want {
						t.Errorf("wrong credentials for %s", name)
					}
				}
				http.Error(w, "rotated", http.StatusUnauthorized)
			}))
			defer srv.Close()
			t.Setenv(env, "initial")
			req := clientRequest()
			cfg := tc.cfg
			cfg.Mode, cfg.Protocol, cfg.Provider = "local", "systemone", "test"
			cfg.URL, cfg.Model, cfg.Timeout = srv.URL, req.Model, time.Second
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(env, "rotated")
			if _, err := c.Decide(t.Context(), req); !errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), "rotated") {
				t.Errorf("authentication error: %v", err)
			}
			if tc.name != "" {
				t.Setenv(env, "")
				if err := setAuth(&http.Request{Header: make(http.Header)}, cfg); !errors.Is(err, ErrUnauthorized) {
					t.Errorf("removed credential: %v", err)
				}
			}
		})
	}
}

func TestDecisionInvalidAuth(t *testing.T) {
	const env = "DECISION_TEST_KEY"
	t.Setenv(env, "secret")
	for _, cfg := range []Config{
		{Auth: "secret"}, {Auth: "none", KeyEnv: env}, {Auth: "bearer"},
		{Auth: "bearer", KeyEnv: "not a name=secret"}, {Auth: "bearer", KeyEnv: env, AuthHeader: "x-key"},
		{Auth: "header", KeyEnv: env}, {Protocol: "exec", Auth: "bearer", KeyEnv: env},
	} {
		if err := validateAuth(cfg); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("invalid settings: %v", err)
		}
	}
	for _, name := range []string{
		"Authorization", "Host", "tE", "Connection", "Trailer", "Transfer-Encoding", "Content-Length",
		"Cookie", "Content-Type", "Proxy-Authorization", "X-Forwarded-For", "Anthropic-Version",
		"Idempotency-Key", "X-Idempotency-Key", "X-Key: bad", "X-Key\r\nOther", "X-Key ", ":method",
	} {
		if err := validateAuth(Config{Auth: "header", KeyEnv: env, AuthHeader: name}); err == nil {
			t.Errorf("accepted header %q", name)
		}
	}
	if err := validateAuth(Config{Protocol: "exec", KeyEnv: env}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", " ", "secret\n", "secret\r\nHost: example.org", "secret\x7f"} {
		t.Setenv(env, key)
		err := validateAuth(Config{Auth: "bearer", KeyEnv: env})
		if !errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), "secret") {
			t.Errorf("unsafe key: %v", err)
		}
	}
}
