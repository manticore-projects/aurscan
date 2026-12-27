package decision

import (
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"
)

var (
	credentialEnvName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	authHeaderName    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]*$`)
)

func validAuthHeader(name string) bool {
	if !authHeaderName.MatchString(name) {
		return false
	}
	name = strings.ToLower(name)
	for _, prefix := range []string{"proxy-", "content-", "sec-", "x-forwarded-"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	switch name {
	case "accept", "accept-encoding", "authorization", "connection", "cookie", "expect",
		"forwarded", "host", "http2-settings", "keep-alive", "origin", "referer", "set-cookie",
		"te", "trailer", "transfer-encoding", "upgrade", "user-agent", "via", "anthropic-version",
		"x-http-method-override", "x-real-ip", "idempotency-key", "x-idempotency-key":
		return false
	}
	return true
}

func validateAuth(cfg Config) error {
	_, err := authKey(cfg)
	return err
}

// Read only the explicitly selected variable. Recheck at request time so a
// removed or rotated credential cannot leave a stale key in the client.
func authKey(cfg Config) (string, error) {
	if cfg.Auth != "header" && cfg.AuthHeader != "" {
		return "", errors.New("decision auth header requires header authentication")
	}
	switch cfg.Auth {
	case "", "none":
		if cfg.KeyEnv == "" {
			return "", nil
		}
		if cfg.Protocol != "exec" {
			return "", errors.New("decision key environment variable requires authentication")
		}
	case "bearer", "header":
		if cfg.Protocol == "exec" {
			return "", errors.New("HTTP authentication is unavailable for decision commands")
		}
		if cfg.Auth == "header" && !validAuthHeader(cfg.AuthHeader) {
			return "", errors.New("invalid decision authentication header")
		}
	default:
		return "", errors.New("decision authentication must be none, bearer or header")
	}
	if !credentialEnvName.MatchString(cfg.KeyEnv) {
		return "", errors.New("invalid decision key environment variable name")
	}
	key, ok := os.LookupEnv(cfg.KeyEnv)
	if !ok || key == "" || strings.TrimSpace(key) != key {
		return "", ErrUnauthorized
	}
	for _, r := range key {
		if r < ' ' || r > '~' || (r == ' ' && cfg.Auth == "bearer") {
			return "", ErrUnauthorized
		}
	}
	return key, nil
}

func setAuth(req *http.Request, cfg Config) error {
	key, err := authKey(cfg)
	if err != nil {
		return err
	}
	switch cfg.Auth {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+key)
	case "header":
		req.Header.Set(cfg.AuthHeader, key)
	}
	return nil
}
