package decision

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/manticore-projects/aurscan/internal/config"
	"time"
)

func TestConfiguration(t *testing.T) {
	t.Setenv("AURSCAN_CONFIG_DIR", t.TempDir())
	for _, k := range OptionNames() {
		t.Setenv("AURSCAN_DECISION_"+strings.ToUpper(k), "")
	}
	cfg, err := Resolve(nil, false, false)
	if err != nil || cfg.Mode != "off" || cfg.Model != "" || cfg.Provider != "" || cfg.URL != "" || cfg.Protocol != "" {
		t.Fatal(cfg, err)
	}
	if _, err := Resolve(nil, true, false); err == nil || !strings.Contains(err.Error(), "provider, protocol, model, url") {
		t.Fatal(err)
	}
	flags := map[string]string{"mode": "local", "model": "org/a+β:v1", "provider": "custom", "protocol": "systemone", "url": "http://localhost/any"}
	cfg, err = Resolve(flags, false, false)
	if err != nil || cfg.Timeout != 15*time.Second || cfg.Model != flags["model"] || cfg.Provider != "custom" {
		t.Fatal(cfg, err)
	}
	for k, v := range map[string]string{"provider": "bad\nvalue", "model": "bad\x1bvalue", "protocol": "unknown", "network": "remote", "timeout": "0", "max_requests": "-1", "total_timeout": "x", "min_probability": "NaN", "min_confidence": "1.1", "model_policy": "ignore", "model_selection": "server", "command": "/bin/true", "format": "schema", "mode": "other"} {
		old := flags[k]
		flags[k] = v
		if _, err := Resolve(flags, false, false); err == nil {
			t.Errorf("accepted invalid %s", k)
		}
		flags[k] = old
	}
}

func TestProfilePrecedence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AURSCAN_CONFIG_DIR", dir)
	for _, key := range OptionNames() {
		name := "AURSCAN_DECISION_" + strings.ToUpper(key)
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "decisions"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(file, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, file), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("env", `AURSCAN_DECISION_MODE=hybrid
AURSCAN_DECISION_PROFILE=lab
AURSCAN_DECISION_PROVIDER=file
AURSCAN_DECISION_PROTOCOL=systemone
AURSCAN_DECISION_MODEL=file
AURSCAN_DECISION_TIMEOUT=7
`)
	write("decisions/lab.conf", `# Example
provider=profile
model=profile
url=http://localhost/any
key_env=LAB_TOKEN
auth=bearer
total_timeout=12
max_requests=8
min_confidence=0.6
min_probability=0.4`)
	config.LoadEnvFile()
	t.Setenv("LAB_TOKEN", "example")
	cfg, err := Resolve(nil, false, false)
	if err != nil || cfg.Provider != "profile" || cfg.Model != "profile" || cfg.Timeout != 7*time.Second || cfg.TotalTimeout != 12*time.Second || cfg.MaxRequests != 8 || cfg.Mode != "hybrid" || cfg.MinConfidence == nil || *cfg.MinConfidence != .6 || cfg.MinProbability == nil || *cfg.MinProbability != .4 {
		t.Fatal(cfg, err)
	}
	t.Setenv("AURSCAN_DECISION_MODEL", "process")
	cfg, err = Resolve(nil, false, false)
	if err != nil || cfg.Model != "process" {
		t.Fatal(cfg, err)
	}
	opts := map[string]string{"mode": "local", "model": "CLI", "url": "http://localhost/new"}
	if _, err := Resolve(opts, false, false); err == nil {
		t.Fatal("inherited credentials across URL override")
	}
	opts["key_env"] = "LAB_TOKEN"
	cfg, err = Resolve(opts, false, false)
	if err != nil || cfg.Model != "CLI" || cfg.Mode != "local" {
		t.Fatal(cfg, err)
	}
	if _, err := NewClient(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("lab.conf", filepath.Join(dir, "decisions/link.conf")); err != nil {
		t.Fatal(err)
	}
	write("decisions/large.conf", strings.Repeat(" ", 65537))
	for _, name := range []string{"../lab", "link", "missing", "large", "/lab", "."} {
		if _, err := Resolve(map[string]string{"profile": name}, false, false); err == nil {
			t.Errorf("accepted %s", name)
		}
		if _, err := Resolve(map[string]string{"mode": "off", "profile": name}, false, false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRejectProfileSecretsAndAmbiguity(t *testing.T) {
	for _, data := range []string{"api_key=secret", "profile=secret", "mode=secret", "provider=secret\nprovider=secret", "url=", "secret"} {
		if _, err := parseProfile(data); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal(err)
		}
	}
}

func FuzzDecisionProfile(f *testing.F) {
	f.Add("provider=demo\nmodel=abc")
	f.Add("key_env=FOO\nurl=http://localhost/")
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		values, err := parseProfile(data)
		if err != nil {
			return
		}
		for k, v := range values {
			if v == "" || k == "mode" || k == "profile" || !slices.Contains(OptionNames(), k) {
				t.Fatal("invalid setting")
			}
		}
	})
}
