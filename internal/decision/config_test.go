package decision

import (
	"testing"
	"time"
)

func TestConfiguration(t *testing.T) {
	for _, k := range []string{"PROVIDER", "MODE", "URL", "MODEL", "TIMEOUT"} {
		t.Setenv("AURSCAN_DECISION_"+k, "")
	}
	cfg, err := LoadConfig("")
	if err != nil || cfg.Mode != "off" {
		t.Fatal(cfg, err)
	}
	t.Setenv("AURSCAN_DECISION_MODE", "hybrid")
	cfg, err = LoadConfig("local")
	if err != nil || cfg.Mode != "local" || cfg.Timeout != 15*time.Second || cfg.URL != DefaultURL || cfg.Provider != "ollaya" || cfg.Model != "d1:3b" {
		t.Fatal(cfg, err)
	}
	for key, value := range map[string]string{"PROVIDER": "unknown", "MODE": "cloud", "MODEL": "bad\nmodel", "TIMEOUT": "-1"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv("AURSCAN_DECISION_"+key, value)
			if _, err := LoadConfig(""); err == nil {
				t.Error("accepted invalid " + key)
			}
			if _, err := LoadConfig("off"); err != nil {
				t.Error(err)
			}
		})
	}
}
