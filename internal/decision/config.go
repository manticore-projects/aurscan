package decision

import (
	"cmp"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"time"
)

var modelName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)

// LoadMode resolves the manual scan mode without requiring an active provider.
func LoadMode(mode string) (string, error) {
	mode = cmp.Or(mode, os.Getenv("AURSCAN_DECISION_MODE"), "off")
	switch mode {
	case "off", "hybrid", "local":
		return mode, nil
	default:
		return "", fmt.Errorf("decision mode must be off, local or hybrid")
	}
}

// LoadConfig runs after the CLI loads the user's env file. A mode flag
// overrides the environment. Inactive settings never break existing scans.
func LoadConfig(mode string) (Config, error) {
	mode, err := LoadMode(mode)
	cfg := Config{Mode: mode}
	if err != nil || mode == "off" {
		return cfg, err
	}
	cfg.Provider = cmp.Or(os.Getenv("AURSCAN_DECISION_PROVIDER"), "ollaya")
	if cfg.Provider != "ollaya" {
		return Config{}, fmt.Errorf("AURSCAN_DECISION_PROVIDER must be ollaya")
	}
	cfg.URL = cmp.Or(os.Getenv("AURSCAN_DECISION_URL"), DefaultURL)
	cfg.Model = cmp.Or(os.Getenv("AURSCAN_DECISION_MODEL"), "d1:3b")
	if !modelName.MatchString(cfg.Model) {
		return Config{}, fmt.Errorf("invalid AURSCAN_DECISION_MODEL")
	}
	seconds := cmp.Or(os.Getenv("AURSCAN_DECISION_TIMEOUT"), "15")
	timeout, err := strconv.ParseUint(seconds, 10, 32)
	if err != nil || timeout <= 0 {
		return Config{}, fmt.Errorf("AURSCAN_DECISION_TIMEOUT must be a positive integer in seconds")
	}
	cfg.Timeout = time.Duration(timeout) * time.Second
	return cfg, nil
}
