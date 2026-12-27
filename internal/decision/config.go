package decision

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/manticore-projects/aurscan/internal/config"
)

var profileName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func OptionNames() []string {
	return strings.Fields("mode profile provider protocol model url command network model_selection model_policy format auth key_env auth_header ca_file cert_file key_file timeout total_timeout max_requests min_confidence min_probability")
}

// Protocol describes the wire format independently of the provider label.
type Protocol struct {
	Name, Description string
}

func Protocols() []Protocol {
	return []Protocol{
		{"systemone", "HTTP · native choice probabilities"},
		{"openai-chat", "HTTP · schema or json, explicit or server-selected model"},
		{"openai-responses", "HTTP · Responses with schema"},
		{"ollama", "HTTP · chat with schema"},
		{"anthropic", "HTTP · Messages with schema"},
		{"gemini", "HTTP · schema, /{model}:generateContent"},
		{"exec", "Trusted executable · version 1 JSON over stdin and stdout"},
	}
}

func parseProfile(data string) (map[string]string, error) {
	values := make(map[string]string)
	names := OptionNames()
	for i, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || v == "" || values[k] != "" || k == "mode" || k == "profile" || !slices.Contains(names, k) {
			return nil, fmt.Errorf("invalid, duplicate or unknown decision profile setting on line %d", i+1)
		}
		values[k] = v
	}
	return values, nil
}

func readProfile(name string) (map[string]string, error) {
	dir := config.Dir()
	if !profileName.MatchString(name) || dir == "" {
		return nil, errors.New("invalid decision profile name or config directory")
	}
	invalid := errors.New("cannot read decision profile from decisions/<name>.conf (expected a regular file up to 64 KiB)")
	root, err := os.OpenRoot(filepath.Join(dir, "decisions"))
	if err != nil {
		return nil, invalid
	}
	defer root.Close()
	file := name + ".conf"
	info, err := root.Lstat(file)
	if err != nil || !info.Mode().IsRegular() {
		return nil, invalid
	}
	f, err := root.Open(file)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return nil, invalid
	}
	return parseProfile(string(raw))
}

// Resolve leaves inactive settings untouched. Validation commands and the
// evaluator explicitly opt in even when ordinary scans are disabled.
func Resolve(flags map[string]string, check, score bool) (Config, error) {
	file := config.EnvFile()
	env, base := map[string]string{}, map[string]string{}
	for _, key := range OptionNames() {
		name := "AURSCAN_DECISION_" + strings.ToUpper(key)
		if v, ok := os.LookupEnv(name); ok {
			env[key] = v
		}
		if v, ok := file[name]; ok {
			base[key] = v
		}
	}
	get := func(k string) string {
		for _, layer := range []map[string]string{flags, env, base} {
			if v, ok := layer[k]; ok {
				return v
			}
		}
		return ""
	}
	mode := cmp.Or(get("mode"), "off")
	implicitStatic := check && mode == "off"
	if implicitStatic {
		mode = "static"
	}
	switch mode {
	case "off":
		return Config{Mode: mode}, nil
	case "static", "local", "hybrid":
	default:
		return Config{}, errors.New("decision mode must be off, static, local or hybrid")
	}
	if score {
		return Config{Mode: mode}, nil
	}
	profile := get("profile")
	var settings map[string]string
	if profile != "" {
		var err error
		settings, err = readProfile(profile)
		if err != nil {
			return Config{}, err
		}
	}
	// Changing a destination cannot silently forward a lower-priority key
	// or client certificate. Require the credential references again.
	values := map[string]string{}
	sources := map[string]int{}
	for index, layer := range []map[string]string{base, settings, env, flags} {
		for k, v := range layer {
			if v != values[k] || k == "key_env" || k == "cert_file" || k == "key_file" {
				sources[k] = index
			}
		}
		maps.Copy(values, layer)
	}
	for _, key := range []string{"key_env", "cert_file", "key_file"} {
		if values[key] != "" && sources[key] < max(sources["url"], sources["command"]) {
			return Config{}, fmt.Errorf("destination changed, specify decision %s again or clear it", key)
		}
	}
	cfg := Config{
		ImplicitStatic: implicitStatic,
		Mode:           mode, Profile: profile, Provider: values["provider"], Protocol: values["protocol"],
		URL: values["url"], Model: values["model"], Command: values["command"],
		ModelSelection: cmp.Or(values["model_selection"], "explicit"),
		ModelPolicy:    cmp.Or(values["model_policy"], "strict"),
		Format:         values["format"], Network: values["network"], Auth: values["auth"],
		KeyEnv: values["key_env"], AuthHeader: values["auth_header"],
		CAFile: values["ca_file"], CertFile: values["cert_file"], KeyFile: values["key_file"],
	}
	if cfg.Protocol != "exec" {
		cfg.Network = cmp.Or(cfg.Network, "local")
		cfg.Auth = cmp.Or(cfg.Auth, "none")
	}
	if cfg.Protocol != "systemone" && cfg.Protocol != "exec" {
		cfg.Format = cmp.Or(cfg.Format, "schema")
	}
	cfg.Timeout = 15 * time.Second
	for _, k := range []string{"timeout", "total_timeout", "max_requests"} {
		if values[k] == "" {
			continue
		}
		n, err := strconv.ParseUint(values[k], 10, 31)
		if err != nil || n == 0 {
			return Config{}, fmt.Errorf("decision %s must be a positive integer", k)
		}
		switch k {
		case "timeout":
			cfg.Timeout = time.Duration(n) * time.Second
		case "total_timeout":
			cfg.TotalTimeout = time.Duration(n) * time.Second
		case "max_requests":
			cfg.MaxRequests = int(n)
		}
	}
	for k, dst := range map[string]**float64{"min_confidence": &cfg.MinConfidence, "min_probability": &cfg.MinProbability} {
		if values[k] == "" {
			continue
		}
		n, err := strconv.ParseFloat(values[k], 64)
		if err != nil {
			return Config{}, fmt.Errorf("decision %s must be between 0 and 1", k)
		}
		*dst = &n
	}
	return cfg, validate(cfg)
}

func validIdentity(s string) bool {
	return s != "" && len(s) <= 512 && strings.TrimSpace(s) == s && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func validate(cfg Config) error {
	var missing []string
	if cfg.Provider == "" {
		missing = append(missing, "provider")
	}
	if cfg.Protocol == "" {
		missing = append(missing, "protocol")
	}
	if cfg.Model == "" && cfg.ModelSelection != "server" {
		missing = append(missing, "model")
	}
	if cfg.Protocol == "exec" {
		if cfg.Command == "" {
			missing = append(missing, "command")
		}
	} else if cfg.URL == "" {
		missing = append(missing, "url")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing decision settings: %s (see --decision-protocols)", strings.Join(missing, ", "))
	}
	if !slices.ContainsFunc(Protocols(), func(p Protocol) bool { return p.Name == cfg.Protocol }) {
		return errors.New("unknown decision protocol (see --decision-protocols)")
	}
	if !validIdentity(cfg.Provider) || cfg.Model != "" && !validIdentity(cfg.Model) {
		return errors.New("invalid decision provider or model identifier")
	}
	if cfg.Timeout <= 0 || cfg.TotalTimeout < 0 || cfg.MaxRequests < 0 {
		return errors.New("invalid decision budget")
	}
	if cfg.Mode != "local" && cfg.Mode != "static" && cfg.Mode != "hybrid" {
		return errors.New("an active decision mode is required")
	}
	if cfg.ModelSelection == "server" {
		if cfg.Protocol != "openai-chat" || cfg.Model != "" {
			return errors.New("server model selection requires openai-chat and no model")
		}
	} else if cfg.ModelSelection != "explicit" && cfg.ModelSelection != "" {
		return errors.New("decision model selection must be explicit or server")
	}
	if cfg.ModelPolicy != "" && cfg.ModelPolicy != "strict" && cfg.ModelPolicy != "alias" {
		return errors.New("decision model policy must be strict or alias")
	}
	for _, threshold := range []*float64{cfg.MinConfidence, cfg.MinProbability} {
		if threshold != nil && (*threshold < 0 || *threshold > 1 || math.IsNaN(*threshold)) {
			return errors.New("decision thresholds must be between 0 and 1")
		}
	}
	if cfg.Protocol != "systemone" && (cfg.MinConfidence != nil || cfg.MinProbability != nil) {
		return errors.New("confidence thresholds require native systemone probabilities")
	}
	switch cfg.Protocol {
	case "exec", "systemone":
		if cfg.Format != "" {
			return errors.New("decision format only applies to generative protocols")
		}
	default:
		if cfg.Format != "" && cfg.Format != "schema" && !(cfg.Protocol == "openai-chat" && cfg.Format == "json") {
			return errors.New("unsupported decision format for protocol")
		}
	}
	if cfg.Protocol == "exec" {
		if cfg.Mode == "local" || cfg.URL != "" || cfg.Network != "" || cfg.Auth != "" || cfg.AuthHeader != "" || cfg.CAFile != "" || cfg.CertFile != "" || cfg.KeyFile != "" {
			return errors.New("exec requires static or hybrid mode without HTTP settings")
		}
	} else {
		if cfg.Command != "" {
			return errors.New("decision command requires the exec protocol")
		}
		if cfg.Mode == "local" && cfg.Network != "" && cfg.Network != "local" {
			return errors.New("local mode requires local networking")
		}
	}
	return nil
}
