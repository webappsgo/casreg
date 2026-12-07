package config

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var logFilenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func validateLogsConfig(cfg LogsConfig) error {
	if cfg.Level != "" {
		switch strings.ToLower(cfg.Level) {
		case "debug", "info", "warn", "error":
		default:
			return fmt.Errorf("invalid server.logs.level %q", cfg.Level)
		}
	}
	for _, name := range []string{"access", "server", "error", "audit", "security", "debug"} {
		kind, _ := cfg.Effective(name)
		if !logFilenamePattern.MatchString(kind.Filename) {
			return fmt.Errorf("invalid server.logs.%s.filename %q", name, kind.Filename)
		}
		if strings.ContainsAny(kind.Filename, `/\\`) || kind.Filename == "." || kind.Filename == ".." {
			return fmt.Errorf("invalid server.logs.%s.filename %q", name, kind.Filename)
		}
		allowed := map[string]string{
			"access":   "apache nginx json custom",
			"server":   "text json",
			"error":    "text json",
			"audit":    "json",
			"security": "fail2ban syslog cef json text",
			"debug":    "text json",
		}[name]
		if !containsWord(allowed, kind.Format) {
			return fmt.Errorf("invalid server.logs.%s.format %q", name, kind.Format)
		}
		if kind.Format == "custom" && strings.TrimSpace(kind.Custom) == "" {
			return fmt.Errorf("server.logs.%s.custom is required when format is custom", name)
		}
		if err := validateRotatePolicy(kind.Rotate); err != nil {
			return fmt.Errorf("invalid server.logs.%s.rotate: %w", name, err)
		}
		if err := validateKeepPolicy(kind.Keep); err != nil {
			return fmt.Errorf("invalid server.logs.%s.keep: %w", name, err)
		}
	}
	return nil
}

func containsWord(words, candidate string) bool {
	for _, word := range strings.Fields(words) {
		if candidate == word {
			return true
		}
	}
	return false
}

func validateRotatePolicy(value string) error {
	parts := strings.Split(value, ",")
	if len(parts) > 2 || len(parts) == 0 {
		return fmt.Errorf("unsupported rotation policy %q", value)
	}
	timePolicy, sizePolicy := "", ""
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "never" || part == "daily" || part == "weekly" || part == "monthly" || part == "yearly" {
			if timePolicy != "" {
				return fmt.Errorf("duplicate time policy")
			}
			timePolicy = part
			continue
		}
		upper := strings.ToUpper(part)
		unit := ""
		for _, candidate := range []string{"MB", "GB"} {
			if strings.HasSuffix(upper, candidate) {
				unit = candidate
				break
			}
		}
		if unit == "" || sizePolicy != "" {
			return fmt.Errorf("unsupported rotation policy %q", part)
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(upper, unit), 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid size rotation policy %q", part)
		}
		sizePolicy = part
	}
	if timePolicy == "" && sizePolicy == "" || timePolicy == "never" && sizePolicy != "" {
		return fmt.Errorf("unsupported rotation policy %q", value)
	}
	return nil
}

func validateKeepPolicy(value string) error {
	if value == "none" || value == "forever" {
		return nil
	}
	for _, unit := range []string{"", "d", "w", "m"} {
		suffix := unit
		if suffix != "" && !strings.HasSuffix(value, suffix) {
			continue
		}
		number := strings.TrimSuffix(value, suffix)
		n, err := strconv.ParseUint(number, 10, 32)
		if err == nil && n > 0 {
			return nil
		}
	}
	return fmt.Errorf("unsupported retention policy %q", value)
}

// DefaultLogsConfig returns the PART 19 defaults for local log files.
func DefaultLogsConfig() LogsConfig {
	return LogsConfig{
		Defaults: LogDefaultsConfig{Rotate: "weekly,50MB", Keep: "none"},
		Access:   LogKindConfig{Enabled: true, Filename: "access.log", Format: "apache", Rotate: "monthly"},
		Server:   LogKindConfig{Enabled: true, Filename: "server.log", Format: "text"},
		Error:    LogKindConfig{Enabled: true, Filename: "error.log", Format: "text"},
		Audit: LogKindConfig{
			Enabled: true, Filename: "audit.log", Format: "json", Rotate: "daily",
			Events:           map[string]bool{"authentication": true, "configuration": true, "security": true, "tokens": true, "users": true, "backup": true, "server": true, "cluster": true, "token_usage": false},
			IncludeUserAgent: true,
		},
		Security: LogKindConfig{Enabled: true, Filename: "security.log", Format: "fail2ban"},
		Debug:    LogKindConfig{Enabled: false, Filename: "debug.log", Format: "text"},
	}
}

func applyLogsConfig(cfg *Config, values map[string]any) {
	logs := childMap(values, "logs")
	assignString(logs, "level", &cfg.Logs.Level)
	assignString(logs, "level", &cfg.LogLevel)
	defaults := childMap(logs, "defaults")
	assignString(defaults, "custom", &cfg.Logs.Defaults.Custom)
	assignString(defaults, "rotate", &cfg.Logs.Defaults.Rotate)
	assignString(defaults, "keep", &cfg.Logs.Defaults.Keep)
	for _, item := range []struct {
		name string
		kind *LogKindConfig
	}{
		{name: "access", kind: &cfg.Logs.Access},
		{name: "server", kind: &cfg.Logs.Server},
		{name: "error", kind: &cfg.Logs.Error},
		{name: "audit", kind: &cfg.Logs.Audit},
		{name: "security", kind: &cfg.Logs.Security},
		{name: "debug", kind: &cfg.Logs.Debug},
	} {
		kind := childMap(logs, item.name)
		assignBool(kind, "enabled", &item.kind.Enabled)
		assignString(kind, "filename", &item.kind.Filename)
		assignString(kind, "format", &item.kind.Format)
		assignString(kind, "custom", &item.kind.Custom)
		assignString(kind, "rotate", &item.kind.Rotate)
		assignString(kind, "keep", &item.kind.Keep)
		assignBool(kind, "compress", &item.kind.Compress)
		if item.name == "audit" {
			assignString(kind, "group", &item.kind.Group)
			assignBool(kind, "mask_usernames", &item.kind.MaskUsernames)
			assignBool(kind, "include_user_agent", &item.kind.IncludeUserAgent)
			if item.kind.Events == nil {
				item.kind.Events = make(map[string]bool)
			}
			for name, value := range childMap(kind, "events") {
				if enabled, ok := value.(bool); ok {
					item.kind.Events[name] = enabled
				}
			}
		}
	}
}

func (cfg LogsConfig) Effective(kind string) (LogKindConfig, bool) {
	var result LogKindConfig
	switch kind {
	case "access":
		result = cfg.Access
	case "server":
		result = cfg.Server
	case "error":
		result = cfg.Error
	case "audit":
		result = cfg.Audit
	case "security":
		result = cfg.Security
	case "debug":
		result = cfg.Debug
	default:
		return LogKindConfig{}, false
	}
	if result.Filename == "" {
		result.Filename = kind + ".log"
	}
	if result.Format == "" {
		result.Format = map[string]string{"access": "apache", "audit": "json", "security": "fail2ban"}[kind]
		if result.Format == "" {
			result.Format = "text"
		}
	}
	if result.Rotate == "" {
		result.Rotate = cfg.Defaults.Rotate
	}
	if result.Keep == "" {
		result.Keep = cfg.Defaults.Keep
	}
	if result.Custom == "" {
		result.Custom = cfg.Defaults.Custom
	}
	return result, true
}

func (cfg LogsConfig) EffectiveLevel(mode string) string {
	if cfg.Level != "" {
		return cfg.Level
	}
	if mode == "development" || mode == "debug" {
		return "debug"
	}
	return "info"
}
