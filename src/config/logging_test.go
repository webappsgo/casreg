package config

import "testing"

func TestDefaultLogsConfigMatchesDocumentedLocalSettings(t *testing.T) {
	cfg := DefaultLogsConfig()
	access, ok := cfg.Effective("access")
	if !ok || access.Filename != "access.log" || access.Format != "apache" || access.Rotate != "monthly" || access.Keep != "none" {
		t.Fatalf("unexpected access log defaults: %+v", access)
	}
	audit, ok := cfg.Effective("audit")
	if !ok || audit.Filename != "audit.log" || audit.Format != "json" || audit.Rotate != "daily" || !audit.Enabled {
		t.Fatalf("unexpected audit log defaults: %+v", audit)
	}
	debug, ok := cfg.Effective("debug")
	if !ok || debug.Enabled {
		t.Fatalf("debug log should be disabled by default: %+v", debug)
	}
	if _, ok := cfg.Effective("unknown"); ok {
		t.Fatal("unknown log type was accepted")
	}
}

func TestLogsConfigOverridesAndModeLevel(t *testing.T) {
	cfg := Config{Logs: DefaultLogsConfig()}
	applyConfigMap(&cfg, map[string]any{"server": map[string]any{"logs": map[string]any{
		"level":    "warn",
		"defaults": map[string]any{"rotate": "50MB", "keep": "30d"},
		"server":   map[string]any{"format": "json", "rotate": "daily"},
		"audit":    map[string]any{"enabled": false, "group": "operators"},
	}}})
	if cfg.LogLevel != "warn" || cfg.Logs.Level != "warn" {
		t.Fatalf("configured log level was not applied consistently: legacy=%q logs=%q", cfg.LogLevel, cfg.Logs.Level)
	}
	server, _ := cfg.Logs.Effective("server")
	if server.Format != "json" || server.Rotate != "daily" || server.Keep != "30d" {
		t.Fatalf("server log overrides/defaults were not merged: %+v", server)
	}
	audit, _ := cfg.Logs.Effective("audit")
	if audit.Enabled || audit.Group != "operators" || audit.Keep != "30d" {
		t.Fatalf("audit overrides/defaults were not merged: %+v", audit)
	}
	if (LogsConfig{}).EffectiveLevel("development") != "debug" || (LogsConfig{}).EffectiveLevel("production") != "info" {
		t.Fatal("empty log level did not follow the application mode")
	}
}

func TestValidateLogsConfigRejectsUnsafeOrUnsupportedSettings(t *testing.T) {
	base := Config{Logs: DefaultLogsConfig()}
	tests := []struct {
		name   string
		change func(*Config)
	}{
		{name: "path filename", change: func(cfg *Config) { cfg.Logs.Audit.Filename = "../audit.log" }},
		{name: "unsupported audit format", change: func(cfg *Config) { cfg.Logs.Audit.Format = "text" }},
		{name: "unsupported log level", change: func(cfg *Config) { cfg.Logs.Level = "trace" }},
		{name: "invalid rotation", change: func(cfg *Config) { cfg.Logs.Server.Rotate = "0MB" }},
		{name: "invalid retention", change: func(cfg *Config) { cfg.Logs.Error.Keep = "-2d" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := base
			test.change(&cfg)
			if err := validateLogsConfig(cfg.Logs); err == nil {
				t.Fatal("invalid logging configuration was accepted")
			}
		})
	}
}

func TestValidateLogsConfigAcceptsDocumentedPolicies(t *testing.T) {
	cfg := DefaultLogsConfig()
	cfg.Defaults.Rotate = "weekly,50MB"
	cfg.Defaults.Keep = "30d"
	cfg.Access.Format = "custom"
	cfg.Access.Custom = "{remote_ip} {method} {path} {status}"
	cfg.Audit.Keep = "forever"
	if err := validateLogsConfig(cfg); err != nil {
		t.Fatalf("documented logging configuration was rejected: %v", err)
	}
}
