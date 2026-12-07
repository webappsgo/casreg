package app

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestDatabaseBootstrapConfigAcceptsStructuredAndEncryptedURLs(t *testing.T) {
	values := map[string]any{
		"driver": "postgres", "host": "db.internal", "port": float64(5432),
		"name": "registry", "username": "casreg", "password_encrypted": "encrypted-password",
		"sslmode": "verify-full", "ssl_ca": "ca.pem", "ssl_cert": "client.pem", "ssl_key": "client-key.pem",
	}
	secrets := map[string]any{}
	got, err := databaseBootstrapConfig(values, secrets)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != "postgres" || got.Host != "db.internal" || got.Port != 5432 || got.Name != "registry" || got.User != "casreg" || got.Password != "encrypted-password" || got.Token != "" || got.SSLMode != "verify-full" {
		t.Fatalf("structured database config = %+v", got)
	}
	if nestedMap(t, secrets, "server", "database", "password") != "encrypted-password" {
		t.Fatalf("database password was not copied into secrets: %#v", secrets)
	}

	urlSecrets := map[string]any{}
	got, err = databaseBootstrapConfig(map[string]any{"driver": "mysql", "url_encrypted": "mysql://db.internal/registry"}, urlSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != "mysql://db.internal/registry" || got.URLInvalid {
		t.Fatalf("encrypted URL config = %+v", got)
	}
	if nestedMap(t, urlSecrets, "server", "database", "url") != "mysql://db.internal/registry" {
		t.Fatalf("database URL was not copied into secrets: %#v", urlSecrets)
	}
}

func TestDatabaseBootstrapConfigRejectsIncompleteAndInvalidInput(t *testing.T) {
	cases := []map[string]any{
		{"driver": "sqlite"},
		{"driver": "postgres", "host": "db.internal", "name": "registry", "username": "casreg", "port": float64(0)},
		{"driver": "postgres", "url_encrypted": "not a URL"},
	}
	for _, values := range cases {
		if _, err := databaseBootstrapConfig(values, map[string]any{}); err == nil {
			t.Errorf("databaseBootstrapConfig(%#v) unexpectedly succeeded", values)
		}
	}
}

func TestCacheBootstrapConfigSupportsURLAndStructuredConnection(t *testing.T) {
	urlSecrets := map[string]any{}
	got, err := cacheBootstrapConfig(map[string]any{"url_encrypted": "rediss://cache.internal:6380/2"}, urlSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.URL != "rediss://cache.internal:6380/2" {
		t.Fatalf("URL cache config = %+v", got)
	}
	if nestedMap(t, urlSecrets, "server", "cache", "url") != got.URL {
		t.Fatalf("cache URL was not copied into secrets: %#v", urlSecrets)
	}

	structuredSecrets := map[string]any{}
	got, err = cacheBootstrapConfig(map[string]any{
		"host": "cache.internal", "port": float64(6379), "db": float64(4), "username": "replica",
		"password_encrypted": "encrypted-cache-password", "tls": true, "tls_skip_verify": true,
	}, structuredSecrets)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "cache.internal" || got.Port != 6379 || got.Database != 4 || got.Username != "replica" || !got.SSL || !got.TLSSkipVerify {
		t.Fatalf("structured cache config = %+v", got)
	}
	if nestedMap(t, structuredSecrets, "server", "cache", "password") != "encrypted-cache-password" {
		t.Fatalf("cache password was not copied into secrets: %#v", structuredSecrets)
	}
	if _, err := cacheBootstrapConfig(map[string]any{"url_encrypted": "invalid"}, map[string]any{}); err == nil {
		t.Fatal("invalid encrypted cache URL was accepted")
	}
	if _, err := cacheBootstrapConfig(map[string]any{"host": "cache.internal", "port": float64(0)}, map[string]any{}); err == nil {
		t.Fatal("incomplete structured cache configuration was accepted")
	}
}

func TestClusterBootstrapPayloadHelpers(t *testing.T) {
	values := map[string]any{
		"driver": "postgres", "host": "db.internal", "port": float64(5432), "name": "registry",
		"username": "casreg", "sslmode": "require", "ignored": "must-not-copy",
	}
	wantDatabase := map[string]any{"driver": "postgres", "host": "db.internal", "port": float64(5432), "name": "registry", "username": "casreg", "sslmode": "require"}
	if got := databaseServerSettings(values); !reflect.DeepEqual(got, wantDatabase) {
		t.Fatalf("database server settings = %#v, want %#v", got, wantDatabase)
	}
	cache := map[string]any{"type": "redis", "host": "cache.internal", "port": float64(6379), "db": float64(2), "tls": true, "ignored": "must-not-copy"}
	wantCache := map[string]any{"type": "redis", "host": "cache.internal", "port": float64(6379), "db": float64(2), "tls": true}
	if got := cacheServerSettings(cache); !reflect.DeepEqual(got, wantCache) {
		t.Fatalf("cache server settings = %#v, want %#v", got, wantCache)
	}
	if !hasPayloadString(map[string]any{"url": "redis://cache"}, "url") || hasPayloadString(map[string]any{"url": ""}, "url") || hasPayloadString(map[string]any{"url": 42}, "url") {
		t.Fatal("hasPayloadString did not distinguish nonempty strings")
	}
	if numberValue(float64(42)) != 42 || numberValue("42") != 0 {
		t.Fatal("numberValue did not safely accept only float64")
	}
}

func TestSetClusterPathReplacesInvalidIntermediateValues(t *testing.T) {
	values := map[string]any{"server": "invalid"}
	setClusterPath(values, "server.database.host", "db.internal")
	if got := nestedMap(t, values, "server", "database", "host"); got != "db.internal" {
		t.Fatalf("nested cluster path value = %#v", got)
	}
}

func TestLocalBootstrapIdentityUsesConfiguredIdentityAndDefaults(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  cluster:\n    identity:\n      id: node-configured\n      display_name: Configured Node\n      public_url: https://node.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: directory, Scheduler: config.SchedulerConfig{NodeID: "node-default"}, Server: config.ServerConfig{FQDN: "fallback.example.com.", PublicOrigin: "https://public.example.com"}}
	identity := localBootstrapIdentity(cfg)
	if identity.ID != "node-configured" || identity.DisplayName != "Configured Node" || identity.PublicURL != "https://node.example.com" {
		t.Fatalf("configured cluster identity = %+v", identity)
	}
	if got := localNodeHostname(cfg); got != "fallback.example.com" {
		t.Fatalf("hostname from FQDN = %q", got)
	}

	if err := os.Remove(filepath.Join(directory, "server.yml")); err != nil {
		t.Fatal(err)
	}
	identity = localBootstrapIdentity(cfg)
	if identity.ID != "node-default" || identity.DisplayName != "fallback.example.com" || identity.PublicURL != "https://public.example.com" {
		t.Fatalf("default cluster identity = %+v", identity)
	}

	cfg.Server.PublicOrigin = ""
	identity = localBootstrapIdentity(cfg)
	if identity.PublicURL != "" {
		t.Fatalf("reference-only server FQDN became a public URL: %q", identity.PublicURL)
	}
}

func TestApplyClusterBootstrapRejectsInvalidPayloadBeforeChangingFiles(t *testing.T) {
	basePayload := func() map[string]any {
		return map[string]any{
			"database": map[string]any{
				"driver": "postgres", "host": "db.example.com", "port": float64(5432),
				"name": "registry", "username": "casreg",
			},
			"cache":      map[string]any{"host": "cache.example.com", "port": float64(6379)},
			"cluster":    map[string]any{"id": "cluster-one"},
			"encryption": map[string]any{"key_encrypted": "encrypted-key"},
		}
	}

	tests := []struct {
		name      string
		current   func(string) *config.Config
		payload   func() map[string]any
		wantError string
	}{
		{
			name:      "nil current config",
			current:   func(string) *config.Config { return nil },
			payload:   basePayload,
			wantError: "cluster bootstrap is unavailable",
		},
		{
			name:      "nil payload",
			current:   func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload:   func() map[string]any { return nil },
			wantError: "cluster bootstrap is unavailable",
		},
		{
			name:    "missing database",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				delete(payload, "database")
				return payload
			},
			wantError: "cluster database settings are missing",
		},
		{
			name:    "missing cache",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				delete(payload, "cache")
				return payload
			},
			wantError: "cluster cache settings are missing",
		},
		{
			name:    "missing cluster identity",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				delete(payload, "cluster")
				return payload
			},
			wantError: "cluster identity is missing",
		},
		{
			name:    "empty cluster id",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				payload["cluster"] = map[string]any{"id": ""}
				return payload
			},
			wantError: "cluster bootstrap identity is invalid",
		},
		{
			name:    "unsupported database driver",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				payload["database"] = map[string]any{"driver": "sqlite"}
				return payload
			},
			wantError: "cluster database driver is unsupported",
		},
		{
			name:    "invalid cache URL",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				payload["cache"] = map[string]any{"url_encrypted": "not-a-url"}
				return payload
			},
			wantError: "cluster cache URL is invalid",
		},
		{
			name:    "missing encryption key",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				delete(payload, "encryption")
				return payload
			},
			wantError: "cluster encryption key is missing",
		},
		{
			name:    "empty encryption key",
			current: func(directory string) *config.Config { return bootstrapTestConfig(directory) },
			payload: func() map[string]any {
				payload := basePayload()
				payload["encryption"] = map[string]any{"key_encrypted": ""}
				return payload
			},
			wantError: "cluster encryption key is invalid",
		},
		{
			name: "incomplete local identity",
			current: func(directory string) *config.Config {
				cfg := bootstrapTestConfig(directory)
				cfg.Scheduler.NodeID = ""
				cfg.Server.FQDN = ""
				return cfg
			},
			payload:   basePayload,
			wantError: "local node identity is incomplete",
		},
		{
			name: "TLS path traversal",
			current: func(directory string) *config.Config {
				cfg := bootstrapTestConfig(directory)
				cfg.Scheduler.NodeID = "node-bootstrap"
				cfg.Server.FQDN = "node-bootstrap.example.com"
				cfg.Server.PublicOrigin = "https://bootstrap.example.com"
				return cfg
			},
			payload: func() map[string]any {
				payload := basePayload()
				payload["tls_files"] = map[string]any{"../outside.pem": "private-key"}
				return payload
			},
			wantError: "cluster TLS file is invalid",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			serverBefore := []byte("server:\n  marker: preserve\n")
			secretsBefore := []byte("server:\n  marker: preserve\n")
			if err := os.WriteFile(filepath.Join(directory, "server.yml"), serverBefore, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), secretsBefore, 0o600); err != nil {
				t.Fatal(err)
			}

			applier := &clusterBootstrapApplier{}
			err := applier.ApplyClusterBootstrap(t.Context(), test.current(directory), test.payload())
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("ApplyClusterBootstrap error = %v, want containing %q", err, test.wantError)
			}
			for filename, before := range map[string][]byte{"server.yml": serverBefore, "secrets.yml": secretsBefore} {
				contents, readErr := os.ReadFile(filepath.Join(directory, filename))
				if readErr != nil || !reflect.DeepEqual(contents, before) {
					t.Errorf("%s after rejected bootstrap = %q, read error = %v; want unchanged %q", filename, contents, readErr, before)
				}
			}
		})
	}
}

func bootstrapTestConfig(directory string) *config.Config {
	return &config.Config{
		ConfigDir: directory,
		DataDir:   filepath.Join(directory, "data"),
		Scheduler: config.SchedulerConfig{NodeID: "node-one"},
		Server:    config.ServerConfig{FQDN: "node.example.com"},
	}
}

func nestedMap(t *testing.T, values map[string]any, path ...string) any {
	t.Helper()
	for _, part := range path[:len(path)-1] {
		nested, ok := values[part].(map[string]any)
		if !ok {
			t.Fatalf("path %v is not a nested map at %q: %#v", path, part, values[part])
		}
		values = nested
	}
	return values[path[len(path)-1]]
}
