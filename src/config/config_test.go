package config

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/tests/testutil"
)

func TestParseBoolValues(t *testing.T) {
	truthy := []string{"1", "y", "t", "yes", "true", "on", "ok", "enable", "enabled", "yep", "yup", "yeah", "aye", "si", "oui", "da", "hai", "affirmative", "accept", "allow", "grant", "sure", "totally"}
	falsy := []string{"0", "n", "f", "no", "false", "off", "disable", "disabled", "nope", "nah", "nay", "nein", "non", "niet", "iie", "lie", "negative", "reject", "block", "revoke", "deny", "never", "noway"}
	for _, value := range truthy {
		got, err := ParseBool(value, false)
		if err != nil || !got || !IsTruthy(value) {
			t.Errorf("truthy value %q parsed as %t, %v", value, got, err)
		}
	}
	for _, value := range falsy {
		got, err := ParseBool(value, true)
		if err != nil || got || !IsFalsy(value) {
			t.Errorf("falsy value %q parsed as %t, %v", value, got, err)
		}
	}
	for value, want := range map[string]bool{" YES ": true, "NEIN": false, "": true} {
		got, err := ParseBool(value, true)
		if err != nil || got != want {
			t.Errorf("ParseBool(%q) = %t, %v; want %t", value, got, err, want)
		}
	}
	if _, err := ParseBool("maybe", false); err == nil {
		t.Fatal("invalid boolean value was accepted")
	}
}

func TestResolveCommandDirectoriesUsesSystemDefaultsAndCommandOverrides(t *testing.T) {
	root := t.TempDir()
	t.Setenv("CONFIG_DIR", filepath.Join(root, "configured", "config"))
	t.Setenv("DATA_DIR", filepath.Join(root, "configured", "data"))
	t.Setenv("CACHE_DIR", filepath.Join(root, "configured", "cache"))
	t.Setenv("DATABASE_DIR", "")
	t.Setenv("LOG_DIR", filepath.Join(root, "configured", "logs"))
	t.Setenv("BACKUP_DIR", filepath.Join(root, "configured", "backup"))
	t.Setenv("PID_FILE", filepath.Join(root, "configured", "run", "casreg.pid"))

	paths, err := ResolveCommandDirectories([]string{"--config", filepath.Join(root, "override", "config"), "--data=" + filepath.Join(root, "override", "data")})
	if err != nil {
		t.Fatal(err)
	}
	if paths.ConfigDir != filepath.Join(root, "override", "config") || paths.DataDir != filepath.Join(root, "override", "data") || paths.DatabaseDir != filepath.Join(root, "override", "data", "db") {
		t.Fatalf("command directory overrides were not applied consistently: %+v", paths)
	}
	if paths.CacheDir != filepath.Join(root, "configured", "cache") || paths.LogDir != filepath.Join(root, "configured", "logs") || paths.BackupDir != filepath.Join(root, "configured", "backup") {
		t.Fatalf("environment directory overrides were not retained: %+v", paths)
	}
}

func TestServerLimitsCacheHSTSAndOutputConfiguration(t *testing.T) {
	cfg := &Config{Server: ServerConfig{Host: "[::]", Limits: ServerLimitsConfig{MaxBodySize: 10 << 20, MaxActiveRequests: 128, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}}, Redis: RedisConfig{Type: "memory", PoolSize: 10, MinIdle: 2, Timeout: 5 * time.Second, Prefix: "casreg:", TTL: time.Hour}, Web: WebConfig{HSTS: WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, Preload: true}}}
	applyConfigMap(cfg, map[string]any{
		"server": map[string]any{
			"address": "127.0.0.1",
			"limits":  map[string]any{"max_body_size": "25MB", "max_active_requests": 512, "read_timeout": "45s", "write_timeout": "50s", "idle_timeout": "2m"},
			"output":  map[string]any{"color": "no", "emoji": true},
			"cache":   map[string]any{"type": "valkey", "host": "cache.internal", "db": 3, "pool_size": 20, "min_idle": 4, "timeout": "8s", "prefix": "unit:", "ttl": "2h", "cluster": true, "cluster_nodes": []any{"cache-a:6379", "cache-b:6379"}},
		},
		"web": map[string]any{"hsts": map[string]any{"enabled": false, "max_age_seconds": 86400, "include_subdomains": false, "preload": false}},
	})
	if cfg.Server.Host != "127.0.0.1" || cfg.Server.Limits.MaxBodySize != 25<<20 || cfg.Server.Limits.MaxActiveRequests != 512 || cfg.Server.Limits.ReadTimeout != 45*time.Second || cfg.Server.Limits.WriteTimeout != 50*time.Second || cfg.Server.Limits.IdleTimeout != 2*time.Minute {
		t.Fatalf("server config = %+v", cfg.Server)
	}
	if !cfg.Server.Output.ColorSet || cfg.Server.Output.Color || !cfg.Server.Output.EmojiSet || !cfg.Server.Output.Emoji {
		t.Fatalf("output preferences = %+v", cfg.Server.Output)
	}
	if cfg.Redis.Type != "valkey" || cfg.Redis.Database != 3 || cfg.Redis.PoolSize != 20 || cfg.Redis.MinIdle != 4 || cfg.Redis.Timeout != 8*time.Second || cfg.Redis.Prefix != "unit:" || cfg.Redis.TTL != 2*time.Hour || !cfg.Redis.Cluster || len(cfg.Redis.ClusterNodes) != 2 {
		t.Fatalf("cache config = %+v", cfg.Redis)
	}
	if cfg.Web.HSTS.Enabled || cfg.Web.HSTS.MaxAgeSeconds != 86400 || cfg.Web.HSTS.IncludeSubdomains || cfg.Web.HSTS.Preload || cfg.Security.HSTSEnabled || cfg.Security.HSTSMaxAge != 24*time.Hour {
		t.Fatalf("HSTS config = %+v security=%+v", cfg.Web.HSTS, cfg.Security)
	}
}

func TestUnixCacheURLConfig(t *testing.T) {
	cfg := &Config{Redis: RedisConfig{URL: "unix:///run/valkey/valkey.sock?db=0"}}
	if err := applyCacheURL(cfg); err != nil {
		t.Fatalf("applyCacheURL() error = %v", err)
	}
	if cfg.Redis.Type != "valkey" || cfg.Redis.Network != "unix" || cfg.Redis.SocketPath != "/run/valkey/valkey.sock" || cfg.Redis.Host != "" || cfg.Redis.Port != 0 || cfg.Redis.Database != 0 || cfg.Redis.SSL || !cfg.Redis.Enabled {
		t.Fatalf("unix cache config = %+v", cfg.Redis)
	}
	passwordConfig := &Config{Redis: RedisConfig{URL: "unix://:secret@/run/valkey/valkey.sock?db=4"}}
	if err := applyCacheURL(passwordConfig); err != nil {
		t.Fatalf("applyCacheURL() with password error = %v", err)
	}
	if passwordConfig.Redis.Password != "secret" || passwordConfig.Redis.Database != 4 || passwordConfig.Redis.SSL {
		t.Fatalf("unix cache credentials/database/TLS = password:%t db:%d tls:%t", passwordConfig.Redis.Password != "", passwordConfig.Redis.Database, passwordConfig.Redis.SSL)
	}
}

func TestUnixCacheHostUsesSeparateConnectionFields(t *testing.T) {
	cfg := &Config{Redis: RedisConfig{
		Type: "redis", Host: "unix:///run/valkey/valkey.sock", Port: 6380,
		Username: "cache-user", Password: "cache-password", Database: 4,
	}}
	if err := applyCacheURL(cfg); err != nil {
		t.Fatalf("applyCacheURL() error = %v", err)
	}
	if cfg.Redis.Type != "redis" || cfg.Redis.URL != "" || cfg.Redis.Host != "unix:///run/valkey/valkey.sock" || cfg.Redis.Network != "unix" || cfg.Redis.SocketPath != "/run/valkey/valkey.sock" {
		t.Fatalf("cache socket identity = URL:%q host:%q network:%q path:%q", cfg.Redis.URL, cfg.Redis.Host, cfg.Redis.Network, cfg.Redis.SocketPath)
	}
	if cfg.Redis.Username != "cache-user" || cfg.Redis.Password != "cache-password" || cfg.Redis.Database != 4 || cfg.Redis.Port != 0 || !cfg.Redis.Enabled {
		t.Fatalf("separate cache socket fields were not retained: %+v", cfg.Redis)
	}
}

func TestUnixCacheHostFirstRunPersistsHostAndCredentials(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN", "CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		t.Setenv(name, "")
	}
	directory := t.TempDir()
	for name, value := range map[string]string{
		"CACHE_HOST": "unix:///run/valkey/valkey.sock", "CACHE_PORT": "6380", "CACHE_DB": "4",
		"CACHE_USER": "cache-user", "CACHE_PASSWORD": "cache-password",
	} {
		t.Setenv(name, value)
	}
	sources := []configSource{{path: filepath.Join(directory, "server.yml"), values: map[string]any{}}}
	secrets := map[string]any{}
	if err := seedInitialDatabaseConfig(&sources, secrets, directory, true); err != nil {
		t.Fatalf("seedInitialDatabaseConfig() error = %v", err)
	}
	serverValues, valid := readConfigMap(filepath.Join(directory, "server.yml"))
	if !valid {
		t.Fatal("first-run server.yml was not written")
	}
	for path, want := range map[string]any{
		"server.cache.host": "unix:///run/valkey/valkey.sock",
		"server.cache.type": "valkey", "server.cache.db": 4,
		"server.cache.username": "cache-user",
	} {
		if got := getPath(serverValues, strings.Split(path, ".")...); !yamlValuesEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", path, got, want)
		}
	}
	if got := getPath(serverValues, "server", "cache", "url"); got != nil {
		t.Errorf("server.cache.url = %#v; Unix CACHE_HOST must be saved as host", got)
	}
	if got := getPath(serverValues, "server", "cache", "port"); got != nil {
		t.Errorf("server.cache.port = %#v; CACHE_PORT must be ignored for a Unix socket", got)
	}
	storedSecrets, valid := readConfigMap(filepath.Join(directory, "secrets.yml"))
	if !valid || getPath(storedSecrets, "server", "cache", "password") != "cache-password" {
		t.Fatal("Unix CACHE_HOST password was not stored in secrets.yml")
	}
}

func TestSeparateDatabaseAndCacheEnvironmentSeedsFirstRun(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		t.Setenv(name, "")
	}
	directory := t.TempDir()
	for name, value := range map[string]string{
		"DB_TYPE": "postgres", "DB_HOST": "db.internal", "DB_PORT": "5433", "DB_NAME": "casreg", "DB_USER": "app", "DB_PASSWORD": "db-secret",
		"CACHE_HOST": "cache.internal", "CACHE_PORT": "6380", "CACHE_DB": "2", "CACHE_USER": "cache-app", "CACHE_PASSWORD": "cache-secret",
	} {
		t.Setenv(name, value)
	}
	sources := []configSource{{path: filepath.Join(directory, "server.yml"), values: map[string]any{}}}
	secrets := map[string]any{}
	if err := seedInitialDatabaseConfig(&sources, secrets, directory, true); err != nil {
		t.Fatalf("seedInitialDatabaseConfig() error = %v", err)
	}
	serverValues, valid := readConfigMap(filepath.Join(directory, "server.yml"))
	if !valid {
		t.Fatal("first-run server.yml was not written")
	}
	for path, want := range map[string]any{
		"server.database.driver": "postgres", "server.database.host": "db.internal", "server.database.port": 5433,
		"server.database.name": "casreg", "server.database.username": "app",
		"server.cache.type": "valkey", "server.cache.host": "cache.internal", "server.cache.port": 6380,
		"server.cache.db": 2, "server.cache.username": "cache-app",
	} {
		if got := getPath(serverValues, strings.Split(path, ".")...); !yamlValuesEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", path, got, want)
		}
	}
	storedSecrets, valid := readConfigMap(filepath.Join(directory, "secrets.yml"))
	if !valid || getPath(storedSecrets, "server", "database", "password") != "db-secret" || getPath(storedSecrets, "server", "cache", "password") != "cache-secret" {
		t.Fatal("first-run database and cache passwords were not stored in secrets.yml")
	}
}

func TestSeparateConnectionEnvironmentDoesNotOverrideSavedValues(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		t.Setenv(name, "")
	}
	directory := t.TempDir()
	t.Setenv("DB_HOST", "new.example.com")
	sources := []configSource{{path: filepath.Join(directory, "server.yml"), values: map[string]any{"server": map[string]any{"database": map[string]any{"driver": "postgres", "host": "saved.example.com"}}}}}
	if err := seedInitialDatabaseConfig(&sources, map[string]any{}, directory, true); err != nil {
		t.Fatalf("seedInitialDatabaseConfig() error = %v", err)
	}
	if got := getPath(sources[0].values, "server", "database", "host"); got != "saved.example.com" {
		t.Fatalf("saved database host = %#v, want saved.example.com", got)
	}
}

func TestClusterSecretFileRoundTripPreservesCommentsAndPrivateMode(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "secrets.yml")
	contents := "# operator note\nserver:\n  security:\n    encryption_key: never-synced\n  cache:\n    # cache password note\n    password: old-value\n"
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := ReadClusterSecretValues(directory)
	if err != nil {
		t.Fatalf("ReadClusterSecretValues() error = %v", err)
	}
	if _, exists := values["server.security.encryption_key"]; exists {
		t.Fatal("server encryption key was included in cluster secrets")
	}
	if values["server.cache.password"] != "old-value" {
		t.Fatalf("cache password = %q, want old-value", values["server.cache.password"])
	}
	if err := WriteClusterSecretValues(directory, map[string]string{"server.cache.password": "new-value", "server.database.password": "db-value"}); err != nil {
		t.Fatalf("WriteClusterSecretValues() error = %v", err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || !strings.Contains(string(updated), "# operator note") || !strings.Contains(string(updated), "# cache password note") || !strings.Contains(string(updated), "encryption_key: never-synced") {
		t.Fatalf("updated secrets file lost mode, comments, or node-local key: mode=%o contents=%s", info.Mode().Perm(), updated)
	}
	values, err = ReadClusterSecretValues(directory)
	if err != nil || values["server.cache.password"] != "new-value" || values["server.database.password"] != "db-value" {
		t.Fatalf("updated secret values = %#v, error = %v", values, err)
	}
}

func TestOutputColorSupportsAutoAndTruthyFalseyValues(t *testing.T) {
	for _, tc := range []struct {
		value           string
		color, explicit bool
	}{
		{"auto", false, false}, {"yes", true, true}, {"on", true, true}, {"true", true, true}, {"1", true, true},
		{"no", false, true}, {"off", false, true}, {"false", false, true}, {"0", false, true},
	} {
		color, explicit, err := parseOutputColor(tc.value)
		if err != nil || color != tc.color || explicit != tc.explicit {
			t.Errorf("parseOutputColor(%q) = %t, %t, %v", tc.value, color, explicit, err)
		}
	}
	for _, invalid := range []string{"sometimes", "enabled-ish"} {
		if _, _, err := parseOutputColor(invalid); err == nil {
			t.Errorf("parseOutputColor(%q) accepted invalid value", invalid)
		}
	}
	t.Setenv("CASREG_OUTPUT_COLOR", "auto")
	cfg := &Config{Server: ServerConfig{Output: OutputConfig{Color: true, ColorSet: true}}}
	applyEnvironment(cfg)
	if cfg.Server.Output.Color || cfg.Server.Output.ColorSet {
		t.Fatalf("auto env value remained explicit: %+v", cfg.Server.Output)
	}
}

func TestOutputEnvironmentOverridesConfigAndCacheDefaults(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		t.Setenv(name, "")
	}
	t.Setenv("CASREG_OUTPUT_COLOR", "yes")
	t.Setenv("CASREG_OUTPUT_EMOJI", "false")
	cfg, err := LoadFromDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Output = OutputConfig{Color: false, ColorSet: true, Emoji: true, EmojiSet: true}
	cfg.Redis = RedisConfig{Type: "memory", PoolSize: 10, MinIdle: 2, Timeout: 5 * time.Second, Prefix: "casreg:", TTL: time.Hour}
	cfg.Web.HSTS = WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, Preload: true}
	applyEnvironment(cfg)
	if !cfg.Server.Output.Color || !cfg.Server.Output.ColorSet || cfg.Server.Output.Emoji || !cfg.Server.Output.EmojiSet {
		t.Fatalf("environment output preferences = %+v", cfg.Server.Output)
	}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Redis.Type != "memory" || cfg.Redis.Enabled || cfg.Redis.Prefix != "casreg:" || cfg.Redis.TTL != time.Hour || cfg.Redis.MinIdle != 2 {
		t.Fatalf("cache defaults = %+v", cfg.Redis)
	}
}

func TestPublicOriginIgnoresRemovedEnvironmentVariable(t *testing.T) {
	t.Setenv("PUBLIC_ORIGIN", "https://registry.example.com")
	cfg := &Config{Server: ServerConfig{PublicOrigin: "https://old.example.com"}}
	applyEnvironment(cfg)
	if cfg.Server.PublicOrigin != "https://old.example.com" {
		t.Fatalf("public origin = %q", cfg.Server.PublicOrigin)
	}
	if got := NormalizeDomainEntry(" HTTPS://MyApp.com:443/path?x=1#frag "); got != "myapp.com" {
		t.Fatalf("normalized DOMAIN entry = %q", got)
	}
	if got := NormalizeDomainEntry("ftp://myapp.com"); got != "" {
		t.Fatalf("unsupported scheme normalized to %q", got)
	}
	if got := NormalizeDomainEntry("https://user@myapp.com"); got != "" {
		t.Fatalf("userinfo normalized to %q", got)
	}
	if got := DomainEntries("https://MyApp.com/,myapp.com:443,ftp://bad.example.com,second.example.com."); !reflect.DeepEqual(got, []string{"myapp.com", "second.example.com"}) {
		t.Fatalf("DOMAIN entries = %#v", got)
	}
}

func TestParseConfigSizeRequiresUnit(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  int64
		valid bool
	}{
		{"10MB", 10 << 20, true}, {"2 GiB", 2 << 30, true}, {"10", 0, false}, {"0MB", 0, false}, {"-1MB", 0, false}, {"invalid", 0, false},
	} {
		got, err := parseConfigSize(tc.input)
		if (err == nil) != tc.valid || err == nil && got != tc.want {
			t.Errorf("parseConfigSize(%q) = %d, %v", tc.input, got, err)
		}
	}
}

func TestCLIReleaseDirectorySettingsApplyFromConfig(t *testing.T) {
	cfg := &Config{DataDir: "/var/lib/casreg", CLI: CLIConfig{BinaryDownload: CLIBinaryDownloadConfig{Dir: "/var/lib/casreg/cli"}}}
	applyConfigMap(cfg, map[string]any{"cli": map[string]any{"binary_download": map[string]any{
		"dir": "/srv/releases/cli", "require_auth": true,
	}}})
	if cfg.CLI.BinaryDownload.Dir != "/srv/releases/cli" || !cfg.CLI.BinaryDownload.RequireAuth {
		t.Fatalf("CLI binary configuration = %+v", cfg.CLI.BinaryDownload)
	}
}

func TestParseBoolOrDefaultAndPredicates(t *testing.T) {
	if got := ParseBoolOrDefault("test.invalid.bool", "invalid", true); !got {
		t.Fatal("invalid configured boolean should use its true default")
	}
	if !IsTruthy(" YES ") || !IsFalsy("NO") || IsTruthy("invalid") || IsFalsy("invalid") {
		t.Fatal("truthy/falsy predicates did not match the documented values")
	}
}

func TestJSONBoolUsesSharedBooleanValues(t *testing.T) {
	for _, input := range []string{`true`, `"affirmative"`, `"oui"`, `1`} {
		var value Bool
		if err := json.Unmarshal([]byte(input), &value); err != nil || !bool(value) {
			t.Errorf("JSON bool %s = %t, %v; want true", input, value, err)
		}
	}
	for _, input := range []string{`false`, `"negative"`, `"non"`, `0`} {
		var value Bool
		if err := json.Unmarshal([]byte(input), &value); err != nil || bool(value) {
			t.Errorf("JSON bool %s = %t, %v; want false", input, value, err)
		}
	}
	var invalid Bool
	if err := json.Unmarshal([]byte(`"maybe"`), &invalid); err == nil {
		t.Fatal("invalid JSON boolean was accepted")
	}
}

func TestApplyAdminSecuritySettingsPersistsDropInAndUpdatesRuntimeConfig(t *testing.T) {
	configDir := t.TempDir()
	if err := WriteAdminSecuritySettings(configDir, map[string]any{"security": map[string]any{"blocklists": map[string]any{"enabled": true}}}); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigDir: configDir, Server: ServerConfig{AdminPath: "administration"}, RateLimit: RateLimitConfig{Read: RateLimitClassConfig{Requests: 120, Window: time.Minute}}}
	patch := map[string]any{
		"admin_path": "control-panel",
		"rate_limit": map[string]any{"read": map[string]any{"requests": int64(240), "window": int64(300)}, "global_burst": int64(300)},
		"security":   map[string]any{"account_lockout": map[string]any{"soft_lock_attempts": int64(6)}},
		"hsts":       map[string]any{"enabled": true, "max_age": "63072000s", "include_subdomains": true, "preload": true},
	}
	if err := ApplyAdminSecuritySettings(cfg, patch); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.AdminPath != "control-panel" || cfg.RateLimit.Read.Requests != 240 || cfg.RateLimit.Read.Window != 5*time.Minute || cfg.RateLimit.GlobalBurst != 300 || cfg.Security.AccountLockout.SoftLockAttempts != 6 || !cfg.Web.HSTS.Enabled || cfg.Web.HSTS.MaxAgeSeconds != 63072000 || !cfg.Web.HSTS.IncludeSubdomains || !cfg.Web.HSTS.Preload {
		t.Fatalf("runtime security settings were not updated: %+v", cfg)
	}
	contents, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil || !strings.Contains(string(contents), "enabled: true") || !strings.Contains(string(contents), "global_burst: 300") || !strings.Contains(string(contents), "admin_path: control-panel") {
		t.Fatalf("security settings were not persisted without replacing prior values: contents=%s error=%v", contents, err)
	}
}

func TestAssignBoolUsesSharedBooleanValues(t *testing.T) {
	for _, test := range []struct {
		value any
		start bool
		want  bool
	}{{"oui", false, true}, {"negative", true, false}, {1, false, true}, {0, true, false}, {"invalid", true, true}} {
		values := map[string]any{"enabled": test.value}
		got := test.start
		assignBool(values, "enabled", &got)
		if got != test.want {
			t.Errorf("assignBool(%#v, %t) = %t; want %t", test.value, test.start, got, test.want)
		}
	}
}

func TestServerBooleanFlagsUseSharedParser(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	t.Setenv("CASREG_DEBUG", "")
	t.Setenv("CASREG_DAEMONIZE", "")
	cfg, err := Load([]string{"--config", configDir, "--debug=oui", "--daemon=enabled", "--i2p=hai"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.Debug || cfg.LogLevel != "debug" || !cfg.Daemon || !cfg.I2P {
		t.Fatalf("extended boolean flags were not applied: debug=%t daemon=%t i2p=%t", cfg.Server.Debug, cfg.Daemon, cfg.I2P)
	}
	cfg, err = Load([]string{"--config", configDir, "--debug=invalid", "--daemon=invalid", "--i2p=invalid"})
	if err != nil {
		t.Fatalf("invalid configuration boolean flags should use defaults: %v", err)
	}
	if cfg.Server.Debug || cfg.Daemon || cfg.I2P {
		t.Fatalf("invalid configuration boolean flags did not use defaults: debug=%t daemon=%t i2p=%t", cfg.Server.Debug, cfg.Daemon, cfg.I2P)
	}
	if _, err := Load([]string{"--help=invalid"}); err == nil {
		t.Fatal("invalid help boolean flag was accepted")
	}
}

func TestDebugModeAndFlagPrecedence(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	t.Setenv("MODE", "debug")
	t.Setenv("DEBUG", "")
	cfg, err := Load([]string{"--config", configDir})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.Debug || cfg.DebugExplicit {
		t.Fatalf("debug mode default = enabled:%t explicit:%t; want enabled and implicit", cfg.Server.Debug, cfg.DebugExplicit)
	}

	t.Setenv("DEBUG", "false")
	cfg, err = Load([]string{"--config", configDir, "--mode", "debug"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Mode != "debug" || cfg.Server.Debug || !cfg.DebugExplicit {
		t.Fatalf("explicit DEBUG=false was overridden by mode: mode=%q enabled=%t explicit=%t", cfg.Server.Mode, cfg.Server.Debug, cfg.DebugExplicit)
	}

	t.Setenv("MODE", "production")
	t.Setenv("DEBUG", "true")
	cfg, err = Load([]string{"--config", configDir, "--debug=false"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Debug || !cfg.DebugExplicit {
		t.Fatalf("explicit --debug=false was overridden by environment: enabled=%t explicit=%t", cfg.Server.Debug, cfg.DebugExplicit)
	}

	cfg, err = Load([]string{"--config", configDir, "--debug=true"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.Debug || !cfg.DebugExplicit {
		t.Fatalf("explicit --debug=true was ignored: enabled=%t explicit=%t", cfg.Server.Debug, cfg.DebugExplicit)
	}
}

func TestLoadDefaultsAndEnvironment(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	for _, key := range []string{
		"CASREG_CONFIG_DIR", "CASREG_API_VERSION", "CASREG_ADMIN_PATH", "CASREG_HOST", "MODE", "CASREG_HEALTHZ_ROOT_ENABLED",
		"CASREG_PORT", "CASREG_BASE_URL", "CASREG_DEBUG", "CASREG_DATABASE_TYPE",
		"CASREG_STORAGE_BACKEND", "CASREG_CORS_ALLOWED_ORIGINS", "CASREG_SMTP_ENABLED", "CASREG_USERS_ENABLED", "CASREG_USERS_REGISTRATION_MODE", "PORT", "LISTEN",
		"CASREG_USERS_REGISTRATION_REQUIRE_EMAIL_VERIFICATION", "CASREG_EMAIL_VERIFY_TTL", "CASREG_PASSWORD_RESET_TTL", "CASREG_METRICS_INCLUDE_SYSTEM", "CASREG_METRICS_INCLUDE_RUNTIME",
		"CASREG_USERS_REGISTRATION_ALLOWED_DOMAINS", "CASREG_USERS_REGISTRATION_BLOCKED_DOMAINS", "CASREG_ORGS_ENABLED", "CASREG_ORGS_CREATION_MODE",
		"CASREG_TOR_BINARY", "CASREG_TOR_EXPOSE", "CASREG_TOR_CONTACT_EMAIL", "CASREG_TOR_USE_NETWORK", "CASREG_TOR_ALLOW_USER_PREFERENCE", "CASREG_TOR_MAX_CIRCUITS", "CASREG_TOR_STARTUP_TIMEOUT", "CASREG_TOR_CIRCUIT_TIMEOUT", "CASREG_TOR_BOOTSTRAP_TIMEOUT", "CASREG_TOR_SAFE_LOGGING", "CASREG_TOR_MAX_STREAMS_PER_CIRCUIT", "CASREG_TOR_CLOSE_CIRCUIT_ON_STREAM_LIMIT", "CASREG_TOR_BANDWIDTH_RATE", "CASREG_TOR_BANDWIDTH_BURST", "CASREG_TOR_MAX_MONTHLY_BANDWIDTH", "CASREG_TOR_NUM_INTRO_POINTS", "CASREG_TOR_VIRTUAL_PORT",
		"DATABASE_DRIVER", "DATABASE_URL", "CACHE_URL",
		"CASREG_PASSWORD_MIN_LENGTH", "CASREG_PASSWORD_REQUIRE_UPPERCASE", "CASREG_PASSWORD_REQUIRE_LOWERCASE", "CASREG_PASSWORD_REQUIRE_NUMBER", "CASREG_PASSWORD_REQUIRE_SPECIAL", "CASREG_PASSWORD_MAX_AGE_DAYS", "CASREG_PASSWORD_HISTORY_COUNT",
		"CASREG_COMPLIANCE_GDPR", "CASREG_COMPLIANCE_CCPA", "CASREG_COMPLIANCE_HIPAA", "CASREG_COMPLIANCE_SOC2", "CASREG_COMPLIANCE_PCI_DSS", "CASREG_COMPLIANCE_ISO27001", "CASREG_COMPLIANCE_FEDRAMP", "CASREG_COMPLIANCE_LGPD", "CASREG_COMPLIANCE_PIPEDA", "CASREG_COMPLIANCE_APPI", "CASREG_COMPLIANCE_PDPA",
		"PUBLIC_ORIGIN", "CASREG_PUBLIC_ORIGIN", "CASREG_DAEMONIZE", "CASREG_PIDFILE_ENABLED",
		"DATA_DIR", "CACHE_DIR", "DATABASE_DIR", "LOG_DIR", "BACKUP_DIR", "PID_FILE",
	} {
		t.Setenv(key, "")
	}
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.URLDetection != (URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}) {
		t.Fatalf("URL detection defaults = %+v", cfg.Server.URLDetection)
	}
	cfg.Server.URLDetection.MinSamples = 0
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "server.url_detection.min_samples") {
		t.Fatalf("invalid URL detection validation error = %v", err)
	}
	if !cfg.Web.HSTS.IncludeSubdomains {
		t.Fatal("HSTS include_subdomains default is disabled")
	}
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 || cfg.Server.Mode != "production" || cfg.Server.HealthzRootEnabled || cfg.Database.Type != "sqlite" || cfg.Storage.Backend != "local" || !cfg.Users.Enabled || cfg.Users.RegistrationMode != "open" || !cfg.Users.RequireEmailVerification || !cfg.Organizations.Enabled || cfg.Organizations.CreationMode != "open" || cfg.Auth.EmailVerifyTTL != 48*time.Hour || cfg.Auth.PasswordResetTTL != time.Hour || cfg.Security.Password.MinLength != 8 {
		t.Fatalf("unexpected defaults: server=%+v database=%+v storage=%+v", cfg.Server, cfg.Database, cfg.Storage)
	}
	if IsApplicationContainer() && cfg.Server.Port != 80 {
		t.Fatalf("application-container port = %d, want 80", cfg.Server.Port)
	}
	if !cfg.Privacy.Consent.ShowUntilAcknowledged || !cfg.Privacy.Consent.ShowPreferences || !cfg.Privacy.Cookies.PreferencesEnabled || !cfg.Privacy.Cookies.AnalyticsEnabled || cfg.Privacy.Consent.Message != "" || cfg.Privacy.Consent.MessageIfSold != "" {
		t.Fatalf("unexpected consent defaults: %+v", cfg.Privacy)
	}
	if !cfg.Server.Metrics.Enabled || !cfg.Server.Metrics.RootEnabled || cfg.Server.Metrics.AllowUnauthenticated || !cfg.Server.Metrics.IncludeSystem || !cfg.Server.Metrics.IncludeRuntime {
		t.Fatalf("unexpected metrics defaults: %+v", cfg.Server.Metrics)
	}
	if cfg.Server.Tor.Binary != "" || cfg.Server.Tor.Expose || cfg.Server.Tor.ContactEmail != "" || cfg.Server.Tor.UseNetwork || !cfg.Server.Tor.AllowUserPreference || cfg.Server.Tor.MaxCircuits != 32 || cfg.Server.Tor.StartupTimeout != 60 || cfg.Server.Tor.CircuitTimeout != 60 || cfg.Server.Tor.BootstrapTimeout != 180 || !cfg.Server.Tor.SafeLogging || cfg.Server.Tor.MaxStreamsPerCircuit != 100 || !cfg.Server.Tor.CloseCircuitOnStreamLimit || cfg.Server.Tor.BandwidthRate != "1 MB" || cfg.Server.Tor.BandwidthBurst != "2 MB" || cfg.Server.Tor.MaxMonthlyBandwidth != "100 GB" || cfg.Server.Tor.NumIntroPoints != 3 || cfg.Server.Tor.VirtualPort != 80 {
		t.Fatalf("unexpected Tor defaults: %+v", cfg.Server.Tor)
	}
	if !operatorTokenPattern.MatchString(cfg.Security.OperatorToken) {
		t.Fatalf("operator token does not match the required format: %q", cfg.Security.OperatorToken)
	}
	if cfg.Server.Metrics.PrometheusToken == "" || cfg.Server.Metrics.GrafanaToken == "" || cfg.Server.Metrics.LokiToken == "" || cfg.Server.Metrics.PrometheusToken == cfg.Server.Metrics.GrafanaToken || cfg.Server.Metrics.GrafanaToken == cfg.Server.Metrics.LokiToken {
		t.Fatalf("metrics service tokens were not independently generated: %+v", cfg.Server.Metrics)
	}
	prometheusToken := cfg.Server.Metrics.PrometheusToken
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), cfg.Server.Metrics.PrometheusToken) || !strings.Contains(string(secrets), cfg.Server.Metrics.GrafanaToken) || !strings.Contains(string(secrets), cfg.Server.Metrics.LokiToken) {
		t.Fatalf("metrics tokens were not persisted in secrets.yml: %v", err)
	}
	info, err := os.Stat(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.yml permissions = %v; want 0600", info.Mode().Perm())
	}
	t.Setenv("PORT", "9443")
	t.Setenv("DEBUG", "yes")
	t.Setenv("MODE", "development")
	t.Setenv("CASREG_HEALTHZ_ROOT_ENABLED", "true")
	t.Setenv("CASREG_CORS_ALLOWED_ORIGINS", "https://registry.example.com, http://localhost:8080")
	t.Setenv("CASREG_USERS_REGISTRATION_REQUIRE_EMAIL_VERIFICATION", "false")
	t.Setenv("CASREG_EMAIL_VERIFY_TTL", "24h")
	t.Setenv("CASREG_PASSWORD_RESET_TTL", "2h")
	t.Setenv("CASREG_USERS_REGISTRATION_ALLOWED_DOMAINS", "example.org, example.net")
	t.Setenv("CASREG_USERS_REGISTRATION_BLOCKED_DOMAINS", "disposable.test")
	t.Setenv("CASREG_ORGS_ENABLED", "false")
	t.Setenv("CASREG_ORGS_CREATION_MODE", "admin_only")
	t.Setenv("CASREG_PASSWORD_MIN_LENGTH", "10")
	t.Setenv("CASREG_PASSWORD_REQUIRE_SPECIAL", "true")
	t.Setenv("CASREG_TOR_USE_NETWORK", "true")
	t.Setenv("CASREG_TOR_MAX_CIRCUITS", "64")
	cfg, err = Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Metrics.PrometheusToken != prometheusToken || cfg.Server.Metrics.GrafanaToken == "" || cfg.Server.Metrics.LokiToken == "" {
		t.Fatal("metrics service tokens did not remain stable across configuration reload")
	}
	if cfg.ConfigDir != configDir || cfg.Server.Port != 9443 || cfg.Server.Mode != "development" || cfg.Server.HealthzRootEnabled || !cfg.Server.Debug {
		t.Fatalf("environment configuration was not applied: %+v", cfg)
	}
	if cfg.Server.WebCORS != "*" {
		t.Fatalf("non-contract CASREG environment override was applied: web.cors=%q", cfg.Server.WebCORS)
	}
	if !cfg.Users.RequireEmailVerification || cfg.Auth.EmailVerifyTTL != 48*time.Hour || cfg.Auth.PasswordResetTTL != time.Hour {
		t.Fatalf("non-contract CASREG environment override was applied: users=%+v auth=%+v", cfg.Users, cfg.Auth)
	}
	if cfg.Security.Password.MinLength != 8 || cfg.Security.Password.RequireSpecial {
		t.Fatalf("non-contract CASREG password override was applied: %+v", cfg.Security.Password)
	}
	if cfg.Server.Tor.UseNetwork || cfg.Server.Tor.MaxCircuits != 32 {
		t.Fatalf("non-contract CASREG Tor override was applied: %+v", cfg.Server.Tor)
	}
	if !cfg.Organizations.Enabled || cfg.Organizations.CreationMode != "open" {
		t.Fatalf("non-contract CASREG organization override was applied: %+v", cfg.Organizations)
	}
	if len(cfg.Users.AllowedEmailDomains) != 0 || len(cfg.Users.BlockedEmailDomains) != 0 {
		t.Fatalf("non-contract CASREG registration override was applied: %+v", cfg.Users)
	}
}

func TestServerProcessSettingsLoadAndPersist(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  daemonize: true\n  pidfile: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CASREG_DAEMONIZE", "")
	t.Setenv("CASREG_PIDFILE_ENABLED", "")
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.Daemonize || cfg.Server.PIDFileEnabled {
		t.Fatalf("process settings = daemonize %t, pidfile %t", cfg.Server.Daemonize, cfg.Server.PIDFileEnabled)
	}
	if err := WriteSetupConfig(dir, map[string]any{"server": map[string]any{"daemonize": false, "pidfile": true}}, nil); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Daemonize || !cfg.Server.PIDFileEnabled {
		t.Fatalf("updated process settings = daemonize %t, pidfile %t", cfg.Server.Daemonize, cfg.Server.PIDFileEnabled)
	}
}

func TestDNTOptInLoadsFromCanonicalConfigPath(t *testing.T) {
	dir := t.TempDir()
	config := "web:\n  headers:\n    honor_dnt: true\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Web.Headers.HonorDNT {
		t.Fatal("web.headers.honor_dnt was not loaded")
	}
}

func TestWritePrivacySettingsWritesBaseFileAndMerges(t *testing.T) {
	dir := t.TempDir()
	if err := WritePrivacySettings(dir, map[string]any{"consent": map[string]any{"message": "Review the privacy notice."}}); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivacySettings(dir, map[string]any{"data": map[string]any{"sold": true}}); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "server.yml")
	contents, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"message: Review the privacy notice.", "sold: true"} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("privacy file missing %q: %s", expected, contents)
		}
	}
	info, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("privacy file mode=%04o, want 0600", info.Mode().Perm())
	}
}

func TestWriteURLDetectionSettingsReloadsEffectiveValues(t *testing.T) {
	dir := t.TempDir()
	if err := WriteURLDetectionSettings(dir, map[string]any{
		"public_origin": "http://127.0.0.1:8080",
		"url_detection": map[string]any{
			"learning": false, "min_samples": 5, "sample_window": "2m", "log_changes": false, "live_reload": false,
		},
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.PublicOrigin != "http://127.0.0.1:8080" {
		t.Fatalf("public origin = %q", cfg.Server.PublicOrigin)
	}
	want := URLDetectionConfig{Learning: false, MinSamples: 5, SampleWindow: 2 * time.Minute, LogChanges: false, LiveReload: false}
	if cfg.Server.URLDetection != want {
		t.Fatalf("URL detection config = %+v, want %+v", cfg.Server.URLDetection, want)
	}
}

func TestWriteComplianceStandardMergesCanonicalPrivacyFile(t *testing.T) {
	dir := t.TempDir()
	if err := WritePrivacySettings(dir, map[string]any{"consent": map[string]any{"message": "Review the privacy notice."}}); err != nil {
		t.Fatal(err)
	}
	if err := WriteComplianceStandard(dir, "gdpr", true); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "server.yml")
	values, ok := readConfigMap(filename)
	if !ok {
		t.Fatal("privacy.yml could not be read after compliance update")
	}
	if got := getPath(values, "server", "compliance", "gdpr"); got != true {
		t.Fatalf("server.compliance.gdpr = %#v, want true", got)
	}
	if got := getPath(values, "server", "privacy", "consent", "message"); got != "Review the privacy notice." {
		t.Fatalf("existing privacy settings were lost: %#v", got)
	}
	if err := WriteComplianceStandard(dir, "unknown", true); err == nil {
		t.Fatal("unsupported compliance standard was accepted")
	}
}

func TestWriteSetupConfigPreservesExistingBrandingAndServerValues(t *testing.T) {
	dir := t.TempDir()
	brandingDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(brandingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte("server:\n  host: 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	brandingPath := filepath.Join(brandingDir, "branding.yml")
	if err := os.WriteFile(brandingPath, []byte("server:\n  branding:\n    title: Old title\n    tagline: Existing tagline\n    description: Existing description\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSetupConfig(dir, map[string]any{"server": map[string]any{"mode": "production"}}, map[string]any{"server": map[string]any{"branding": map[string]any{"title": "New title"}}}); err != nil {
		t.Fatal(err)
	}
	branding, err := os.ReadFile(brandingPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"title: New title", "tagline: Existing tagline", "description: Existing description"} {
		if !strings.Contains(string(branding), expected) {
			t.Errorf("branding output missing %q: %s", expected, branding)
		}
	}
	serverConfig, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"host: 127.0.0.1", "mode: production"} {
		if !strings.Contains(string(serverConfig), expected) {
			t.Errorf("server output missing %q: %s", expected, serverConfig)
		}
	}
}

func TestConfigurationWriteUpdatesWinningSourceAndPreservesComments(t *testing.T) {
	directory := t.TempDir()
	dropDirectory := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	base := "# Keep base comments\nserver:\n  update:\n    branch: stable\n"
	winning := "# Keep operator comments\nserver:\n  update:\n    branch: beta # keep inline note\n"
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	winningPath := filepath.Join(dropDirectory, "20-updates.yml")
	if err := os.WriteFile(winningPath, []byte(winning), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteUpdateBranch(directory, "devel"); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(winningPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# Keep operator comments", "branch: devel # keep inline note"} {
		if !strings.Contains(string(updated), expected) {
			t.Errorf("winning source lost %q: %s", expected, updated)
		}
	}
	baseAfter, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil || string(baseAfter) != base {
		t.Fatalf("lower source changed: contents=%s error=%v", baseAfter, err)
	}
	entries, err := os.ReadDir(dropDirectory)
	if err != nil || len(entries) != 1 || entries[0].Name() != "20-updates.yml" {
		t.Fatalf("configuration writer created an unexpected drop-in: entries=%v error=%v", entries, err)
	}
}

func TestInitOnlyEnvironmentSeedsFirstRunAndIsIgnoredLater(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("APPLICATION_NAME", "First name")
	t.Setenv("APPLICATION_TAGLINE", "First tagline")
	first, err := LoadFromDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if first.Application.Name != "First name" || first.Application.Tagline != "First tagline" {
		t.Fatalf("first-run branding seed = %+v", first.Application)
	}
	t.Setenv("APPLICATION_NAME", "Changed name")
	second, err := LoadFromDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if second.Application.Name != "First name" || second.Application.Tagline != "First tagline" {
		t.Fatalf("later init-only environment replaced saved values: %+v", second.Application)
	}
}

func TestWriteOverlayConfigPersistsOnlyTheSelectedOverlay(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	torPath := filepath.Join(dropDir, "tor.yml")
	if err := os.WriteFile(torPath, []byte("server:\n  tor:\n    expose: false\n    contact_email: operator@example.test\n    future_setting: retained\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := TorConfig{Expose: true, ContactEmail: "security@example.test", UseNetwork: true}
	if err := WriteOverlayConfig(dir, "tor", settings); err != nil {
		t.Fatal(err)
	}
	values, valid := readConfigMap(torPath)
	if !valid {
		t.Fatal("persisted Tor drop-in is not valid YAML")
	}
	if got := getPath(values, "server", "tor", "expose"); got != true {
		t.Fatalf("server.tor.expose = %#v, want true", got)
	}
	if got := getPath(values, "server", "tor", "contact_email"); got != "security@example.test" {
		t.Fatalf("server.tor.contact_email = %#v", got)
	}
	baseValues, valid := readConfigMap(filepath.Join(dir, "server.yml"))
	if !valid || getPath(baseValues, "server", "tor", "use_network") != true {
		t.Fatalf("new setting was not written to server.yml: %#v", baseValues)
	}
	if got := getPath(values, "server", "tor", "future_setting"); got != "retained" {
		t.Fatalf("overlay update discarded an unrelated existing setting: %#v", got)
	}
	if err := WriteOverlayConfig(dir, "smtp", settings); err == nil {
		t.Fatal("unsupported overlay name was accepted")
	}
	if _, err := os.Stat(filepath.Join(dropDir, "i2p.yml")); !os.IsNotExist(err) {
		t.Fatalf("unselected overlay file was unexpectedly created: %v", err)
	}
}

func TestWriteSSLSettingsEncryptsCredentialsAndRestoresOnFailure(t *testing.T) {
	directory := t.TempDir()
	keyBytes := make([]byte, 32)
	copy(keyBytes, []byte("01234567890123456789012345678901"))
	key := base64.StdEncoding.EncodeToString(keyBytes)
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  security:\n    encryption_key: "+key+"\n    encryption_key_version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(directory, "server.yml")
	originalServer := []byte("server: [broken\n")
	if err := os.WriteFile(serverPath, originalServer, 0o600); err != nil {
		t.Fatal(err)
	}
	originalSecrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteSSLSettings(directory, key, map[string]any{"enabled": true}, map[string]string{"CF_DNS_API_TOKEN": "private-dns-token"}, true); err == nil {
		t.Fatal("invalid server.yml unexpectedly accepted")
	}
	rolledBackSecrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	rolledBackServer, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(rolledBackSecrets) != string(originalSecrets) || string(rolledBackServer) != string(originalServer) {
		t.Fatal("SSL settings failure did not restore both configuration files")
	}
	if err := os.WriteFile(serverPath, []byte("server:\n  ssl:\n    letsencrypt:\n      enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSSLSettings(directory, key, map[string]any{"letsencrypt": map[string]any{"domains": []string{"registry.example.com"}}}, map[string]string{"CF_DNS_API_TOKEN": "private-dns-token"}, true); err != nil {
		t.Fatal(err)
	}
	storedSecrets, valid := readConfigMap(secretsPath)
	if !valid {
		t.Fatal("secrets.yml is invalid after the SSL update")
	}
	storedCredential := getPath(storedSecrets, "server", "ssl", "letsencrypt", "dns_credentials", "CF_DNS_API_TOKEN").(string)
	if strings.Contains(storedCredential, "private-dns-token") || !strings.HasPrefix(storedCredential, "enc:v1:") {
		t.Fatal("DNS credential was not encrypted at rest")
	}
	decoded, err := decryptConfigSecret(key, storedCredential)
	if err != nil || decoded != "private-dns-token" {
		t.Fatalf("stored DNS credential decrypt=%q error=%v", decoded, err)
	}
	storedServer, valid := readConfigMap(serverPath)
	if !valid || getPath(storedServer, "server", "ssl", "letsencrypt", "domains") == nil {
		t.Fatal("Let’s Encrypt domains were not persisted")
	}
}

func TestWriteEmailSettingsKeepsPasswordInSecretsFile(t *testing.T) {
	directory := t.TempDir()
	password := "smtp-private-value"
	settings := map[string]any{
		"smtp": map[string]any{"host": "smtp.example.com", "port": 587, "tls": "starttls"},
		"from": map[string]any{"email": "robot@example.test"},
	}
	if err := WriteEmailSettings(directory, settings, &password); err != nil {
		t.Fatal(err)
	}
	area, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(area), password) || !strings.Contains(string(area), "smtp.example.com") {
		t.Fatal("email area file contains a secret or omits its SMTP settings")
	}
	secretsPath := filepath.Join(directory, "secrets.yml")
	secrets, valid := readConfigMap(secretsPath)
	if !valid || getPath(secrets, "server", "notifications", "email", "smtp", "password") != password {
		t.Fatal("SMTP password was not stored in secrets.yml")
	}
	if err := WriteEmailSettings(directory, settings, nil); err != nil {
		t.Fatal(err)
	}
	secrets, valid = readConfigMap(secretsPath)
	if !valid || getPath(secrets, "server", "notifications", "email", "smtp", "password") != password {
		t.Fatal("omitting the password did not preserve the stored secret")
	}
	empty := ""
	if err := WriteEmailSettings(directory, settings, &empty); err != nil {
		t.Fatal(err)
	}
	secrets, valid = readConfigMap(secretsPath)
	if !valid || getPath(secrets, "server", "notifications", "email", "smtp", "password") != "" {
		t.Fatal("an empty password did not clear the stored secret")
	}
}

func TestValidateServerMode(t *testing.T) {
	cfg := Config{Server: ServerConfig{Mode: "development", Port: 8080, APIVersion: "v1", AdminPath: "administration"}, Database: DatabaseConfig{Type: "sqlite"}, Storage: StorageConfig{Backend: "local"}, Users: UsersConfig{RegistrationMode: "open"}, Auth: AuthConfig{EmailVerifyTTL: time.Hour, PasswordResetTTL: time.Hour}}
	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate rejected development mode: %v", err)
	}
	cfg.Server.Mode = "staging"
	if err := Validate(&cfg); err == nil {
		t.Fatal("Validate accepted unsupported server mode")
	}
}

func TestApplyConfigMapHealthzRootAlias(t *testing.T) {
	cfg := &Config{}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{"healthz": map[string]any{"root": map[string]any{"enabled": true}}}})
	if !cfg.Server.HealthzRootEnabled {
		t.Fatal("server.healthz.root.enabled was not applied")
	}
}

func TestApplyConfigMapOrganizationFeature(t *testing.T) {
	cfg := &Config{}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{"orgs": map[string]any{"enabled": true, "creation": map[string]any{"mode": "admin_only"}}}})
	if !cfg.Organizations.Enabled || cfg.Organizations.CreationMode != "admin_only" {
		t.Fatalf("organization settings were not applied: %+v", cfg.Organizations)
	}
}

func TestValidateOrganizationCreationMode(t *testing.T) {
	newConfig := func() *Config {
		return &Config{Server: ServerConfig{Mode: "production", Port: 8080, APIVersion: "v1", AdminPath: "administration"}, Database: DatabaseConfig{Type: "sqlite"}, Storage: StorageConfig{Backend: "local"}, Users: UsersConfig{RegistrationMode: "open"}, Organizations: OrganizationsConfig{CreationMode: "open"}, Auth: AuthConfig{EmailVerifyTTL: time.Hour, PasswordResetTTL: time.Hour}}
	}
	for _, mode := range []string{"open", "invite", "admin_only", "disabled"} {
		cfg := newConfig()
		cfg.Organizations.CreationMode = mode
		if err := Validate(cfg); err != nil {
			t.Errorf("Validate rejected organization creation mode %q: %v", mode, err)
		}
	}
	cfg := newConfig()
	cfg.Organizations.CreationMode = "anyone"
	if err := Validate(cfg); err == nil {
		t.Fatal("Validate accepted an unsupported organization creation mode")
	}
}

func TestParsePortSpecSupportsSingleAndDualListeners(t *testing.T) {
	tests := []struct {
		name      string
		value     any
		httpPort  int
		httpsPort int
		wantError bool
	}{
		{name: "integer", value: 8090, httpPort: 8090},
		{name: "single string", value: "8443", httpPort: 8443},
		{name: "dual string", value: "8090,8443", httpPort: 8090, httpsPort: 8443},
		{name: "standard ports", value: "80,443", httpPort: 80, httpsPort: 443},
		{name: "duplicate", value: "8090,8090", wantError: true},
		{name: "too many", value: "80,443,8443", wantError: true},
		{name: "zero", value: "0", wantError: true},
		{name: "out of range", value: "65536", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			httpPort, httpsPort, err := ParsePortSpec(test.value)
			if (err != nil) != test.wantError {
				t.Fatalf("ParsePortSpec(%v) error = %v, wantError %t", test.value, err, test.wantError)
			}
			if err == nil && (httpPort != test.httpPort || httpsPort != test.httpsPort) {
				t.Fatalf("ParsePortSpec(%v) = (%d, %d), want (%d, %d)", test.value, httpPort, httpsPort, test.httpPort, test.httpsPort)
			}
		})
	}
}

func TestApplyConfigMapLoadsDualPortsAndTLSSettings(t *testing.T) {
	cfg := &Config{}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{
		"fqdn": "registry.example.com",
		"port": "80,443",
		"ssl":  map[string]any{"enabled": true},
	}})
	if cfg.Server.FQDN != "registry.example.com" || cfg.Server.Port != 80 || cfg.Server.HTTPSPort != 443 || !cfg.Server.SSLEnabled {
		t.Fatalf("server bind settings were not loaded: %+v", cfg.Server)
	}
}

func TestLoadFromDirReadsDualPortConfiguration(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("PORT", "")
	t.Setenv("CASREG_PORT", "")
	t.Setenv("CASREG_SSL_ENABLED", "")
	t.Setenv("CASREG_FQDN", "")
	t.Setenv("CASREG_LETSENCRYPT_ENABLED", "")
	t.Setenv("CASREG_LETSENCRYPT_EMAIL", "")
	t.Setenv("CASREG_LETSENCRYPT_CHALLENGE", "")
	t.Setenv("CASREG_LETSENCRYPT_STAGING", "")
	t.Setenv("CASREG_LETSENCRYPT_DNS_PROVIDER", "")
	t.Setenv("CASREG_LETSENCRYPT_DOMAINS", "")
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  fqdn: images.example.com\n  port: \"80,443\"\n  ssl:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.FQDN != "images.example.com" || cfg.Server.Port != 80 || cfg.Server.HTTPSPort != 443 || !cfg.Server.SSLEnabled {
		t.Fatalf("dual-port configuration = %+v", cfg.Server)
	}
}

func TestLoadAcceptsDualPortFlagAndEnvironmentOverride(t *testing.T) {
	directory := t.TempDir()
	t.Setenv("PORT", "")
	t.Setenv("CASREG_PORT", "")
	cfg, err := Load([]string{"--config", directory, "--port", "8080,8443"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 8080 || cfg.Server.HTTPSPort != 8443 {
		t.Fatalf("dual-port CLI override = (%d, %d), want (8080, 8443)", cfg.Server.Port, cfg.Server.HTTPSPort)
	}
	t.Setenv("PORT", "8090,9443")
	cfg, err = Load([]string{"--config", directory})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 8090 || cfg.Server.HTTPSPort != 9443 {
		t.Fatalf("dual-port environment override = (%d, %d), want (8090, 9443)", cfg.Server.Port, cfg.Server.HTTPSPort)
	}
}

func TestPasswordPolicyConfigAndComplianceMinimums(t *testing.T) {
	cfg := &Config{Security: SecurityConfig{Password: PasswordPolicyConfig{MinLength: 8}}}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{
		"security": map[string]any{"password": map[string]any{
			"min_length": 10, "require_uppercase": true, "require_lowercase": true,
			"require_number": true, "require_special": true, "max_age_days": 45,
			"history_count": 5,
		}},
		"compliance": map[string]any{"pci_dss": true},
	}})
	sanitizeConfiguration(cfg)
	if cfg.Security.Password.MinLength != 12 || cfg.Security.Password.MaxAgeDays != 90 || cfg.Security.Password.HistoryCount != 12 {
		t.Fatalf("compliance minimums were not applied: %+v", cfg.Security.Password)
	}
	if !cfg.Security.Password.RequireUppercase || !cfg.Security.Password.RequireLowercase || !cfg.Security.Password.RequireNumber || !cfg.Security.Password.RequireSpecial {
		t.Fatalf("compliance complexity requirements were not applied: %+v", cfg.Security.Password)
	}
	if !cfg.Compliance.PCIDSS {
		t.Fatal("server.compliance.pci_dss was not loaded")
	}
}

func TestApplyConfigMapApplicationIdentityAndTimezone(t *testing.T) {
	cfg := &Config{}
	applyConfigMap(cfg, map[string]any{
		"server": map[string]any{
			"branding": map[string]any{"title": "Image Harbor", "tagline": "Self-hosted image catalog", "description": "Browse container images."},
			"timezone": "Europe/Berlin",
		},
	})
	if cfg.Application.Name != "Image Harbor" || cfg.Application.Tagline != "Self-hosted image catalog" || cfg.Application.Description != "Browse container images." || cfg.Server.Timezone != "Europe/Berlin" {
		t.Fatalf("application setup settings were not applied: application=%+v server=%+v", cfg.Application, cfg.Server)
	}
}

func TestApplyConfigMapContactDetails(t *testing.T) {
	cfg := &Config{}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{"contact": map[string]any{
		"general": map[string]any{"name": "Support", "email": "help@example.test"},
		"dpo":     map[string]any{"name": "Privacy Officer", "email": "privacy@example.test"},
	}}})
	if cfg.Contact.General.Name != "Support" || cfg.Contact.General.Email != "help@example.test" || cfg.Contact.DPO.Name != "Privacy Officer" || cfg.Contact.DPO.Email != "privacy@example.test" {
		t.Fatalf("contact config was not applied: %+v", cfg.Contact)
	}
}

func TestApplyConfigMapPrivacyAndLanguages(t *testing.T) {
	cfg := &Config{}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{
		"privacy": map[string]any{"data": map[string]any{"sold": true}},
		"i18n":    map[string]any{"default_language": "fr", "available_languages": []any{"en", "fr"}},
	}})
	if !cfg.Privacy.DataSold || cfg.I18n.DefaultLanguage != "fr" || len(cfg.I18n.AvailableLanguages) != 2 || cfg.I18n.AvailableLanguages[1] != "fr" {
		t.Fatalf("privacy/i18n config not applied: privacy=%+v i18n=%+v", cfg.Privacy, cfg.I18n)
	}
}

func TestValidateI18nConfigUsesRegisteredRequiredLanguages(t *testing.T) {
	cfg := &Config{I18n: I18nConfig{DefaultLanguage: "unsupported"}}
	if err := validateI18nConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.I18n.DefaultLanguage != "en" || len(cfg.I18n.AvailableLanguages) != 6 {
		t.Fatalf("i18n defaults = %#v", cfg.I18n)
	}

	cfg.I18n.AvailableLanguages = []string{"en", "es", "fr", "de", "it"}
	if err := validateI18nConfig(cfg); err == nil {
		t.Fatal("configuration without the required Arabic locale was accepted")
	}
	cfg.I18n.AvailableLanguages = []string{"en", "es", "fr", "ar", "de", "it", "zz"}
	if err := validateI18nConfig(cfg); err == nil {
		t.Fatal("unsupported locale was accepted")
	}
	cfg.I18n.AvailableLanguages = []string{"en", "es", "fr", "ar", "de", "it", "fr"}
	if err := validateI18nConfig(cfg); err == nil {
		t.Fatal("duplicate locale was accepted")
	}
}

func TestNullStoragePathIsRemovedForLowerLayerFallback(t *testing.T) {
	cases := []struct {
		name string
		path []string
	}{
		{name: "server storage", path: []string{"server", "storage", "path"}},
		{name: "legacy storage", path: []string{"storage", "path"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Storage: StorageConfig{Path: "/lower-layer/path"}}
			values := map[string]any{
				"server": map[string]any{
					"storage": map[string]any{"path": nil},
				},
			}
			if tc.name == "legacy storage" {
				values = map[string]any{"storage": map[string]any{"path": nil}}
			}
			removeEmptyConfigValues(values, nil)
			if pathExists(values, tc.path...) {
				t.Fatalf("null storage path was not removed: %#v", values)
			}
			if cfg.Storage.Path != "/lower-layer/path" {
				t.Fatalf("lower-layer storage path changed: %q", cfg.Storage.Path)
			}
		})
	}
}

func TestPublicOriginValidation(t *testing.T) {
	base := Config{Server: ServerConfig{Port: 8080, APIVersion: "v1", AdminPath: "administration", URLDetection: URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}}, Database: DatabaseConfig{Type: "sqlite"}, Storage: StorageConfig{Backend: "local"}, Users: UsersConfig{Enabled: true, RegistrationMode: "open"}, Auth: AuthConfig{EmailVerifyTTL: 48 * time.Hour, PasswordResetTTL: time.Hour}}
	for _, value := range []string{"http://registry.example.com", "https://registry.example.com/path", "https://user@registry.example.com", "http://192.0.2.1"} {
		cfg := base
		cfg.Server.PublicOrigin = value
		if err := Validate(&cfg); err == nil {
			t.Errorf("Validate accepted invalid public origin %q", value)
		}
	}
	base.Server.PublicOrigin = "https://registry.example.com"
	if err := Validate(&base); err != nil {
		t.Fatalf("Validate rejected valid public origin: %v", err)
	}
	for _, value := range []string{"http://localhost:8080", "http://127.0.0.1", "http://192.168.1.20", "http://service.internal", "http://example.onion"} {
		base.Server.PublicOrigin = value
		if err := Validate(&base); err != nil {
			t.Errorf("Validate rejected private/overlay origin %q: %v", value, err)
		}
	}
}

func TestRegistrationEmailDomainValidation(t *testing.T) {
	base := Config{Server: ServerConfig{Port: 8080, APIVersion: "v1", AdminPath: "administration", URLDetection: URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}}, Database: DatabaseConfig{Type: "sqlite"}, Storage: StorageConfig{Backend: "local"}, Users: UsersConfig{Enabled: true, RegistrationMode: "open"}, Auth: AuthConfig{EmailVerifyTTL: 48 * time.Hour, PasswordResetTTL: time.Hour}}
	base.Users.AllowedEmailDomains = []string{"example.test", "sub.example.com"}
	base.Users.BlockedEmailDomains = []string{"disposable.test"}
	if err := Validate(&base); err != nil {
		t.Fatalf("Validate rejected valid registration domains: %v", err)
	}
	for _, value := range []string{"", "https://example.test", "example.test/path", "user@example.test", "bad domain"} {
		cfg := base
		cfg.Users.AllowedEmailDomains = []string{value}
		if err := Validate(&cfg); err == nil {
			t.Errorf("Validate accepted invalid registration domain %q", value)
		}
	}
}

func TestDirectoryOverridesAndValidation(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	cfg := &Config{DataDir: "/default/data", DatabaseDir: "/default/data/db", CacheDir: "/default/cache", LogDir: "/default/log", BackupDir: "/default/backup", PIDFile: "/default/server.pid", Storage: StorageConfig{Path: "/default/data/storage"}}
	if err := ApplyDirectoryOverrides(cfg, dataDir, "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if cfg.DataDir != dataDir || cfg.DatabaseDir != filepath.Join(dataDir, "db") || cfg.Storage.Path != filepath.Join(dataDir, "storage") {
		t.Fatalf("data override was not applied to derived paths: %+v", cfg)
	}
	if err := ApplyDirectoryOverrides(cfg, "../outside", "", "", "", ""); err == nil {
		t.Fatal("directory traversal override was accepted")
	}
	t.Setenv("DATA_DIR", dataDir)
	t.Setenv("DATABASE_DIR", "")
	resolved, err := resolveDirectories()
	if err != nil {
		t.Fatal(err)
	}
	if resolved.DataDir != dataDir || resolved.DatabaseDir != filepath.Join(dataDir, "db") {
		t.Fatalf("environment paths resolved incorrectly: %+v", resolved)
	}
}

func TestLoadInvalidHigherLayerValueFallsBackToLowerLayer(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
	}{
		{name: "out of range", value: "70000"},
		{name: "empty", value: "\"\""},
		{name: "null", value: "null"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			dropDirectory := filepath.Join(directory, "server.d")
			if err := os.Mkdir(dropDirectory, 0o700); err != nil {
				t.Fatal(err)
			}
			base := []byte("server:\n  port: 8123\n")
			if err := os.WriteFile(filepath.Join(directory, "server.yml"), base, 0o600); err != nil {
				t.Fatal(err)
			}
			higher := []byte("server:\n  port: " + test.value + "\n")
			if err := os.WriteFile(filepath.Join(dropDirectory, "20-invalid.yml"), higher, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFromDir(directory)
			if err != nil {
				t.Fatalf("LoadFromDir() error = %v", err)
			}
			if cfg.Server.Port != 8123 {
				t.Fatalf("effective port = %d, want lower-layer value 8123", cfg.Server.Port)
			}
		})
	}
}

func TestLoadFromDirDefaultsInvalidValuesAndUnparseableFiles(t *testing.T) {
	cases := []struct {
		name         string
		contents     string
		wantPosition string
	}{
		{name: "invalid value", contents: "server:\n  notifications:\n    webui:\n      position: center\n", wantPosition: "top-right"},
		{name: "unparseable file", contents: "server: [", wantPosition: "top-right"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFromDir(directory)
			if err != nil {
				t.Fatalf("LoadFromDir() error = %v; invalid configuration must not stop startup", err)
			}
			if cfg.Server.Notifications.WebUI.Position != tc.wantPosition {
				t.Fatalf("notification position = %q, want %q", cfg.Server.Notifications.WebUI.Position, tc.wantPosition)
			}
		})
	}
}

func TestLoadFromDirDefaultsInvalidCacheURLAndDefersInvalidDatabaseURL(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  cache:\n    url: invalid-cache-url\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatalf("LoadFromDir() cache URL error = %v; invalid cache URLs use defaults", err)
	}
	if cfg.Redis.URL != "" {
		t.Fatalf("cache URL fallback = %q, want empty URL", cfg.Redis.URL)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  database:\n    url: jdbc:invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFromDir(directory)
	if err != nil {
		t.Fatalf("LoadFromDir() invalid database URL error = %v, want deferred maintenance state", err)
	}
	if !cfg.Database.URLInvalid {
		t.Fatal("invalid database URL was not recorded for maintenance startup")
	}
}

func TestLoadFromDirKeepsMalformedSecretsUnavailable(t *testing.T) {
	directory := t.TempDir()
	secretsPath := filepath.Join(directory, "secrets.yml")
	contents := []byte("server: [")
	if err := os.WriteFile(secretsPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatalf("LoadFromDir() malformed secrets error = %v, want degraded startup", err)
	}
	if !cfg.SecretsUnreadable || cfg.Security.OperatorToken != "" || cfg.Security.EncryptionKey != "" || cfg.Server.Metrics.PrometheusToken != "" {
		t.Fatalf("malformed secrets were made available or regenerated: %+v", cfg)
	}
	after, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(contents) {
		t.Fatalf("malformed secrets file was modified: %q", after)
	}
}

func TestLoadFromDirRejectsInvalidOperatorTokenWithoutReplacingIt(t *testing.T) {
	directory := t.TempDir()
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  token: invalid-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatalf("LoadFromDir() invalid operator token error = %v, want fail-closed startup", err)
	}
	if !cfg.OperatorTokenInvalid || cfg.Security.OperatorToken != "" {
		t.Fatalf("invalid operator token state = invalid:%t token-set:%t", cfg.OperatorTokenInvalid, cfg.Security.OperatorToken != "")
	}
	secrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secrets), "token: invalid-token") {
		t.Fatalf("invalid operator token was replaced: %s", secrets)
	}
}

func TestLoadMergesFilesAndPreservesEnvironmentPrecedence(t *testing.T) {
	configDir := t.TempDir()
	databasePassword := testutil.Credential(t, "")
	if err := os.Mkdir(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"server.yml":          "server:\n  api_version: v2\n  address: 127.0.0.1\n  port: 8123\n  database:\n    driver: postgres\n    host: db-one\n  storage:\n    backend: local\n    path: /srv/registry\n",
		"server.d/10-db.yml":  "server:\n  database:\n    host: db-two\n    name: casreg\n",
		"server.d/20-db.yaml": "server:\n  database:\n    host: db-three\n",
		"secrets.yml":         "server:\n  database:\n    password: " + databasePassword + "\n",
	}
	for name, contents := range files {
		filename := filepath.Join(configDir, name)
		if err := os.WriteFile(filename, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("PORT", "9443")
	t.Setenv("CASREG_DATABASE_HOST", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.APIVersion != "v2" || cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 9443 {
		t.Fatalf("server file/environment precedence is wrong: %+v", cfg.Server)
	}
	if cfg.Database.Type != "postgres" || cfg.Database.Host != "db-three" || cfg.Database.Name != "casreg" || cfg.Database.Password != databasePassword {
		t.Fatalf("database drop-in/secrets merge is wrong: %+v", cfg.Database)
	}
	if cfg.Storage.Backend != "local" || cfg.Storage.Path != "/srv/registry" {
		t.Fatalf("storage settings were not loaded: %+v", cfg.Storage)
	}
	info, err := os.Stat(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("server.yml permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestLoadExpandsEnvironmentReferencesWithoutPersistingValues(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CASREG_REFERENCE_TEST", "resolved-title")
	t.Setenv("CASREG_REFERENCE_EMPTY", "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  branding:\n    title: ${CASREG_REFERENCE_TEST}\n    description: ${CASREG_REFERENCE_EMPTY:-fallback}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Application.Name != "resolved-title" || cfg.Application.Description != "fallback" {
		t.Fatalf("environment references were not expanded: %+v", cfg.Application)
	}
	areaFile, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(areaFile), "resolved-title") || !strings.Contains(string(areaFile), "${CASREG_REFERENCE_TEST}") {
		t.Fatalf("environment reference was persisted as its value: %s", areaFile)
	}
}

func TestClusterAutomationEnvironmentValidation(t *testing.T) {
	validKey := strings.Repeat("a", 64)
	if !validClusterAPIKey(validKey) || validClusterAPIKey(strings.Repeat("a", 63)) || validClusterAPIKey(strings.Repeat("a", 513)) || validClusterAPIKey(strings.Repeat("a", 63)+" ") {
		t.Fatal("cluster API key validation does not match the printable 64-512 character contract")
	}
	tests := []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "public HTTPS", value: "https://primary.example.com", want: "https://primary.example.com"},
		{name: "private HTTP", value: "http://10.0.0.5:8443", want: "http://10.0.0.5:8443"},
		{name: "single label HTTP", value: "http://primary:8080", want: "http://primary:8080"},
		{name: "public HTTP rejected", value: "http://primary.example.com", wantErr: true},
		{name: "path rejected", value: "https://primary.example.com/api", wantErr: true},
		{name: "query rejected", value: "https://primary.example.com?token=x", wantErr: true},
		{name: "userinfo rejected", value: "https://user@primary.example.com", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := validateClusterAPIServer(test.value)
			if (err != nil) != test.wantErr || got != test.want {
				t.Fatalf("validateClusterAPIServer(%q) = (%q, %v), want (%q, error=%t)", test.value, got, err, test.want, test.wantErr)
			}
		})
	}
}

func TestDatabaseURLEnvironmentVariableSeedsOnlyTheFirstRun(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("DATABASE_URL", "file:/tmp/casreg-first.db")
	t.Setenv("DATABASE_DRIVER", "")
	t.Setenv("CASREG_DATABASE_URL", "")
	t.Setenv("CASREG_DATABASE_TYPE", "")
	first, err := LoadFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if first.Database.URL != "file:/tmp/casreg-first.db" {
		t.Fatalf("first DATABASE_URL = %q", first.Database.URL)
	}
	t.Setenv("DATABASE_URL", "file:/tmp/casreg-second.db")
	second, err := LoadFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if second.Database.URL != "file:/tmp/casreg-first.db" {
		t.Fatalf("DATABASE_URL overrode its saved first-run value: %q", second.Database.URL)
	}
	serverFile, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverFile), "file:/tmp/casreg-first.db") || strings.Contains(string(serverFile), "file:/tmp/casreg-second.db") {
		t.Fatalf("the initial database URL was not persisted: %s", serverFile)
	}
}

func TestCacheURLEnvironmentVariableSeedsSecretsOnlyOnFirstRun(t *testing.T) {
	configDir := t.TempDir()
	password := testutil.Credential(t, "")
	firstURL := "valkey://cache-user:" + password + "@cache.example.com:6382/4"
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_DRIVER", "")
	t.Setenv("CACHE_URL", firstURL)
	t.Setenv("CASREG_REDIS_HOST", "")
	t.Setenv("CASREG_REDIS_PASSWORD", "")
	first, err := LoadFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if first.Redis.URL != firstURL || first.Redis.Host != "cache.example.com" || first.Redis.Port != 6382 || first.Redis.Database != 4 || first.Redis.Username != "cache-user" || first.Redis.Password != password || !first.Redis.Enabled {
		t.Fatal("CACHE_URL was not saved and applied to the cache configuration")
	}
	t.Setenv("CACHE_URL", "rediss://replacement@other.example.com:6379/0")
	second, err := LoadFromDir(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if second.Redis.URL != firstURL || second.Redis.Password != password || second.Redis.Host != "cache.example.com" {
		t.Fatal("CACHE_URL overrode the saved first-run value")
	}
	secrets, valid := readConfigMap(filepath.Join(configDir, "secrets.yml"))
	if !valid || getPath(secrets, "server", "cache", "url") != firstURL {
		t.Fatal("credential-bearing CACHE_URL was not stored in secrets.yml")
	}
	serverFile, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), password) {
		t.Fatal("cache credential was written to server.yml")
	}
}

func TestDatabaseURLSchemeSelectsTheConnectionDriver(t *testing.T) {
	for _, test := range []struct {
		name string
		url  string
		want string
	}{
		{name: "postgres", url: "postgresql://db.example.com:5432/casreg", want: "postgres"},
		{name: "mysql", url: "mariadb://db.example.com:3306/casreg", want: "mysql"},
		{name: "sqlserver", url: "sqlserver://db.example.com:1433?database=casreg", want: "sqlserver"},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    url: "+test.url+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("DATABASE_URL", "")
			t.Setenv("DATABASE_DRIVER", "sqlite")
			t.Setenv("CASREG_DATABASE_URL", "")
			t.Setenv("CASREG_DATABASE_TYPE", "")
			cfg, err := LoadFromDir(configDir)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Database.Type != test.want {
				t.Fatalf("database driver = %q, want %q", cfg.Database.Type, test.want)
			}
		})
	}
}

func TestPostgresDatabaseURLAcceptsUnixSocketHostQuery(t *testing.T) {
	cfg := &Config{Database: DatabaseConfig{URL: "postgresql://casreg@/casreg?host=%2Frun%2Fpostgresql"}}
	if err := applyDatabaseURL(cfg); err != nil {
		t.Fatalf("applyDatabaseURL() rejected PostgreSQL socket URL: %v", err)
	}
	if cfg.Database.Type != "postgres" {
		t.Fatalf("database type = %q, want postgres", cfg.Database.Type)
	}
}

func TestLibSQLURLMovesQueryTokenToSecretsAndRemovesItFromURL(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{ConfigDir: dir, Database: DatabaseConfig{URL: "libsql://db.example.com?authToken=query-secret"}}
	if err := applyDatabaseURL(cfg); err != nil {
		t.Fatalf("normalize libSQL URL: %v", err)
	}
	if cfg.Database.Type != "libsql" || cfg.Database.Token != "query-secret" || cfg.Database.URL != "libsql://db.example.com" {
		t.Fatalf("libSQL URL was not normalized: type=%q token=%q url=%q", cfg.Database.Type, cfg.Database.Token, cfg.Database.URL)
	}
	for _, filename := range []string{filepath.Join(dir, "server.yml"), filepath.Join(dir, "secrets.yml")} {
		contents, err := os.ReadFile(filename)
		if err != nil {
			if filename == filepath.Join(dir, "secrets.yml") {
				t.Fatal(err)
			}
			continue
		}
		if filename == filepath.Join(dir, "server.yml") && (strings.Contains(string(contents), "query-secret") || strings.Contains(string(contents), "authToken")) {
			t.Fatalf("saved configuration retained a URL token in %s", filepath.Base(filename))
		}
	}
	secrets, valid := readConfigMap(filepath.Join(dir, "secrets.yml"))
	if !valid {
		t.Fatal("token secrets file was not written")
	}
	if token, _ := getPath(secrets, "server", "database", "token").(string); token != "query-secret" {
		t.Fatal("normalized token was not written to secrets.yml")
	}
}

func TestLibSQLURLKeepsExistingTokenAndRejectsPublicPlainHTTP(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{ConfigDir: dir, Database: DatabaseConfig{URL: "https://db.example.com?jwt=url-secret", Token: "existing-secret"}}
	if err := applyDatabaseURL(cfg); err != nil {
		t.Fatalf("existing token should take precedence: %v", err)
	}
	if cfg.Database.Token != "existing-secret" || cfg.Database.URL != "https://db.example.com" {
		t.Fatal("existing token was not preserved while cleaning the URL")
	}
	unsafe := &Config{ConfigDir: t.TempDir(), Database: DatabaseConfig{URL: "http://8.8.8.8:8080?auth_token=secret"}}
	if err := applyDatabaseURL(unsafe); err == nil {
		t.Fatal("public unencrypted libSQL endpoint was accepted")
	}
	if strings.Contains(unsafe.Database.URL, "secret") {
		t.Fatal("rejected URL retained its token query value")
	}
}

func TestLoadIgnoresMalformedDropInAndMigratesLegacyConfig(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yaml"), []byte("server:\n  api_version: v3\n  port: 8357\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "10-broken.yml"), []byte("server: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("PORT", "")
	t.Setenv("CASREG_PORT", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.APIVersion != "v3" || cfg.Server.Port != 8357 {
		t.Fatalf("legacy configuration did not load: %+v", cfg.Server)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yaml")); !os.IsNotExist(err) {
		t.Fatalf("server.yaml was not migrated: %v", err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); err != nil {
		t.Fatalf("server.yml missing after migration: %v", err)
	}
}

func TestMigrateLegacyKeysPreservesCanonicalValues(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	original := "server:\n  title: Legacy title\n  branding:\n    title: Canonical title\n  security:\n    csrf:\n      enabled: true\n  admin:\n    password: legacy-secret\n"
	if err := os.WriteFile(serverPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	values, ok := readConfigMap(serverPath)
	if !ok {
		t.Fatal("cannot read legacy configuration")
	}
	sources := []configSource{{path: serverPath, values: values}}
	if err := migrateLegacyKeys(sources); err != nil {
		t.Fatal(err)
	}
	if getPath(sources[0].values, "server", "branding", "title") != "Canonical title" {
		t.Fatalf("canonical value was overwritten: %#v", sources[0].values)
	}
	if getPath(sources[0].values, "server", "csrf", "enabled") != true {
		t.Fatalf("legacy CSRF key was not renamed: %#v", sources[0].values)
	}
	if getPath(sources[0].values, "server", "title") != nil || getPath(sources[0].values, "server", "admin", "password") != nil {
		t.Fatalf("legacy keys remain after migration: %#v", sources[0].values)
	}
	backup, err := os.ReadFile(filepath.Join(configDir, "server.yml.bak"))
	if err != nil || string(backup) != original {
		t.Fatalf("migration did not preserve original backup: %v", err)
	}
}

func TestLegacyAppSecretMigrationImportsEffectiveValuesBeforeRemoval(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	original := "server:\n  security:\n    installation_secret: c2VjcmV0\n    installation_secret_previous: cHJldmlvdXM=\n    installation_secret_previous_expires: 2026-12-31T00:00:00Z\n"
	if err := os.WriteFile(serverPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"installation_secret":                "c2VjcmV0",
		"installation_secret_previous":       "cHJldmlvdXM=",
		"installation_secret_previous_until": "2026-12-31T00:00:00Z",
	}
	for name, expected := range want {
		if got := cfg.LegacyAppSecrets()[name]; got != expected {
			t.Errorf("legacy app secret %s = %q, want %q", name, got, expected)
		}
	}
	if err := cfg.CompleteLegacyAppSecretMigration(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(filepath.Join(dir, "server.yml.bak"))
	if err != nil {
		t.Fatal(err)
	}
	backupValues, ok := readConfigMap(filepath.Join(dir, "server.yml.bak"))
	if !ok || getPath(backupValues, "server", "security", "installation_secret") != "c2VjcmV0" || !strings.Contains(string(backup), "installation_secret_previous_expires") {
		t.Fatalf("legacy secrets were not preserved in the server config backup: %s", backup)
	}
	values, ok := readConfigMap(serverPath)
	if !ok {
		t.Fatal("migrated server config is unreadable")
	}
	for _, key := range []string{"installation_secret", "installation_secret_previous", "installation_secret_previous_expires"} {
		if pathExists(values, "server", "security", key) {
			t.Errorf("legacy key %s remains in server.yml", key)
		}
	}
}

func TestLoadKeepsServerYMLSettingsInPlaceAndPreservesDropInOverrides(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverConfig := "server:\n  port: 8088\n  branding:\n    title: Legacy title\n    description: Legacy description\n  contact:\n    admin:\n      email: admin@example.test\nproduct:\n  label: custom\n"
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), []byte(serverConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-branding.yml"), []byte("server:\n  branding:\n    title: Drop-in title\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromDir(dir); err != nil {
		t.Fatal(err)
	}
	serverValues, ok := readConfigMap(filepath.Join(dir, "server.yml"))
	if !ok {
		t.Fatal("server.yml became unreadable")
	}
	if getPath(serverValues, "server", "port") != 8088 || getPath(serverValues, "server", "branding", "title") != "Legacy title" || getPath(serverValues, "server", "contact", "admin", "email") != "admin@example.test" || getPath(serverValues, "product", "label") != "custom" {
		t.Fatalf("server.yml settings were unexpectedly moved: %#v", serverValues)
	}
	if _, err := os.Stat(filepath.Join(dropDir, "branding.yml")); !os.IsNotExist(err) {
		t.Fatalf("server created a drop-in during configuration load: %v", err)
	}
	dropInValues, ok := readConfigMap(filepath.Join(dropDir, "10-branding.yml"))
	if !ok || getPath(dropInValues, "server", "branding", "title") != "Drop-in title" {
		t.Fatalf("operator drop-in was changed during configuration load: %#v", dropInValues)
	}
}

func TestLoadReadsReadOnlySymlinkedDropInWithoutChangingTarget(t *testing.T) {
	directory := t.TempDir()
	dropDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "external.yml")
	contents := []byte("server:\n  branding:\n    title: Linked title\n")
	if err := os.WriteFile(target, contents, 0o400); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dropDir, "10-branding.yml")
	if err := os.Symlink(target, linked); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Application.Name != "Linked title" {
		t.Fatalf("loaded title = %q, want linked drop-in value", cfg.Application.Name)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(contents) {
		t.Fatalf("linked target contents changed: %q", got)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("linked target mode = %04o, want 0400", info.Mode().Perm())
	}
}

func TestConfigurationWritersRefuseSymlinkedDropIn(t *testing.T) {
	directory := t.TempDir()
	dropDir := filepath.Join(directory, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "external.yml")
	contents := []byte("server:\n  branding:\n    title: Linked title\n")
	if err := os.WriteFile(target, contents, 0o400); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(dropDir, "10-branding.yml")
	if err := os.Symlink(target, linked); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigToOwningFiles(directory, map[string]any{
		"server": map[string]any{"branding": map[string]any{"title": "Changed title"}},
	}); err == nil {
		t.Fatal("writer accepted an update owned by a symlinked drop-in")
	}
	if err := writeAreaDropIn(directory, "10-branding", map[string]any{
		"server": map[string]any{"branding": map[string]any{"title": "Changed title"}},
	}); err == nil {
		t.Fatal("area writer replaced a symlinked drop-in")
	}
	info, err := os.Lstat(linked)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("drop-in link was changed: info=%v error=%v", info, err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(contents) {
		t.Fatalf("linked target contents changed: %q", got)
	}
	info, err = os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("linked target mode = %04o, want 0400", info.Mode().Perm())
	}
}

func TestLegacyYAMLDropInDirectoryMigratesOnceAndRemainsAFileLayer(t *testing.T) {
	directory := t.TempDir()
	legacyDirectory := filepath.Join(directory, "yaml.d")
	if err := os.Mkdir(legacyDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	legacyFile := filepath.Join(legacyDirectory, "branding.yml")
	if err := os.WriteFile(legacyFile, []byte("server:\n  branding:\n    title: Legacy drop-in\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("server:\n  branding:\n    tagline: Base tagline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Application.Name != "Legacy drop-in" || cfg.Application.Tagline != "Base tagline" {
		t.Fatalf("legacy drop-in values were not merged: %+v", cfg.Application)
	}
	if _, err := os.Stat(legacyDirectory); !os.IsNotExist(err) {
		t.Fatalf("yaml.d directory remains after migration: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "server.d", "branding.yml")); err != nil {
		t.Fatalf("legacy file was not moved intact into server.d: %v", err)
	}
}

func TestServerDDropInsWinAndLegacyYAMLDirectoryIsIgnoredWhenBothExist(t *testing.T) {
	directory := t.TempDir()
	for name, contents := range map[string]string{
		"server.d/20-branding.yml": "server:\n  branding:\n    title: Current drop-in\n",
		"yaml.d/branding.yml":      "server:\n  branding:\n    title: Legacy drop-in\n",
	} {
		filename := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Application.Name != "Current drop-in" {
		t.Fatalf("effective title = %q, want current server.d value", cfg.Application.Name)
	}
	if _, err := os.Stat(filepath.Join(directory, "yaml.d", "branding.yml")); err != nil {
		t.Fatalf("ignored legacy file was unexpectedly changed: %v", err)
	}
}

func TestMigrateLegacyConfigurationTransforms(t *testing.T) {
	configDir := t.TempDir()
	serverPath := filepath.Join(configDir, "server.yml")
	original := "server:\n  port: 8080\n  https_port: 8443\n  logging:\n    level: debug\n    access_format: json\n    app:\n      filename: app.log\n  web:\n    cookie_consent:\n      message: Consent notice\n      policy_url: https://example.test/privacy\n      enabled: true\n  security_headers:\n    hsts: true\n    hsts_max_age: 3600\n    x_frame_options: DENY\n  seo:\n    default_title: Legacy title\n    default_description: Legacy description\n    enabled: false\n    opengraph:\n      image: https://example.test/image.png\n      description: old description\n    twitter:\n      site: '@registry'\n  branding:\n    footer_text: 'Thanks <team>'\n  pages:\n    about:\n      content: '# About'\ndatabase:\n  type: postgres\n  primary:\n    host: db.example.com\n    port: 5432\n"
	if err := os.WriteFile(serverPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	values, ok := readConfigMap(serverPath)
	if !ok {
		t.Fatal("cannot read legacy configuration")
	}
	sources := []configSource{{path: serverPath, values: values}}
	if err := migrateLegacyKeys(sources); err != nil {
		t.Fatal(err)
	}
	values = sources[0].values
	checks := []struct {
		path []string
		want any
	}{
		{[]string{"server", "port"}, "8080,8443"},
		{[]string{"server", "logs", "level"}, "debug"},
		{[]string{"server", "logs", "access", "format"}, "json"},
		{[]string{"server", "logs", "app", "filename"}, "app.log"},
		{[]string{"server", "privacy", "consent", "message"}, "Consent notice"},
		{[]string{"server", "privacy", "consent", "policy", "url"}, "https://example.test/privacy"},
		{[]string{"web", "hsts", "enabled"}, true},
		{[]string{"web", "hsts", "max_age_seconds"}, 3600},
		{[]string{"server", "branding", "title"}, "Legacy title"},
		{[]string{"server", "branding", "description"}, "Legacy description"},
		{[]string{"server", "seo", "og_image"}, "https://example.test/image.png"},
		{[]string{"server", "seo", "twitter_handle"}, "@registry"},
		{[]string{"server", "branding", "content", "footer", "format"}, "html"},
		{[]string{"server", "branding", "content", "footer", "body"}, "<p>Thanks &lt;team&gt;</p>"},
		{[]string{"server", "branding", "content", "about", "format"}, "md"},
		{[]string{"server", "branding", "content", "about", "body"}, "# About"},
		{[]string{"server", "database", "driver"}, "postgres"},
		{[]string{"server", "database", "host"}, "db.example.com"},
		{[]string{"server", "database", "port"}, 5432},
	}
	for _, check := range checks {
		if got := getPath(values, check.path...); got != check.want {
			t.Errorf("%v = %#v, want %#v", check.path, got, check.want)
		}
	}
	for _, path := range [][]string{
		{"server", "https_port"}, {"server", "logging"},
		{"server", "web", "cookie_consent"}, {"server", "security_headers"},
		{"server", "seo", "enabled"}, {"server", "seo", "opengraph", "description"},
		{"server", "branding", "footer_text"}, {"database"},
	} {
		if getPath(values, path...) != nil {
			t.Errorf("legacy key %v remains: %#v", path, getPath(values, path...))
		}
	}
}

func TestMigrateLegacySchedulesPreservesUnknownAndCanonicalValues(t *testing.T) {
	values := map[string]any{
		"server": map[string]any{
			"schedule": map[string]any{
				"ssl_renewal":  "@every 24h",
				"custom_task":  "@every 5m",
				"geoip_update": 5,
			},
			"scheduler": map[string]any{
				"tasks": map[string]any{
					"ssl_renewal": map[string]any{"enabled": true, "schedule": "@daily", "obsolete": true},
				},
			},
		},
	}
	changed, unresolved := migrateLegacySchedules(values)
	if !changed || len(unresolved) != 2 {
		t.Fatalf("migration changed=%t unresolved=%v", changed, unresolved)
	}
	if !normalizeSchedulerTasks(values) {
		t.Fatal("scheduler task normalization did not report changes")
	}
	if got := getPath(values, "server", "scheduler", "tasks", "ssl_renewal", "schedule"); got != "@daily" {
		t.Fatalf("canonical schedule = %#v, want @daily", got)
	}
	if got := getPath(values, "server", "scheduler", "tasks", "geoip_update"); got != nil {
		t.Fatalf("malformed schedule was migrated: %#v", got)
	}
	if got := getPath(values, "server", "schedule", "custom_task"); got != "@every 5m" {
		t.Fatalf("unknown schedule was not preserved: %#v", got)
	}
	if got := getPath(values, "server", "scheduler", "tasks", "ssl_renewal", "obsolete"); got != nil {
		t.Fatalf("unsupported scheduler key was not removed: %#v", got)
	}
}

func TestSchedulerConfigurationDefaultsAndOverrides(t *testing.T) {
	cfg := &Config{Scheduler: defaultSchedulerConfig()}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{
		"cluster": map[string]any{"enabled": true, "node_id": "registry-node"},
		"scheduler": map[string]any{
			"timezone": "Europe/Paris", "catch_up_window": "2h",
			"tasks": map[string]any{"backup_hourly": map[string]any{"enabled": true, "schedule": "@every 3h", "retry_on_fail": true, "retry_delay": "10m", "timeout": "30m"}},
		},
	}})
	sanitizeConfiguration(cfg)
	if cfg.Scheduler.Timezone != "Europe/Paris" || cfg.Scheduler.CatchUpWindow != 2*time.Hour {
		t.Fatalf("scheduler timezone/window = %q/%s", cfg.Scheduler.Timezone, cfg.Scheduler.CatchUpWindow)
	}
	if !cfg.Scheduler.ClusterMode || cfg.Scheduler.NodeID != "registry-node" {
		t.Fatalf("scheduler cluster config = enabled:%t node:%q", cfg.Scheduler.ClusterMode, cfg.Scheduler.NodeID)
	}
	if cfg.Scheduler.ClusterPruneAfter != time.Hour {
		t.Fatalf("default cluster prune threshold = %s, want 1h", cfg.Scheduler.ClusterPruneAfter)
	}
	if task := cfg.Scheduler.Tasks["backup_hourly"]; !task.Enabled || task.Schedule != "@every 3h" || !task.RetryOnFail || task.RetryDelay != "10m" || task.Timeout != "30m" {
		t.Fatalf("scheduler task override = %+v", task)
	}
	if task := cfg.Scheduler.Tasks["backup_daily"]; !task.Enabled || task.Schedule != "0 2 * * *" {
		t.Fatalf("default scheduler task was not retained: %+v", task)
	}
}

func TestClusterPruneThresholdParsing(t *testing.T) {
	for _, test := range []struct {
		value any
		want  time.Duration
		valid bool
	}{
		{value: "0", want: 0, valid: true},
		{value: "1m", want: time.Minute, valid: true},
		{value: "60m", want: time.Hour, valid: true},
		{value: "2d", want: 48 * time.Hour, valid: true},
		{value: "2", want: 2 * time.Hour, valid: true},
		{value: "30s", valid: false},
		{value: "invalid", valid: false},
	} {
		got, err := parseClusterPruneAfter(test.value)
		if (err == nil) != test.valid || err == nil && got != test.want {
			t.Fatalf("parseClusterPruneAfter(%v) = %s, %v; want %s valid=%t", test.value, got, err, test.want, test.valid)
		}
	}
	cfg := &Config{Scheduler: defaultSchedulerConfig()}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{"cluster": map[string]any{"prune_after": "2d"}}})
	if cfg.Scheduler.ClusterPruneAfter != 48*time.Hour {
		t.Fatalf("configured cluster prune threshold = %s, want 48h", cfg.Scheduler.ClusterPruneAfter)
	}
}

func TestSecurityCleanupRetentionConfiguration(t *testing.T) {
	cfg := &Config{Security: SecurityConfig{
		Reports: SecurityReportsConfig{RetentionDays: 365},
		IPBlock: IPBlockConfig{HistoryRetentionDays: 90},
	}}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{"security": map[string]any{
		"reports":   map[string]any{"retention_days": 3650},
		"ip_blocks": map[string]any{"history_retention_days": 1},
	}}})
	sanitizeConfiguration(cfg)
	if cfg.Security.Reports.RetentionDays != 3650 || cfg.Security.IPBlock.HistoryRetentionDays != 1 {
		t.Fatalf("security retention overrides = reports:%d IP blocks:%d", cfg.Security.Reports.RetentionDays, cfg.Security.IPBlock.HistoryRetentionDays)
	}

	cfg.Security.Reports.RetentionDays = 0
	cfg.Security.IPBlock.HistoryRetentionDays = 3651
	sanitizeConfiguration(cfg)
	if cfg.Security.Reports.RetentionDays != 365 || cfg.Security.IPBlock.HistoryRetentionDays != 90 {
		t.Fatalf("invalid security retention fallback = reports:%d IP blocks:%d", cfg.Security.Reports.RetentionDays, cfg.Security.IPBlock.HistoryRetentionDays)
	}
}

func TestWebUINotificationConfigOverridesDurations(t *testing.T) {
	cfg := &Config{Server: ServerConfig{Notifications: NotificationsConfig{WebUI: WebUINotificationsConfig{Position: "top-right", Duration: 3, WarningDuration: 5}}}}
	applyConfigMap(cfg, map[string]any{"server": map[string]any{"notifications": map[string]any{"webui": map[string]any{
		"position": "bottom-left", "duration": 0, "warning_duration": 9,
	}}}})
	if got := cfg.Server.Notifications.WebUI; got.Position != "bottom-left" || got.Duration != 0 || got.WarningDuration != 9 {
		t.Fatalf("web UI notification config = %+v", got)
	}
}

func TestSchedulerTimezoneFallsBackToDocumentedDefault(t *testing.T) {
	cfg := &Config{Scheduler: defaultSchedulerConfig()}
	cfg.Scheduler.Timezone = "No/Such_Zone"
	sanitizeConfiguration(cfg)
	if cfg.Scheduler.Timezone != defaultSchedulerTimezone {
		t.Fatalf("invalid scheduler timezone fallback = %q, want %q", cfg.Scheduler.Timezone, defaultSchedulerTimezone)
	}
}

func TestDefaultSchedulerConfigContainsRequiredTaskDefinitions(t *testing.T) {
	cfg := defaultSchedulerConfig()
	if cfg.Timezone != "America/New_York" || cfg.CatchUpWindow != time.Hour {
		t.Fatalf("scheduler defaults = timezone:%q catchup:%s", cfg.Timezone, cfg.CatchUpWindow)
	}
	for id, schedule := range map[string]string{
		"ssl_renewal": "0 3 * * *", "geoip_update": "0 3 * * 0", "blocklist_update": "0 4 * * *",
		"security_cleanup": "30 3 * * *", "keyserver_retry": "@every 15m", "cve_update": "0 5 * * *",
		"update_check": "0 6 * * *", "session_cleanup": "@every 15m", "privacy_request_worker": "@every 1m",
		"privacy_request_cleanup": "45 3 * * *", "public_ip_refresh": "@every 12h", "ip_block_cleanup": "@every 1m",
		"token_cleanup": "@every 15m", "log_rotation": "0 0 * * *", "backup_daily": "0 2 * * *",
		"backup_hourly": "@hourly", "healthcheck_self": "@every 5m", "health_probe": "@every 30s",
		"tor_health": "@every 10m", "i2p_health": "@every 10m", "cluster_heartbeat": "@every 30s",
	} {
		if cfg.Tasks[id].Schedule != schedule {
			t.Errorf("task %s schedule=%q, want %q", id, cfg.Tasks[id].Schedule, schedule)
		}
		if cfg.Tasks[id].Timeout != "1h" {
			t.Errorf("task %s timeout=%q, want 1h", id, cfg.Tasks[id].Timeout)
		}
	}
	if cfg.Tasks["backup_hourly"].Enabled {
		t.Error("hourly backup must be disabled by default")
	}
}

func TestMigrateLegacyDNSProviderAliases(t *testing.T) {
	tests := []struct {
		name      string
		values    map[string]any
		want      any
		wantMove  bool
		wantError bool
	}{
		{
			name: "equal aliases migrate once",
			values: map[string]any{"server": map[string]any{
				"ssl": map[string]any{
					"dns01":       map[string]any{"provider": "cloudflare"},
					"letsencrypt": map[string]any{"provider": "cloudflare"},
				},
			}},
			want: "cloudflare", wantMove: true,
		},
		{
			name: "canonical value wins",
			values: map[string]any{"server": map[string]any{
				"ssl": map[string]any{
					"dns01":       map[string]any{"provider": "route53"},
					"letsencrypt": map[string]any{"dns_provider": "cloudflare", "provider": "route53"},
				},
			}},
			want: "cloudflare", wantMove: true,
		},
		{
			name: "conflicting aliases are preserved",
			values: map[string]any{"server": map[string]any{
				"ssl": map[string]any{
					"dns01":       map[string]any{"provider": "route53"},
					"letsencrypt": map[string]any{"provider": "cloudflare"},
				},
			}},
			wantError: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			moved, conflict := migrateLegacyDNSProviderAliases(test.values)
			if moved != test.wantMove || conflict != test.wantError {
				t.Fatalf("migration moved=%t conflict=%t, want moved=%t conflict=%t", moved, conflict, test.wantMove, test.wantError)
			}
			if got := getPath(test.values, "server", "ssl", "letsencrypt", "dns_provider"); got != test.want {
				t.Fatalf("canonical provider = %#v, want %#v", got, test.want)
			}
			if test.wantError {
				if getPath(test.values, "server", "ssl", "dns01", "provider") != "route53" || getPath(test.values, "server", "ssl", "letsencrypt", "provider") != "cloudflare" {
					t.Fatalf("conflicting legacy aliases were not preserved: %#v", test.values)
				}
			} else if getPath(test.values, "server", "ssl", "dns01", "provider") != nil || getPath(test.values, "server", "ssl", "letsencrypt", "provider") != nil {
				t.Fatalf("legacy provider aliases remain after migration: %#v", test.values)
			}
		})
	}
}

func TestMigrateLegacyDNSProviderConflictPreservesBackupAndDegradesSource(t *testing.T) {
	directory := t.TempDir()
	filename := filepath.Join(directory, "server.yml")
	original := "server:\n  ssl:\n    dns01:\n      provider: route53\n    letsencrypt:\n      provider: cloudflare\n"
	if err := os.WriteFile(filename, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	values, ok := readConfigMap(filename)
	if !ok {
		t.Fatal("cannot read legacy configuration")
	}
	sources := []configSource{{path: filename, values: values}}
	if err := migrateLegacyKeys(sources); err != nil {
		t.Fatal(err)
	}
	if !sources[0].degraded {
		t.Fatal("conflicting provider aliases did not mark the source degraded")
	}
	current, err := os.ReadFile(filename)
	if err != nil || string(current) != original {
		t.Fatalf("conflicting aliases were not preserved: %v", err)
	}
	backup, err := os.ReadFile(filepath.Join(directory, "server.yml.bak"))
	if err != nil || string(backup) != original {
		t.Fatalf("conflicting aliases were not preserved in the backup: %v", err)
	}
}

func TestMigrateLegacyDNSProviderConflictAcrossSources(t *testing.T) {
	directory := t.TempDir()
	serverPath := filepath.Join(directory, "server.yml")
	dropInPath := filepath.Join(directory, "dns.yml")
	serverValues := map[string]any{"server": map[string]any{"ssl": map[string]any{"dns01": map[string]any{"provider": "route53"}}}}
	dropInValues := map[string]any{"server": map[string]any{"ssl": map[string]any{"letsencrypt": map[string]any{"provider": "cloudflare"}}}}
	if err := writeConfigMapAtomic(serverPath, serverValues); err != nil {
		t.Fatal(err)
	}
	if err := writeConfigMapAtomic(dropInPath, dropInValues); err != nil {
		t.Fatal(err)
	}
	sources := []configSource{{path: serverPath, values: serverValues}, {path: dropInPath, values: dropInValues}}
	if err := migrateLegacyKeys(sources); err != nil {
		t.Fatal(err)
	}
	if !sources[0].degraded || !sources[1].degraded || getPath(sources[0].values, "server", "ssl", "dns01", "provider") != "route53" || getPath(sources[1].values, "server", "ssl", "letsencrypt", "provider") != "cloudflare" {
		t.Fatalf("cross-source provider conflict was not preserved and degraded: %#v", sources)
	}
}

func TestMigrateLegacyEncryptedDNSCredentials(t *testing.T) {
	directory := t.TempDir()
	filename := filepath.Join(directory, "server.yml")
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	credential := testutil.Credential(t, "")
	encoded, err := encryptConfigSecret(key, `{"CF_DNS_API_TOKEN":"`+credential+`"}`)
	if err != nil {
		t.Fatal(err)
	}
	original := map[string]any{"server": map[string]any{"ssl": map[string]any{
		"letsencrypt": map[string]any{"dns_provider": "cloudflare", "credentials_encrypted": encoded},
	}}}
	if err := writeConfigMapAtomic(filename, original); err != nil {
		t.Fatal(err)
	}
	secrets := map[string]any{"server": map[string]any{"security": map[string]any{"encryption_key": key, "encryption_key_version": 1}}}
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := writeConfigMapAtomic(secretsPath, secrets); err != nil {
		t.Fatal(err)
	}
	values, ok := readConfigMap(filename)
	if !ok {
		t.Fatal("cannot read legacy configuration")
	}
	sources := []configSource{{path: filename, values: values}}
	if err := migrateLegacyDNSCredentials(sources, secrets, secretsPath); err != nil {
		t.Fatal(err)
	}
	if sources[0].degraded || getPath(sources[0].values, "server", "ssl", "letsencrypt", "credentials_encrypted") != nil {
		t.Fatalf("legacy credential alias was not migrated: %#v", sources[0])
	}
	stored, ok := readConfigMap(secretsPath)
	if !ok {
		t.Fatal("cannot read migrated secrets")
	}
	sealed := getPath(stored, "server", "ssl", "letsencrypt", "dns_credentials", "CF_DNS_API_TOKEN")
	if value, ok := sealed.(string); !ok || !strings.HasPrefix(value, "enc:v1:") || strings.Contains(value, credential) {
		t.Fatal("migrated DNS credential was not encrypted at rest")
	}
	contents, err := os.ReadFile(filename)
	if err != nil || strings.Contains(string(contents), credential) || strings.Contains(string(contents), encoded) {
		t.Fatalf("legacy encrypted credential remains in source: %v", err)
	}
	backup, err := os.ReadFile(filepath.Join(directory, "server.yml.bak"))
	if err != nil || !strings.Contains(string(backup), encoded) {
		t.Fatalf("original server configuration was not backed up: %v", err)
	}
}

func TestMigrateLegacyEncryptedDNSCredentialsRejectsCollisions(t *testing.T) {
	directory := t.TempDir()
	filename := filepath.Join(directory, "server.yml")
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	encoded, err := encryptConfigSecret(key, `{"CF_DNS_API_TOKEN":"legacy-value"}`)
	if err != nil {
		t.Fatal(err)
	}
	original := map[string]any{"server": map[string]any{"ssl": map[string]any{
		"letsencrypt": map[string]any{"dns_provider": "cloudflare", "credentials_encrypted": encoded},
	}}}
	if err := writeConfigMapAtomic(filename, original); err != nil {
		t.Fatal(err)
	}
	secrets := map[string]any{"server": map[string]any{
		"security": map[string]any{"encryption_key": key, "encryption_key_version": 1},
		"ssl":      map[string]any{"letsencrypt": map[string]any{"dns_credentials": map[string]any{"CF_DNS_API_TOKEN": "enc:v1:invalid"}}},
	}}
	secretsPath := filepath.Join(directory, "secrets.yml")
	if err := writeConfigMapAtomic(secretsPath, secrets); err != nil {
		t.Fatal(err)
	}
	values, ok := readConfigMap(filename)
	if !ok {
		t.Fatal("cannot read legacy configuration")
	}
	sources := []configSource{{path: filename, values: values}}
	if err := migrateLegacyDNSCredentials(sources, secrets, secretsPath); err != nil {
		t.Fatal(err)
	}
	if !sources[0].degraded || getPath(sources[0].values, "server", "ssl", "letsencrypt", "credentials_encrypted") != encoded {
		t.Fatalf("invalid current credentials did not preserve and degrade the legacy source: %#v", sources[0])
	}
	stored, ok := readConfigMap(secretsPath)
	if !ok || getPath(stored, "server", "ssl", "letsencrypt", "dns_credentials", "CF_DNS_API_TOKEN") != "enc:v1:invalid" {
		t.Fatal("invalid collision modified secrets.yml")
	}
}

func TestMoveConfigTreePreservesNonMapCanonicalValue(t *testing.T) {
	values := map[string]any{
		"server": map[string]any{
			"logs":    "canonical",
			"logging": map[string]any{"level": "debug"},
		},
	}
	if !moveConfigTree(values, []string{"server", "logging"}, []string{"server", "logs"}) {
		t.Fatal("legacy tree was not removed")
	}
	if got := getPath(values, "server", "logs"); got != "canonical" {
		t.Fatalf("canonical scalar was changed: %#v", got)
	}
	if got := getPath(values, "server", "logging"); got != nil {
		t.Fatalf("legacy tree was copied over a canonical scalar: %#v", got)
	}
}

func TestWriteServerPortPreservesExistingSettings(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(filename, []byte("server:\n  api_version: v9\n  database:\n    driver: sqlite\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeServerPort(filename, 9123); err != nil {
		t.Fatal(err)
	}
	values, ok := readConfigMap(filename)
	if !ok || getPath(values, "server", "api_version") != "v9" || getPath(values, "server", "port") != 9123 {
		t.Fatalf("port persistence discarded existing settings: %#v", values)
	}
}

func TestSecureConfigurationDirectoryEnforcesPrivateMode(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "server.d")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := secureConfigurationDirectory(directory); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("directory mode = %#o, want 0700", got)
	}
}

func TestLoadMovesCredentialsIntoSecretsFile(t *testing.T) {
	configDir := t.TempDir()
	databasePassword := testutil.Credential(t, "")
	urlPassword := testutil.Credential(t, "")
	smtpPassword := testutil.Credential(t, "")
	if err := os.Mkdir(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(configDir, "server.yml")
	serverContents := "server:\n  database:\n    password: " + databasePassword + "\n    url: postgres://registry:" + urlPassword + "@db.example.com/casreg\n"
	if err := os.WriteFile(serverPath, []byte(serverContents), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "10-mail.yml"), []byte("server:\n  email:\n    smtp:\n      password: "+smtpPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	t.Setenv("CASREG_DATABASE_PASSWORD", "")
	t.Setenv("CASREG_DATABASE_URL", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("CASREG_SMTP_PASSWORD", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Password != databasePassword || cfg.Database.URL != "postgres://registry:"+urlPassword+"@db.example.com/casreg" || cfg.SMTP.Password != smtpPassword {
		t.Fatalf("migrated credentials did not remain effective: database=%+v smtp=%+v", cfg.Database, cfg.SMTP)
	}
	for _, filename := range []string{serverPath, filepath.Join(configDir, "server.d", "10-mail.yml")} {
		values, ok := readConfigMap(filename)
		if !ok {
			t.Fatalf("cannot read migrated source %s", filepath.Base(filename))
		}
		if getPath(values, "server", "database", "password") != nil || getPath(values, "server", "database", "url") != nil || getPath(values, "server", "email", "smtp", "password") != nil {
			t.Fatalf("credential remains in %s: %#v", filepath.Base(filename), values)
		}
	}
	secrets, ok := readConfigMap(filepath.Join(configDir, "secrets.yml"))
	if !ok || getPath(secrets, "server", "database", "password") != databasePassword || getPath(secrets, "server", "email", "smtp", "password") != smtpPassword {
		t.Fatalf("credentials were not preserved in secrets.yml: %#v", secrets)
	}
	backup, err := os.ReadFile(filepath.Join(configDir, "server.yml.bak"))
	if err != nil || string(backup) != serverContents {
		t.Fatalf("server backup did not preserve original content: %v", err)
	}
}

func TestLoadCanonicalSMTPConfiguration(t *testing.T) {
	configDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	contents := "server:\n  notifications:\n    email:\n      smtp:\n        host: mail.example.com\n        port: 465\n        tls: auto\n      from:\n        name: Casreg Reports\n        email: reports@example.test\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "mail.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL", "DOMAIN"} {
		t.Setenv(key, "")
	}
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SMTP.Enabled || cfg.SMTP.Host != "mail.example.com" || cfg.SMTP.Port != 465 || cfg.SMTP.TLS != "auto" || !cfg.SMTP.UseTLS || cfg.SMTP.UseSTARTTLS || cfg.SMTP.FromName != "Casreg Reports" || cfg.SMTP.From != "reports@example.test" {
		t.Fatalf("canonical SMTP settings not applied: %+v", cfg.SMTP)
	}
}

func TestLoadContactFormSettingsAndSecret(t *testing.T) {
	configDir := t.TempDir()
	dropDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	contents := "server:\n  contact:\n    abuse:\n      email: abuse@example.test\n    general:\n      email: reports@example.test\n  pages:\n    contact:\n      enabled: false\n      captcha: hcaptcha\n      captcha_site_key: public-key\n      captcha_secret_key: secret-value\n      antispam:\n        min_fill_seconds: 5\n        window: 30m\n        blocked_words: [spam, offer]\n"
	filename := filepath.Join(dropDir, "contact.yml")
	if err := os.WriteFile(filename, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DOMAIN", "example.com")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Contact.Abuse.Email != "abuse@example.test" || cfg.Contact.General.Email != "reports@example.test" || cfg.Pages.Contact.Enabled || cfg.Pages.Contact.Captcha != "hcaptcha" || cfg.Pages.Contact.CaptchaSiteKey != "public-key" || cfg.Pages.Contact.CaptchaSecretKey != "secret-value" || cfg.Pages.Contact.Antispam.MinFillSeconds != 5 || cfg.Pages.Contact.Antispam.Window != 30*time.Minute || strings.Join(cfg.Pages.Contact.Antispam.BlockedWords, ",") != "spam,offer" {
		t.Fatalf("contact settings not loaded: contact=%+v pages=%+v", cfg.Contact, cfg.Pages.Contact)
	}
	secrets, ok := readConfigMap(filepath.Join(configDir, "secrets.yml"))
	if !ok || getPath(secrets, "server", "pages", "contact", "captcha_secret_key") != "secret-value" {
		t.Fatalf("contact CAPTCHA secret was not stored in secrets.yml: %#v", secrets)
	}
	source, ok := readConfigMap(filename)
	if !ok || getPath(source, "server", "pages", "contact", "captcha_secret_key") != nil {
		t.Fatalf("contact CAPTCHA secret remains in source config: %#v", source)
	}
}

func TestLoadEncryptsAndDecryptsLetsEncryptDNSCredentials(t *testing.T) {
	configDir := t.TempDir()
	dropDir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dropDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credential := testutil.Credential(t, "")
	contents := "server:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      dns_credentials:\n        CF_DNS_API_TOKEN: " + credential + "\n"
	filename := filepath.Join(dropDir, "ssl.yml")
	if err := os.WriteFile(filename, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != credential {
		t.Fatal("DNS credential was not available in memory after migration")
	}
	secrets, ok := readConfigMap(filepath.Join(configDir, "secrets.yml"))
	if !ok {
		t.Fatal("cannot read secrets.yml")
	}
	stored, _ := getPath(secrets, "server", "ssl", "letsencrypt", "dns_credentials", "CF_DNS_API_TOKEN").(string)
	if stored == "" || !strings.HasPrefix(stored, "enc:v1:") || strings.Contains(stored, credential) {
		t.Fatal("DNS credential was not encrypted at rest")
	}
	source, ok := readConfigMap(filename)
	if !ok || getPath(source, "server", "ssl", "letsencrypt", "dns_credentials") != nil {
		t.Fatal("DNS credential remains in the source drop-in")
	}
	cfg, err = Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != credential {
		t.Fatal("DNS credential was not decrypted on reload")
	}
}

func TestLoadTLSAndLetsEncryptSettings(t *testing.T) {
	configDir := t.TempDir()
	contents := "server:\n  port: '80,443'\n  ssl:\n    enabled: true\n    cert: /etc/casreg/tls/fullchain.pem\n    key: /etc/casreg/tls/private.pem\n    min_version: TLS1.3\n    letsencrypt:\n      enabled: true\n      email: admin@example.com\n      challenge: tls-alpn-01\n      staging: true\n      domains: [registry.example.com, images.example.com]\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 80 || cfg.Server.HTTPSPort != 443 || !cfg.Server.SSLEnabled || cfg.Server.TLSCertPath != "/etc/casreg/tls/fullchain.pem" || cfg.Server.TLSKeyPath != "/etc/casreg/tls/private.pem" || cfg.Server.TLSMinVersion != "TLS1.3" || !cfg.Server.LetsEncrypt.Enabled || cfg.Server.LetsEncrypt.Email != "admin@example.com" || cfg.Server.LetsEncrypt.Challenge != "tls-alpn-01" || !cfg.Server.LetsEncrypt.Staging || strings.Join(cfg.Server.LetsEncrypt.Domains, ",") != "registry.example.com,images.example.com" {
		t.Fatalf("TLS settings were not loaded: %+v", cfg.Server)
	}
}

func TestLoadRejectsUnreadableLetsEncryptDNSCredential(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        CF_DNS_API_TOKEN: enc:v1:invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	if _, err := Load(nil); err == nil || !strings.Contains(err.Error(), "dns_credentials") {
		t.Fatalf("unreadable DNS credential error = %v", err)
	}
}

func TestLoadPreservesConfiguredEncryptionKeyWhenMigratingDNSCredentials(t *testing.T) {
	configDir := t.TempDir()
	configuredKey := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	credential := testutil.Credential(t, "")
	contents := "server:\n  security:\n    encryption_key: " + configuredKey + "\n    encryption_key_version: 1\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        CF_DNS_API_TOKEN: " + credential + "\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Security.EncryptionKey != configuredKey || cfg.Server.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != credential {
		t.Fatal("configured encryption key was replaced or could not decrypt DNS credentials")
	}
}

func TestLoadPrivacyConsentSettings(t *testing.T) {
	configDir := t.TempDir()
	contents := "server:\n  privacy:\n    data:\n      sold: true\n    consent:\n      show_until_acknowledged: false\n      message: Consent text\n      message_if_sold: Sold text\n      policy:\n        text: Policy\n        url: /privacy-policy\n        version: '3'\n      buttons:\n        decline: No\n        accept: Yes\n      show_preferences: false\n      preferences_text: Manage\n    cookies:\n      preferences:\n        enabled: false\n      analytics:\n        enabled: false\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Privacy.DataSold || cfg.Privacy.Consent.ShowUntilAcknowledged || cfg.Privacy.Consent.Message != "Consent text" || cfg.Privacy.GetConsentMessage() != "Sold text" || cfg.Privacy.Consent.PolicyURL != "/privacy-policy" || cfg.Privacy.Consent.PolicyVersion != "3" || cfg.Privacy.Consent.AcceptText != "Yes" || cfg.Privacy.Consent.DeclineText != "No" || cfg.Privacy.Consent.ShowPreferences || cfg.Privacy.Consent.PreferencesText != "Manage" || cfg.Privacy.Cookies.PreferencesEnabled || cfg.Privacy.Cookies.AnalyticsEnabled {
		t.Fatalf("privacy consent settings did not load: %+v", cfg.Privacy)
	}
}

func TestLoadNullResetsFieldToBuiltinDefault(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    driver: postgres\n    host: db.example.com\n    port: null\n  baseurl: null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	t.Setenv("CASREG_DATABASE_TYPE", "")
	t.Setenv("CASREG_DATABASE_HOST", "")
	t.Setenv("CASREG_BASE_URL", "")
	cfg, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Type != "postgres" || cfg.Database.Host != "db.example.com" || cfg.Database.Port != 5432 || cfg.Server.BaseURL != "/" {
		t.Fatalf("null fields did not reset independently to defaults: database=%+v server=%+v", cfg.Database, cfg.Server)
	}
}

func TestLoadDuplicateScalarInvalidatesOnlyThatKey(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  api_version: v2\n  api_version: v3\n  admin_path: staff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.APIVersion != "v1" {
		t.Errorf("duplicate api_version = %q; want built-in default v1", cfg.Server.APIVersion)
	}
	if cfg.Server.AdminPath != "staff" {
		t.Errorf("neighboring admin_path = %q; want staff", cfg.Server.AdminPath)
	}
}

func TestLoadWrongTypeScalarResetsFieldToBuiltinDefault(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  api_version: 42\n  admin_path: staff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.APIVersion != "v1" {
		t.Errorf("wrong-type api_version = %q; want built-in default v1", cfg.Server.APIVersion)
	}
	if cfg.Server.AdminPath != "staff" {
		t.Errorf("neighboring admin_path = %q; want staff", cfg.Server.AdminPath)
	}
}

func TestLoadWrongTypeNestedListAndMappingResetOnlyTheirFields(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	contents := "server:\n  database:\n    port: {invalid: true}\n  security:\n    trusted_ips: not-a-list\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Port != 5432 {
		t.Errorf("wrong-type database.port = %d; want default 5432", cfg.Database.Port)
	}
	if len(cfg.Security.TrustedIPs) != 0 {
		t.Errorf("wrong-type trusted_ips = %#v; want the empty default", cfg.Security.TrustedIPs)
	}
}

func TestLoadWrongTypeMappingResetsNestedConfig(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database: 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database.Type != "sqlite" || cfg.Database.Port != 5432 {
		t.Errorf("wrong-type database mapping produced %#v; want built-in defaults", cfg.Database)
	}
}

func TestLoadWrongTypeNestedMapLeafPreservesSibling(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	contents := "server:\n  scheduler:\n    tasks:\n      ssl_renewal:\n        enabled: invalid\n        schedule: '0 4 * * *'\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	task := cfg.Scheduler.Tasks["ssl_renewal"]
	if !task.Enabled {
		t.Error("wrong-type task enabled field did not reset to its default")
	}
	if task.Schedule != "0 4 * * *" {
		t.Errorf("valid task sibling schedule = %q; want 0 4 * * *", task.Schedule)
	}
}

func TestLoadWrongTypeAuthProviderListResetsToDefault(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	contents := "server:\n  auth:\n    oidc:\n      providers: invalid\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Auth.OIDC.Providers) != 0 {
		t.Errorf("wrong-type OIDC providers = %#v; want empty default", cfg.Auth.OIDC.Providers)
	}
}

func TestLoadWrongTypeProviderLeafDefaultsOnlyThatLeaf(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("CASREG_CONFIG_DIR", "")
	contents := "server:\n  auth:\n    oidc:\n      providers:\n        - name: example\n          enabled: invalid\n          display_name: Example SSO\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Auth.OIDC.Providers) != 1 {
		t.Fatalf("OIDC providers length = %d; want 1", len(cfg.Auth.OIDC.Providers))
	}
	provider := cfg.Auth.OIDC.Providers[0]
	if !provider.Enabled {
		t.Error("wrong-type provider enabled field did not reset to its true default")
	}
	if provider.DisplayName != "Example SSO" {
		t.Errorf("valid provider sibling display_name = %q; want Example SSO", provider.DisplayName)
	}
}

func TestMigrateExternalProviderSecretsByName(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	sources := []configSource{{values: map[string]any{"server": map[string]any{"auth": map[string]any{
		"oidc": map[string]any{"providers": []any{
			map[string]any{"name": "first", "issuer": "https://id.example.com", "client_secret": "oidc-secret"},
			map[string]any{"name": "second", "bind_password": "wrong-family-field"},
		}},
		"ldap": map[string]any{"providers": []any{
			map[string]any{"name": "corp", "bind_password": "ldap-secret", "server": "ldaps://directory.example.com"},
		}},
		"saml": map[string]any{"providers": []any{
			map[string]any{"name": "okta", "sp_private_key_pem": "private-key"},
		}},
	}}}}}
	secrets := map[string]any{"server": map[string]any{"security": map[string]any{"encryption_key": key}}}
	changed, err := migrateProviderSecrets(sources, secrets, "secrets.yml")
	if err != nil || !changed {
		t.Fatalf("migrateProviderSecrets() = %t, %v; want changed without error", changed, err)
	}
	providers, _ := getPath(secrets, "server", "auth", "oidc", "providers").([]any)
	if len(providers) != 1 {
		t.Fatalf("OIDC secrets = %#v; want one named secret entry", providers)
	}
	entry := providers[0].(map[string]any)
	if entry["name"] != "first" || entry["client_secret"] != "oidc-secret" || entry["issuer"] != nil {
		t.Errorf("OIDC secret entry = %#v; want name and secret only", entry)
	}
	ldap, _ := getPath(secrets, "server", "auth", "ldap", "providers").([]any)
	if len(ldap) != 1 || ldap[0].(map[string]any)["bind_password"] != "ldap-secret" {
		t.Errorf("LDAP secrets = %#v; want named bind password", ldap)
	}
	saml, _ := getPath(secrets, "server", "auth", "saml", "providers").([]any)
	encoded := saml[0].(map[string]any)["sp_private_key_pem"].(string)
	if !strings.HasPrefix(encoded, "enc:v1:") {
		t.Fatalf("SAML private key = %q; want encrypted value", encoded)
	}
	decoded, err := decryptConfigSecret(key, encoded)
	if err != nil || decoded != "private-key" {
		t.Errorf("decrypted SAML private key = %q, %v; want original key", decoded, err)
	}
}

func TestMigrateSAMLProviderPrivateKeyOnlyWhenGenerated(t *testing.T) {
	for _, test := range []struct {
		name       string
		autoGen    bool
		wantSecret bool
	}{
		{name: "operator file key", autoGen: false},
		{name: "server generated key", autoGen: true, wantSecret: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider := map[string]any{"name": "work", "auto_generate_cert": test.autoGen, "sp_private_key_pem": "private-key-material"}
			sources := []configSource{{values: map[string]any{"server": map[string]any{"auth": map[string]any{"saml": map[string]any{"providers": []any{provider}}}}}}}
			secrets := map[string]any{"server": map[string]any{"security": map[string]any{"encryption_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}}
			changed, err := migrateProviderSecrets(sources, secrets, filepath.Join(t.TempDir(), "secrets.yml"))
			if err != nil {
				t.Fatal(err)
			}
			stored, _ := getPath(secrets, "server", "auth", "saml", "providers").([]any)
			if !test.wantSecret {
				if changed || len(stored) != 0 {
					t.Fatalf("operator-managed key migrated: changed=%t secrets=%#v", changed, stored)
				}
				return
			}
			if !changed || len(stored) != 1 {
				t.Fatalf("generated key was not migrated: changed=%t secrets=%#v", changed, stored)
			}
			entry, _ := stored[0].(map[string]any)
			value, _ := entry["sp_private_key_pem"].(string)
			if !strings.HasPrefix(value, "enc:v1:") {
				t.Fatalf("generated key is not encrypted at rest: %q", value)
			}
		})
	}
}

func TestProviderSecretMigrationPreservesExistingSecretAndStripsSource(t *testing.T) {
	source := map[string]any{"server": map[string]any{"auth": map[string]any{"oidc": map[string]any{"providers": []any{
		map[string]any{"name": "corp", "issuer": "https://id.example.com", "client_secret": "source-secret"},
	}}}}}
	secrets := map[string]any{"server": map[string]any{"auth": map[string]any{"oidc": map[string]any{"providers": []any{
		map[string]any{"name": "corp", "client_secret": "stored-secret"},
	}}}}}
	if _, err := migrateProviderSecrets([]configSource{{values: source}}, secrets, "secrets.yml"); err != nil {
		t.Fatal(err)
	}
	providers, _ := getPath(secrets, "server", "auth", "oidc", "providers").([]any)
	if got := providers[0].(map[string]any)["client_secret"]; got != "stored-secret" {
		t.Errorf("existing secret = %v; want stored-secret", got)
	}
	if !stripConfigSecrets(source) {
		t.Fatal("provider secret source was not stripped")
	}
	providers, _ = getPath(source, "server", "auth", "oidc", "providers").([]any)
	provider := providers[0].(map[string]any)
	if provider["client_secret"] != nil || provider["issuer"] != "https://id.example.com" {
		t.Errorf("source provider after stripping = %#v; want issuer retained and secret removed", provider)
	}
}

func TestProviderConfigAndSecretsMergeByName(t *testing.T) {
	family := OIDCProviderFamilyConfig{}
	assignYAMLValue(map[string]any{"oidc": map[string]any{
		"enabled":   true,
		"providers": []any{map[string]any{"name": "corp", "issuer": "https://id.example.com", "client_id": "client"}},
	}}, "oidc", &family)
	assignYAMLValue(map[string]any{"oidc": map[string]any{
		"providers": []any{map[string]any{"name": "corp", "client_secret": "secret"}},
	}}, "oidc", &family)
	if len(family.Providers) != 1 {
		t.Fatalf("merged provider count = %d; want 1", len(family.Providers))
	}
	provider := family.Providers[0]
	if provider.Issuer != "https://id.example.com" || provider.ClientID != "client" || provider.ClientSecret != "secret" {
		t.Errorf("merged provider = %#v; want config fields and secret combined", provider)
	}
}

func TestLaterWrongTypeProviderSecretDoesNotPersistEarlierValue(t *testing.T) {
	first := map[string]any{"server": map[string]any{"auth": map[string]any{"oidc": map[string]any{"providers": []any{
		map[string]any{"name": "corp", "client_secret": "earlier-secret"},
	}}}}}
	later := map[string]any{"server": map[string]any{"auth": map[string]any{"oidc": map[string]any{"providers": []any{
		map[string]any{"name": "corp", "client_secret": 42},
	}}}}}
	secrets := map[string]any{"server": map[string]any{"security": map[string]any{"encryption_key": base64.StdEncoding.EncodeToString(make([]byte, 32))}}}
	if _, err := migrateProviderSecrets([]configSource{{values: first}, {values: later}}, secrets, "secrets.yml"); err != nil {
		t.Fatal(err)
	}
	if getPath(secrets, "server", "auth", "oidc", "providers") != nil {
		t.Errorf("migrated provider secret = %#v; want no value after later invalid override", getPath(secrets, "server", "auth", "oidc", "providers"))
	}
}

func TestBaseURLNormalizationRejectsOriginAndTraversal(t *testing.T) {
	for input, want := range map[string]string{"": "/", "/": "/", "/registry/": "/registry", "/api/v2": "/api/v2"} {
		got, err := normalizeBaseURL(input)
		if err != nil || got != want {
			t.Errorf("normalizeBaseURL(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"https://example.com", "//example.com", "/../admin", "/registry/../admin", "/x?y", "/x%2fadmin"} {
		if got, err := normalizeBaseURL(input); err == nil {
			t.Errorf("normalizeBaseURL(%q) = %q, want error", input, got)
		}
	}
}

func TestValidateSMTPAndPathSegments(t *testing.T) {
	cfg := &Config{Server: ServerConfig{Port: 8080, APIVersion: "v1", AdminPath: "administration"}, Database: DatabaseConfig{Type: "sqlite"}, Storage: StorageConfig{Backend: "local"}, Users: UsersConfig{Enabled: true, RegistrationMode: "open"}, Auth: AuthConfig{EmailVerifyTTL: 48 * time.Hour, PasswordResetTTL: time.Hour}}
	cfg.SMTP.Enabled = true
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "server.notifications.email.smtp.host") {
		t.Fatalf("Validate() error = %v, want SMTP host error", err)
	}
	cfg.SMTP.Host = "mail.example.com"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "server.notifications.email.from.email") {
		t.Fatalf("Validate() error = %v, want SMTP from error", err)
	}
	cfg.SMTP.From = "registry@example.test"
	cfg.Server.AdminPath = "bad/path"
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "path segments") {
		t.Fatalf("Validate() error = %v, want path segment error", err)
	}
	cfg.Server.AdminPath = "administration"
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid configuration rejected: %v", err)
	}
}

func TestEnvironmentParsers(t *testing.T) {
	t.Setenv("CASREG_TEST_INT", "12")
	t.Setenv("CASREG_TEST_BAD_INT", "bad")
	t.Setenv("CASREG_TEST_INT64", "9223372036854770000")
	t.Setenv("CASREG_TEST_BAD_INT64", "bad")
	t.Setenv("CASREG_TEST_BOOL", "ON")
	t.Setenv("CASREG_TEST_FALSE", "false")
	t.Setenv("CASREG_TEST_DURATION", "3m")
	t.Setenv("CASREG_TEST_BAD_DURATION", "bad")
	t.Setenv("CASREG_TEST_SLICE", "a,b")
	t.Setenv("CASREG_TEST_EMPTY", "")
	if getEnv("CASREG_TEST_EMPTY", "default") != "default" || getEnv("CASREG_TEST_INT", "default") != "12" {
		t.Fatal("string environment fallback failed")
	}
	if getEnvInt("CASREG_TEST_INT", 1) != 12 || getEnvInt("CASREG_TEST_BAD_INT", 7) != 7 {
		t.Fatal("integer environment parsing failed")
	}
	if getEnvInt64("CASREG_TEST_INT64", 1) != 9223372036854770000 || getEnvInt64("CASREG_TEST_BAD_INT64", 7) != 7 {
		t.Fatal("int64 environment parsing failed")
	}
	if !getEnvBool("CASREG_TEST_BOOL", false) || getEnvBool("CASREG_TEST_FALSE", true) || !getEnvBool("CASREG_TEST_MISSING", true) {
		t.Fatal("boolean environment parsing failed")
	}
	if getEnvDuration("CASREG_TEST_DURATION", time.Second) != 3*time.Minute || getEnvDuration("CASREG_TEST_BAD_DURATION", time.Second) != time.Second {
		t.Fatal("duration environment parsing failed")
	}
	if got := getEnvSlice("CASREG_TEST_SLICE", nil); len(got) != 2 || got[1] != "b" {
		t.Fatalf("slice environment parsing = %#v", got)
	}
	if got := getEnvSlice("CASREG_TEST_MISSING", []string{"fallback"}); len(got) != 1 || got[0] != "fallback" {
		t.Fatalf("slice fallback = %#v", got)
	}
}

func TestLoadHandlesHelpWithoutLoadingRuntimeConfig(t *testing.T) {
	cfg, err := Load([]string{"--help"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Help || cfg.Action != "help" {
		t.Fatalf("help flags were not retained: %+v", cfg)
	}
}

func TestLoadUsageErrorsIncludeHelpHint(t *testing.T) {
	directory := t.TempDir()
	for _, args := range [][]string{{"--unknown"}, {"--mode", "invalid"}, {"--port", "70000"}, {"--debug", "unexpected"}} {
		args = append([]string{"--config", directory}, args...)
		if _, err := Load(args); err == nil || !strings.Contains(err.Error(), "use --help for usage") {
			t.Errorf("Load(%q) error = %v, want a usage error with a help hint", args, err)
		}
	}
}

func TestLoadHandlesServiceHelpBeforeRuntimeConfig(t *testing.T) {
	tests := []struct {
		args    []string
		command string
	}{
		{args: []string{"--service", "--help"}, command: "service"},
		{args: []string{"--service", "help"}, command: "service"},
		{args: []string{"--service", "restart", "--help"}, command: "service"},
		{args: []string{"--shell", "-h"}, command: "shell"},
		{args: []string{"--shell", "help"}, command: "shell"},
		{args: []string{"--maintenance", "help"}, command: "maintenance"},
		{args: []string{"--maintenance", "backup", "--help"}, command: "maintenance"},
		{args: []string{"--update", "--help"}, command: "update"},
		{args: []string{"--update", "check", "--help"}, command: "update"},
		{args: []string{"serve", "--shell", "help"}, command: "shell"},
	}
	for _, test := range tests {
		cfg, err := Load(test.args)
		if err != nil {
			t.Fatalf("Load(%q): %v", test.args, err)
		}
		if cfg.Action != "command-help" || cfg.CommandHelp != test.command {
			t.Errorf("Load(%q) = action %q command %q, want command help %q", test.args, cfg.Action, cfg.CommandHelp, test.command)
		}
	}
}

func TestLoadHandlesHelpActionBeforeRuntimeConfig(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server: [invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"--config", configDir, "--maintenance", "backup", "--help"})
	if err != nil {
		t.Fatalf("Load help action with invalid runtime config: %v", err)
	}
	if cfg.Action != "command-help" || cfg.CommandHelp != "maintenance" {
		t.Fatalf("Load help action = %+v, want maintenance help", cfg)
	}
}

func TestLoadValidatesUpdateActionsAndPreservesArguments(t *testing.T) {
	configDir := t.TempDir()
	for _, test := range []struct {
		args       []string
		wantAction string
		wantArgs   []string
		wantError  bool
	}{
		{args: []string{"--config", configDir, "--update"}, wantAction: "yes"},
		{args: []string{"--config", configDir, "--update", "branch", "beta"}, wantAction: "branch", wantArgs: []string{"beta"}},
		{args: []string{"--config", configDir, "--update", "branch", "main"}, wantError: true},
		{args: []string{"--config", configDir, "--update", "check", "extra"}, wantError: true},
		{args: []string{"--config", configDir, "--update", "unknown"}, wantError: true},
	} {
		cfg, err := Load(test.args)
		if (err != nil) != test.wantError {
			t.Fatalf("Load(%q) error = %v, want error %v", test.args, err, test.wantError)
		}
		if test.wantError {
			continue
		}
		if cfg.Update != test.wantAction || strings.Join(cfg.Arguments, ",") != strings.Join(test.wantArgs, ",") {
			t.Errorf("Load(%q) action=%q arguments=%q", test.args, cfg.Update, cfg.Arguments)
		}
	}
}

func TestLoadValidatesServiceActionsAndKeepsMaintenanceModifiers(t *testing.T) {
	configDir := t.TempDir()
	if _, err := Load([]string{"--config", configDir, "--service", "unknown"}); err == nil {
		t.Fatal("unknown service action was accepted")
	}
	if _, err := Load([]string{"--config", configDir, "--maintenance", "unknown"}); err == nil || !strings.Contains(err.Error(), "use --help for usage") {
		t.Fatalf("unknown maintenance action error = %v, want a usage diagnostic", err)
	}
	cfg, err := Load([]string{"--config", configDir, "--maintenance", "secret", "rotate", "encryption_key"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Maintenance != "secret" || strings.Join(cfg.Arguments, ",") != "rotate,encryption_key" {
		t.Fatalf("maintenance command lost its arguments: maintenance=%q arguments=%q", cfg.Maintenance, cfg.Arguments)
	}
}

func TestLoadReadsTorSettingsFromYAML(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CASREG_TOR_BINARY", "")
	t.Setenv("CASREG_TOR_EXPOSE", "")
	t.Setenv("CASREG_TOR_CONTACT_EMAIL", "")
	t.Setenv("CASREG_TOR_USE_NETWORK", "")
	t.Setenv("CASREG_TOR_ALLOW_USER_PREFERENCE", "")
	t.Setenv("CASREG_TOR_MAX_CIRCUITS", "")
	t.Setenv("CASREG_TOR_STARTUP_TIMEOUT", "")
	t.Setenv("CASREG_TOR_CIRCUIT_TIMEOUT", "")
	t.Setenv("CASREG_TOR_BOOTSTRAP_TIMEOUT", "")
	t.Setenv("CASREG_TOR_SAFE_LOGGING", "")
	t.Setenv("CASREG_TOR_MAX_STREAMS_PER_CIRCUIT", "")
	t.Setenv("CASREG_TOR_CLOSE_CIRCUIT_ON_STREAM_LIMIT", "")
	t.Setenv("CASREG_TOR_BANDWIDTH_RATE", "")
	t.Setenv("CASREG_TOR_BANDWIDTH_BURST", "")
	t.Setenv("CASREG_TOR_MAX_MONTHLY_BANDWIDTH", "")
	t.Setenv("CASREG_TOR_NUM_INTRO_POINTS", "")
	t.Setenv("CASREG_TOR_VIRTUAL_PORT", "")
	contents := []byte("server:\n  tor:\n    expose: true\n    contact_email: tor@example.test\n    use_network: true\n    max_circuits: 48\n    startup_timeout: 90\n    virtual_port: 443\n")
	if err := os.WriteFile(filepath.Join(dir, "server.yml"), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.Tor.Expose || cfg.Server.Tor.ContactEmail != "tor@example.test" || !cfg.Server.Tor.UseNetwork || cfg.Server.Tor.MaxCircuits != 48 || cfg.Server.Tor.StartupTimeout != 90 || cfg.Server.Tor.VirtualPort != 443 {
		t.Fatalf("Tor YAML settings were not loaded: %+v", cfg.Server.Tor)
	}
}

func TestValidateTorConfigEnforcesDocumentedRanges(t *testing.T) {
	valid := TorConfig{
		AllowUserPreference: true, MaxCircuits: 32, StartupTimeout: 60,
		CircuitTimeout: 60, BootstrapTimeout: 180, SafeLogging: true,
		MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true,
		BandwidthRate: "1 MB", BandwidthBurst: "2 MB",
		MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80,
	}
	if failures := ValidateTorConfig(&valid); len(failures) != 0 {
		t.Fatalf("valid Tor configuration failed validation: %+v", failures)
	}
	valid.MaxCircuits = 129
	valid.BandwidthBurst = "500 KB"
	valid.VirtualPort = 0
	failures := ValidateTorConfig(&valid)
	if len(failures) != 3 || failures[0].Field != "max_circuits" || failures[1].Field != "bandwidth_burst" || failures[2].Field != "virtual_port" {
		t.Fatalf("invalid Tor configuration failures = %+v", failures)
	}
}

func TestValidateI2PConfigEnforcesDocumentedRanges(t *testing.T) {
	valid := I2PConfig{Enabled: true, SAMAddress: "127.0.0.1:7656", VirtualPort: 80, InboundLength: 3, OutboundLength: 3, InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300}
	if failures := ValidateI2PConfig(&valid); len(failures) != 0 {
		t.Fatalf("valid I2P configuration failed validation: %+v", failures)
	}
	valid.SignatureType = 1
	valid.InboundLength = 8
	valid.SAMAddress = "0.0.0.0"
	failures := ValidateI2PConfig(&valid)
	if len(failures) != 3 || failures[0].Field != "sam_address" || failures[1].Field != "inbound_length" || failures[2].Field != "signature_type" {
		t.Fatalf("invalid I2P configuration failures = %+v", failures)
	}
}

func TestLoadFromDirReadsMaintenanceUpdateSettings(t *testing.T) {
	directory := t.TempDir()
	areaDirectory := filepath.Join(directory, "server.d")
	if err := os.Mkdir(areaDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	contents := []byte("server:\n  update:\n    branch: beta\n    auto_install: true\n    defer_days: 14\n  maintenance:\n    self_healing:\n      retry_interval: 45s\n      max_attempts: 7\n")
	if err := os.WriteFile(filepath.Join(areaDirectory, "maintenance.yml"), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Update.Branch != "beta" || !cfg.Server.Update.AutoInstall || cfg.Server.Update.DeferDays != 14 {
		t.Fatalf("maintenance update settings were not loaded: %+v", cfg.Server.Update)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != 45*time.Second || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 7 {
		t.Fatalf("maintenance self-healing settings were not loaded: %+v", cfg.Server.Maintenance.SelfHealing)
	}
}

func TestLoadFromDirUsesTZForServerTimezoneDefault(t *testing.T) {
	t.Setenv("TZ", "Asia/Tokyo")
	cfg, err := LoadFromDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Timezone != "Asia/Tokyo" {
		t.Fatalf("server timezone = %q, want TZ value Asia/Tokyo", cfg.Server.Timezone)
	}
}
