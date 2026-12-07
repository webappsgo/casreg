package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	publicgraphql "github.com/webappsgo/casreg/src/graphql"
	"github.com/webappsgo/casreg/src/handler"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

func TestGraphQLAPIResolverPreservesRESTFailureCodeAndStatus(t *testing.T) {
	resolver := graphQLAPIResolver(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"NOT_FOUND","message":"private diagnostic"}}`))
	}, "/api/v1/resource", nil)
	_, err := resolver(context.Background(), nil)
	var apiError publicgraphql.APIError
	if !errors.As(err, &apiError) {
		t.Fatalf("resolver error = %T %v, want APIError", err, err)
	}
	if apiError.Code != "NOT_FOUND" || apiError.Status != http.StatusNotFound || strings.Contains(apiError.Error(), "private diagnostic") {
		t.Fatalf("resolver error = %#v", apiError)
	}
}

func TestPublicIPRefreshSettingsUsesConfiguredScheduleAndEnablement(t *testing.T) {
	for _, test := range []struct {
		name     string
		cfg      *config.Config
		schedule string
		enabled  bool
	}{
		{name: "nil config defaults", schedule: "@every 12h", enabled: true},
		{name: "missing task defaults", cfg: &config.Config{}, schedule: "@every 12h", enabled: true},
		{name: "configured task", cfg: &config.Config{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{"public_ip_refresh": {Enabled: true, Schedule: "0 */6 * * *"}}}}, schedule: "0 */6 * * *", enabled: true},
		{name: "disabled task keeps configured cadence", cfg: &config.Config{Scheduler: config.SchedulerConfig{Tasks: map[string]config.SchedulerTaskConfig{"public_ip_refresh": {Enabled: false}}}}, schedule: "@every 12h", enabled: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			schedule, enabled := publicIPRefreshSettings(test.cfg)
			if schedule != test.schedule || enabled != test.enabled {
				t.Fatalf("settings = (%q, %t), want (%q, %t)", schedule, enabled, test.schedule, test.enabled)
			}
		})
	}
}

func TestServerListenAddressStripsIPv6BracketsBeforeJoiningPort(t *testing.T) {
	for _, test := range []struct {
		host string
		want string
	}{
		{host: "[::]", want: "[::]:80"},
		{host: "::", want: "[::]:80"},
		{host: "127.0.0.1", want: "127.0.0.1:80"},
	} {
		if got := serverListenAddress(test.host, 80); got != test.want {
			t.Errorf("serverListenAddress(%q, 80) = %q, want %q", test.host, got, test.want)
		}
	}
}

func TestHasEnabledSAMLProvider(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  *config.Config
		want bool
	}{
		{name: "nil config", cfg: nil, want: false},
		{name: "SAML disabled", cfg: &config.Config{Auth: config.AuthConfig{SAML: config.SAMLProviderFamilyConfig{Enabled: false, Providers: []config.SAMLProviderConfig{{Name: "idp", Enabled: true}}}}}, want: false},
		{name: "provider disabled", cfg: &config.Config{Auth: config.AuthConfig{SAML: config.SAMLProviderFamilyConfig{Enabled: true, Providers: []config.SAMLProviderConfig{{Name: "idp", Enabled: false}}}}}, want: false},
		{name: "provider enabled", cfg: &config.Config{Auth: config.AuthConfig{SAML: config.SAMLProviderFamilyConfig{Enabled: true, Providers: []config.SAMLProviderConfig{{Name: "idp", Enabled: true}}}}}, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := hasEnabledSAMLProvider(test.cfg); got != test.want {
				t.Fatalf("hasEnabledSAMLProvider() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestConfiguredHTTPServerUsesRequestLimitTimeouts(t *testing.T) {
	server := configuredHTTPServer(&config.Config{Server: config.ServerConfig{Limits: config.ServerLimitsConfig{
		ReadTimeout: 41 * time.Second, WriteTimeout: 42 * time.Second, IdleTimeout: 123 * time.Second,
	}}}, http.NotFoundHandler())
	if server.ReadTimeout != 41*time.Second || server.ReadHeaderTimeout != 41*time.Second || server.WriteTimeout != 42*time.Second || server.IdleTimeout != 123*time.Second {
		t.Fatalf("server timeouts = read %s/header %s/write %s/idle %s", server.ReadTimeout, server.ReadHeaderTimeout, server.WriteTimeout, server.IdleTimeout)
	}
}

func TestInitializeSetupTokenUsesResolvedAbsoluteURL(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{AdminPath: "manage", BaseURL: "/registry"}}
	token, err := initializeSetupToken(cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 32 {
		t.Fatalf("setup token length = %d, want 32", len(token))
	}
}

func TestPrintServerStartupBannerOrdersFirstStartDisclosure(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = previous
		_ = writer.Close()
		_ = reader.Close()
	})
	cfg := &config.Config{
		Version: "1.2.3", Language: "en", OperatorTokenGenerated: true,
		Security:    config.SecurityConfig{OperatorToken: "adm_" + strings.Repeat("a", 32)},
		Application: config.ApplicationConfig{Name: "casreg"},
		Server:      config.ServerConfig{Mode: "production", Timezone: "UTC", Port: 64580, AdminPath: "administration", Output: config.OutputConfig{Emoji: false, EmojiSet: true}},
	}
	printServerStartupBanner(cfg, nil, nil, true, nil)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	text := string(output)
	if !strings.Contains(text, "casreg · 1.2.3") || !strings.Contains(text, "Listening on http://registry.example.com") {
		t.Fatalf("startup banner omitted resolved header or URL: %q", text)
	}
	adminIndex := strings.Index(text, "Admin token (shown once):")
	setupIndex := strings.Index(text, "Setup URL:")
	if adminIndex < 0 || setupIndex <= adminIndex || strings.Contains(text, "Setup Token:") {
		t.Fatalf("startup disclosures have the wrong order or contain setup token: %q", text)
	}
}

func TestLogUnresolvedPublicOriginWarnsOnlyForMissingOrigin(t *testing.T) {
	logger := logrus.StandardLogger()
	oldOutput, oldLevel := logger.Out, logger.GetLevel()
	var output bytes.Buffer
	logger.SetOutput(&output)
	logger.SetLevel(logrus.WarnLevel)
	t.Cleanup(func() {
		logger.SetOutput(oldOutput)
		logger.SetLevel(oldLevel)
	})

	logUnresolvedPublicOrigin(nil)
	logUnresolvedPublicOrigin(handler.NewPublicPages(&config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}, nil, server.Assets))
	if strings.Count(output.String(), "Public URL origin could not be resolved") != 1 {
		t.Fatalf("unresolved-origin warnings = %q", output.String())
	}
}

func TestLogServerStartupReportsBoundListenersBeforeBanner(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	})

	logger := logrus.StandardLogger()
	previousOutput := logger.Out
	previousFormatter := logger.Formatter
	previousLevel := logger.GetLevel()
	t.Cleanup(func() {
		logger.SetOutput(previousOutput)
		logger.SetFormatter(previousFormatter)
		logger.SetLevel(previousLevel)
	})
	var output bytes.Buffer
	logger.SetOutput(&output)
	logger.SetFormatter(&logrus.TextFormatter{DisableTimestamp: true, DisableColors: true})
	logger.SetLevel(logrus.InfoLevel)

	logServerStartup(&config.Config{Server: config.ServerConfig{Mode: "production"}}, []net.Listener{listener})

	text := output.String()
	wantListener := "Listening on " + listener.Addr().String()
	if !strings.Contains(text, wantListener) || !strings.Contains(text, "Mode: production") {
		t.Fatalf("startup log omitted bound listener or mode: %q", text)
	}
	if strings.Count(text, wantListener) != 1 || strings.Count(text, "Mode: production") != 1 {
		t.Fatalf("startup events were not logged exactly once: %q", text)
	}
}

func TestStartupListenerURLsUseBoundPortsAndProtocols(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpListener.Close(); err != nil {
			t.Errorf("close HTTP listener: %v", err)
		}
	})
	httpsListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := httpsListener.Close(); err != nil {
			t.Errorf("close HTTPS listener: %v", err)
		}
	})
	cfg := &config.Config{Server: config.ServerConfig{Port: 8080, HTTPSPort: 8443, BaseURL: "/registry"}}
	pages := handler.NewPublicPages(cfg, nil, server.Assets)
	urls := startupListenerURLs(cfg, pages, []net.Listener{httpListener, httpsListener})
	if len(urls) != 2 {
		t.Fatalf("listener URLs = %#v, want both bound listeners", urls)
	}
	for index, listener := range []net.Listener{httpListener, httpsListener} {
		_, port, splitErr := net.SplitHostPort(listener.Addr().String())
		if splitErr != nil {
			t.Fatal(splitErr)
		}
		scheme := "http"
		if index == 1 {
			scheme = "https"
		}
		want := scheme + "://registry.example.com:" + port + "/registry/"
		if urls[index] != want {
			t.Errorf("listener URL[%d] = %q, want %q", index, urls[index], want)
		}
	}
}

func TestStartupURLWithOriginKeepsTargetPathAndUsesBoundOrigin(t *testing.T) {
	got := startupURLWithOrigin("https://registry.example.com:4321/registry", "http://registry.example.com:8080/registry/server/admin/setup")
	want := "https://registry.example.com:4321/registry/server/admin/setup"
	if got != want {
		t.Fatalf("startup URL = %q, want %q", got, want)
	}
}

func TestPrintServerStartupBannerUsesBoundPortForSetupURL(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	})
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = previous
		_ = writer.Close()
		_ = reader.Close()
	})
	cfg := &config.Config{
		Version: "1.2.3", Language: "en", Application: config.ApplicationConfig{Name: "casreg"},
		Server: config.ServerConfig{Mode: "production", Timezone: "UTC", Port: 80, BaseURL: "/registry", AdminPath: "administration", Output: config.OutputConfig{Emoji: false, EmojiSet: true}},
	}
	printServerStartupBanner(cfg, nil, nil, true, []net.Listener{listener})
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previous
	output, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := "Setup URL: http://registry.example.com:" + port + "/registry/server/administration/setup"
	if !strings.Contains(string(output), want) {
		t.Fatalf("startup output omitted bound listener setup URL %q: %q", want, output)
	}
}

func TestInitializeClusterAPIKeySeedsOnlyOnceAndHonorsRemoval(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateClusterState(db); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("k", 64)
	cfg := &config.Config{FirstRun: true, ClusterAPIKey: key}
	if err := initializeClusterAPIKey(cfg, db); err != nil {
		t.Fatal(err)
	}
	wantHash := model.HashToken(key)
	if got, err := model.GetClusterAPIKeyHash(db); err != nil || got != wantHash {
		t.Fatalf("seeded cluster API key hash=%q error=%v", got, err)
	}
	cfg.FirstRun = false
	cfg.ClusterAPIKey = strings.Repeat("x", 64)
	if err := initializeClusterAPIKey(cfg, db); err != nil {
		t.Fatal(err)
	}
	if got, err := model.GetClusterAPIKeyHash(db); err != nil || got != wantHash {
		t.Fatalf("later environment value replaced the cluster API key hash=%q error=%v", got, err)
	}
	if err := model.RemoveClusterAPIKeyHash(db); err != nil {
		t.Fatal(err)
	}
	cfg.FirstRun = true
	if err := initializeClusterAPIKey(cfg, db); err != nil {
		t.Fatal(err)
	}
	if got, err := model.GetClusterAPIKeyHash(db); err != nil || got != "" {
		t.Fatalf("removed cluster API key was reseeded: hash=%q error=%v", got, err)
	}
}

func TestOrganizationRoutesAreNotMountedWhenDisabled(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}, Application: config.ApplicationConfig{Name: "casreg"}, Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: false, CreationMode: "open"}}
	router, operations, err := NewRouterWithAPIOperations(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := chi.Walk(router.(chi.Routes), func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.Contains(path, "/orgs") || strings.Contains(path, "/organizations") {
			t.Errorf("organization route %s %s is mounted while organizations are disabled", method, path)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk registered routes: %v", err)
	}
	openAPI, err := json.Marshal(operations.OpenAPI("casreg", "test", ""))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(openAPI), "/orgs") || strings.Contains(string(openAPI), "/organizations") {
		t.Fatal("OpenAPI includes organization routes while organizations are disabled")
	}
}

func TestEnsureDataDirectoryCreatesModeAppropriatePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	if err := ensureDataDirectory(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	want := os.FileMode(0o755)
	if os.Geteuid() != 0 {
		want = 0o700
	}
	if info.Mode().Perm() != want {
		t.Fatalf("data directory mode = %04o, want %04o", info.Mode().Perm(), want)
	}
}

func TestMaintenanceAndUpdateCommandsExitBeforeServerStartup(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "must-not-be-created")
	cfg := &config.Config{DataDir: dataDir, Maintenance: "backup"}
	if err := run(context.Background(), cfg, nil, nil); err == nil {
		t.Fatal("unimplemented backup command unexpectedly succeeded")
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("maintenance command entered server startup and touched the data directory: %v", err)
	}
}

func TestRunExecutesCommandHelpBeforeServerStartup(t *testing.T) {
	cfg := &config.Config{Action: "command-help", CommandHelp: "shell"}
	if err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("Run() command help error = %v", err)
	}
}

func TestMaintenanceModeUpdatesConfiguredModeWithoutStartingServer(t *testing.T) {
	configDir := t.TempDir()
	cfg := &config.Config{ConfigDir: configDir, Maintenance: "mode", Arguments: []string{"development"}}
	output := &bytes.Buffer{}
	if err := runMaintenanceModeCommand(cfg, output); err != nil {
		t.Fatal(err)
	}
	settings, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(settings), "mode: development") || !strings.Contains(output.String(), "Restart the server to apply it") {
		t.Fatalf("mode setting=%q output=%q", settings, output.String())
	}

	for _, arguments := range [][]string{nil, {"invalid"}} {
		cfg.Arguments = arguments
		err := runMaintenanceModeCommand(cfg, &bytes.Buffer{})
		if err == nil || ExitStatus(err) != 2 {
			t.Fatalf("invalid mode arguments %q error=%v status=%d", arguments, err, ExitStatus(err))
		}
	}
}

func TestSetupTokenMaintenanceRequiresRootAndTTY(t *testing.T) {
	cfg := &config.Config{ConfigDir: filepath.Join(t.TempDir(), "config")}
	for _, test := range []struct {
		name        string
		root        bool
		interactive bool
		want        string
	}{
		{name: "non-root", root: false, interactive: true, want: "requires root"},
		{name: "non-interactive", root: true, interactive: false, want: "interactive TTY"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			err := runSetupTokenCommand(cfg, &output, test.root, test.interactive)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("runSetupTokenCommand() error = %v, want %q", err, test.want)
			}
			if got := ExitStatus(err); got != 77 {
				t.Fatalf("setup-token authorization exit status = %d, want 77", got)
			}
			if output.Len() != 0 {
				t.Fatalf("authorization failure disclosed output: %q", output.String())
			}
		})
	}
}

func TestSetupTokenMaintenanceRotatesAndDisclosesOnce(t *testing.T) {
	root := t.TempDir()
	cfg := &config.Config{
		ConfigDir:   filepath.Join(root, "config"),
		DatabaseDir: filepath.Join(root, "database"),
		Database:    config.DatabaseConfig{Type: "sqlite"},
	}
	db, err := model.InitDatabase(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	oldToken, err := model.EnsureSetupToken(db, cfg.ConfigDir)
	if err != nil {
		t.Fatal(err)
	}
	closeDatabase(db)
	var output bytes.Buffer
	if err := runSetupTokenCommand(cfg, &output, true, true); err != nil {
		t.Fatal(err)
	}
	newToken := strings.TrimSpace(strings.TrimPrefix(output.String(), "Setup Token: "))
	if newToken == "" || strings.Contains(output.String(), "\nSetup Token:") {
		t.Fatalf("replacement token was not disclosed exactly once: %q", output.String())
	}
	if err := model.ValidateSetupToken(cfg.ConfigDir, newToken); err != nil {
		t.Fatalf("replacement token does not validate: %v", err)
	}
	if err := model.ValidateSetupToken(cfg.ConfigDir, oldToken); err == nil {
		t.Fatal("old setup token still validates after rotation")
	}
}

func TestUpdateBranchCommandPersistsCanonicalChannelBeforeStartup(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "must-not-be-created")
	cfg := &config.Config{
		ConfigDir:   root,
		DataDir:     dataDir,
		Maintenance: "update",
		Arguments:   []string{"branch", "development"},
	}
	if err := run(context.Background(), cfg, nil, nil); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Update.Branch != "devel" {
		t.Fatalf("branch command result: branch=%q", cfg.Server.Update.Branch)
	}
	settings, err := os.ReadFile(filepath.Join(root, "server.d", "maintenance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(settings), "branch: devel") {
		t.Fatalf("canonical update branch not persisted: %s", settings)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("update command entered server startup and touched the data directory: %v", err)
	}
}

func TestRunServesAndStopsOnContextCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		ConfigDir: t.TempDir(), DataDir: t.TempDir(), DatabaseDir: t.TempDir(), LogDir: t.TempDir(),
		Server:   config.ServerConfig{APIVersion: "v1", AdminPath: "administration", Host: "127.0.0.1", Mode: "development", Port: 0, Metrics: config.MetricsConfig{Enabled: true, RootEnabled: true}},
		Database: config.DatabaseConfig{Type: "sqlite", URL: filepath.Join(t.TempDir(), "app-run-test.db"), Migrations: true},
		Storage:  config.StorageConfig{Backend: "local", Path: t.TempDir()},
		LogLevel: "error",
	}
	initialized, err := initializeDatabaseForStartup(cfg)
	if err != nil {
		t.Fatalf("initialize test database: %v", err)
	}
	initializedSQL, err := initialized.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := initializedSQL.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- run(ctx, cfg, listener, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("server startup failed: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("server did not become ready")
	}
	response, err := http.Get("http://" + listener.Addr().String() + "/server/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", response.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestPublicPageAPIRegistrationsKeepGETAndHEAD(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", Metrics: config.MetricsConfig{RootEnabled: true}}, Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: true, CreationMode: "open"}}
	router, _, err := NewRouterWithAPIOperations(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[path] == nil {
			registered[path] = map[string]bool{}
		}
		registered[path][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/server/about", "/server/privacy", "/server/terms", "/server/help", "/server/dpo", "/server/contact", "/server/security", "/server/security/policy", "/server/security/thanks"} {
		if !registered[path][http.MethodGet] || !registered[path][http.MethodHead] {
			t.Errorf("public route %s methods=%v", path, registered[path])
		}
		apiPath := "/api/v1" + path
		if !registered[apiPath][http.MethodGet] || !registered[apiPath][http.MethodHead] {
			t.Errorf("public API route %s methods=%v", apiPath, registered[apiPath])
		}
	}
	if !registered["/server/contact"][http.MethodPost] || !registered["/api/v1/server/contact"][http.MethodPost] {
		t.Error("contact report submission routes are not registered")
	}
	if !registered["/server/docs/graphql"][http.MethodGet] || !registered["/server/docs/graphql"][http.MethodHead] {
		t.Errorf("GraphiQL page methods=%v", registered["/server/docs/graphql"])
	}
	for _, route := range []string{"/users/{username}", "/orgs/{slug}", "/{username}"} {
		if !registered[route][http.MethodGet] || !registered[route][http.MethodHead] {
			t.Errorf("public profile route %s methods=%v", route, registered[route])
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		if !registered["/server/auth/recovery/use"][method] {
			t.Errorf("recovery page/action is missing %s: %v", method, registered["/server/auth/recovery/use"])
		}
	}
	for _, route := range []string{"/api/v1/users/{username}", "/api/v1/orgs/{slug}", "/api/v1/orgs/{slug}/members", "/api/v1/orgs/{slug}/avatar"} {
		if !registered[route][http.MethodGet] || !registered[route][http.MethodHead] {
			t.Errorf("public profile API route %s methods=%v", route, registered[route])
		}
	}
	if !registered["/api/v1/orgs/{slug}/avatar"][http.MethodPost] || !registered["/api/v1/orgs/{slug}/avatar"][http.MethodPatch] || !registered["/api/v1/orgs/{slug}/avatar"][http.MethodDelete] {
		t.Errorf("organization mutation routes are incomplete: avatar=%v", registered["/api/v1/orgs/{slug}/avatar"])
	}
	for path, method := range map[string]string{
		"/api/autodiscover":         http.MethodGet,
		"/api/v1/server/auth/check": http.MethodGet,
		"/api/graphql":              http.MethodGet,
		"/api/v1/server/graphql":    http.MethodGet,
	} {
		if !registered[path][method] {
			t.Errorf("system discovery route %s %s was not registered: %v", method, path, registered[path])
		}
	}
	if !registered["/api/graphql"][http.MethodPost] || !registered["/api/v1/server/graphql"][http.MethodPost] {
		t.Error("GraphQL POST aliases were not registered")
	}
}

func TestMetricsServiceRoutesUseConcreteServices(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", Metrics: config.MetricsConfig{Enabled: true, RootEnabled: true}}, Application: config.ApplicationConfig{Name: "casreg"}}
	router, _, err := NewRouterWithAPIOperations(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := make(map[string]bool)
	if err := chi.Walk(router.(chi.Routes), func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodGet {
			registered[path] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{"/server/metrics", "/api/metrics", "/api/v1/server/metrics", "/metrics"} {
		if !registered[base] {
			t.Errorf("base metrics route %q is missing", base)
		}
		for _, service := range []string{"prometheus", "grafana", "loki"} {
			if !registered[base+"/"+service] {
				t.Errorf("metrics service route %q is missing", base+"/"+service)
			}
		}
		if !registered[base+"/{service}"] {
			t.Errorf("metrics service wildcard route %q is missing", base)
		}
	}
}

func TestBrowserExternalAuthRoutesRequireEnabledProviders(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}, Application: config.ApplicationConfig{Name: "casreg"}}
	newRouter := func() map[string]bool {
		router, _, err := NewRouterWithAPIOperations(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		registered := make(map[string]bool)
		if err := chi.Walk(router.(chi.Routes), func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
			if method == http.MethodGet || method == http.MethodPost {
				registered[path] = true
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return registered
	}
	registered := newRouter()
	for _, path := range []string{"/server/auth/oidc/{provider}", "/server/auth/ldap", "/server/auth/saml", "/server/auth/external/username"} {
		if registered[path] {
			t.Errorf("external auth route %q is mounted without a provider", path)
		}
	}
	cfg.Auth.OIDC = config.OIDCProviderFamilyConfig{Enabled: true, Providers: []config.OIDCProviderConfig{{Name: "example", Enabled: true}}}
	registered = newRouter()
	if !registered["/server/auth/oidc/{provider}"] || registered["/server/auth/ldap"] || registered["/server/auth/saml"] || !registered["/server/auth/external/username"] {
		t.Fatalf("provider-gated external auth routes are incorrect: oidc=%t ldap=%t saml=%t username=%t", registered["/server/auth/oidc/{provider}"], registered["/server/auth/ldap"], registered["/server/auth/saml"], registered["/server/auth/external/username"])
	}
}

func TestGraphQLRoutesServePublicQueriesAndExplorer(t *testing.T) {
	cfg := &config.Config{Version: "test", Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", Metrics: config.MetricsConfig{RootEnabled: true}}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/graphql?query=%7Babout%7Btitle%7D%7D", "/api/v1/server/graphql?query=%7Babout%7Btitle%7D%7D"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"about"`) {
			t.Errorf("GraphQL GET %s = %d %s", path, response.Code, response.Body.String())
		}
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/docs/graphql", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/api/v1/server/graphql") {
		t.Fatalf("GraphiQL page = %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/docs/swagger", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/api/v1/server/swagger") {
		t.Fatalf("Swagger UI page = %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	var openAPIDocument map[string]any
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &openAPIDocument) != nil || openAPIDocument["openapi"] != "3.1.0" || openAPIDocument["data"] != nil {
		t.Fatalf("OpenAPI endpoint returned an invalid document: status=%d body=%s", response.Code, response.Body.String())
	}
	for _, path := range []string{"/static/css/graphql-theme.css", "/static/css/runtime.css", "/static/vendor/react/react.production.min.js", "/static/vendor/react-dom/react-dom.production.min.js", "/static/vendor/graphiql/graphiql.min.js", "/static/vendor/graphiql/graphiql.min.css", "/static/js/docs-graphiql.js", "/static/js/app.js"} {
		asset := httptest.NewRecorder()
		router.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, path, nil))
		if asset.Code != http.StatusOK {
			t.Errorf("GraphiQL asset %s returned %d", path, asset.Code)
		}
	}
	for _, path := range []string{"/static/vendor/swagger/swagger-ui.css", "/static/vendor/swagger/swagger-ui-bundle.js", "/static/vendor/swagger/swagger-ui-standalone-preset.js", "/static/js/docs-swagger.js", "/static/js/app.js"} {
		asset := httptest.NewRecorder()
		router.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, path, nil))
		if asset.Code != http.StatusOK {
			t.Errorf("Swagger asset %s returned %d", path, asset.Code)
		}
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/swagger-theme.css", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "#282a36") || !strings.Contains(response.Body.String(), "#ffffff") {
		t.Fatalf("generated Swagger theme = %d %s", response.Code, response.Body.String())
	}
}

func TestPublicPagesRenderHTMLThroughRouter(t *testing.T) {
	cfg := &config.Config{
		Version:     "test",
		Application: config.ApplicationConfig{Name: "casreg"},
		Server:      config.ServerConfig{APIVersion: "v1", AdminPath: "administration"},
		Pages:       config.PagesConfig{Contact: config.ContactPageConfig{Enabled: true}},
	}
	db, err := gorm.Open(sqlite.Open("file:public-page-router-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Registry{}, &model.Repository{}, &model.Manifest{}, &model.Tag{}, &model.ScanResult{}, &model.SignatureVerification{}, &model.SecurityThanks{}, &model.IncusImage{}, &model.PullStat{}, &model.IPBlock{}, &model.IPAllowlistEntry{}); err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}
	router, err := NewRouter(cfg, db, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range []struct {
		path string
		text string
	}{
		{path: "/server/auth/login", text: "Sign in"},
		{path: "/server/auth/passkey", text: "Sign in"},
		{path: "/", text: "page-home"},
		{path: "/search", text: "Search public images"},
		{path: "/server/about", text: "About"},
		{path: "/server/privacy", text: "Privacy"},
		{path: "/server/terms", text: "Terms"},
		{path: "/server/help", text: "Help"},
		{path: "/server/security", text: "Security"},
		{path: "/server/security/policy", text: "Security"},
		{path: "/server/contact", text: "Report a concern"},
		{path: "/server/docs/graphql", text: "GraphQL"},
		{path: "/server/docs/swagger", text: "API"},
	} {
		t.Run(page.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, page.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want %d: %s", page.path, response.Code, http.StatusOK, response.Body.String())
			}
			if contentType := response.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/html") {
				t.Fatalf("GET %s content type = %q, want text/html", page.path, contentType)
			}
			if !strings.Contains(response.Body.String(), page.text) {
				t.Fatalf("GET %s body does not contain page marker %q", page.path, page.text)
			}
		})
	}
}

func TestVersionedAPIRootMatchesAutodiscoverAndCanonicalizesSlash(t *testing.T) {
	cfg := &config.Config{Version: "test", Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", PublicOrigin: "https://registry.example.com"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	root := httptest.NewRecorder()
	router.ServeHTTP(root, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	alias := httptest.NewRecorder()
	router.ServeHTTP(alias, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	if root.Code != http.StatusOK || alias.Code != http.StatusOK || root.Body.String() != alias.Body.String() {
		t.Fatalf("versioned root=%d %s, autodiscover=%d %s", root.Code, root.Body.String(), alias.Code, alias.Body.String())
	}
	rootHead := httptest.NewRecorder()
	router.ServeHTTP(rootHead, httptest.NewRequest(http.MethodHead, "/api/v1", nil))
	if rootHead.Code != http.StatusOK || rootHead.Body.Len() != 0 {
		t.Fatalf("versioned root HEAD = %d %q", rootHead.Code, rootHead.Body.String())
	}
	redirect := httptest.NewRecorder()
	router.ServeHTTP(redirect, httptest.NewRequest(http.MethodGet, "/api/v1/?q=images", nil))
	if redirect.Code != http.StatusMovedPermanently || redirect.Header().Get("Location") != "/api/v1?q=images" {
		t.Fatalf("trailing slash response = %d %q", redirect.Code, redirect.Header().Get("Location"))
	}
	redirectHead := httptest.NewRecorder()
	router.ServeHTTP(redirectHead, httptest.NewRequest(http.MethodHead, "/api/v1/", nil))
	if redirectHead.Code != http.StatusMovedPermanently || redirectHead.Header().Get("Location") != "/api/v1" {
		t.Fatalf("trailing slash HEAD response = %d %q", redirectHead.Code, redirectHead.Header().Get("Location"))
	}
	graphql := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ apiRoot { name version api { currentVersion } urls cliVersions { key value } } }"}`))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(graphql, request)
	if graphql.Code != http.StatusOK || !strings.Contains(graphql.Body.String(), `"name":"casreg"`) || !strings.Contains(graphql.Body.String(), `"currentVersion":"v1"`) {
		t.Fatalf("GraphQL API root response = %d %s", graphql.Code, graphql.Body.String())
	}
}

func TestServerRootRedirectsToAbout(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(method, "/server", nil))
		if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != "/server/about" {
			t.Errorf("%s /server returned %d location=%q", method, response.Code, response.Header().Get("Location"))
		}
	}
}

func TestRouterServesPagesBeneathConfiguredBaseURL(t *testing.T) {
	cfg := &config.Config{Version: "test", Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", BaseURL: "/registry"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/registry/server/about", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `href="/registry/server/privacy"`) {
		t.Fatalf("prefixed page response = %d %s", response.Code, response.Body.String())
	}
	rootResponse := httptest.NewRecorder()
	router.ServeHTTP(rootResponse, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if rootResponse.Code != http.StatusOK {
		t.Fatalf("unprefixed compatibility route returned %d", rootResponse.Code)
	}
}

func TestRouterServesPWAAssetsAndPublicPageMetadata(t *testing.T) {
	cfg := &config.Config{Version: "1.2.3", CommitID: "abcdef012345", Application: config.ApplicationConfig{Name: "casreg", Description: "Container image registry"}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration", BaseURL: "/registry", PublicOrigin: "https://registry.example.com"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "https://registry.example.com/registry/server/about", nil)
	pageRequest.Host = "registry.example.com"
	router.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `rel="manifest" href="/registry/manifest.json"`) || !strings.Contains(page.Body.String(), `name="offline-variant"`) || !strings.Contains(page.Body.String(), `id="pwa-controls"`) || !strings.Contains(page.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("PWA page metadata missing: status=%d headers=%v body=%s", page.Code, page.Header(), page.Body.String())
	}
	if page.Header().Get("X-Offline-Cache") != "public" || page.Header().Get("X-Offline-Variant") == "" || page.Header().Get("Vary") == "" {
		t.Fatalf("public page offline headers missing: %v", page.Header())
	}
	insecurePage := httptest.NewRecorder()
	insecureRequest := httptest.NewRequest(http.MethodGet, "http://registry.example.com/registry/server/about", nil)
	insecureRequest.Host = "registry.example.com"
	router.ServeHTTP(insecurePage, insecureRequest)
	if insecurePage.Header().Get("X-Offline-Cache") != "" || insecurePage.Header().Get("X-Offline-Variant") != "" {
		t.Fatalf("insecure public request received offline-cache headers: %v", insecurePage.Header())
	}
	buildCookie := page.Result().Cookies()
	var buildStampCookie *http.Cookie
	for _, cookie := range buildCookie {
		if cookie.Name == "casreg_build" {
			buildStampCookie = cookie
			break
		}
	}
	if buildStampCookie == nil || buildStampCookie.Value != "1.2.3-abcdef0" || buildStampCookie.Path != "/" {
		t.Fatalf("successful page response build cookie = %v", buildCookie)
	}
	stale := httptest.NewRecorder()
	staleRequest := httptest.NewRequest(http.MethodGet, "/registry/server/about", nil)
	staleRequest.Host = "registry.example.com"
	staleRequest.AddCookie(&http.Cookie{Name: "casreg_build", Value: "1.2.2-oldbuild"})
	router.ServeHTTP(stale, staleRequest)
	if stale.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("stale build response Clear-Site-Data = %q", stale.Header().Get("Clear-Site-Data"))
	}
	imageRequest := httptest.NewRequest(http.MethodGet, "/registry/server/about", nil)
	imageRequest.Host = "registry.example.com"
	imageRequest.Header.Set("Sec-Fetch-Dest", "image")
	imageRequest.Header.Set("Sec-Fetch-Mode", "no-cors")
	imageRequest.AddCookie(&http.Cookie{Name: "casreg_build", Value: "1.2.2-oldbuild"})
	nonNavigation := httptest.NewRecorder()
	router.ServeHTTP(nonNavigation, imageRequest)
	var nonNavigationBuildCookie bool
	for _, cookie := range nonNavigation.Result().Cookies() {
		nonNavigationBuildCookie = nonNavigationBuildCookie || cookie.Name == "casreg_build"
	}
	if nonNavigation.Header().Get("Clear-Site-Data") != "" || nonNavigationBuildCookie {
		t.Fatalf("non-navigation response applied build recovery: headers=%v cookies=%v", nonNavigation.Header(), nonNavigation.Result().Cookies())
	}
	manifest := httptest.NewRecorder()
	router.ServeHTTP(manifest, httptest.NewRequest(http.MethodGet, "/registry/manifest.json", nil))
	if manifest.Code != http.StatusOK || !strings.Contains(manifest.Body.String(), `"display":"standalone"`) || !strings.Contains(manifest.Body.String(), "/registry/static/icons/icon-maskable-512.png") || manifest.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("manifest response = %d headers=%v body=%s", manifest.Code, manifest.Header(), manifest.Body.String())
	}
	worker := httptest.NewRecorder()
	router.ServeHTTP(worker, httptest.NewRequest(http.MethodGet, "/registry/sw.js", nil))
	for _, expected := range []string{`const BUILD = "1.2.3-abcdef0"`, `const CACHE = APP + "-cache-" + BUILD`, "NAV_TIMEOUT_MS = 8000", "X-Offline-Cache", "__offline/", "SKIP_WAITING", "MAX_CACHE_BYTES = 50 * 1024 * 1024"} {
		if worker.Code != http.StatusOK || !strings.Contains(worker.Body.String(), expected) {
			t.Errorf("service worker response lacks %q: status=%d", expected, worker.Code)
		}
	}
	favicon := httptest.NewRecorder()
	router.ServeHTTP(favicon, httptest.NewRequest(http.MethodGet, "/registry/favicon.ico", nil))
	if favicon.Code != http.StatusOK || favicon.Header().Get("Content-Type") != "image/png" || favicon.Body.Len() == 0 {
		t.Fatalf("favicon response = %d headers=%v bytes=%d", favicon.Code, favicon.Header(), favicon.Body.Len())
	}
	faviconHead := httptest.NewRecorder()
	router.ServeHTTP(faviconHead, httptest.NewRequest(http.MethodHead, "/registry/favicon.ico", nil))
	if faviconHead.Code != http.StatusOK || faviconHead.Body.Len() != 0 {
		t.Fatalf("favicon HEAD response = %d bytes=%d", faviconHead.Code, faviconHead.Body.Len())
	}
	private := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/registry/server/about", nil)
	request.AddCookie(&http.Cookie{Name: "owner_token", Value: "opaque"})
	router.ServeHTTP(private, request)
	if private.Header().Get("X-Offline-Cache") != "" {
		t.Fatalf("owner-token page was marked public for offline caching: %v", private.Header())
	}
}

func TestLegacySwaggerPathIsNotServed(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/swagger/index.html", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("legacy Swagger path returned %d, expected 404", response.Code)
	}
}

func TestDebugComponentsRouteRequiresDebugAndOperatorToken(t *testing.T) {
	makeRouter := func(t *testing.T, debug bool, configDir string) http.Handler {
		t.Helper()
		cfg := &config.Config{
			ConfigDir: configDir,
			Version:   "test",
			Application: config.ApplicationConfig{
				Name: "casreg",
			},
			Server: config.ServerConfig{
				APIVersion: "v1",
				AdminPath:  "administration",
				Debug:      debug,
			},
		}
		router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	request := func(router http.Handler, authorization string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	disabled := makeRouter(t, false, t.TempDir())
	if response := request(disabled, ""); response.Code != http.StatusNotFound {
		t.Fatalf("debug-disabled gallery status=%d body=%s", response.Code, response.Body.String())
	}

	configDir := t.TempDir()
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  token: "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	enabled := makeRouter(t, true, configDir)
	if response := request(enabled, ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated gallery status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(enabled, "Bearer wrong"); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-token gallery status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(enabled, "Bearer "+token); response.Code != http.StatusOK {
		t.Fatalf("authenticated gallery status=%d body=%s", response.Code, response.Body.String())
	}
	apiAlias := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/debug/components", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+token)
	enabled.ServeHTTP(apiAlias, apiRequest)
	if apiAlias.Code != http.StatusNotFound {
		t.Fatalf("versioned debug alias status=%d body=%s", apiAlias.Code, apiAlias.Body.String())
	}
}

func TestSupportPageRoutesMatchIdeaInventory(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}, Application: config.ApplicationConfig{Name: "casreg"}, Users: config.UsersConfig{Enabled: true}, Organizations: config.OrganizationsConfig{Enabled: true, CreationMode: "open"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[route] == nil {
			registered[route] = map[string]bool{}
		}
		registered[route][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for route, methods := range map[string][]string{
		"/server/auth/login":             {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/auth/register":          {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/auth/verify/{token}":    {http.MethodGet, http.MethodHead},
		"/server/auth/activate/{token}":  {http.MethodGet, http.MethodHead, http.MethodPost},
		"/support/tickets":               {http.MethodGet, http.MethodHead, http.MethodPost},
		"/support/tickets/{id}":          {http.MethodGet, http.MethodHead},
		"/support/tickets/{id}/comments": {http.MethodPost},
		"/support/tickets/{id}/reopen":   {http.MethodPost},
		"/support/tickets/{id}/resolve":  {http.MethodPost},
		"/support/docs":                  {http.MethodGet, http.MethodHead, http.MethodPost},
		"/support/docs/{id}":             {http.MethodGet, http.MethodHead},
		"/support/mode":                  {http.MethodPost},
		"/support/verify":                {http.MethodGet, http.MethodHead, http.MethodPost},
	} {
		for _, method := range methods {
			if !registered[route][method] {
				t.Errorf("support page route %s %s is missing", method, route)
			}
		}
	}
}

func TestBackupEmailTemplateAndExternalAuthRoutesAreMounted(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}, Application: config.ApplicationConfig{Name: "casreg"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[path] == nil {
			registered[path] = make(map[string]bool)
		}
		registered[path][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"/server/administration/backup":                                    {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/backup/settings":                           {http.MethodPost},
		"/server/administration/backup/password":                           {http.MethodPost},
		"/server/administration/backup/password/remove":                    {http.MethodPost},
		"/server/administration/backup/test":                               {http.MethodPost},
		"/server/administration/backup/restore":                            {http.MethodPost},
		"/server/administration/backup/{id}/delete":                        {http.MethodPost},
		"/server/administration/email/templates":                           {http.MethodGet, http.MethodHead},
		"/server/administration/email/templates/{name}":                    {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/email/templates/{name}/reset":              {http.MethodPost},
		"/server/administration/email/templates/{name}/preview":            {http.MethodPost},
		"/server/administration/email/templates/{name}/test":               {http.MethodPost},
		"/server/administration/security/auth/saml/{provider}/certificate": {http.MethodPost},
		"/server/administration/security/auth/saml/{provider}/metadata":    {http.MethodGet},
	}
	for _, kind := range []string{"oidc", "ldap", "saml"} {
		base := "/server/administration/security/auth/" + kind
		want[base] = []string{http.MethodGet, http.MethodHead}
		want[base+"/new"] = []string{http.MethodGet, http.MethodHead, http.MethodPost}
		want[base+"/{provider}"] = []string{http.MethodGet, http.MethodHead, http.MethodPost}
		want[base+"/{provider}/enabled"] = []string{http.MethodPost}
		want[base+"/{provider}/test"] = []string{http.MethodPost}
		want[base+"/{provider}/remove"] = []string{http.MethodPost}
	}
	for path, methods := range want {
		for _, method := range methods {
			if !registered[path][method] {
				t.Errorf("required route %s %s is not mounted", method, path)
			}
		}
	}
}

func TestIdeaProjectPageRouteInventoryMatchesRouter(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate app test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "../.."))
	idea, err := os.ReadFile(filepath.Join(projectRoot, "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md page inventory: %v", err)
	}
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}, Application: config.ApplicationConfig{Name: "casreg"}, Users: config.UsersConfig{Enabled: true}}
	expected := parseIdeaPageRouteInventory(t, string(idea), cfg.Server.AdminPath)
	if len(expected) == 0 {
		t.Fatal("IDEA.md page route inventory is missing or empty")
	}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := make(map[string]map[string]bool)
	if err := chi.Walk(router.(chi.Routes), func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[path] == nil {
			registered[path] = make(map[string]bool)
		}
		registered[path][method] = true
		return nil
	}); err != nil {
		t.Fatalf("walk registered routes: %v", err)
	}
	for path, methods := range expected {
		for method := range methods {
			if !registered[path][method] {
				t.Errorf("IDEA.md page route %s %s is not mounted", method, path)
			}
		}
	}
}

func parseIdeaPageRouteInventory(t *testing.T, contents, adminPath string) map[string]map[string]bool {
	t.Helper()
	lines := strings.Split(contents, "\n")
	section := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == "### Page routes" {
			section = index + 1
			break
		}
	}
	if section < 0 {
		t.Fatal("IDEA.md is missing the ### Page routes subsection")
	}
	var pathColumn, methodColumn, descriptionColumn int
	headerFound := false
	expected := make(map[string]map[string]bool)
	for _, line := range lines[section:] {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") || strings.HasPrefix(trimmed, "## ") {
			break
		}
		if !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := markdownTableCells(trimmed)
		if !headerFound {
			for index, cell := range cells {
				switch strings.TrimSpace(cell) {
				case "Path":
					pathColumn = index
				case "Method":
					methodColumn = index
				case "Description":
					descriptionColumn = index
				}
			}
			if pathColumn == 0 && methodColumn == 0 && descriptionColumn == 0 {
				continue
			}
			if pathColumn == 0 && strings.TrimSpace(cells[0]) != "Path" || methodColumn == 0 && strings.TrimSpace(cells[0]) != "Method" || descriptionColumn == 0 && strings.TrimSpace(cells[0]) != "Description" {
				t.Fatalf("IDEA.md page route table must have Path, Method, and Description columns: %q", line)
			}
			headerFound = true
			continue
		}
		if len(cells) > 0 && strings.TrimSpace(cells[0]) == "------" {
			continue
		}
		if len(cells) <= maxColumn(pathColumn, methodColumn, descriptionColumn) {
			t.Fatalf("malformed IDEA.md page route row: %q", line)
		}
		path := strings.TrimSpace(cells[pathColumn])
		method := strings.Trim(strings.TrimSpace(cells[methodColumn]), "`")
		description := strings.TrimSpace(cells[descriptionColumn])
		if len(path) < 3 || path[0] != '`' || path[len(path)-1] != '`' || !strings.HasPrefix(path[1:len(path)-1], "/") || method == "" || description == "" {
			t.Fatalf("invalid IDEA.md page route row: %q", line)
		}
		path = path[1 : len(path)-1]
		path = strings.ReplaceAll(path, "{admin_path}", adminPath)
		if expected[path] == nil {
			expected[path] = make(map[string]bool)
		}
		if expected[path][method] {
			t.Fatalf("duplicate IDEA.md page route %s %s", method, path)
		}
		expected[path][method] = true
	}
	if !headerFound {
		t.Fatal("IDEA.md page route table must include Path, Method, and Description columns")
	}
	return expected
}

func markdownTableCells(line string) []string {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|"))
	return strings.Split(trimmed, "|")
}

func maxColumn(columns ...int) int {
	maximum := columns[0]
	for _, column := range columns[1:] {
		if column > maximum {
			maximum = column
		}
	}
	return maximum
}

func TestGuestPreferenceRouteInventory(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[route] == nil {
			registered[route] = map[string]bool{}
		}
		registered[route][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for path, methods := range map[string][]string{
		"/server/administration/info":            {http.MethodGet, http.MethodHead},
		"/server/administration/security/tokens": {http.MethodGet, http.MethodHead},
		"/server/preferences":                    {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/preferences/sync":               {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/preferences/sync/import":        {http.MethodGet},
		"/api/v1/server/preferences":             {http.MethodGet, http.MethodHead, http.MethodPost},
		"/api/v1/server/preferences/sync":        {http.MethodGet, http.MethodHead},
		"/api/v1/server/preferences/sync/import": {http.MethodGet},
	} {
		for _, method := range methods {
			if !registered[path][method] {
				t.Errorf("guest preference route %s %s was not registered: %v", method, path, registered[path])
			}
		}
	}
	if _, exists := registered["/server/preferences/tokens"]; exists {
		t.Error("SERVER project registered an API/HYBRID owner-token preferences page")
	}
}

func TestPasswordRoutesMatchAIContracts(t *testing.T) {
	cfg := &config.Config{Version: "test", Users: config.UsersConfig{Enabled: true}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[route] == nil {
			registered[route] = map[string]bool{}
		}
		registered[route][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for path, methods := range map[string][]string{
		"/users/security/password":        {http.MethodGet, http.MethodHead, http.MethodPost},
		"/.well-known/change-password":    {http.MethodGet, http.MethodHead},
		"/api/v1/users/security/password": {http.MethodPost},
	} {
		for _, method := range methods {
			if !registered[path][method] {
				t.Errorf("password route %s %s is missing", method, path)
			}
		}
	}
	if _, exists := registered["/api/v1/users/me/password"]; exists {
		t.Error("obsolete password-change API route remains registered")
	}
}

func TestUserSessionRoutesMatchAIContracts(t *testing.T) {
	cfg := &config.Config{Version: "test", Users: config.UsersConfig{Enabled: true}, Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[route] == nil {
			registered[route] = map[string]bool{}
		}
		registered[route][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for path, methods := range map[string][]string{
		"/users":                                                    {http.MethodGet, http.MethodHead, http.MethodPost},
		"/api/v1/users/avatar":                                      {http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPatch, http.MethodDelete},
		"/users/settings":                                           {http.MethodGet, http.MethodHead, http.MethodPost},
		"/users/settings/privacy":                                   {http.MethodGet, http.MethodHead, http.MethodPost},
		"/users/settings/appearance":                                {http.MethodGet, http.MethodHead, http.MethodPost},
		"/users/settings/notifications":                             {http.MethodGet, http.MethodHead, http.MethodPost},
		"/uploads/avatars/{filename}":                               {http.MethodGet, http.MethodHead},
		"/api/v1/users":                                             {http.MethodGet, http.MethodHead, http.MethodPatch},
		"/api/v1/users/settings":                                    {http.MethodGet, http.MethodHead, http.MethodPatch},
		"/api/v1/users/notifications/preferences":                   {http.MethodGet, http.MethodPatch},
		"/users/security/sessions":                                  {http.MethodGet, http.MethodHead},
		"/users/data/requests/{request_id}":                         {http.MethodGet, http.MethodHead},
		"/users/security/sessions/{session_id}/revoke":              {http.MethodPost},
		"/users/security/passkeys":                                  {http.MethodGet, http.MethodHead},
		"/users/security/passkeys/registration/start":               {http.MethodPost},
		"/users/security/passkeys/registration/complete":            {http.MethodPost},
		"/users/security/passkeys/{passkey_id}/revoke":              {http.MethodPost},
		"/users/tokens":                                             {http.MethodGet, http.MethodHead, http.MethodPost},
		"/users/tokens/{token_id}/delete":                           {http.MethodPost},
		"/users/tokens/{token_id}/rotate":                           {http.MethodPost},
		"/api/v1/users/tokens":                                      {http.MethodGet, http.MethodPost},
		"/api/v1/users/tokens/{token_id}":                           {http.MethodGet, http.MethodDelete},
		"/api/v1/users/tokens/{token_id}/rotate":                    {http.MethodPost},
		"/api/v1/server/administration/security/tokens":             {http.MethodGet},
		"/api/v1/server/administration/security/tokens/{id}":        {http.MethodDelete},
		"/api/v1/server/administration/security/tokens/{id}/rotate": {http.MethodPost},
		"/api/v1/users/security/sessions":                           {http.MethodGet},
		"/api/v1/users/security":                                    {http.MethodGet, http.MethodHead},
		"/api/v1/users/security/sessions/{session_id}":              {http.MethodDelete},
		"/api/v1/users/security/passkeys":                           {http.MethodGet},
		"/api/v1/users/security/passkeys/registration/start":        {http.MethodPost},
		"/api/v1/users/security/passkeys/registration/complete":     {http.MethodPost},
		"/api/v1/users/security/passkeys/{passkey_id}":              {http.MethodDelete},
		"/api/v1/images/{image}/stars":                              {http.MethodPost, http.MethodDelete},
	} {
		for _, method := range methods {
			if !registered[path][method] {
				t.Errorf("user session route %s %s is missing", method, path)
			}
		}
	}
}

func TestAdministratorConfigurationPagesAreRegistered(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[route] == nil {
			registered[route] = map[string]bool{}
		}
		registered[route][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for path, methods := range map[string][]string{
		"/server/administration/settings":                                    {http.MethodGet, http.MethodHead},
		"/server/administration/updates":                                     {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/updates/check":                               {http.MethodPost},
		"/server/administration/updates/apply":                               {http.MethodPost},
		"/server/administration/updates/dismiss":                             {http.MethodPost},
		"/server/administration/restart":                                     {http.MethodPost},
		"/server/administration/storage":                                     {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/security/settings":                           {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/security/ratelimit":                          {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/{username}/profile/security/totp/setup":      {http.MethodGet, http.MethodHead},
		"/server/administration/{username}/profile/security/passkey/setup":   {http.MethodGet, http.MethodHead},
		"/server/administration/email":                                       {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/email/test":                                  {http.MethodPost},
		"/server/administration/ssl":                                         {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/ssl/renew":                                   {http.MethodPost},
		"/server/administration/security":                                    {http.MethodGet, http.MethodHead},
		"/server/administration/security/auth":                               {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/{username}/profile":                          {http.MethodGet, http.MethodHead},
		"/server/administration/{username}/preferences":                      {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/{username}/profile/password":                 {http.MethodPost},
		"/server/administration/{username}/profile/security":                 {http.MethodGet, http.MethodHead},
		"/server/administration/{username}/notifications/preferences":        {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/security/reports":                            {http.MethodGet, http.MethodHead},
		"/server/administration/security/reports/{tracking_id}":              {http.MethodGet, http.MethodHead, http.MethodPost},
		"/server/administration/scheduler/{id}/run":                          {http.MethodPost},
		"/server/administration/scheduler/{id}/enable":                       {http.MethodPost},
		"/server/administration/scheduler/{id}/disable":                      {http.MethodPost},
		"/api/v1/server/administration/security/reports":                     {http.MethodGet},
		"/api/v1/server/administration/status":                               {http.MethodGet, http.MethodHead},
		"/api/v1/server/administration/stats":                                {http.MethodGet, http.MethodHead},
		"/api/v1/server/administration/security/auth":                        {http.MethodGet, http.MethodHead, http.MethodPatch},
		"/api/v1/server/administration/security/auth/oidc/providers":         {http.MethodGet, http.MethodHead, http.MethodPost},
		"/api/v1/server/administration/security/auth/ldap/providers":         {http.MethodGet, http.MethodHead, http.MethodPost},
		"/api/v1/server/administration/security/auth/saml/providers":         {http.MethodGet, http.MethodHead, http.MethodPost},
		"/api/v1/server/administration/backup/settings":                      {http.MethodGet, http.MethodHead, http.MethodPatch},
		"/api/v1/server/administration/ssl":                                  {http.MethodGet, http.MethodPatch},
		"/api/v1/server/administration/updates":                              {http.MethodGet, http.MethodPatch},
		"/api/v1/server/administration/updates/check":                        {http.MethodPost},
		"/api/v1/server/administration/updates/apply":                        {http.MethodPost},
		"/api/v1/server/administration/updates/dismiss":                      {http.MethodPost},
		"/api/v1/server/administration/restart":                              {http.MethodPost},
		"/api/v1/server/administration/storage":                              {http.MethodGet, http.MethodHead},
		"/api/v1/server/administration/storage/garbage-collections":          {http.MethodPost},
		"/api/v1/server/administration/security/settings":                    {http.MethodGet, http.MethodHead, http.MethodPatch},
		"/api/v1/server/administration/security/ratelimit":                   {http.MethodGet, http.MethodHead, http.MethodPatch},
		"/api/v1/server/administration/email":                                {http.MethodGet, http.MethodPatch},
		"/api/v1/server/administration/email/test":                           {http.MethodPost},
		"/api/v1/server/administration/ssl/renew":                            {http.MethodPost},
		"/api/v1/server/administration/security/reports/{tracking_id}":       {http.MethodGet, http.MethodPatch},
		"/api/v1/server/administration/{username}/profile":                   {http.MethodGet},
		"/api/v1/server/administration/{username}/profile/password":          {http.MethodPost},
		"/api/v1/server/administration/{username}/notifications/preferences": {http.MethodGet, http.MethodPatch},
	} {
		for _, method := range methods {
			if !registered[path][method] {
				t.Errorf("administrator route %s %s is missing", method, path)
			}
		}
	}
}

func TestSetupRoutesMatchWizardAndTOTPContracts(t *testing.T) {
	cfg := &config.Config{Version: "test", Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	router, err := NewRouter(cfg, nil, nil, metrics.NewStats(), metrics.NewExporter("test", "commit", "epoch", time.Now(), nil, cfg), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	registered := map[string]map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if registered[route] == nil {
			registered[route] = map[string]bool{}
		}
		registered[route][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct {
		path   string
		method string
	}{
		{"/server/administration/setup", http.MethodGet},
		{"/server/administration/setup", http.MethodPost},
		{"/server/administration/setup/account", http.MethodPost},
		{"/server/administration/setup/token", http.MethodPost},
		{"/server/administration/setup/config", http.MethodPost},
		{"/server/administration/setup/security", http.MethodPost},
		{"/server/administration/setup/services", http.MethodPost},
		{"/server/administration/setup/complete", http.MethodPost},
		{"/server/administration/setup/totp/setup", http.MethodPost},
		{"/server/administration/setup/totp/verify", http.MethodPost},
		{"/server/administration/setup/totp/recovery-keys/ack", http.MethodPost},
		{"/api/v1/server/administration/setup", http.MethodGet},
		{"/api/v1/server/administration/setup/verify", http.MethodPost},
		{"/api/v1/server/administration/setup/account", http.MethodPost},
		{"/api/v1/server/administration/setup/token", http.MethodPost},
		{"/api/v1/server/administration/setup/config", http.MethodPost},
		{"/api/v1/server/administration/setup/security", http.MethodPost},
		{"/api/v1/server/administration/setup/services", http.MethodPost},
		{"/api/v1/server/administration/setup/complete", http.MethodPost},
		{"/api/v1/server/administration/setup/totp/setup", http.MethodPost},
		{"/api/v1/server/administration/setup/totp/verify", http.MethodPost},
		{"/api/v1/server/administration/setup/totp/recovery-keys/ack", http.MethodPost},
	} {
		if !registered[route.path][route.method] {
			t.Errorf("required setup route %s %s was not registered", route.method, route.path)
		}
	}
}

func TestBuildInformationAndCommandExitHandling(t *testing.T) {
	if got := shortCommit("1234567890"); got != "1234567" {
		t.Fatalf("short commit = %q", got)
	}
	if got := shortCommit("abc"); got != "abc" {
		t.Fatalf("short short commit = %q", got)
	}
	if got := buildDate(&config.Config{BuildEpoch: "0"}); got != "N/A" {
		t.Fatalf("empty build date = %q", got)
	}
	if got := buildDate(&config.Config{BuildEpoch: "1"}); got != "1970-01-01T00:00:01Z" {
		t.Fatalf("build date = %q", got)
	}
	if err := codeError(0); err != nil {
		t.Fatalf("zero exit code returned an error: %v", err)
	}
	if err := codeError(2); err == nil {
		t.Fatal("nonzero exit code did not return an error")
	}
}

func TestHelpAndVersionOutput(t *testing.T) {
	var help bytes.Buffer
	if err := writeHelp(&config.Config{Version: "1.2.3", Application: config.ApplicationConfig{Description: "Test server description."}}, &help); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"1.2.3", "Test server description.", "Usage:", "--status", "--config DIR", "--cache DIR", "--maintenance CMD", "--shell --help", "77 permission denied"} {
		if !strings.Contains(help.String(), expected) {
			t.Errorf("help output is missing %q", expected)
		}
	}
	var maintenanceHelp bytes.Buffer
	if err := writeCommandHelp("maintenance", &maintenanceHelp); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"setup-token", "Exit status 77", "--maintenance"} {
		if !strings.Contains(maintenanceHelp.String(), expected) {
			t.Errorf("maintenance help output is missing %q", expected)
		}
	}
	var version bytes.Buffer
	if err := writeVersion(&config.Config{Version: "1.2.3", CommitID: "123456789", BuildEpoch: "1"}, &version); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"1.2.3 (1234567)", "1970-01-01T00:00:01Z", runtime.Version()} {
		if !strings.Contains(version.String(), expected) {
			t.Errorf("version output is missing %q", expected)
		}
	}
}

func TestRunStatusResponses(t *testing.T) {
	for _, test := range []struct {
		name       string
		statusCode int
		body       string
		wantError  string
	}{
		{name: "healthy", statusCode: http.StatusOK, body: `{"status":"healthy"}`},
		{name: "http failure", statusCode: http.StatusServiceUnavailable, body: `{"status":"healthy"}`, wantError: "HTTP 503"},
		{name: "unhealthy", statusCode: http.StatusOK, body: `{"status":"degraded"}`, wantError: `health is "degraded"`},
		{name: "invalid response", statusCode: http.StatusOK, body: `not-json`, wantError: "decode health response"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.statusCode)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			err = runStatus(&config.Config{Server: config.ServerConfig{Host: "127.0.0.1", Port: port, APIVersion: "v1"}}, &output)
			if test.wantError == "" {
				want := filepath.Base(os.Args[0]) + " is running and healthy\nUpdate: unknown\n"
				if err != nil || output.String() != want {
					t.Fatalf("runStatus() = (%q, %v)", output.String(), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("runStatus() error = %v, want containing %q", err, test.wantError)
			}
		})
	}
}

func TestPIDFileLifecycleAndStatusReporting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.pid")
	if err := WritePIDFile(path, isElevatedUser()); err != nil {
		t.Fatal(err)
	}
	running, pid, err := CheckPIDFile(path)
	if err != nil || !running || pid != os.Getpid() {
		t.Fatalf("CheckPIDFile() = (%t, %d, %v), want current process", running, pid, err)
	}
	if err := WritePIDFile(path, isElevatedUser()); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second WritePIDFile() error = %v, want already-running error", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer server.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{PIDFile: path, Server: config.ServerConfig{Host: "127.0.0.1", Port: port, APIVersion: "v1"}}
	var output bytes.Buffer
	if err := runStatusWithPIDCheck(cfg, &output, true); err != nil {
		t.Fatal(err)
	}
	want := filepath.Base(os.Args[0]) + " is running (PID " + strconv.Itoa(os.Getpid()) + ")\nUpdate: unknown\n"
	if output.String() != want {
		t.Fatalf("PID-aware status output = %q, want %q", output.String(), want)
	}
	if err := RemovePIDFile(path); err != nil {
		t.Fatal(err)
	}
	if err := RemovePIDFile(path); err != nil {
		t.Fatalf("RemovePIDFile() should tolerate a missing PID file: %v", err)
	}
}

func TestStatusHealthExitIsIndependentOfPIDAndServiceManager(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer server.Close()
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{PIDFile: filepath.Join(t.TempDir(), "missing.pid"), Server: config.ServerConfig{Host: "127.0.0.1", Port: port, APIVersion: "v1"}}

	var output bytes.Buffer
	if err := runStatusWithChecks(cfg, &output, true, nil); err != nil {
		t.Fatalf("healthy endpoint with a missing PID file returned an error: %v", err)
	}
	for _, expected := range []string{"is not running", "Health: healthy", "Update: unknown"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("PID status output %q is missing %q", output.String(), expected)
		}
	}

	output.Reset()
	if err := runStatusWithChecks(cfg, &output, false, func() windowsServiceStatus {
		return windowsServiceStatus{state: "unknown", failure: "access denied"}
	}); err != nil {
		t.Fatalf("SCM query failure changed healthy status: %v", err)
	}
	for _, expected := range []string{"is running and healthy", "Service: unknown (access denied)", "Update: unknown"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("SCM status output %q is missing %q", output.String(), expected)
		}
	}
}

func TestCheckPIDFileRemovesCorruptAndStaleFiles(t *testing.T) {
	for _, contents := range []string{"not-a-pid\n", "2147483647\n"} {
		path := filepath.Join(t.TempDir(), "server.pid")
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		running, pid, err := CheckPIDFile(path)
		if err != nil || running || pid != 0 {
			t.Fatalf("CheckPIDFile(%q) = (%t, %d, %v), want stale", contents, running, pid, err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("stale PID file was not removed: %v", err)
		}
	}
}

func TestEnsurePIDFileEnforcesDirectoryMode(t *testing.T) {
	for _, test := range []struct {
		name       string
		systemMode bool
		want       os.FileMode
	}{
		{name: "user", want: 0o700},
		{name: "system", systemMode: true, want: 0o755},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "pid")
			if err := os.Mkdir(directory, 0o777); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, "server.pid")
			if err := EnsurePIDFile(path, test.systemMode); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(directory)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != test.want {
				t.Fatalf("PID directory permissions = %04o, want %04o", got, test.want)
			}
		})
	}
}

func TestRemovePIDFilePreservesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.pid")
	if err := WritePIDFile(path, isElevatedUser()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid()+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemovePIDFile(path); err == nil {
		t.Fatal("RemovePIDFile() removed a PID file replaced by another process")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("replacement PID file was removed: %v", err)
	}
}

func TestUsesPIDFileHonorsPlatformAndContainerPolicy(t *testing.T) {
	cfg := &config.Config{PIDFile: "/run/casreg.pid", Server: config.ServerConfig{PIDFileEnabled: true}}
	if !usesPIDFileFor(cfg, false, false) {
		t.Fatal("host Unix configuration did not enable PID tracking")
	}
	if usesPIDFileFor(cfg, true, false) || usesPIDFileFor(cfg, false, true) {
		t.Fatal("container or Windows configuration enabled PID tracking")
	}
	cfg.Server.PIDFileEnabled = false
	if usesPIDFileFor(cfg, false, false) {
		t.Fatal("disabled PID configuration enabled PID tracking")
	}
}
