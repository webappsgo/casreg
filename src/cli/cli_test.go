package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	commonbanner "github.com/webappsgo/casreg/src/common/banner"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestClientStartupBannerUsesActualBinaryAndConnection(t *testing.T) {
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	config := clientConfig{}
	config.Auth.Token = "token"
	banner := clientStartupBanner("registry-cli", "1.2.3", "https://registry.example", "alice", config)
	if banner.Micro != "registry-cli https://registry.example" || len(banner.Groups) != 2 {
		t.Fatalf("banner identity/groups = %q/%d", banner.Micro, len(banner.Groups))
	}
	if got := commonbanner.RenderAt(banner, 59, true); got != "registry-cli · 1.2.3\nServer: https://registry.example\nSigned in as: alice\n" {
		t.Fatalf("plain banner = %q", got)
	}
	if got := commonbanner.RenderAt(banner, 39, false); got != "registry-cli https://registry.example\n" {
		t.Fatalf("small banner = %q", got)
	}
}

func TestClientStartupBannerOmitsUnauthenticatedUsername(t *testing.T) {
	banner := clientStartupBanner("casreg-cli", "devel", "", "alice", clientConfig{})
	if len(banner.Groups) != 2 || len(banner.Groups[1]) != 1 || banner.Micro != "casreg-cli Not configured" {
		t.Fatalf("unauthenticated banner = %#v", banner)
	}
}

func TestRunHelpVersionAndUsageErrors(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := Run([]string{"--help"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), "health") || !strings.Contains(out.String(), "--token-file") || !strings.Contains(out.String(), "screen-reader path") || !strings.Contains(out.String(), "plain, line-oriented output") || !strings.Contains(out.String(), "--lang CODE") || !strings.Contains(out.String(), "default: auto from LANG") {
		t.Fatalf("help output incorrect: code=%d out=%q err=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	if code := Run([]string{"--lang", "fr", "--help"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), "Utilisation :") || !strings.Contains(out.String(), "Commandes :") || !strings.Contains(out.String(), "Options :") {
		t.Fatalf("French help headings were not translated: code=%d out=%q err=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	original := os.Args[0]
	previousVersion := Version
	os.Args[0] = "/usr/local/bin/casreg-cli"
	t.Cleanup(func() { os.Args[0] = original; Version = previousVersion })
	Version = "1.2.3"
	if code := Run([]string{"--help"}, &out, &stderr); code != 0 || !strings.HasPrefix(out.String(), "casreg-cli -") {
		t.Fatalf("help output should use the actual binary name: %d %q", code, out.String())
	}
	oldOfficialSite := OfficialSite
	OfficialSite = "https://registry.example.com"
	t.Cleanup(func() { OfficialSite = oldOfficialSite })
	out.Reset()
	if code := Run([]string{"--help"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), "default: https://registry.example.com") {
		t.Fatalf("help did not show the embedded OfficialSite default: code=%d output=%q", code, out.String())
	}
	out.Reset()
	if code := Run([]string{"-v"}, &out, &stderr); code != 0 || !strings.HasPrefix(out.String(), "casreg-cli 1.2.3 (N/A)\nBuilt: ") || !strings.Contains(out.String(), "\nGo: go") || !strings.Contains(out.String(), "\nOS/Arch: ") {
		t.Fatalf("version output incorrect: %d %q err=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	if code := Run(nil, &out, &stderr); code != 2 {
		t.Fatalf("empty arguments exit code = %d", code)
	}
	if code := Run([]string{"--unknown", "value"}, &out, &stderr); code != 2 {
		t.Fatalf("unknown option exit code = %d", code)
	}
	if code := Run([]string{"--server"}, &out, &stderr); code != 2 {
		t.Fatalf("missing flag value exit code = %d", code)
	}
	out.Reset()
	os.Args[0] = "/usr/local/bin/renamed-cli"
	if code := Run([]string{"--help"}, &out, &stderr); code != 0 || !strings.HasPrefix(out.String(), "renamed-cli -") || !strings.Contains(out.String(), "renamed-cli [--server URL]") {
		t.Fatalf("renamed CLI help output incorrect: %d %q", code, out.String())
	}
}

func TestResolveClientServerPrioritizesAndChecksCandidates(t *testing.T) {
	newDiscoveryServer := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/autodiscover" {
				http.NotFound(w, r)
				return
			}
			_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"name":%q}}`, name)
		}))
	}
	projectServer := newDiscoveryServer(projectName)
	defer projectServer.Close()
	otherServer := newDiscoveryServer("another-project")
	defer otherServer.Close()

	t.Run("project environment overrides generic domain", func(t *testing.T) {
		t.Setenv("CASREG_SERVER_PRIMARY", projectServer.URL)
		t.Setenv("DOMAIN", otherServer.URL)
		parsed, selected, tried, err := resolveClientServer(clientOptions{server: projectServer.URL, serverEnv: true}, clientConfig{})
		if err != nil || parsed.String() != projectServer.URL || selected != projectServer.URL || len(tried) != 1 {
			t.Fatalf("resolved server = %v, %q, %v, %v", parsed, selected, tried, err)
		}
	})

	t.Run("wrong explicit server is rejected", func(t *testing.T) {
		t.Setenv("CASREG_SERVER_PRIMARY", "")
		t.Setenv("DOMAIN", "")
		_, _, _, err := resolveClientServer(clientOptions{server: otherServer.URL, serverEnv: true}, clientConfig{})
		if err == nil || !strings.Contains(err.Error(), otherServer.URL) {
			t.Fatalf("wrong project server error = %v", err)
		}
	})

	t.Run("invalid configured primary falls through to cluster", func(t *testing.T) {
		t.Setenv("CASREG_SERVER_PRIMARY", "")
		t.Setenv("DOMAIN", "")
		config := clientConfig{}
		config.Server.Primary = otherServer.URL
		config.Server.Cluster = []string{projectServer.URL}
		parsed, selected, tried, err := resolveClientServer(clientOptions{}, config)
		if err != nil || parsed.String() != projectServer.URL || selected != projectServer.URL || len(tried) != 2 {
			t.Fatalf("cluster fallback = %v, %q, %v, %v", parsed, selected, tried, err)
		}
	})

	t.Run("DOMAIN and embedded OfficialSite are checked candidates", func(t *testing.T) {
		t.Setenv("CASREG_SERVER_PRIMARY", "")
		t.Setenv("DOMAIN", projectServer.URL)
		t.Setenv("PORT", "")
		_, selected, tried, err := resolveClientServer(clientOptions{}, clientConfig{})
		if err == nil || selected != "" || len(tried) != 0 {
			t.Fatalf("invalid IP DOMAIN candidate was not rejected: selected=%q tried=%v error=%v", selected, tried, err)
		}
		t.Setenv("DOMAIN", "")
		previous := OfficialSite
		OfficialSite = projectServer.URL
		t.Cleanup(func() { OfficialSite = previous })
		_, selected, _, err = resolveClientServer(clientOptions{}, clientConfig{})
		if err != nil || selected != projectServer.URL {
			t.Fatalf("OfficialSite server = %q, error=%v", selected, err)
		}
	})
}

func TestClientBooleanFlagsUseSharedParser(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := Run([]string{"--force=affirmative", "--help"}, &out, &stderr); code != 0 {
		t.Fatalf("extended force boolean flag exit code=%d stderr=%q", code, stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := Run([]string{"--force=invalid", "--help"}, &out, &stderr); code != 2 {
		t.Fatalf("invalid force boolean flag exit code=%d stderr=%q", code, stderr.String())
	}
	out.Reset()
	stderr.Reset()
	previousVersion := Version
	Version = "1.2.3"
	t.Cleanup(func() { Version = previousVersion })
	if code := Run([]string{"--version=oui"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), " 1.2.3 (N/A)\nBuilt: ") {
		t.Fatalf("extended version boolean flag exit code=%d output=%q stderr=%q", code, out.String(), stderr.String())
	}
}

func TestShellCommandsGenerateCompletionsAndInit(t *testing.T) {
	var out, stderr bytes.Buffer
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		out.Reset()
		if code := RunShellCommand([]string{"completions", shell}, &out, &stderr, "/tmp/renamed-server"); code != 0 || !strings.Contains(out.String(), "renamed-server") || !strings.Contains(out.String(), "auto") || !strings.Contains(out.String(), "on") || !strings.Contains(out.String(), "off") {
			t.Fatalf("%s completion code=%d output=%q error=%q", shell, code, out.String(), stderr.String())
		}
	}
	out.Reset()
	if code := RunShellCommand([]string{"init", "fish"}, &out, &stderr, "casreg"); code != 0 || out.String() != "'casreg' --shell completions fish | source\n" {
		t.Fatalf("fish init code=%d output=%q error=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	if code := RunClientShellCommand([]string{"completions", "bash"}, &out, &stderr, "casreg-cli"); code != 0 || !strings.Contains(out.String(), "health") || !strings.Contains(out.String(), "search") || strings.Contains(out.String(), "--maintenance") {
		t.Fatalf("client completions code=%d output=%q error=%q", code, out.String(), stderr.String())
	}
	if code := RunShellCommand([]string{"completions", "sh"}, &out, &stderr, "casreg"); code != 2 {
		t.Fatalf("sh completions exit code=%d, want 2", code)
	}
	if code := RunShellCommand([]string{"completions", "unknown"}, &out, &stderr, "casreg"); code != 1 {
		t.Fatalf("unknown shell exit code=%d, want 1", code)
	}
	out.Reset()
	if code := RunShellCommand([]string{"init", "sh"}, &out, &stderr, "casreg"); code != 0 || !strings.HasPrefix(out.String(), "# casreg:") {
		t.Fatalf("sh init code=%d output=%q", code, out.String())
	}
}

func TestClientShellFlagsAndCommandHelp(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := Run([]string{"--shell", "completions", "fish"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), "complete -c") {
		t.Fatalf("client shell completion code=%d output=%q error=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	if code := Run([]string{"--shell", "--help"}, &out, &stderr); code != 0 || !strings.Contains(out.String(), "Shell integration") {
		t.Fatalf("client shell help code=%d output=%q error=%q", code, out.String(), stderr.String())
	}
	if code := Run([]string{"--color", "bad", "health"}, &out, &stderr); code != 2 {
		t.Fatalf("invalid client color exit code=%d", code)
	}
}

func TestCobraClientParserSupportsSharedAndCommandFlags(t *testing.T) {
	configRoot := cliTempDir(t)
	t.Setenv("HOME", configRoot)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(configRoot, ".config"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"casreg"}}`)
			return
		}
		if r.URL.Path == "/api/v1/search" {
			if got := r.URL.Query().Get("q"); got != "unknown-flag" {
				t.Errorf("search query = %q, want unknown-flag", got)
			}
		} else if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("unexpected request path: %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	}))
	defer server.Close()
	var out, stderr bytes.Buffer
	if code := Run([]string{"health", "--server", server.URL, "--output", "plain", "--color=no"}, &out, &stderr); code != 0 || out.String() != `{"ok":true}` {
		t.Fatalf("Cobra did not parse flags after the command: code=%d out=%q err=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := Run([]string{"--limit", "1001", "health", "--server", server.URL}, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "--limit must be between 1 and 1000") {
		t.Fatalf("invalid limit was not rejected as usage: code=%d out=%q err=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := Run([]string{"unknown-flag", "--server", server.URL, "--output", "plain"}, &out, &stderr); code != 0 {
		t.Fatalf("bare search term did not retain search semantics: code=%d out=%q err=%q", code, out.String(), stderr.String())
	}
}

func TestRunHealthAndAuthenticatedAPIGet(t *testing.T) {
	configRoot := cliTempDir(t)
	t.Setenv("HOME", configRoot)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(configRoot, ".config"))
	token := testutil.Credential(t, "")
	previousVersion := Version
	Version = "1.2.3"
	t.Cleanup(func() { Version = previousVersion })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"casreg"}}`)
			return
		}
		if r.URL.Path == "/api/v1/server/healthz" {
			_, _ = fmt.Fprint(w, `{"ok":true}`)
			return
		}
		if r.URL.Path != "/api/v1/registries" || r.URL.Query().Get("page") != "2" {
			t.Errorf("unexpected target: %s", r.URL.String())
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("bearer token header missing")
		}
		if r.Header.Get("User-Agent") != projectName+"-cli/1.2.3" {
			t.Errorf("unexpected User-Agent %q", r.Header.Get("User-Agent"))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	}))
	defer server.Close()
	var out, stderr bytes.Buffer
	if code := Run([]string{"--server", server.URL, "--output", "plain", "health"}, &out, &stderr); code != 0 || out.String() != `{"ok":true}` {
		t.Fatalf("health request failed: code=%d out=%q err=%q", code, out.String(), stderr.String())
	}
	out.Reset()
	if code := Run([]string{"--server=" + server.URL, "--token=" + token, "--output=plain", "get", "/api/v1/registries?page=2"}, &out, &stderr); code != 0 || out.String() != `{"ok":true}` {
		t.Fatalf("API request failed: code=%d out=%q err=%q", code, out.String(), stderr.String())
	}
}

func TestClientEnvironmentVariablesOverrideConfigWithoutSavingSecrets(t *testing.T) {
	configRoot := cliTempDir(t)
	t.Setenv("HOME", configRoot)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(configRoot, ".config"))
	for name, value := range map[string]string{
		"CASREG_SERVER_PRIMARY": "",
		"CASREG_SERVER_TIMEOUT": "45s",
		"CASREG_TOKEN":          "",
		"TOKEN":                 "",
		"CASREG_OUTPUT_FORMAT":  "",
		"CASREG_OUTPUT_EMOJI":   "",
		"CASREG_DEBUG":          "",
	} {
		t.Setenv(name, value)
	}
	token := testutil.Credential(t, "usr_")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"casreg"}}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("environment token was not used")
		}
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	}))
	defer server.Close()
	t.Setenv("CASREG_SERVER_PRIMARY", server.URL)
	t.Setenv("CASREG_TOKEN", token)
	t.Setenv("CASREG_OUTPUT_FORMAT", "plain")
	t.Setenv("CASREG_OUTPUT_EMOJI", "true")
	t.Setenv("CASREG_DEBUG", "true")
	var output, stderr bytes.Buffer
	if code := Run([]string{"health"}, &output, &stderr); code != 0 || output.String() != `{"ok":true}` {
		t.Fatalf("environment-configured request failed: code=%d output=%q stderr=%q", code, output.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "debug: GET "+server.URL) {
		t.Fatalf("debug environment setting was ignored: %q", stderr.String())
	}
	t.Setenv("CASREG_TOKEN", "")
	t.Setenv("TOKEN", token)
	output.Reset()
	stderr.Reset()
	if code := Run([]string{"health"}, &output, &stderr); code != 0 || output.String() != `{"ok":true}` {
		t.Fatalf("generic TOKEN fallback failed: code=%d output=%q stderr=%q", code, output.String(), stderr.String())
	}
	paths, err := defaultClientPaths()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), token) || strings.Contains(string(contents), server.URL) || strings.Contains(string(contents), "emoji:") {
		t.Fatalf("environment values were written to cli.yml: %s", contents)
	}
}

func TestClientEmojiOutputPolicy(t *testing.T) {
	forcedOn, forcedOff := true, false
	for _, test := range []struct {
		name       string
		tty        bool
		terminal   string
		noColor    string
		configured *bool
		want       bool
	}{
		{name: "automatic on tty", tty: true, terminal: "xterm-256color", want: true},
		{name: "automatic respects no color", tty: true, terminal: "xterm", noColor: "1", want: false},
		{name: "no color blocks explicit setting", tty: true, terminal: "xterm", noColor: "1", configured: &forcedOn, want: false},
		{name: "explicit setting disables", tty: true, terminal: "xterm", configured: &forcedOff, want: false},
		{name: "dumb terminal wins", tty: true, terminal: "dumb", configured: &forcedOn, want: false},
		{name: "pipe wins", terminal: "xterm", configured: &forcedOn, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := clientEmojiEnabled(test.tty, test.terminal, test.noColor, test.configured); got != test.want {
				t.Fatalf("clientEmojiEnabled() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestBareTermsAndDoubleDashRouteToAPISearch(t *testing.T) {
	configRoot := cliTempDir(t)
	t.Setenv("HOME", configRoot)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(configRoot, ".config"))
	for _, args := range [][]string{{"example", "image"}, {"--", "health"}} {
		query := strings.Join(args, " ")
		if args[0] == "--" {
			query = args[1]
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/autodiscover" {
				_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"casreg"}}`)
				return
			}
			if r.URL.Path != "/api/v1/search" || r.URL.Query().Get("q") != query {
				t.Errorf("search request path/query = %q/%q, want /api/v1/search/%q", r.URL.Path, r.URL.Query().Get("q"), query)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"ok":true,"data":[{"name":"example/image","type":"oci"}]}`)
		}))
		var output, diagnostic bytes.Buffer
		invocation := append([]string{"--server", server.URL, "--output", "json"}, args...)
		if code := Run(invocation, &output, &diagnostic); code != 0 || !strings.Contains(output.String(), `"example/image"`) {
			t.Fatalf("Run(%v) = %d, output=%q diagnostic=%q", args, code, output.String(), diagnostic.String())
		}
		server.Close()
	}
}

func TestClientRejectsUnsafeServerAndRequestInputs(t *testing.T) {
	credential := testutil.Credential(t, "")
	for _, value := range []string{"", "ftp://example.test", "https://user:" + credential + "@example.test", "http://example.test/?token=" + credential, "not a url"} {
		if _, err := validateServerURL(value); err == nil {
			t.Errorf("unsafe server URL accepted: %q", value)
		}
	}
	for _, value := range []string{"https://example.test/api/v1/users", "/outside", "/api/v1/users?token=" + credential, "not a path"} {
		if err := validateRequestPath(value); err == nil {
			t.Errorf("unsafe request path accepted: %q", value)
		}
	}
	if err := validateRequestPath("/api/v1/registries?page=2"); err != nil {
		t.Fatalf("safe API path rejected: %v", err)
	}
}

func TestReadTokenRequiresPrivatePermissions(t *testing.T) {
	path := filepath.Join(cliTempDir(t), "token")
	expectedToken := testutil.Credential(t, "")
	if err := os.WriteFile(path, []byte(expectedToken+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readToken(path); err == nil {
		t.Fatal("world-readable token file was accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	actualToken, err := readToken(path)
	if err != nil || actualToken != expectedToken {
		t.Fatalf("private token file read failed: %q %v", actualToken, err)
	}
	if missingToken, err := readToken(filepath.Join(cliTempDir(t), "missing")); err != nil || missingToken != "" {
		t.Fatalf("missing optional token file failed: %q %v", missingToken, err)
	}
}

func TestClientResourcePathUsesURLScopedContexts(t *testing.T) {
	for _, test := range []struct {
		name     string
		user     string
		resource string
		version  string
		args     []string
		want     string
	}{
		{name: "current user", resource: "registries", version: "v1", want: "/api/v1/users/registries"},
		{name: "user context", user: "@alice", resource: "registries", version: "v1", want: "/api/v1/users/alice/registries"},
		{name: "organization context", user: "+acme", resource: "repositories", version: "v2", want: "/api/v2/orgs/acme/repositories"},
		{name: "registry repositories", user: "@alice", resource: "repositories", version: "v1", args: []string{"images"}, want: "/api/v1/users/alice/registries/images/repositories"},
		{name: "repository tags", resource: "tags", version: "v1", args: []string{"library", "alpine"}, want: "/api/v1/users/registries/library/repositories/alpine/tags"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := clientResourcePath(test.user, test.resource, test.version, test.args)
			if err != nil || got != test.want {
				t.Fatalf("clientResourcePath() = %q, %v; want %q", got, err, test.want)
			}
		})
	}
	if _, err := clientResourcePath("@alice", "tags", "v1", []string{"library"}); err == nil {
		t.Fatal("incomplete tag context was accepted")
	}
}

func TestClientTimeoutStatusAndRevokedTokenHelpers(t *testing.T) {
	if timeout, err := parseTimeout("45s"); err != nil || timeout != 45*time.Second {
		t.Fatalf("parseTimeout = %s, %v", timeout, err)
	}
	for _, value := range []string{"", "invalid", "0s", "-1s"} {
		if _, err := parseTimeout(value); err == nil {
			t.Errorf("parseTimeout(%q) accepted an invalid timeout", value)
		}
	}
	for status, want := range map[int]int{
		http.StatusUnauthorized:        77,
		http.StatusForbidden:           77,
		http.StatusNotFound:            66,
		http.StatusBadRequest:          65,
		http.StatusTooManyRequests:     69,
		http.StatusServiceUnavailable:  69,
		http.StatusInternalServerError: 1,
	} {
		if got := statusExitCode(status); got != want {
			t.Errorf("statusExitCode(%d) = %d, want %d", status, got, want)
		}
	}
	for _, test := range []struct {
		body string
		want bool
	}{
		{body: `{"error":{"code":"TOKEN_REVOKED"}}`, want: true},
		{body: `[{"Code":"TOKEN_EXPIRED"}]`, want: true},
		{body: `{"error":{"code":"INVALID_TOKEN"}}`},
		{body: `not-json`},
	} {
		if got := isRevokedToken([]byte(test.body)); got != test.want {
			t.Errorf("isRevokedToken(%q) = %t, want %t", test.body, got, test.want)
		}
	}
}

func TestLoadClientConfigCreatesPrivateDefaultsAndRejectsLoosePermissions(t *testing.T) {
	path := filepath.Join(cliTempDir(t), "config", "cli.yml")
	config, err := loadClientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Server.APIVersion != "v1" || config.Output.Format != "table" || config.Defaults.Limit != 20 {
		t.Fatalf("unexpected default config: %+v", config)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("new config permissions = %v, %v; want 0600", info, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClientConfig(path); err == nil {
		t.Fatal("world-readable config was accepted")
	}
}

func TestWriteResponseFormatsJSONAndTables(t *testing.T) {
	const payload = `{"ok":true,"data":[{"name":"alpine","size":12},{"name":"busybox","size":8}]}`
	var output bytes.Buffer
	if err := writeResponse(&output, strings.NewReader(payload), "json"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"name": "alpine"`) {
		t.Fatalf("JSON output did not pretty-print data: %q", output.String())
	}
	output.Reset()
	if err := writeResponse(&output, strings.NewReader(payload), "table"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "NAME") || !strings.Contains(output.String(), "alpine") || !strings.Contains(output.String(), "busybox") {
		t.Fatalf("table output omitted rows: %q", output.String())
	}
}

func TestParseImageReferenceAndRegistryPaths(t *testing.T) {
	for _, test := range []struct {
		input string
		want  imageReference
	}{
		{input: "registry.example.com/library/alpine", want: imageReference{registry: "registry.example.com", repository: "library/alpine", tag: "latest"}},
		{input: "registry.example.com/team/app:v2", want: imageReference{registry: "registry.example.com", repository: "team/app", tag: "v2"}},
	} {
		got, err := parseImageReference(test.input)
		if err != nil || got != test.want {
			t.Errorf("parseImageReference(%q) = %+v, %v; want %+v", test.input, got, err, test.want)
		}
	}
	for _, input := range []string{"", "registry.example.com/../secret", "registry.example.com/a//b", "registry.example.com/repo:", "registry.example.com/repo?token=x"} {
		if _, err := parseImageReference(input); err == nil {
			t.Errorf("unsafe image reference accepted: %q", input)
		}
	}
}

func cliTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), projectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, projectName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Errorf("remove test directory: %v", err)
		}
	})
	return directory
}
