package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/tests/testutil"
)

func TestClientResourcePathRejectsUnsafeContextsAndArguments(t *testing.T) {
	for _, test := range []struct {
		name, user, resource, version string
		args                          []string
	}{
		{name: "version path", resource: "registries", version: "v1/private"},
		{name: "empty user", user: "@", resource: "registries"},
		{name: "empty organization", user: "+", resource: "registries"},
		{name: "unsafe user", user: "alice?token=x", resource: "registries"},
		{name: "path argument traversal", resource: "repositories", args: []string{".."}},
		{name: "path argument separator in registry", resource: "repositories", args: []string{"one/two"}},
		{name: "extra repository arguments", resource: "repositories", args: []string{"one", "two"}},
		{name: "registry arguments", resource: "registries", args: []string{"one"}},
		{name: "unknown resource", resource: "images"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := clientResourcePath(test.user, test.resource, test.version, test.args); err == nil {
				t.Fatal("unsafe or unsupported path was accepted")
			}
		})
	}
	got, err := clientResourcePath("@alice smith", "registries", "", nil)
	if err != nil || got != "/api/v1/users/alice%20smith/registries" {
		t.Fatalf("escaped context path = %q, %v", got, err)
	}
	got, err = clientResourcePath("@alice", "tags", "v1", []string{"library", "team/sub/image"})
	if err != nil || got != "/api/v1/users/alice/registries/library/repositories/team/sub/image/tags" {
		t.Fatalf("nested repository path = %q, %v", got, err)
	}
	for _, unsafe := range []string{"team/../image", "team//image", "team/./image", "team\\image"} {
		if _, err := clientResourcePath("@alice", "tags", "v1", []string{"library", unsafe}); err == nil {
			t.Errorf("unsafe nested repository %q was accepted", unsafe)
		}
	}
}

func TestRunListAndSearchBuildSafeFilteredRequests(t *testing.T) {
	token := testutil.Credential(t, "cli_")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Errorf("authorization header = %q", r.Header.Get("Authorization"))
		}
		if got := r.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("Accept-Language = %q, want fr", got)
		}
		switch r.URL.Path {
		case "/api/v2/orgs/acme/registries":
			if r.URL.Query().Get("limit") != "17" {
				t.Errorf("list limit = %q", r.URL.Query().Get("limit"))
			}
		case "/api/v2/search":
			query := r.URL.Query()
			if query.Get("q") != "alpine arm" || query.Get("type") != "incus" || query.Get("os") != "linux" || query.Get("architecture") != "arm64" || query.Get("limit") != "17" {
				t.Errorf("search query = %v", query)
			}
		default:
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":[]}`)
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	options := clientOptions{token: token, user: "+acme", limit: 17, imageType: "incus", osFilter: "linux", archFilter: "arm64", output: "plain", lang: "fr"}
	config := defaultClientConfig()
	config.Server.APIVersion = "v2"
	var output, diagnostic bytes.Buffer
	if code := runList(&output, &diagnostic, base, options, config, "registries", nil); code != 0 {
		t.Fatalf("runList code=%d output=%q diagnostic=%q", code, output.String(), diagnostic.String())
	}
	if code := runSearch(&output, &diagnostic, base, options, config, "alpine arm"); code != 0 {
		t.Fatalf("runSearch code=%d output=%q diagnostic=%q", code, output.String(), diagnostic.String())
	}
}

func TestRunSearchRejectsInvalidQueriesAndFilters(t *testing.T) {
	base, _ := url.Parse("https://registry.example.com")
	options := clientOptions{output: "plain", imageType: "invalid"}
	var stdout, stderr bytes.Buffer
	if code := runSearch(&stdout, &stderr, base, options, defaultClientConfig(), "   "); code != 2 || !strings.Contains(stderr.String(), "search query required") {
		t.Fatalf("empty search code=%d stderr=%q", code, stderr.String())
	}
	stderr.Reset()
	if code := runSearch(&stdout, &stderr, base, options, defaultClientConfig(), "image"); code != 2 || !strings.Contains(stderr.String(), "invalid image type") {
		t.Fatalf("invalid image type code=%d stderr=%q", code, stderr.String())
	}
	stderr.Reset()
	config := defaultClientConfig()
	config.Server.APIVersion = "../v1"
	options.imageType = ""
	if code := runSearch(&stdout, &stderr, base, options, config, "image"); code != 78 || !strings.Contains(stderr.String(), "invalid API version") {
		t.Fatalf("invalid API version code=%d stderr=%q", code, stderr.String())
	}
}

func TestWriteResponseColorHandlesPlainRowsScalarsAndMalformedBodies(t *testing.T) {
	var output bytes.Buffer
	if err := writeResponseColor(&output, strings.NewReader("raw body"), "plain", true); err != nil || output.String() != "raw body" {
		t.Fatalf("plain response=%q err=%v", output.String(), err)
	}
	output.Reset()
	if err := writeResponseColor(&output, strings.NewReader(`{"data":[]}`), "table", false); err != nil || output.String() != "No results.\n" {
		t.Fatalf("empty table=%q err=%v", output.String(), err)
	}
	output.Reset()
	if err := writeResponseColor(&output, strings.NewReader(`{"data":[{"z":2,"a":"first"},"scalar"]}`), "table", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "\x1b[38;5;") || !strings.Contains(output.String(), "first") || !strings.Contains(output.String(), `"scalar"`) {
		t.Fatalf("colored mixed table output = %q", output.String())
	}
	for _, format := range []string{"json", "table", "unknown"} {
		if err := writeResponseColor(io.Discard, strings.NewReader("not-json"), format, false); err == nil {
			t.Errorf("%s output accepted malformed JSON", format)
		}
	}
	if err := writeResponseColor(io.Discard, failingReader{}, "plain", false); err == nil {
		t.Fatal("plain response ignored a reader failure")
	}
	if err := writeResponseColor(failingWriter{}, strings.NewReader("body"), "plain", false); err == nil {
		t.Fatal("plain response ignored a writer failure")
	}
}

func TestResolveTokenPrecedenceAndClearCachedToken(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	paths, err := defaultClientPaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureClientDirectories(paths); err != nil {
		t.Fatal(err)
	}
	fileToken := filepath.Join(paths.ConfigDir, "saved-token")
	fileTokenValue := testutil.Credential(t, "")
	if err := os.WriteFile(fileToken, []byte(fileTokenValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := defaultClientConfig()
	config.Auth.TokenFile = "saved-token"
	flagToken := testutil.Credential(t, "")
	if got, err := resolveToken(clientOptions{token: flagToken, tokenFile: "/does/not/exist"}, config); err != nil || got != flagToken {
		t.Fatalf("flag token resolution failed: %v", err)
	}
	if got, err := resolveToken(clientOptions{tokenFile: fileToken}, config); err != nil || got != fileTokenValue {
		t.Fatalf("explicit token file resolution failed: %v", err)
	}
	if got, err := resolveToken(clientOptions{}, config); err != nil || got != fileTokenValue {
		t.Fatalf("configured token file resolution failed: %v", err)
	}
	configPath := filepath.Join(paths.ConfigDir, "cli.yml")
	if err := saveClientConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	defaultToken := testutil.Credential(t, "")
	if err := os.WriteFile(paths.Token, []byte(defaultToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := clearCachedToken(configPath); err != nil {
		t.Fatal(err)
	}
	updated, err := loadClientConfig(configPath)
	if err != nil || updated.Auth.Token != "" || updated.Auth.TokenFile != "" {
		t.Fatalf("cleared client config=%+v err=%v", updated.Auth, err)
	}
	for _, path := range []string{paths.Token, fileToken} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("cached token %q remains or stat failed: %v", filepath.Base(path), err)
		}
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRequestFormattingErrorIncludesHTTPStatus(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	configPath := filepath.Join(root, "cli.yml")
	if err := saveClientConfig(configPath, defaultClientConfig()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"error":{"code":"TOKEN_REVOKED"}}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	var output, diagnostic bytes.Buffer
	code := request(&output, &diagnostic, base, clientOptions{output: "plain", configPath: configPath}, defaultClientConfig(), http.MethodGet, "/api/v1/users/me")
	if code != 77 || !strings.Contains(diagnostic.String(), "revoked") || !strings.Contains(diagnostic.String(), "login") {
		t.Fatalf("request failure code=%d diagnostic=%q", code, diagnostic.String())
	}
}
