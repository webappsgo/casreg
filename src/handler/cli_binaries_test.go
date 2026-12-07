package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
)

func TestCLIBinaryAPIVerifiesAndStreamsProvisionedRelease(t *testing.T) {
	directory := t.TempDir()
	name := "casreg-cli-linux-amd64"
	contents := []byte("binary contents")
	digest := sha256.Sum256(contents)
	if err := os.WriteFile(filepath.Join(directory, name), contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := hex.EncodeToString(digest[:]) + "  " + name + "\n"
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{CLI: config.CLIConfig{BinaryDownload: config.CLIBinaryDownloadConfig{Dir: directory}}}
	router := chi.NewRouter()
	router.Get("/binaries/{filename}", CLIBinaryAPI(cfg))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/binaries/"+name, nil))
	if response.Code != http.StatusOK || response.Body.String() != string(contents) || response.Header().Get("X-CLI-Version") != "1.2.3" || response.Header().Get("X-Checksum-SHA256") != hex.EncodeToString(digest[:]) {
		t.Fatalf("binary response status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
}

func TestCLIBinaryAPIRejectsInvalidNamesAndDigests(t *testing.T) {
	directory := t.TempDir()
	name := "casreg-cli-linux-amd64"
	if err := os.WriteFile(filepath.Join(directory, name), []byte("bad binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte("1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(strings.Repeat("0", 64)+"  "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/binaries/{filename}", CLIBinaryAPI(&config.Config{CLI: config.CLIConfig{BinaryDownload: config.CLIBinaryDownloadConfig{Dir: directory}}}))
	for _, path := range []string{"/binaries/../secret", "/binaries/casreg-cli-linux-amd64"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("invalid binary request %q status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
}

func TestCLIBinaryAPIRequiresBearerAuthenticationWhenConfigured(t *testing.T) {
	cfg := &config.Config{CLI: config.CLIConfig{BinaryDownload: config.CLIBinaryDownloadConfig{RequireAuth: true}}}
	response := httptest.NewRecorder()
	CLIBinaryAPI(cfg).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/binaries/casreg-cli-linux-amd64", nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", response.Code, response.Body.String())
	}
}
