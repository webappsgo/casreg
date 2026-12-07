package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

func TestACMEAccountUserPersistsPrivateKey(t *testing.T) {
	configDir := t.TempDir()
	runtime := &acmeRuntime{cfg: &config.Config{ConfigDir: configDir, Server: config.ServerConfig{LetsEncrypt: config.LetsEncryptConfig{Email: "ops@example.test"}}}}
	first, err := runtime.loadUser()
	if err != nil {
		t.Fatal(err)
	}
	if first.email != "ops@example.test" || first.privateKey == nil {
		t.Fatalf("loaded ACME account user = %+v", first)
	}
	keyPath := filepath.Join(runtime.accountDirectory(), "account.key")
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("ACME account key mode=%v", keyInfo.Mode().Perm())
	}
	second, err := runtime.loadUser()
	if err != nil || second.privateKey == nil || first.privateKey.Public() == nil || second.privateKey.Public() == nil {
		t.Fatalf("persisted ACME account key did not reload: user=%+v error=%v", second, err)
	}
	firstPublic, err := json.Marshal(first.privateKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	secondPublic, err := json.Marshal(second.privateKey.Public())
	if err != nil || string(firstPublic) != string(secondPublic) {
		t.Fatalf("ACME account public key changed after reload: first=%s second=%s error=%v", firstPublic, secondPublic, err)
	}
}

func TestACMEAccountUserRejectsSymlinkedKey(t *testing.T) {
	configDir := t.TempDir()
	runtime := &acmeRuntime{cfg: &config.Config{ConfigDir: configDir}}
	if err := os.MkdirAll(runtime.accountDirectory(), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "external-key")
	if err := os.WriteFile(target, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(runtime.accountDirectory(), "account.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.loadUser(); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlinked ACME account key result=%v", err)
	}
}

func TestWriteJSONPrivateUsesPrivateFilesAndRejectsInvalidValues(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "state.json")
	if err := writeJSONPrivate(filename, map[string]string{"state": "ready"}); err != nil {
		t.Fatal(err)
	}
	var state map[string]string
	contents, err := os.ReadFile(filename)
	if err != nil || json.Unmarshal(contents, &state) != nil || state["state"] != "ready" {
		t.Fatalf("written private JSON=%q state=%v error=%v", contents, state, err)
	}
	info, err := os.Stat(filename)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private JSON mode=%v error=%v", info.Mode().Perm(), err)
	}
	if err := writeJSONPrivate(filename, make(chan int)); err == nil {
		t.Fatal("non-JSON value was accepted")
	}
}

func TestServerTLSConfigUsesConfiguredCertificateAndMinimumVersion(t *testing.T) {
	configDir := t.TempDir()
	host := "tls.example.com"
	directory := filepath.Join(configDir, "manual")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestCertificate(t, directory, "cert.pem", "key.pem", host)
	for _, test := range []struct {
		version string
		want    uint16
	}{
		{version: "TLS1.2", want: tls.VersionTLS12},
		{version: "TLS 1.3", want: tls.VersionTLS13},
	} {
		cfg := &config.Config{ConfigDir: configDir, Server: config.ServerConfig{FQDN: host, TLSCertPath: filepath.Join(directory, "cert.pem"), TLSKeyPath: filepath.Join(directory, "key.pem"), TLSMinVersion: test.version}}
		serverConfig, source, err := serverTLSConfig(cfg)
		if err != nil || serverConfig.MinVersion != test.want || source != cfg.Server.TLSCertPath || len(serverConfig.Certificates) != 1 {
			t.Fatalf("TLS config version=%q config=%+v source=%q error=%v", test.version, serverConfig, source, err)
		}
	}
}

func TestWaitContextAndAutomatedJoinMaintenanceMessages(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait error=%v", err)
	}
	if err := waitContext(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("elapsed wait error=%v", err)
	}
	for _, test := range []struct {
		err  error
		want string
	}{
		{err: model.ErrClusterNodeExists, want: "already registered"},
		{err: errors.New("node_exists"), want: "already registered"},
		{err: errors.New("node identity id is invalid"), want: "node ID is invalid"},
		{err: errors.New("public_url could not be resolved"), want: "Public URL is unresolved"},
		{err: errors.New("hostname is invalid"), want: "hostname is invalid"},
		{err: errors.New("temporarily offline"), want: "waiting to join"},
	} {
		if got := automatedJoinMaintenanceMessage(test.err); !strings.Contains(got, test.want) {
			t.Errorf("maintenance message for %q = %q, want %q", test.err, got, test.want)
		}
	}
}

func TestResolveI2PBinaryHonorsConfiguredPath(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "i2pd")
	if err := os.WriteFile(binary, []byte("binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveI2PBinary(binary); err != nil || got != binary {
		t.Fatalf("configured I2P binary=%q error=%v", got, err)
	}
	for _, path := range []string{filepath.Join(t.TempDir(), "missing"), t.TempDir()} {
		if got, err := resolveI2PBinary(path); err == nil || got != "" {
			t.Errorf("invalid configured I2P binary %q result=%q error=%v", path, got, err)
		}
	}
}
