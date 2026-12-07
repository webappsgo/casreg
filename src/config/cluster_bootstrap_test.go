package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyClusterBootstrapFilesMergesAndStagesAllFileFamilies(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  cluster:\n    id: old\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  token: old\n  security:\n    encryption_key: old-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := ClusterBootstrapFiles{
		ServerSettings: map[string]any{"server": map[string]any{"cluster": map[string]any{"id": "new"}, "host": "127.0.0.1"}},
		Secrets:        map[string]any{"server": map[string]any{"token": "new-token"}},
		RemoveServer:   [][]string{{"server", "cluster", "id"}},
		RemoveSecrets:  [][]string{{"server", "security", "encryption_key"}},
		AreaFiles:      map[string][]byte{"cluster.yml": []byte("server:\n  cluster:\n    enabled: true\n")},
		Assets:         map[string][]byte{"logo.svg": []byte("<svg/>")},
		TLSFiles:       map[string][]byte{"ssl/server.crt": []byte("certificate")},
	}
	if err := ApplyClusterBootstrapFiles(configDir, dataDir, files); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		filepath.Join(configDir, "server.yml"):              "host: 127.0.0.1",
		filepath.Join(configDir, "secrets.yml"):             "token: new-token",
		filepath.Join(configDir, "server.d", "cluster.yml"): "enabled: true",
		filepath.Join(dataDir, "assets", "logo.svg"):        "<svg/>",
		filepath.Join(configDir, "ssl", "server.crt"):       "certificate",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !strings.Contains(string(data), want) {
			t.Errorf("%s contents = %q, want %q", path, data, want)
		}
	}
}

func TestApplyClusterBootstrapFilesRejectsInvalidInputsWithoutWriting(t *testing.T) {
	tests := []struct {
		name  string
		files ClusterBootstrapFiles
	}{
		{name: "empty server settings", files: ClusterBootstrapFiles{Secrets: map[string]any{"server": map[string]any{}}}},
		{name: "invalid area name", files: ClusterBootstrapFiles{ServerSettings: map[string]any{"server": map[string]any{}}, AreaFiles: map[string][]byte{"../escape.yml": []byte("x")}}},
		{name: "empty asset", files: ClusterBootstrapFiles{ServerSettings: map[string]any{"server": map[string]any{}}, Assets: map[string][]byte{"logo.svg": nil}}},
		{name: "invalid TLS path", files: ClusterBootstrapFiles{ServerSettings: map[string]any{"server": map[string]any{}}, TLSFiles: map[string][]byte{"../outside": []byte("x")}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ApplyClusterBootstrapFiles(t.TempDir(), t.TempDir(), test.files); err == nil {
				t.Fatal("expected invalid bootstrap input to fail")
			}
		})
	}
}

func TestClearRemovedClusterNodeClearsMembershipAndCredentialFiles(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	for path, contents := range map[string]string{
		filepath.Join(configDir, "server.yml"):                   "server:\n  cluster:\n    enabled: true\n  port: 8080\n",
		filepath.Join(configDir, "secrets.yml"):                  "server:\n  token: token\n  database:\n    password: password\n",
		filepath.Join(configDir, "security", "pgp.priv.asc.enc"): "encrypted-key",
		filepath.Join(configDir, "server.d", "cluster.yml"):      "server:\n  cluster:\n    enabled: true\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ClearRemovedClusterNode(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(configDir, "security", "pgp.priv.asc.enc"),
		filepath.Join(configDir, "server.d", "cluster.yml"),
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("removed-node artifact %s still exists or stat failed: %v", path, err)
		}
	}
	server, err := readYAMLMap(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if getPath(server, "server", "cluster") != nil || getPath(server, "server", "port") == nil {
		t.Fatalf("server settings after removal = %#v", server)
	}
	secrets, err := readYAMLMap(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if getPath(secrets, "server", "token") != nil || getPath(secrets, "server", "database", "password") != nil {
		t.Fatalf("server secrets after removal = %#v", secrets)
	}
}
