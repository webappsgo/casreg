package app

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/webappsgo/casreg/src/config"
)

func TestRenderTorConfigIsolatedAndLoopbackOnly(t *testing.T) {
	cfg := config.TorConfig{
		MaxCircuits: 32, CircuitTimeout: 60, SafeLogging: true,
		MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true,
		BandwidthRate: "1 MB", BandwidthBurst: "2 MB", MaxMonthlyBandwidth: "100 GB",
		NumIntroPoints: 3, VirtualPort: 80,
	}
	rendered := string(renderTorConfig(cfg, "/data/casreg/tor", "/data/casreg/tor/site", 64321, 456))
	for _, required := range []string{
		"ControlPort 127.0.0.1:auto",
		"ControlPortWriteToFile \"/data/casreg/tor/control_port\"",
		"CookieAuthentication 1",
		"DisableNetwork 1",
		"__OwningControllerProcess 456",
		"Log notice stdout",
		"SocksPort 0",
		"ExitRelay 0",
		"ExitPolicy reject *:*",
		"ORPort 0",
		"DirPort 0",
		"PublishServerDescriptor 0",
		"VanguardsLiteEnabled 1",
		"HiddenServicePort 80 127.0.0.1:64321",
		"HiddenServiceExportCircuitID haproxy",
	} {
		if !strings.Contains(rendered, required) {
			t.Errorf("Tor config is missing %q", required)
		}
	}
	if strings.Contains(rendered, "9050") || strings.Contains(rendered, "9051") {
		t.Fatal("Tor config uses a default Tor port")
	}
}

func TestEnsureTorDirectoriesCreatesPrivateDirectories(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	if err := ensureTorDirectories(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configDir + "/tor", dataDir + "/tor", dataDir + "/tor/site"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("permissions for %s = %04o, want 0700", path, info.Mode().Perm())
		}
	}
}

func TestEnsureTorDirectoriesRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	configDir, dataDir := filepath.Join(root, "config"), filepath.Join(root, "data")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(configDir, "tor")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := ensureTorDirectories(configDir, dataDir); err == nil {
		t.Fatal("Tor data directory symlink was accepted")
	}
}

func TestWriteTorConfigIsPrivateAndRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tor", "torrc")
	content := []byte("ControlPort 127.0.0.1:auto\n")
	if err := writeTorConfig(path, content); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("torrc contents = %q, want %q", got, content)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("torrc mode = %04o, want 0600", info.Mode().Perm())
	}
	target := filepath.Join(root, "outside")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "tor", "linked-torrc")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := writeTorConfig(link, []byte("must not replace target")); err == nil {
		t.Fatal("Tor config symlink was accepted")
	}
	unchanged, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged) != "unchanged" {
		t.Fatalf("symlink target was modified: %q", unchanged)
	}
}

func TestTorHealthExposesHostnameOnlyWhenConfigured(t *testing.T) {
	root := t.TempDir()
	manager := NewTorManager(context.Background(), config.TorConfig{Binary: filepath.Join(root, "missing-tor")}, root, root, root)
	defer func() { _ = manager.Close() }()
	manager.setState(torHealth{enabled: true, running: true, state: "running", status: "healthy", hostname: strings.Repeat("b", 56) + ".onion"})
	if got := manager.Health(); got.hostname != "" {
		t.Fatalf("Tor hostname leaked while exposure is disabled: %q", got.hostname)
	}
	manager.mu.Lock()
	manager.cfg.Expose = true
	manager.mu.Unlock()
	if got := manager.AdminStatus(); got.hostname != strings.Repeat("b", 56)+".onion" {
		t.Fatalf("configured Tor hostname = %q", got.hostname)
	}
}

func TestResolveTorBinaryUsesConfiguredRegularFile(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "tor")
	if err := os.WriteFile(binary, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveTorBinary(binary); err != nil || got != binary {
		t.Fatalf("resolve configured Tor binary = %q, %v", got, err)
	}
	if _, err := resolveTorBinary(filepath.Join(root, "missing")); err == nil {
		t.Fatal("missing configured Tor binary was accepted")
	}
	if _, err := resolveTorBinary(root); err == nil {
		t.Fatal("directory was accepted as the Tor binary")
	}
}

func TestTorCircuitListenerReplacesEncodedIPWithOpaqueID(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyListener := &torCircuitListener{Listener: &proxyproto.Listener{Listener: listener}}
	done := make(chan error, 1)
	go func() {
		connection, err := proxyListener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = connection.Close() }()
		if got := connection.RemoteAddr().String(); got != "tor:1234" {
			done <- &testError{message: "unexpected circuit address: " + got}
			return
		}
		body := make([]byte, 1)
		_, err = connection.Read(body)
		if err == nil && string(body) != "x" {
			err = &testError{message: "unexpected body"}
		}
		done <- err
	}()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Write([]byte("PROXY TCP6 fd00::4d2 2001:db8::1 12345 80\r\nx"))
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Tor circuit listener did not accept connection")
	}
}

func TestTorBinaryMissingIsNotAnErrorState(t *testing.T) {
	manager := NewTorManager(context.Background(), config.TorConfig{Binary: "/path/that/does/not/exist"}, t.TempDir(), t.TempDir(), t.TempDir())
	defer func() { _ = manager.Close() }()
	health := manager.Health()
	if health.enabled || health.running || health.status != "disabled" || health.state != "no_provider" || health.hostname != "" {
		t.Fatalf("missing Tor binary health = %+v", health)
	}
}

type testError struct{ message string }

func (err *testError) Error() string { return err.message }
