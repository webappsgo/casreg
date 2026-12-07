package app

import (
	"bufio"
	"context"
	"encoding/base32"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestI2PClientListenerUsesOpaquePeerAddress(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	wrapped := &i2pClientListener{Listener: listener}
	done := make(chan string, 1)
	go func() {
		connection, err := wrapped.Accept()
		if err != nil {
			done <- err.Error()
			return
		}
		defer func() { _ = connection.Close() }()
		address := connection.RemoteAddr()
		done <- address.Network() + ":" + address.String()
	}()
	connection, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	select {
	case got := <-done:
		if got != "i2p:i2p" {
			t.Fatalf("opaque peer address = %q, want i2p:i2p", got)
		}
	case <-time.After(time.Second):
		t.Fatal("I2P listener did not accept its connection")
	}
}

func TestParseI2PSAMReplyParsesQuotedValuesAndRejectsShortLines(t *testing.T) {
	name, action, values := parseI2PSAMReply(`STREAM STATUS RESULT=OK ID="site-1"`)
	if name != "STREAM" || action != "STATUS" || values["RESULT"] != "OK" || values["ID"] != "site-1" {
		t.Fatalf("parsed SAM reply = %q %q %#v", name, action, values)
	}
	name, action, values = parseI2PSAMReply("  malformed  ")
	if name != "" || action != "" || values != nil {
		t.Fatalf("short SAM reply = %q %q %#v, want empty values", name, action, values)
	}
}

func TestI2PDestinationBytesValidatesDeclaredCertificateLength(t *testing.T) {
	raw := make([]byte, 391)
	binary.BigEndian.PutUint16(raw[385:387], 4)
	encoded := i2pBase64.EncodeToString(raw)
	got, err := i2pDestinationBytes(encoded)
	if err != nil {
		t.Fatalf("valid destination key rejected: %v", err)
	}
	if len(got) != len(raw) || string(got) != string(raw) {
		t.Fatalf("destination length/content mismatch: got %d bytes, want %d", len(got), len(raw))
	}
	for name, input := range map[string]string{
		"invalid encoding": "%%%",
		"short key":        i2pBase64.EncodeToString(make([]byte, 386)),
		"truncated cert": func() string {
			truncated := make([]byte, 387)
			binary.BigEndian.PutUint16(truncated[385:387], 1)
			return i2pBase64.EncodeToString(truncated)
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := i2pDestinationBytes(input); err == nil {
				t.Fatal("invalid destination key was accepted")
			}
		})
	}
}

func TestI2PAddressUsesLowercaseBase32SHA256(t *testing.T) {
	destination := []byte("destination")
	address := i2pAddress(destination)
	if len(address) != 52+len(".b32.i2p") || strings.ToLower(address) != address || !strings.HasSuffix(address, ".b32.i2p") {
		t.Fatalf("I2P address = %q, want lowercase base32 .b32.i2p address", address)
	}
	encoded := strings.ToUpper(strings.TrimSuffix(address, ".b32.i2p"))
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(encoded)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("I2P address digest is not a SHA-256-sized base32 value: %v", err)
	}
	if got := i2pAddress(destination); got != address {
		t.Fatalf("address generation is not stable: first %q, second %q", address, got)
	}
}

func TestEnsureI2PDirectoriesRejectsMissingPathsAndCreatesPrivateTree(t *testing.T) {
	if err := ensureI2PDirectories(" ", t.TempDir()); err == nil {
		t.Fatal("empty configuration path was accepted")
	}
	configDir, dataDir := t.TempDir(), t.TempDir()
	if err := ensureI2PDirectories(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{filepath.Join(configDir, "i2p"), filepath.Join(dataDir, "i2p"), filepath.Join(dataDir, "i2p", "site")} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("I2P directory permissions = %04o, want 0700", info.Mode().Perm())
		}
	}
}

func TestWriteI2PConfigAtomicallyReplacesPrivateConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "i2pd.conf")
	for _, content := range [][]byte{[]byte("port = 1\n"), []byte("port = 2\n")} {
		if err := writeI2PConfig(path, content); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "port = 2\n" {
		t.Fatalf("written config = %q", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("I2P config mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestI2PPrivateKeyReusesExistingKeyAndTightensPermissions(t *testing.T) {
	raw := make([]byte, 387)
	key := i2pBase64.EncodeToString(raw)
	path := filepath.Join(t.TempDir(), "site.keys")
	if err := os.WriteFile(path, []byte(key), 0o644); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := i2pPrivateKey(context.Background(), nil, nil, path, 7)
		if err != nil {
			t.Fatalf("existing destination key was rejected: %v", err)
		}
		if got != key {
			t.Fatalf("reused destination key = %q, want existing key", got)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("existing I2P key permissions = %04o, want 0600", info.Mode().Perm())
	}
}

func TestI2PPrivateKeyRejectsSymlinkAndMalformedExistingKey(t *testing.T) {
	directory := t.TempDir()
	outside := filepath.Join(directory, "outside")
	if err := os.WriteFile(outside, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(directory, "linked.keys")
	if err := os.Symlink(outside, symlink); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if _, err := i2pPrivateKey(context.Background(), nil, nil, symlink, 7); err == nil {
		t.Fatal("I2P key symlink was accepted")
	}
	malformed := filepath.Join(directory, "malformed.keys")
	if err := os.WriteFile(malformed, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := i2pPrivateKey(context.Background(), nil, nil, malformed, 7); err == nil {
		t.Fatal("malformed existing I2P key was accepted")
	}
}

func TestRenderI2PDConfigDisablesUnneededServices(t *testing.T) {
	got := string(renderI2PDConfig(17656, "/var/log/casreg/i2pd.log"))
	for _, required := range []string{"daemon = false", "notransit = true", "port = 17656", "address = 127.0.0.1", "logfile = /var/log/casreg/i2pd.log", "[sam]\nenabled = true", "[http]\nenabled = false", "[httpproxy]\nenabled = false", "[socksproxy]\nenabled = false", "[i2pcontrol]\nenabled = false"} {
		if !strings.Contains(got, required) {
			t.Errorf("I2PD configuration omitted %q", required)
		}
	}
}

func TestProbeI2PSAMUsesOnlyHelloAndQuit(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	commands := make(chan string, 2)
	serverDone := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		writer := bufio.NewWriter(connection)
		for _, response := range []string{"HELLO REPLY RESULT=OK VERSION=3.3\n", "QUIT REPLY RESULT=OK\n"} {
			command, err := reader.ReadString('\n')
			if err != nil {
				serverDone <- err
				return
			}
			commands <- strings.TrimSpace(command)
			if _, err := writer.WriteString(response); err != nil {
				serverDone <- err
				return
			}
			if err := writer.Flush(); err != nil {
				serverDone <- err
				return
			}
		}
		serverDone <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := probeI2PSAM(ctx, listener.Addr().String()); err != nil {
		t.Fatalf("SAM health probe failed: %v", err)
	}
	if got := <-commands; got != "HELLO VERSION MIN=3.1 MAX=3.3" {
		t.Fatalf("first SAM probe command = %q", got)
	}
	if got := <-commands; got != "QUIT" {
		t.Fatalf("second SAM probe command = %q", got)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestI2PSAMCommandReturnsWhenContextIsCanceled(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := i2pSAMCommand(ctx, client, bufio.NewReader(client), time.Minute, "SESSION STATUS ID=site")
		result <- err
	}()
	command := make([]byte, len("SESSION STATUS ID=site\n"))
	if _, err := server.Read(command); err != nil {
		t.Fatal(err)
	}
	if string(command) != "SESSION STATUS ID=site\n" {
		t.Fatalf("SAM command = %q", command)
	}
	cancel()
	select {
	case err := <-result:
		if err != context.Canceled {
			t.Fatalf("canceled SAM command error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SAM command did not return after context cancellation")
	}
}

func TestI2PServiceLostDetectsControlConnectionClosure(t *testing.T) {
	control, remoteControl := net.Pipe()
	forward, remoteForward := net.Pipe()
	service := &i2pService{control: control, forward: forward}
	lost := service.lost()
	if err := remoteControl.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lost:
	case <-time.After(time.Second):
		t.Fatal("I2P service did not detect its SAM control connection closing")
	}
	_ = remoteForward.Close()
	_ = service.Close()
}
