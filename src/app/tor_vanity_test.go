package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func TestTorAddressFromPublicKeyUsesV3Checksum(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	var checksumInput [len(".onion checksum") + ed25519.PublicKeySize + 1]byte
	copy(checksumInput[:], ".onion checksum")
	copy(checksumInput[len(".onion checksum"):], publicKey)
	checksumInput[len(checksumInput)-1] = 3
	checksum := sha3.Sum256(checksumInput[:])
	addressBytes := append(append(append([]byte{}, publicKey...), checksum[:2]...), 3)
	want := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addressBytes)) + ".onion"
	if got := torAddressFromPublicKey(publicKey); got != want {
		t.Fatalf("Tor v3 address = %q, want %q", got, want)
	}
}

func TestTorVanityCandidateWritesPrivateKeyFilesAndListsThem(t *testing.T) {
	manager := NewTorManager(context.Background(), config.TorConfig{Binary: filepath.Join(t.TempDir(), "missing-tor")}, t.TempDir(), t.TempDir(), t.TempDir())
	defer func() { _ = manager.Close() }()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	address := torAddressFromPublicKey(publicKey)
	if err := manager.writeTorVanityCandidate(address, privateKey, publicKey); err != nil {
		t.Fatal(err)
	}
	if err := manager.writeTorVanityCandidate(address, privateKey, publicKey); err != nil {
		t.Fatalf("writing the same candidate twice should be idempotent: %v", err)
	}
	candidates := manager.torVanityCandidates()
	if len(candidates) != 1 || candidates[0] != address {
		t.Fatalf("candidate list = %#v, want [%q]", candidates, address)
	}
	directory := filepath.Join(manager.dataDir, "tor", "vanity", address)
	gotPublic, gotPrivate, err := readTorCandidate(directory)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPublic, publicKey) || !bytes.Equal(gotPrivate, privateKey) {
		t.Fatal("candidate key files do not contain the generated key pair")
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		info, err := os.Stat(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("candidate file %s mode = %04o, want 0600", name, info.Mode().Perm())
		}
	}
	if err := manager.writeTorVanityCandidate("invalid.onion", privateKey, publicKey); err == nil {
		t.Fatal("invalid vanity hostname was accepted")
	}
	if err := manager.writeTorVanityCandidate(address, privateKey[:len(privateKey)-1], publicKey); err == nil {
		t.Fatal("truncated private key was accepted")
	}
}

func TestReadTorCandidateRejectsMissingMalformedAndTruncatedKeys(t *testing.T) {
	for name, configure := range map[string]func(*testing.T, string){
		"missing files": func(*testing.T, string) {},
		"bad headers": func(t *testing.T, directory string) {
			if err := os.WriteFile(filepath.Join(directory, "hs_ed25519_secret_key"), []byte("bad"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "hs_ed25519_public_key"), []byte("bad"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"truncated keys": func(t *testing.T, directory string) {
			if err := os.WriteFile(filepath.Join(directory, "hs_ed25519_secret_key"), []byte(torSecretKeyHeader+"short"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(directory, "hs_ed25519_public_key"), []byte(torPublicKeyHeader+"short"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			configure(t, directory)
			if _, _, err := readTorCandidate(directory); err == nil {
				t.Fatal("malformed candidate keys were accepted")
			}
		})
	}
}

func TestWriteImportedTorKeyAcceptsRawAndCanonicalKeys(t *testing.T) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	for name, contents := range map[string][]byte{
		"raw":       privateKey,
		"canonical": append([]byte(torSecretKeyHeader), privateKey...),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "secret")
			if err := writeImportedTorKey(path, contents, torSecretKeyHeader); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, append([]byte(torSecretKeyHeader), privateKey...)) {
				t.Fatal("stored Tor key did not contain the canonical header and key")
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("imported key mode = %04o, want 0600", info.Mode().Perm())
			}
		})
	}
	if err := writeImportedTorKey(filepath.Join(t.TempDir(), "short"), []byte("short"), torSecretKeyHeader); err == nil {
		t.Fatal("invalid key length was accepted")
	}
}

func TestReplaceTorKeysMovesCandidateAndClearsOldSiteKeys(t *testing.T) {
	root := t.TempDir()
	manager := NewTorManager(context.Background(), config.TorConfig{Binary: filepath.Join(root, "missing-tor")}, root, filepath.Join(root, "data"), root)
	defer func() { _ = manager.Close() }()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	address := torAddressFromPublicKey(publicKey)
	candidate := filepath.Join(manager.dataDir, "tor", "vanity", address)
	if err := os.MkdirAll(candidate, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeTorPrivateFile(filepath.Join(candidate, "hs_ed25519_secret_key"), []byte(torSecretKeyHeader), privateKey); err != nil {
		t.Fatal(err)
	}
	if err := writeTorPrivateFile(filepath.Join(candidate, "hs_ed25519_public_key"), []byte(torPublicKeyHeader), publicKey); err != nil {
		t.Fatal(err)
	}
	if err := writeTorPrivateFile(filepath.Join(candidate, "hostname"), []byte(address+"\n"), nil); err != nil {
		t.Fatal(err)
	}
	if err := manager.replaceTorKeys(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(manager.dataDir, "tor", "site")
	if _, err := os.Stat(filepath.Join(site, "hostname")); err != nil {
		t.Fatalf("replacement hostname was not installed: %v", err)
	}
	if _, err := os.Stat(candidate); !os.IsNotExist(err) {
		t.Fatalf("candidate directory still exists after applying: %v", err)
	}
	if err := os.WriteFile(filepath.Join(site, "stale-key"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.replaceTorKeys(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(site)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("site key directory was not cleared: %#v", entries)
	}
}

func TestStartAndCancelTorVanitySearch(t *testing.T) {
	root := t.TempDir()
	manager := NewTorManager(context.Background(), config.TorConfig{Binary: filepath.Join(root, "missing-tor")}, root, filepath.Join(root, "data"), root)
	defer func() { _ = manager.Close() }()
	for _, prefix := range []string{"", "abcdefg", "bad-"} {
		if err := manager.StartVanity(context.Background(), prefix, 1); err == nil {
			t.Errorf("invalid vanity prefix %q was accepted", prefix)
		}
	}
	if err := manager.StartVanity(context.Background(), "abcdef", 1); err != nil {
		t.Fatal(err)
	}
	if err := manager.StartVanity(context.Background(), "abcde", 1); err != errTorVanityRunning {
		t.Fatalf("second search error = %v, want already-running error", err)
	}
	manager.CancelVanity()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if status := manager.VanityStatus(); status.State != "running" {
			if status.State != "idle" && status.State != "found" {
				t.Fatalf("search completion state = %q", status.State)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("vanity search did not stop after cancellation")
}
