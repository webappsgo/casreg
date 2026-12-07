package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const torSecretKeyHeader = "== ed25519v1-secret: type0 ==\n"
const torPublicKeyHeader = "== ed25519v1-public: type0 ==\n"

var errTorVanityRunning = errors.New("tor vanity generation is already running")

type TorVanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts"`
	Rate           uint64   `json:"rate"`
	ElapsedSeconds int64    `json:"elapsed_seconds"`
	Candidates     []string `json:"candidates"`
}

type torVanityState struct {
	state     string
	prefix    string
	workers   int
	startedAt time.Time
	attempts  *atomic.Uint64
	cancel    context.CancelFunc
}

func (manager *TorManager) VanityStatus() TorVanityStatus {
	manager.vanityMu.Lock()
	state := manager.vanity
	manager.vanityMu.Unlock()
	if state.state == "" {
		state.state = "idle"
	}
	result := TorVanityStatus{State: state.state, Prefix: state.prefix, Workers: state.workers, Candidates: manager.torVanityCandidates()}
	if state.attempts != nil {
		result.Attempts = state.attempts.Load()
	}
	if !state.startedAt.IsZero() {
		elapsed := time.Since(state.startedAt)
		result.ElapsedSeconds = int64(elapsed.Seconds())
		if elapsed > 0 {
			result.Rate = uint64(float64(result.Attempts) / elapsed.Seconds())
		}
	}
	return result
}

func (manager *TorManager) StartVanity(parent context.Context, prefix string, workers int) error {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if len(prefix) < 1 || len(prefix) > 6 {
		return fmt.Errorf("vanity prefix must contain 1 to 6 base32 characters")
	}
	for _, character := range prefix {
		letter := character >= 'a' && character <= 'z'
		digit := character >= '2' && character <= '7'
		if !letter && !digit {
			return fmt.Errorf("vanity prefix must use lowercase base32 characters")
		}
	}
	maxWorkers := runtime.NumCPU()
	if maxWorkers < 1 {
		maxWorkers = 1
	}
	if workers == 0 {
		workers = maxWorkers - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > maxWorkers {
		return fmt.Errorf("workers must be between 1 and %d", maxWorkers)
	}
	if parent == nil {
		parent = context.Background()
	}
	manager.vanityMu.Lock()
	if manager.vanity.state == "running" {
		manager.vanityMu.Unlock()
		return errTorVanityRunning
	}
	ctx, cancel := context.WithCancel(parent)
	state := torVanityState{state: "running", prefix: prefix, workers: workers, startedAt: time.Now(), attempts: &atomic.Uint64{}, cancel: cancel}
	manager.vanity = state
	manager.vanityMu.Unlock()
	go manager.runVanitySearch(ctx, state)
	return nil
}

func (manager *TorManager) CancelVanity() {
	manager.vanityMu.Lock()
	cancel := manager.vanity.cancel
	manager.vanityMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (manager *TorManager) runVanitySearch(ctx context.Context, state torVanityState) {
	var workers sync.WaitGroup
	found := make(chan string, 1)
	for range state.workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
				}
				public, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					continue
				}
				address := torAddressFromPublicKey(public)
				state.attempts.Add(1)
				if !strings.HasPrefix(strings.TrimSuffix(address, ".onion"), state.prefix) {
					continue
				}
				if err := manager.writeTorVanityCandidate(address, private, public); err != nil {
					continue
				}
				select {
				case found <- address:
				default:
				}
				return
			}
		}()
	}
	var address string
	select {
	case address = <-found:
		state.cancel()
	case <-ctx.Done():
	}
	workers.Wait()
	manager.vanityMu.Lock()
	if manager.vanity.startedAt.Equal(state.startedAt) {
		if address != "" {
			manager.vanity.state = "found"
		} else {
			manager.vanity.state = "idle"
		}
		manager.vanity.cancel = nil
	}
	manager.vanityMu.Unlock()
}

func torAddressFromPublicKey(public ed25519.PublicKey) string {
	version := byte(3)
	var checksumInput [len(".onion checksum") + ed25519.PublicKeySize + 1]byte
	copy(checksumInput[:], ".onion checksum")
	copy(checksumInput[len(".onion checksum"):], public)
	checksumInput[len(checksumInput)-1] = version
	checksum := sha3.Sum256(checksumInput[:])
	addressBytes := make([]byte, 0, len(public)+3)
	addressBytes = append(addressBytes, public...)
	addressBytes = append(addressBytes, checksum[:2]...)
	addressBytes = append(addressBytes, version)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(addressBytes)) + ".onion"
}

func (manager *TorManager) writeTorVanityCandidate(address string, private ed25519.PrivateKey, public ed25519.PublicKey) error {
	if !torHostnamePattern.MatchString(address) || len(private) != ed25519.PrivateKeySize || len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Tor vanity key material")
	}
	root := filepath.Join(manager.dataDir, "tor", "vanity")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if err := enforceTorPrivate(root, 0o700); err != nil {
		return err
	}
	temporary, err := os.MkdirTemp(root, ".candidate-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	if err := os.Chmod(temporary, 0o700); err != nil {
		return err
	}
	if err := writeTorPrivateFile(filepath.Join(temporary, "hs_ed25519_secret_key"), []byte(torSecretKeyHeader), private); err != nil {
		return err
	}
	if err := writeTorPrivateFile(filepath.Join(temporary, "hs_ed25519_public_key"), []byte(torPublicKeyHeader), public); err != nil {
		return err
	}
	if err := writeTorPrivateFile(filepath.Join(temporary, "hostname"), []byte(address+"\n"), nil); err != nil {
		return err
	}
	destination := filepath.Join(root, address)
	if err := os.Rename(temporary, destination); err != nil {
		if _, statErr := os.Stat(destination); statErr == nil {
			return nil
		}
		return err
	}
	return nil
}

func writeTorPrivateFile(path string, header, key []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(header); err != nil {
		_ = file.Close()
		return err
	}
	if len(key) > 0 {
		if _, err := file.Write(key); err != nil {
			_ = file.Close()
			return err
		}
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func (manager *TorManager) torVanityCandidates() []string {
	entries, err := os.ReadDir(filepath.Join(manager.dataDir, "tor", "vanity"))
	if err != nil {
		return []string{}
	}
	addresses := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && torHostnamePattern.MatchString(entry.Name()) {
			addresses = append(addresses, entry.Name())
		}
	}
	sort.Strings(addresses)
	return addresses
}

func (manager *TorManager) ApplyVanity(ctx context.Context, address string) (string, error) {
	if !torHostnamePattern.MatchString(address) {
		return "", fmt.Errorf("invalid Tor vanity address")
	}
	candidate := filepath.Join(manager.dataDir, "tor", "vanity", address)
	public, private, err := readTorCandidate(candidate)
	if err != nil {
		return "", err
	}
	if torAddressFromPublicKey(public) != address || !ed25519.PrivateKey(private).Public().(ed25519.PublicKey).Equal(public) {
		return "", fmt.Errorf("tor vanity key does not match its address")
	}
	if err := manager.replaceTorKeys(ctx, candidate); err != nil {
		return "", err
	}
	return manager.waitForTorAddress(ctx, address)
}

func readTorCandidate(directory string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	secret, err := os.ReadFile(filepath.Join(directory, "hs_ed25519_secret_key"))
	if err != nil {
		return nil, nil, err
	}
	public, err := os.ReadFile(filepath.Join(directory, "hs_ed25519_public_key"))
	if err != nil {
		return nil, nil, err
	}
	if !strings.HasPrefix(string(secret), torSecretKeyHeader) || !strings.HasPrefix(string(public), torPublicKeyHeader) {
		return nil, nil, fmt.Errorf("tor key file header is invalid")
	}
	privateKey := []byte(strings.TrimPrefix(string(secret), torSecretKeyHeader))
	publicKey := []byte(strings.TrimPrefix(string(public), torPublicKeyHeader))
	if len(privateKey) != ed25519.PrivateKeySize || len(publicKey) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("tor key file size is invalid")
	}
	return ed25519.PublicKey(publicKey), ed25519.PrivateKey(privateKey), nil
}

func (manager *TorManager) ImportKeys(ctx context.Context, secret, public []byte, hostname ...string) (string, error) {
	root := filepath.Join(manager.dataDir, "tor", "vanity")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	temporary, err := os.MkdirTemp(root, ".import-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(temporary) }()
	if err := os.Chmod(temporary, 0o700); err != nil {
		return "", err
	}
	if err := writeImportedTorKey(filepath.Join(temporary, "hs_ed25519_secret_key"), secret, torSecretKeyHeader); err != nil {
		return "", err
	}
	secretFile, err := os.ReadFile(filepath.Join(temporary, "hs_ed25519_secret_key"))
	if err != nil {
		return "", err
	}
	privateKey := ed25519.PrivateKey(strings.TrimPrefix(string(secretFile), torSecretKeyHeader))
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if len(public) > 0 {
		if err := writeImportedTorKey(filepath.Join(temporary, "hs_ed25519_public_key"), public, torPublicKeyHeader); err != nil {
			return "", err
		}
		publicFile, err := os.ReadFile(filepath.Join(temporary, "hs_ed25519_public_key"))
		if err != nil {
			return "", err
		}
		provided := ed25519.PublicKey(strings.TrimPrefix(string(publicFile), torPublicKeyHeader))
		if !provided.Equal(publicKey) {
			return "", fmt.Errorf("tor key pair does not match")
		}
	}
	address := torAddressFromPublicKey(publicKey)
	if len(hostname) > 0 && strings.TrimSpace(hostname[0]) != "" && strings.TrimSpace(hostname[0]) != address {
		return "", fmt.Errorf("tor hostname does not match the imported key")
	}
	if err := writeTorPrivateFile(filepath.Join(temporary, "hostname"), []byte(address+"\n"), nil); err != nil {
		return "", err
	}
	destination := filepath.Join(root, address)
	if err := os.Rename(temporary, destination); err != nil {
		if _, statErr := os.Stat(destination); statErr != nil {
			return "", err
		}
	}
	if err := manager.replaceTorKeys(ctx, destination); err != nil {
		return "", err
	}
	return manager.waitForTorAddress(ctx, address)
}

func writeImportedTorKey(path string, contents []byte, header string) error {
	if strings.HasPrefix(string(contents), header) {
		if len(contents) != len(header)+ed25519.PrivateKeySize && len(contents) != len(header)+ed25519.PublicKeySize {
			return fmt.Errorf("tor key file size is invalid")
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := file.Write(contents); err != nil {
			_ = file.Close()
			return err
		}
		return file.Close()
	}
	want := ed25519.PrivateKeySize
	if strings.Contains(header, "public") {
		want = ed25519.PublicKeySize
	}
	if len(contents) != want {
		return fmt.Errorf("tor key file size is invalid")
	}
	return writeTorPrivateFile(path, []byte(header), contents)
}

func (manager *TorManager) replaceTorKeys(ctx context.Context, candidate string) error {
	manager.mu.RLock()
	service := manager.service
	manager.mu.RUnlock()
	if service != nil {
		if err := service.Close(); err != nil {
			return err
		}
	}
	site := filepath.Join(manager.dataDir, "tor", "site")
	if err := os.MkdirAll(site, 0o700); err != nil {
		return err
	}
	if err := enforceTorPrivate(site, 0o700); err != nil {
		return err
	}
	if err := clearTorSiteKeys(site); err != nil {
		return err
	}
	if candidate == "" {
		if service == nil {
			manager.Start(nil)
		}
		return nil
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		source := filepath.Join(candidate, name)
		destination := filepath.Join(site, name)
		if err := os.Rename(source, destination); err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if name == "hostname" {
			mode = 0o600
		}
		if err := enforceTorPrivate(destination, mode); err != nil {
			return err
		}
	}
	if err := os.Remove(candidate); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if service == nil {
		manager.Start(nil)
	}
	return nil
}

func clearTorSiteKeys(site string) error {
	entries, err := os.ReadDir(site)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(site, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (manager *TorManager) waitForTorAddress(ctx context.Context, expected string) (string, error) {
	old := ""
	manager.mu.RLock()
	if manager.service != nil {
		old = manager.service.onionAddress
	}
	timeout := time.Duration(manager.cfg.BootstrapTimeout+manager.cfg.StartupTimeout+60) * time.Second
	manager.mu.RUnlock()
	if timeout <= 0 {
		timeout = 240 * time.Second
	}
	if ctx == nil {
		ctx = context.Background()
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		manager.mu.RLock()
		service := manager.service
		manager.mu.RUnlock()
		if service != nil && service.running() && (expected != "" && service.onionAddress == expected || expected == "" && service.onionAddress != old) {
			return service.onionAddress, nil
		}
		select {
		case <-waitCtx.Done():
			return "", fmt.Errorf("wait for Tor address restart: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}
