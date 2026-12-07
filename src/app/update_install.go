package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	updateRequestTimeout = 20 * time.Second
	updateOverallTimeout = 60 * time.Second
	updateChecksumMax    = 1 << 20
	updateBinaryMax      = 1 << 30
)

var updateDigestPattern = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)

func fetchChecksum(ctx context.Context, client *http.Client, checksumURL, assetName string) (string, error) {
	if !validUpdateAssetName(assetName) {
		return "", errors.New("invalid update asset name")
	}
	body, err := fetchUpdateBody(ctx, client, checksumURL, updateChecksumMax)
	if err != nil {
		return "", fmt.Errorf("fetch release checksum: %w", err)
	}
	return parseChecksumManifest(body, assetName)
}

func parseChecksumManifest(body []byte, assetName string) (string, error) {
	if !validUpdateAssetName(assetName) {
		return "", errors.New("invalid update asset name")
	}
	var digest string
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != assetName {
			continue
		}
		if digest != "" {
			return "", errors.New("release checksum contains duplicate asset entries")
		}
		if !updateDigestPattern.MatchString(fields[0]) {
			return "", errors.New("release checksum contains an invalid SHA-256 digest")
		}
		digest = strings.ToLower(fields[0])
	}
	if digest == "" {
		return "", fmt.Errorf("release checksum has no entry for %s", assetName)
	}
	return digest, nil
}

func fetchUpdateBody(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	parsed, err := parseGitHubAssetURL(rawURL)
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, updateOverallTimeout)
	defer cancel()
	bounded := boundedGitHubClient(client)
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("create update download request: %w", err)
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "casreg-updater")
	resp, err := bounded.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request update asset: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update asset returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read update asset: %w", err)
	}
	if int64(len(body)) > maxBytes {
		return nil, errors.New("update asset exceeds the size limit")
	}
	return body, nil
}

func downloadVerifiedBinary(ctx context.Context, client *http.Client, binaryURL, checksumURL, assetName, destinationDir string) (string, error) {
	if !validUpdateAssetName(assetName) {
		return "", errors.New("invalid update asset name")
	}
	if info, err := os.Lstat(destinationDir); err != nil {
		return "", fmt.Errorf("inspect update temporary directory: %w", err)
	} else if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("update temporary path is not a private real directory")
	}
	if err := verifyUpdateTemporaryDirectory(destinationDir); err != nil {
		return "", err
	}
	if _, err := parseGitHubAssetURL(binaryURL); err != nil {
		return "", fmt.Errorf("validate update binary URL: %w", err)
	}
	file, err := os.CreateTemp(destinationDir, ".casreg-update-*")
	if err != nil {
		return "", fmt.Errorf("create update download file: %w", err)
	}
	path := file.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(path)
		}
	}()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("protect update download file: %w", err)
	}
	requestCtx, cancel := context.WithTimeout(ctx, updateOverallTimeout)
	defer cancel()
	parsed, _ := parseGitHubAssetURL(binaryURL)
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		_ = file.Close()
		return "", fmt.Errorf("create update binary request: %w", err)
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "casreg-updater")
	resp, err := boundedGitHubClient(client).Do(req)
	if err != nil {
		_ = file.Close()
		return "", fmt.Errorf("download update binary: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = file.Close()
		return "", fmt.Errorf("update binary returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > updateBinaryMax {
		_ = resp.Body.Close()
		_ = file.Close()
		return "", errors.New("update binary exceeds the size limit")
	}
	written, copyErr := io.Copy(file, io.LimitReader(resp.Body, updateBinaryMax+1))
	bodyCloseErr := resp.Body.Close()
	if copyErr != nil {
		_ = file.Close()
		return "", fmt.Errorf("write update binary: %w", copyErr)
	}
	if bodyCloseErr != nil {
		_ = file.Close()
		return "", fmt.Errorf("close update binary response: %w", bodyCloseErr)
	}
	if written > updateBinaryMax {
		_ = file.Close()
		return "", errors.New("update binary exceeds the size limit")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("sync update binary: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close update binary: %w", err)
	}
	expected, err := fetchChecksum(ctx, client, checksumURL, assetName)
	if err != nil {
		return "", err
	}
	if err := verifyChecksum(path, expected); err != nil {
		return "", err
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return "", fmt.Errorf("make verified update executable: %w", err)
	}
	cleanup = false
	return path, nil
}

func verifyChecksum(filePath, expectedHash string) error {
	if !updateDigestPattern.MatchString(expectedHash) {
		return errors.New("expected SHA-256 digest is invalid")
	}
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open update file for checksum: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("inspect update file for checksum: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("update checksum input is not a regular file")
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, updateBinaryMax+1))
	if err != nil {
		return fmt.Errorf("hash update file: %w", err)
	}
	if written > updateBinaryMax {
		return errors.New("update checksum input exceeds the size limit")
	}
	actual := hash.Sum(nil)
	expected, _ := hex.DecodeString(expectedHash)
	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return errors.New("update checksum verification failed")
	}
	return nil
}

func resolveInstalledBinaryPath(executable string) (string, error) {
	if executable == "" {
		return "", errors.New("installed executable path is empty")
	}
	absolute, err := filepath.Abs(executable)
	if err != nil {
		return "", fmt.Errorf("resolve installed executable path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", fmt.Errorf("resolve installed executable symlinks: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("make installed executable path absolute: %w", err)
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf("inspect installed executable: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errors.New("installed executable must be a regular non-symlink file")
	}
	return resolved, nil
}

func validUpdateAssetName(name string) bool {
	return name != "" && filepath.Base(name) == name && !strings.ContainsAny(name, `/\`) && name != "." && name != ".."
}

func parseGitHubAssetURL(rawURL string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || (parsed.Port() != "" && parsed.Port() != "443") {
		return nil, errors.New("update assets must use an absolute HTTPS URL without credentials or fragments")
	}
	if !isGitHubAssetHost(parsed.Hostname()) {
		return nil, errors.New("update asset host is not an approved GitHub release host")
	}
	return parsed, nil
}

func isGitHubAssetHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch host {
	case "github.com", "api.github.com", "githubusercontent.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return true
	default:
		return strings.HasSuffix(host, ".githubusercontent.com")
	}
}

func boundedGitHubClient(client *http.Client) *http.Client {
	bounded := http.DefaultClient
	if client != nil {
		copy := *client
		bounded = &copy
	}
	if bounded.Timeout == 0 || bounded.Timeout > updateRequestTimeout {
		bounded.Timeout = updateRequestTimeout
	}
	bounded.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= 5 || request.URL.Scheme != "https" || !isGitHubAssetHost(request.URL.Hostname()) {
			return errors.New("update asset redirect left the approved HTTPS GitHub hosts")
		}
		return nil
	}
	return bounded
}

func copyStagedBinary(stagingPath, protectedInstallDir string, expectedServiceUID uint32) (string, error) {
	if err := verifyProtectedInstallDirectory(protectedInstallDir); err != nil {
		return "", err
	}
	source, err := openStagedUpdateFile(stagingPath, expectedServiceUID)
	if err != nil {
		return "", err
	}
	defer func() { _ = source.Close() }()
	info, err := source.Stat()
	if err != nil {
		return "", fmt.Errorf("inspect staged update file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("staged update source is not a regular file")
	}
	target, err := os.CreateTemp(protectedInstallDir, ".casreg-protected-update-*")
	if err != nil {
		return "", fmt.Errorf("create protected update copy: %w", err)
	}
	targetPath := target.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(targetPath)
		}
	}()
	if err := target.Chmod(0o600); err != nil {
		_ = target.Close()
		return "", fmt.Errorf("protect staged update copy: %w", err)
	}
	written, copyErr := io.Copy(target, io.LimitReader(source, updateBinaryMax+1))
	if copyErr != nil {
		_ = target.Close()
		return "", fmt.Errorf("copy staged update: %w", copyErr)
	}
	if written > updateBinaryMax {
		_ = target.Close()
		return "", errors.New("staged update exceeds the size limit")
	}
	if err := target.Sync(); err != nil {
		_ = target.Close()
		return "", fmt.Errorf("sync protected update copy: %w", err)
	}
	if err := target.Close(); err != nil {
		return "", fmt.Errorf("close protected update copy: %w", err)
	}
	cleanup = false
	return targetPath, nil
}
