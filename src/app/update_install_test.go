package app

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseChecksumManifestMatchesExactAssetName(t *testing.T) {
	asset := "casreg-linux-amd64"
	digest := strings.Repeat("a", 64)
	for _, manifest := range []string{
		digest + "  " + asset + "\n",
		digest + " *" + asset + "\r\n",
	} {
		got, err := parseChecksumManifest([]byte(manifest), asset)
		if err != nil || got != digest {
			t.Fatalf("parseChecksumManifest(%q) = (%q, %v), want digest %q", manifest, got, err, digest)
		}
	}
	for _, manifest := range []string{
		digest + "  another-binary\n",
		"bad-digest  " + asset + "\n",
		digest + "  " + asset + "\n" + digest + "  " + asset + "\n",
	} {
		if _, err := parseChecksumManifest([]byte(manifest), asset); err == nil {
			t.Errorf("parseChecksumManifest(%q) accepted an invalid manifest", manifest)
		}
	}
	if _, err := parseChecksumManifest([]byte(digest+"  "+asset), "../"+asset); err == nil {
		t.Fatal("checksum parser accepted a path traversal asset name")
	}
}

func TestVerifyChecksumChecksCompleteRegularFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "binary")
	body := []byte("verified executable content")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	if err := verifyChecksum(path, hex.EncodeToString(digest[:])); err != nil {
		t.Fatalf("verifyChecksum() rejected matching content: %v", err)
	}
	if err := verifyChecksum(path, strings.Repeat("0", 64)); err == nil {
		t.Fatal("verifyChecksum() accepted a mismatched digest")
	}
}

func TestParseGitHubAssetURLRequiresApprovedHTTPSOrigin(t *testing.T) {
	for _, test := range []struct {
		url  string
		good bool
	}{
		{url: "https://github.com/webappsgo/casreg/releases/download/v1.0.0/casreg-linux-amd64", good: true},
		{url: "https://release-assets.githubusercontent.com/asset", good: true},
		{url: "http://github.com/webappsgo/casreg/releases/download/v1.0.0/file"},
		{url: "https://github.com.evil.example.com/webappsgo/casreg/file"},
		{url: "https://github.com:444/webappsgo/casreg/file"},
		{url: "https://user:password@github.com/webappsgo/casreg/file"},
	} {
		_, err := parseGitHubAssetURL(test.url)
		if (err == nil) != test.good {
			t.Errorf("parseGitHubAssetURL(%q) error = %v, accepted = %t", test.url, err, err == nil)
		}
	}
}
