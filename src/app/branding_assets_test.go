package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateBrandingAssetsMovesFilesAndPreservesCollision(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	legacyDir, assetsDir := filepath.Join(configDir, "assets"), filepath.Join(dataDir, "assets")
	if err := os.Mkdir(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "logo.png"), []byte("legacy-logo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(assetsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "favicon.ico"), []byte("current-favicon"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "favicon.ico"), []byte("legacy-favicon"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateBrandingAssets(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"logo.png": "legacy-logo", "favicon.ico": "current-favicon"} {
		got, err := os.ReadFile(filepath.Join(assetsDir, name))
		if err != nil || string(got) != want {
			t.Errorf("asset %q = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "logo.png")); !os.IsNotExist(err) {
		t.Errorf("migrated source still exists: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(legacyDir, "favicon.ico")); err != nil || string(got) != "legacy-favicon" {
		t.Errorf("collision source = %q, %v", got, err)
	}
	info, err := os.Stat(assetsDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("asset directory mode = %v, %v", info, err)
	}
}

func TestMigrateBrandingAssetsNoLegacyDirectory(t *testing.T) {
	if err := migrateBrandingAssets(t.TempDir(), t.TempDir()); err != nil {
		t.Fatalf("missing legacy assets should be a no-op: %v", err)
	}
}

func TestMigrateBrandingAssetsLeavesOversizedSource(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	legacyDir := filepath.Join(configDir, "assets")
	if err := os.Mkdir(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "logo.png"), make([]byte, 256*1024+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := migrateBrandingAssets(configDir, dataDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "assets", "logo.png")); !os.IsNotExist(err) {
		t.Errorf("oversized asset was migrated: %v", err)
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "logo.png")); err != nil {
		t.Errorf("oversized source was removed: %v", err)
	}
}
