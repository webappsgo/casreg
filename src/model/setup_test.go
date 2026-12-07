package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestValidateSetupToken(t *testing.T) {
	dir := t.TempDir()
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(secret)
	digest := sha256.Sum256([]byte(token))
	if err := os.WriteFile(filepath.Join(dir, "setup_token.txt"), []byte(hex.EncodeToString(digest[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSetupToken(dir, token); err != nil {
		t.Fatalf("valid setup token rejected: %v", err)
	}
	invalidSecret := make([]byte, 16)
	if _, err := rand.Read(invalidSecret); err != nil {
		t.Fatal(err)
	}
	invalidCredential := hex.EncodeToString(invalidSecret)
	for _, invalid := range []string{"", invalidCredential, invalidCredential + " "} {
		if err := ValidateSetupToken(dir, invalid); err == nil {
			t.Errorf("invalid token %q was accepted", invalid)
		}
	}
}

func TestCompleteSetupConsumesToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "setup_token.txt")
	if err := os.WriteFile(path, []byte("hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CompleteSetup(dir); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("setup token still exists: %v", err)
	}
	if err := CompleteSetup(dir); err == nil {
		t.Fatal("second setup completion succeeded")
	}
}

func TestEnsureSetupTokenRemovesStrayTokenAfterAdminExists(t *testing.T) {
	dir := t.TempDir()
	database, err := gorm.Open(sqlite.Open(filepath.Join(dir, "server.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AutoMigrate(&ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&ServerAdmin{Username: "admin", PasswordHash: "hash", IsPrimary: true}).Error; err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(dir, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(configDir, "setup_token.txt")
	if err := os.WriteFile(tokenPath, []byte("stale hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if token, err := EnsureSetupToken(database, configDir); err != nil || token != "" {
		t.Fatalf("EnsureSetupToken() = (%q, %v), want empty token and no error", token, err)
	}
	if _, err := os.Stat(tokenPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stray setup token remains after setup completion: %v", err)
	}
}

func TestEnsureSetupTokenWithAdminAndNoTokenIsComplete(t *testing.T) {
	dir := t.TempDir()
	database, err := gorm.Open(sqlite.Open(filepath.Join(dir, "server.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AutoMigrate(&ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&ServerAdmin{Username: "admin", PasswordHash: "hash", IsPrimary: true}).Error; err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(dir, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if token, err := EnsureSetupToken(database, configDir); err != nil || token != "" {
		t.Fatalf("EnsureSetupToken() = (%q, %v), want empty token and no error", token, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "setup_token.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("completed setup unexpectedly created a token: %v", err)
	}
}

func TestSetupTokenRemainsPendingWithOnlyNonPrimaryAdmins(t *testing.T) {
	dir := t.TempDir()
	database, err := gorm.Open(sqlite.Open(filepath.Join(dir, "server.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AutoMigrate(&ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&ServerAdmin{Username: "operator", PasswordHash: "hash"}).Error; err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(dir, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldToken := "0123456789abcdef0123456789abcdef"
	oldHash := sha256.Sum256([]byte(oldToken))
	tokenPath := filepath.Join(configDir, "setup_token.txt")
	if err := os.WriteFile(tokenPath, []byte(hex.EncodeToString(oldHash[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if token, err := EnsureSetupToken(database, configDir); err != nil || token != "" {
		t.Fatalf("EnsureSetupToken() = (%q, %v), want empty token and no error", token, err)
	}
	if err := ValidateSetupToken(configDir, oldToken); err != nil {
		t.Fatalf("non-primary admin invalidated the pending setup token: %v", err)
	}
	newToken, err := RotateSetupToken(database, configDir)
	if err != nil {
		t.Fatalf("RotateSetupToken() rejected pending setup with a non-primary admin: %v", err)
	}
	if err := ValidateSetupToken(configDir, newToken); err != nil {
		t.Fatalf("rotated setup token is invalid: %v", err)
	}
	if err := os.Remove(tokenPath); err != nil {
		t.Fatal(err)
	}
	generatedToken, err := EnsureSetupToken(database, configDir)
	if err != nil || len(generatedToken) != 32 {
		t.Fatalf("EnsureSetupToken() after missing pending hash = (%q, %v), want a new token", generatedToken, err)
	}
	if err := ValidateSetupToken(configDir, generatedToken); err != nil {
		t.Fatalf("generated setup token is invalid: %v", err)
	}
}

func TestRotateSetupTokenAtomicallyReplacesPendingHash(t *testing.T) {
	dir := t.TempDir()
	database, err := gorm.Open(sqlite.Open(filepath.Join(dir, "server.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AutoMigrate(&ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(dir, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldToken := "0123456789abcdef0123456789abcdef"
	oldHash := sha256.Sum256([]byte(oldToken))
	path := filepath.Join(configDir, "setup_token.txt")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(oldHash[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	newToken, err := RotateSetupToken(database, configDir)
	if err != nil {
		t.Fatal(err)
	}
	if newToken == oldToken || len(newToken) != 32 {
		t.Fatalf("replacement token = %q, want a new 32-character token", newToken)
	}
	if err := ValidateSetupToken(configDir, newToken); err != nil {
		t.Fatalf("replacement token was not stored: %v", err)
	}
	if err := ValidateSetupToken(configDir, oldToken); err == nil {
		t.Fatal("previous setup token remained valid after rotation")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("setup token mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestRotateSetupTokenRequiresPendingSetup(t *testing.T) {
	dir := t.TempDir()
	database, err := gorm.Open(sqlite.Open(filepath.Join(dir, "server.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AutoMigrate(&ServerAdmin{}); err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Join(dir, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := RotateSetupToken(database, configDir); err == nil {
		t.Fatal("rotation succeeded without a pending setup token")
	}
	if err := os.WriteFile(filepath.Join(configDir, "setup_token.txt"), []byte("hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := database.Create(&ServerAdmin{Username: "admin", PasswordHash: "hash", IsPrimary: true}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := RotateSetupToken(database, configDir); err == nil {
		t.Fatal("rotation succeeded after setup completed")
	}
}
