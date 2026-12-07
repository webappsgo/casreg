//go:build e2e

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gopkg.in/yaml.v3"
)

func main() {
	if err := prepare(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func prepare() error {
	configDir := os.Getenv("CONFIG_DIR")
	if configDir == "" {
		return fmt.Errorf("CONFIG_DIR is required")
	}
	cfg, err := config.LoadFromDir(configDir)
	if err != nil {
		return fmt.Errorf("load test configuration: %w", err)
	}
	db, err := model.InitDatabase(cfg)
	if err != nil {
		return fmt.Errorf("open test database: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return fmt.Errorf("get test database: %w", err)
	}
	defer func() { _ = sqlDB.Close() }()
	if err := model.RunMigrations(db); err != nil {
		return fmt.Errorf("migrate test database: %w", err)
	}
	token, err := model.EnsureSetupToken(db, cfg.ConfigDir)
	if err != nil {
		return fmt.Errorf("create test setup token: %w", err)
	}
	if len(token) != 32 {
		return fmt.Errorf("a fresh setup token was not created")
	}
	tokenPath := os.Getenv("E2E_SETUP_TOKEN_FILE")
	if tokenPath == "" {
		return fmt.Errorf("E2E_SETUP_TOKEN_FILE is required")
	}
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		return fmt.Errorf("create setup token directory: %w", err)
	}
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		return fmt.Errorf("write test setup token: %w", err)
	}
	if err := createOperatorToken(cfg.ConfigDir); err != nil {
		return err
	}

	owner := model.User{Username: "e2e-owner", Email: "e2e-owner@example.test", EmailVerified: true, Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := owner.SetPassword("e2e-fixture-password"); err != nil {
		return fmt.Errorf("set fixture user password: %w", err)
	}
	if err := db.Create(&owner).Error; err != nil {
		return fmt.Errorf("create fixture user: %w", err)
	}
	registry := model.Registry{Name: "public", DisplayName: "Public", Description: "Public E2E fixture images", Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: owner.ID}
	if err := db.Create(&registry).Error; err != nil {
		return fmt.Errorf("create fixture registry: %w", err)
	}
	pushedAt := time.Now().UTC()
	repository := model.Repository{RegistryID: registry.ID, Name: "fixture-image", Description: "A public image used by deterministic browser tests.", Visibility: model.VisibilityPublic, IsPublic: true, LastPushed: &pushedAt, TagCount: 1, Size: 128}
	if err := db.Create(&repository).Error; err != nil {
		return fmt.Errorf("create fixture repository: %w", err)
	}
	manifest := model.Manifest{RepositoryID: repository.ID, Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SchemaVersion: 2, MediaType: "application/vnd.oci.image.manifest.v1+json", TotalSize: 128, Architecture: "amd64", OS: "linux", ManifestData: []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`)}
	if err := db.Create(&manifest).Error; err != nil {
		return fmt.Errorf("create fixture manifest: %w", err)
	}
	tag := model.Tag{RepositoryID: repository.ID, Name: "latest", ManifestID: manifest.ID, Size: 128}
	if err := db.Create(&tag).Error; err != nil {
		return fmt.Errorf("create fixture tag: %w", err)
	}
	return nil
}

func createOperatorToken(configDir string) error {
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return fmt.Errorf("generate test operator token: %w", err)
	}
	token := "adm_" + hex.EncodeToString(secret)
	path := filepath.Join(configDir, "secrets.yml")
	contents, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read generated secrets: %w", err)
	}
	secrets := make(map[string]any)
	if err := yaml.Unmarshal(contents, &secrets); err != nil {
		return fmt.Errorf("parse generated secrets: %w", err)
	}
	server, ok := secrets["server"].(map[string]any)
	if !ok {
		server = make(map[string]any)
		secrets["server"] = server
	}
	server["token"] = token
	contents, err = yaml.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("encode test secrets: %w", err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		return fmt.Errorf("write test operator token: %w", err)
	}
	return nil
}
