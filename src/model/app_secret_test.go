package model

import (
	"bytes"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestGetOrCreateAppSecretPersistsRandomKey(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&AppSecret{}); err != nil {
		t.Fatal(err)
	}
	first, err := GetOrCreateAppSecret(db, "csrf_token_secret")
	if err != nil {
		t.Fatal(err)
	}
	second, err := GetOrCreateAppSecret(db, "csrf_token_secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || !bytes.Equal(first, second) {
		t.Fatalf("secret was not a stable 32-byte key")
	}
	third, err := GetOrCreateAppSecret(db, "cookie_signing_key")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, third) {
		t.Fatal("different secret names returned the same key")
	}
}

func TestDNSCredentialsValidatedAtPersistsAndClears(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&AppSecret{}); err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 3, 14, 0, 0, 0, time.FixedZone("test", -5*60*60))
	if err := SetDNSCredentialsValidatedAt(db, &want); err != nil {
		t.Fatal(err)
	}
	got, err := DNSCredentialsValidatedAt(db)
	if err != nil || got == nil || !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("DNS credential validation time = %v, %v; want %v UTC", got, err, want.UTC())
	}
	if err := SetDNSCredentialsValidatedAt(db, nil); err != nil {
		t.Fatal(err)
	}
	got, err = DNSCredentialsValidatedAt(db)
	if err != nil || got != nil {
		t.Fatalf("cleared DNS credential validation time = %v, %v", got, err)
	}
}

func TestImportLegacyAppSecretsPreservesCanonicalRows(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&AppSecret{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&AppSecret{Name: "installation_secret", Value: "canonical"}).Error; err != nil {
		t.Fatal(err)
	}
	legacy := map[string]string{
		"installation_secret":                "legacy",
		"installation_secret_previous":       "previous",
		"installation_secret_previous_until": "2026-12-31T00:00:00Z",
	}
	if err := ImportLegacyAppSecrets(db, legacy); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"installation_secret":                "canonical",
		"installation_secret_previous":       "previous",
		"installation_secret_previous_until": "2026-12-31T00:00:00Z",
	} {
		var row AppSecret
		if err := db.First(&row, "name = ?", name).Error; err != nil {
			t.Fatal(err)
		}
		if row.Value != want {
			t.Errorf("%s = %q, want %q", name, row.Value, want)
		}
	}
}
