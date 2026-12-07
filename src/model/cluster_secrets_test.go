package model

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

func TestSeedAndReadClusterSecretsEncryptsValuesAndOmitsEncryptionKey(t *testing.T) {
	db := clusterModelDB(t).Set("casreg:encryption_key", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err := db.AutoMigrate(&AuditLog{}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	values := map[string]string{
		"server.database.password":               "db-password-should-not-be-plaintext",
		"server.security.encryption_key":         base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"server.security.encryption_key_version": "4",
	}
	if err := SeedClusterSecrets(db, values, "node-one", now); err != nil {
		t.Fatal(err)
	}
	var rows []ClusterSecret
	if err := db.Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("stored %d rows, want only two non-key secrets", len(rows))
	}
	for _, row := range rows {
		if !strings.HasPrefix(row.ValueEnc, "enc:v1:") || row.ValueEnc == values[row.Key] {
			t.Errorf("secret %q is not encrypted at rest: %q", row.Key, row.ValueEnc)
		}
	}
	got, version, err := ReadClusterSecrets(db)
	if err != nil || version != 2 || got["server.database.password"] != values["server.database.password"] || got["server.security.encryption_key_version"] != "4" {
		t.Fatalf("read secrets=%v version=%d error=%v", got, version, err)
	}
	if _, exists := got[clusterEncryptionKeyPath]; exists {
		t.Fatal("server encryption key was stored in srv_secrets")
	}
	var events []AuditLog
	if err := db.Session(&gorm.Session{NewDB: true}).Model(&AuditLog{}).Where("description = ?", "config.secret_changed").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("secret audit events=%d, want two", len(events))
	}
	for _, event := range events {
		if strings.Contains(event.Metadata, values["server.database.password"]) || strings.Contains(event.Metadata, values["server.security.encryption_key"]) {
			t.Errorf("audit exposed a secret value: %s", event.Metadata)
		}
	}
}

func TestWriteClusterSecretIncrementsPerKeyAndGlobalVersions(t *testing.T) {
	db := clusterModelDB(t).Set("casreg:encryption_key", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err := db.AutoMigrate(&AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateClusterSecrets(db); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	first, err := WriteClusterSecret(db, "server.mail.password", "first-secret-value", "node-one", now)
	if err != nil || first.Version != 1 || strings.Contains(first.ValueEnc, "first-secret-value") {
		t.Fatalf("first write=%+v error=%v", first, err)
	}
	second, err := WriteClusterSecret(db, "server.mail.password", "second-secret-value", "node-two", now.Add(time.Second))
	if err != nil || second.Version != 2 || strings.Contains(second.ValueEnc, "second-secret-value") {
		t.Fatalf("second write=%+v error=%v", second, err)
	}
	version, err := ClusterSecretsVersion(db)
	if err != nil || version != 2 {
		t.Fatalf("global secrets version=%d error=%v", version, err)
	}
	values, readVersion, err := ReadClusterSecrets(db)
	if err != nil || readVersion != 2 || values["server.mail.password"] != "second-secret-value" {
		t.Fatalf("read after writes=%v version=%d error=%v", values, readVersion, err)
	}
	if _, err := WriteClusterSecret(db, clusterEncryptionKeyPath, "must-not-store", "node-one", now); err == nil {
		t.Fatal("write of the server encryption key was accepted")
	}
}

func TestClusterSecretCiphertextIsBoundToKeyName(t *testing.T) {
	key := make([]byte, 32)
	encoded, err := encryptClusterSecret(key, "server.one.password", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decryptClusterSecret(key, "server.two.password", encoded); err == nil {
		t.Fatal("ciphertext authenticated under a different secret key")
	}
}
