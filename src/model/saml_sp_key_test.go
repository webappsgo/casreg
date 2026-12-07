package model

import (
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestSAMLServiceProviderKeyIsIdempotentAndEncrypted(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&SAMLServiceProviderKey{}); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	certificate, privateKey, err := GetOrCreateSAMLServiceProviderKey(db, "idp", key, 30)
	if err != nil {
		t.Fatal(err)
	}
	secondCertificate, secondPrivateKey, err := GetOrCreateSAMLServiceProviderKey(db, "idp", key, 30)
	if err != nil {
		t.Fatal(err)
	}
	if certificate != secondCertificate || privateKey != secondPrivateKey {
		t.Fatal("repeated creation did not reuse the stored keypair")
	}
	var row SAMLServiceProviderKey
	if err := db.First(&row, "provider_name = ?", "idp").Error; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row.PrivateKeyCiphertext, privateKey) || row.PrivateKeyCiphertext == privateKey {
		t.Fatal("private key was stored without encryption")
	}
}

func TestSAMLServiceProviderRotationPublishesNextKeyBeforePromotion(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&SAMLServiceProviderKey{}); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Now().UTC()
	currentCertificate, currentPrivateKey, err := GetOrCreateSAMLServiceProviderKey(db, "idp", key, 365)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&SAMLServiceProviderKey{}).Where("provider_name = ?", "idp").Update("expires_at", now.Add(20*24*time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	staged, err := RotateSAMLServiceProviderKey(db, "idp", key, 365, now)
	if err != nil {
		t.Fatal(err)
	}
	if !staged.Staged || staged.Promoted || staged.CertificatePEM != currentCertificate || staged.PrivateKeyPEM != currentPrivateKey || staged.NextCertificatePEM == "" || !staged.ActivateNextAt.Equal(now.Add(7*24*time.Hour)) {
		t.Fatal("rotation did not retain the current signer and stage a seven-day overlap")
	}
	promoted, err := RotateSAMLServiceProviderKey(db, "idp", key, 365, now.Add(7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !promoted.Promoted || promoted.Staged || promoted.NextCertificatePEM != "" || promoted.CertificatePEM == currentCertificate {
		t.Fatal("staged certificate was not promoted after the overlap")
	}
}
