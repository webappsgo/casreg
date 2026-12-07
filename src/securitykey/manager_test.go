package securitykey

import (
	"bytes"
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestManagerLifecycleEncryptsAndDeletesProjectKeys(t *testing.T) {
	root := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(root, "casreg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	db, err := gorm.Open(sqlite.Open("file:security-key-lifecycle?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AppSecret{}, &model.SecurityKeypair{}, &model.SecurityReport{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, ConfigDir: directory}
	manager, err := NewManager(cfg, db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	first, err := manager.Generate(now)
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint == "" || manager.VerifyPrivate() != nil {
		t.Fatalf("generated key is incomplete: %+v", first)
	}
	plaintext := []byte("confidential report")
	ciphertext, err := manager.Encrypt(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := manager.Decrypt(ciphertext)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("key encryption round trip got %q, err=%v", decrypted, err)
	}
	if _, err := manager.Generate(now.Add(time.Minute)); !errors.Is(err, ErrKeypairExists) {
		t.Fatalf("second generation error = %v", err)
	}
	if err := db.Create(&model.SecurityReport{
		TrackingID: "security-report-rotation", IDWindow: 1, Severity: "high",
		Component: "API", BodyEnc: ciphertext, BodyAlg: "pgp", ContactEnc: []byte{}, TokenHash: "hashed",
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := manager.Rotate(now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if signature, err := manager.RotationSignature(); err != nil || len(signature) == 0 {
		t.Fatalf("rotation signature length=%d err=%v", len(signature), err)
	}
	publicKey, err := manager.Public()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := os.ReadFile(manager.privatePath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager.publicPath()+".new", publicKey, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager.privatePath()+".new", privateKey, 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Recover(); err != nil {
		t.Fatalf("recover committed rotation: %v", err)
	}
	if err := manager.VerifyPrivate(); err != nil {
		t.Fatalf("recovered private key: %v", err)
	}
	var report model.SecurityReport
	if err := db.First(&report, "tracking_id = ?", "security-report-rotation").Error; err != nil {
		t.Fatal(err)
	}
	decrypted, err = manager.Decrypt(report.BodyEnc)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("rotated key lost report content: %q err=%v", decrypted, err)
	}
	statuses, err := manager.PublicationStatuses()
	if err != nil || len(statuses) != 0 {
		t.Fatalf("publication statuses=%+v err=%v", statuses, err)
	}
	if err := manager.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Public(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("public key after delete error=%v", err)
	}
}

func TestManagerRecoverDiscardsUncommittedRotationAndRejectsInvalidStage(t *testing.T) {
	directory := securityKeyTempDir(t)
	manager := &Manager{ConfigDir: directory}
	securityDir := manager.securityDir()
	if err := os.MkdirAll(securityDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager.privatePath()+".new", []byte("uncommitted private"), 0600); err != nil {
		t.Fatal(err)
	}
	signatureStage := filepath.Join(securityDir, "pgp.pub.asc.sig.new")
	if err := os.WriteFile(signatureStage, []byte("uncommitted signature"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(manager.privatePath() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uncommitted private stage remains: %v", err)
	}
	if signature, err := os.ReadFile(filepath.Join(securityDir, "pgp.pub.asc.sig")); err != nil || string(signature) != "uncommitted signature" {
		t.Fatalf("signature recovery got %q err=%v", signature, err)
	}
	if err := os.WriteFile(manager.publicPath()+".new", []byte("invalid staged public key"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := manager.Recover(); err == nil {
		t.Fatal("invalid staged public key was accepted")
	}
}

func TestManagerImportPrivateEnforcesIdentityAndInstallsKey(t *testing.T) {
	directory := securityKeyTempDir(t)
	db, err := gorm.Open(sqlite.Open("file:security-key-import?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SecurityKeypair{}); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{DB: db, ConfigDir: directory, Identity: "casreg Security", InstallationSecret: bytes.Repeat([]byte{0x37}, 32)}
	keyConfig := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, Curve: packet.Curve25519, Time: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	entity, err := openpgp.NewEntity("Other Project", "", "security@example.test", keyConfig)
	if err != nil {
		t.Fatal(err)
	}
	armored, err := armorEntity(entity, true, keyConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ImportPrivate(armored, false, time.Now()); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("identity mismatch error=%v", err)
	}
	metadata, err := manager.ImportPrivate(armored, true, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Fingerprint == "" || manager.VerifyPrivate() != nil {
		t.Fatalf("imported key is incomplete: %+v", metadata)
	}
}

func TestPublishKeyRecordsRetryBackoffAndFinalFailure(t *testing.T) {
	directory := securityKeyTempDir(t)
	db, err := gorm.Open(sqlite.Open("file:security-key-publish?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.AppSecret{}, &model.SecurityKeypair{}); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{DB: db, ConfigDir: directory, Identity: "casreg Security", InstallationSecret: bytes.Repeat([]byte{0x41}, 32)}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := manager.Generate(now); err != nil {
		t.Fatal(err)
	}
	manager.Keyservers = []string{"invalid/host"}
	for attempt := 1; attempt <= 8; attempt++ {
		if err := manager.Publish(now.Add(time.Duration(attempt) * 24 * time.Hour)); err != nil {
			t.Fatalf("publish attempt %d: %v", attempt, err)
		}
	}
	statuses, err := manager.PublicationStatuses()
	if err != nil || len(statuses) != 1 || statuses[0].State != "failed" {
		t.Fatalf("final publication statuses=%+v err=%v", statuses, err)
	}
	if err := manager.Publish(now.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	statuses, err = manager.PublicationStatuses()
	if err != nil || len(statuses) != 1 || statuses[0].State != "failed" {
		t.Fatalf("final status changed on retry: %+v err=%v", statuses, err)
	}
}

func TestCleanupRetiredHonorsRotationGracePeriod(t *testing.T) {
	directory := securityKeyTempDir(t)
	db, err := gorm.Open(sqlite.Open("file:security-key-retired?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SecurityKeypair{}); err != nil {
		t.Fatal(err)
	}
	manager := &Manager{DB: db, ConfigDir: directory}
	if err := manager.CleanupRetired(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rotated := time.Now().UTC()
	key := model.SecurityKeypair{Fingerprint: "active", CreatedAt: rotated, ExpiresAt: rotated.Add(365 * 24 * time.Hour), LastRotatedAt: &rotated}
	if err := db.Create(&key).Error; err != nil {
		t.Fatal(err)
	}
	oldPrivate := filepath.Join(manager.securityDir(), "pgp.priv.old.asc.enc")
	if err := os.MkdirAll(manager.securityDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPrivate, []byte("retained key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.CleanupRetired(rotated.Add(29 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldPrivate); err != nil {
		t.Fatalf("retired key removed inside grace period: %v", err)
	}
	if err := manager.CleanupRetired(rotated.Add(31 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldPrivate); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("retired key remains after grace period: %v", err)
	}
}

func securityKeyTempDir(t *testing.T) string {
	t.Helper()
	root := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(root, "casreg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

func TestPrivateFileEncryptionRoundTrip(t *testing.T) {
	manager := &Manager{InstallationSecret: bytes.Repeat([]byte{0x5a}, 32)}
	plaintext := []byte("armored private key fixture")
	encoded, err := manager.encryptPrivate(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := manager.decryptPrivate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, plaintext) {
		t.Fatal("decrypted key did not match original")
	}
}

func TestRotationSignatureUsesPreviousKey(t *testing.T) {
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, Curve: packet.Curve25519, DefaultHash: crypto.SHA256, Time: func() time.Time { return time.Unix(1_800_000_000, 0) }}
	oldKey, err := openpgp.NewEntity("Project Security", "", "security@example.test", cfg)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := openpgp.NewEntity("Project Security", "", "security@example.test", cfg)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, err := armorEntity(newKey, false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signRotation(oldKey, newPublic, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(openpgp.EntityList{oldKey}, bytes.NewReader(newPublic), bytes.NewReader(signature), cfg); err != nil {
		t.Fatalf("rotation signature did not verify with previous key: %v", err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(openpgp.EntityList{newKey}, bytes.NewReader(newPublic), bytes.NewReader(signature), cfg); err == nil {
		t.Fatal("rotation signature verified with the new key instead of the previous key")
	}
}

func TestPrivateFileEncryptionRejectsTampering(t *testing.T) {
	manager := &Manager{InstallationSecret: bytes.Repeat([]byte{0x5a}, 32)}
	encoded, err := manager.encryptPrivate([]byte("private key"))
	if err != nil {
		t.Fatal(err)
	}
	encoded[len(encoded)-4] ^= 1
	if _, err := manager.decryptPrivate(encoded); err == nil {
		t.Fatal("tampered encrypted key was accepted")
	}
}
