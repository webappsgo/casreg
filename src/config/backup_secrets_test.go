package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteBackupEncryptionPasswordStoresEncryptedWriteOnlyValue(t *testing.T) {
	directory := t.TempDir()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	secrets := "server:\n  security:\n    encryption_key: " + key + "\n  token: operator-token\n"
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte(secrets), 0o600); err != nil {
		t.Fatal(err)
	}
	password := "scheduled-backup-password"
	if err := WriteBackupEncryptionPassword(directory, key, password); err != nil {
		t.Fatalf("store backup password: %v", err)
	}
	values, valid := readConfigMap(filepath.Join(directory, "secrets.yml"))
	if !valid {
		t.Fatal("secrets.yml became unreadable")
	}
	stored, _ := getPath(values, "server", "backup", "encryption_password").(string)
	if !strings.HasPrefix(stored, "enc:v1:") || stored == password {
		t.Fatal("backup password was not encrypted")
	}
	decrypted, err := decryptConfigSecret(key, stored)
	if err != nil || decrypted != password {
		t.Fatal("stored backup password could not be verified")
	}
	info, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("secrets.yml does not have private permissions")
	}
	if err := WriteBackupEncryptionPassword(directory, key, ""); err != nil {
		t.Fatalf("remove backup password: %v", err)
	}
	values, valid = readConfigMap(filepath.Join(directory, "secrets.yml"))
	if !valid || getPath(values, "server", "backup", "encryption_password") != nil {
		t.Fatal("backup password was not removed")
	}
}
