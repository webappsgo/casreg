package config

import (
	"errors"
	"path/filepath"
	"strings"
)

// WriteBackupEncryptionPassword stores the scheduled-backup password as an
// encrypted write-only secret. An empty password removes the configured value.
func WriteBackupEncryptionPassword(configDir, encryptionKey, password string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets, valid := readConfigMap(secretsPath)
	if !valid {
		return errors.New("secrets.yml is invalid")
	}
	if password == "" {
		removePath(secrets, "server", "backup", "encryption_password")
	} else {
		if strings.TrimSpace(encryptionKey) == "" {
			return errors.New("configuration encryption key is unavailable")
		}
		sealed, err := encryptConfigSecret(encryptionKey, password)
		if err != nil {
			return errors.New("backup encryption password could not be encrypted")
		}
		setPath(secrets, []string{"server", "backup", "encryption_password"}, sealed)
	}
	if err := writeConfigMapAtomic(secretsPath, secrets); err != nil {
		return err
	}
	verified, valid := readConfigMap(secretsPath)
	if !valid {
		return errors.New("secrets.yml could not be verified")
	}
	stored, _ := getPath(verified, "server", "backup", "encryption_password").(string)
	plaintext := ""
	if stored != "" {
		plaintext, _ = decryptConfigSecret(encryptionKey, stored)
	}
	if password == "" && stored != "" || password != "" && (!strings.HasPrefix(stored, "enc:v1:") || plaintext != password) {
		return errors.New("backup encryption password could not be verified")
	}
	return nil
}
