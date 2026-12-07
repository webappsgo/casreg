package model

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gorm.io/gorm"
)

// EnsureSetupToken creates the one-time web setup token while no primary administrator exists.
func EnsureSetupToken(db *gorm.DB, configDir string) (string, error) {
	path := filepath.Join(configDir, "setup_token.txt")
	var count int64
	if err := db.Model(&ServerAdmin{}).Where("is_primary = ?", true).Count(&count).Error; err != nil {
		return "", fmt.Errorf("count primary administrators: %w", err)
	}
	if count > 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("remove setup token after setup completed: %w", err)
		}
		return "", nil
	}

	if _, err := os.Stat(path); err == nil {
		return "", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect setup token: %w", err)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return "", fmt.Errorf("create config directory: %w", err)
	}

	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create setup token file: %w", err)
	}
	if _, err := fmt.Fprintln(file, hex.EncodeToString(hash[:])); err != nil {
		closeErr := file.Close()
		removeErr := os.Remove(path)
		return "", errors.Join(fmt.Errorf("write setup token file: %w", err), closeErr, removeErr)
	}
	if err := file.Close(); err != nil {
		removeErr := os.Remove(path)
		return "", errors.Join(fmt.Errorf("close setup token file: %w", err), removeErr)
	}
	return token, nil
}

// ValidateSetupToken checks the submitted token without exposing the stored hash.
func ValidateSetupToken(configDir, token string) error {
	if len(token) != 32 {
		return errors.New("invalid setup token")
	}
	stored, err := os.ReadFile(filepath.Join(configDir, "setup_token.txt"))
	if err != nil {
		return errors.New("invalid setup token")
	}
	decoded, err := hex.DecodeString(string(bytesTrimSpace(stored)))
	if err != nil || len(decoded) != sha256.Size {
		return errors.New("invalid setup token")
	}
	provided := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(decoded, provided[:]) != 1 {
		return errors.New("invalid setup token")
	}
	return nil
}

// RotateSetupToken replaces a pending setup-token hash and returns the new token once.
func RotateSetupToken(db *gorm.DB, configDir string) (string, error) {
	var count int64
	if err := db.Model(&ServerAdmin{}).Where("is_primary = ?", true).Count(&count).Error; err != nil {
		return "", fmt.Errorf("count primary administrators: %w", err)
	}
	if count != 0 {
		return "", errors.New("setup is already complete")
	}

	path := filepath.Join(configDir, "setup_token.txt")
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("no pending setup token exists")
		}
		return "", fmt.Errorf("inspect setup token: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("setup token path is not a regular file")
	}

	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(secret)
	digest := sha256.Sum256([]byte(token))
	temporary, err := os.CreateTemp(configDir, ".setup-token-*")
	if err != nil {
		return "", fmt.Errorf("create replacement setup token: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("secure replacement setup token: %w", err)
	}
	if _, err := fmt.Fprintln(temporary, hex.EncodeToString(digest[:])); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("write replacement setup token: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("sync replacement setup token: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return "", fmt.Errorf("close replacement setup token: %w", err)
	}
	if err := replaceSetupTokenFile(temporaryPath, path); err != nil {
		return "", fmt.Errorf("activate replacement setup token: %w", err)
	}
	if err := db.Model(&ServerAdmin{}).Where("is_primary = ?", true).Count(&count).Error; err != nil {
		return "", fmt.Errorf("recheck primary administrators after token rotation: %w", err)
	}
	if count != 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("remove setup token after setup completed: %w", err)
		}
		return "", errors.New("setup completed during token rotation")
	}
	return token, nil
}

// CompleteSetup removes the token after the administrator has been created.
func CompleteSetup(configDir string) error {
	err := os.Remove(filepath.Join(configDir, "setup_token.txt"))
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("setup token already consumed")
	}
	return err
}

func bytesTrimSpace(value []byte) []byte {
	start, end := 0, len(value)
	for start < end && (value[start] == ' ' || value[start] == '\n' || value[start] == '\r' || value[start] == '\t') {
		start++
	}
	for end > start && (value[end-1] == ' ' || value[end-1] == '\n' || value[end-1] == '\r' || value[end-1] == '\t') {
		end--
	}
	return value[start:end]
}
