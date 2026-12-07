package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// DeleteAdminAuthProvider removes one named external authentication provider
// from the configuration layer that currently supplies it and from secrets.yml.
func DeleteAdminAuthProvider(configDir, family, name string) error {
	family = strings.ToLower(strings.TrimSpace(family))
	name = strings.TrimSpace(name)
	if strings.TrimSpace(configDir) == "" || name == "" {
		return errors.New("configuration directory and provider name are required")
	}
	if family != "oidc" && family != "ldap" && family != "saml" {
		return errors.New("unsupported authentication provider family")
	}
	files, err := configurationLayerFiles(configDir)
	if err != nil {
		return err
	}
	path := []string{"server", "auth", family, "providers"}
	var owner string
	var ownerValues map[string]any
	for index := len(files) - 1; index >= 0; index-- {
		values, valid := readConfigMap(files[index])
		if !valid {
			if _, statErr := os.Lstat(files[index]); statErr == nil {
				return fmt.Errorf("cannot update invalid configuration file %s", filepath.Base(files[index]))
			}
			continue
		}
		if providerListHasName(getPath(values, path...), name) {
			owner, ownerValues = files[index], values
			break
		}
	}
	if owner == "" {
		return os.ErrNotExist
	}
	removeProviderFromList(ownerValues, path, name)
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets, valid := readConfigMap(secretsPath)
	if !valid {
		if _, statErr := os.Lstat(secretsPath); statErr == nil {
			return errors.New("cannot update invalid secrets.yml")
		}
		secrets = map[string]any{}
	}
	removeProviderFromList(secrets, path, name)
	ownerData, err := yaml.Marshal(ownerValues)
	if err != nil {
		return fmt.Errorf("encode configuration: %w", err)
	}
	secretsData, err := yaml.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("encode secrets: %w", err)
	}
	originalOwner, ownerErr := os.ReadFile(owner)
	if ownerErr != nil {
		return ownerErr
	}
	originalSecrets, secretsErr := os.ReadFile(secretsPath)
	secretsExisted := secretsErr == nil
	if secretsErr != nil && !errors.Is(secretsErr, os.ErrNotExist) {
		return secretsErr
	}
	if err := writeBytesAtomic(owner, ownerData); err != nil {
		return err
	}
	if err := writeBytesAtomic(secretsPath, secretsData); err != nil {
		if rollbackErr := writeBytesAtomic(owner, originalOwner); rollbackErr != nil {
			return fmt.Errorf("write secrets: %v; restore configuration: %w", err, rollbackErr)
		}
		if !secretsExisted {
			return err
		}
		if rollbackErr := writeBytesAtomic(secretsPath, originalSecrets); rollbackErr != nil {
			return fmt.Errorf("write secrets: %v; restore secrets: %w", err, rollbackErr)
		}
		return err
	}
	return nil
}

func providerListHasName(value any, name string) bool {
	providers, ok := value.([]any)
	if !ok {
		return false
	}
	for _, raw := range providers {
		provider, ok := raw.(map[string]any)
		if ok && provider["name"] == name {
			return true
		}
	}
	return false
}

func removeProviderFromList(values map[string]any, path []string, name string) {
	providers, ok := getPath(values, path...).([]any)
	if !ok {
		return
	}
	kept := make([]any, 0, len(providers))
	for _, raw := range providers {
		provider, ok := raw.(map[string]any)
		if ok && provider["name"] == name {
			continue
		}
		kept = append(kept, raw)
	}
	setPath(values, path, kept)
}
