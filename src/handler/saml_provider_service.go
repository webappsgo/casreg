package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	saml2 "github.com/russellhaering/gosaml2"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type samlProviderCacheEntry struct {
	configuration string
	instance      *saml2.SAMLServiceProvider
	err           error
}

type samlProviderService struct {
	mu      sync.Mutex
	entries map[string]samlProviderCacheEntry
}

var defaultSAMLProviderService = &samlProviderService{entries: make(map[string]samlProviderCacheEntry)}

func (service *samlProviderService) get(ctx context.Context, cfg *config.Config, db *gorm.DB, provider config.SAMLProviderConfig, requests ...*http.Request) (*saml2.SAMLServiceProvider, error) {
	if cfg == nil || db == nil || provider.Name == "" {
		return nil, errors.New("SAML provider service is unavailable")
	}
	key := fmt.Sprintf("%p:%p:%s", cfg, db, provider.Name)
	certificateFingerprint := ""
	if provider.AutoGenerateCert {
		encryptionKey, keyErr := externalAuthKey(cfg)
		if keyErr != nil {
			return nil, keyErr
		}
		certificate, _, keyErr := model.GetOrCreateSAMLServiceProviderKeyFromPEM(db, provider.Name, encryptionKey, provider.CertExpiryDays, provider.SPCertPEM, provider.SPPrivateKeyPEM)
		if keyErr != nil {
			return nil, keyErr
		}
		fingerprint := sha256.Sum256([]byte(certificate))
		certificateFingerprint = hex.EncodeToString(fingerprint[:])
	}
	var request *http.Request
	if len(requests) > 0 {
		request = requests[0]
	}
	origin := (&PublicPages{cfg: cfg}).BuildURL(request, "")
	serialized, err := json.Marshal(struct {
		Provider               config.SAMLProviderConfig
		ConfigDir              string
		BaseURL                string
		Origin                 string
		CertificateFingerprint string
	}{provider, cfg.ConfigDir, cfg.Server.BaseURL, origin, certificateFingerprint})
	if err != nil {
		return nil, err
	}
	configurationHash := sha256.Sum256(serialized)
	configuration := hex.EncodeToString(configurationHash[:])
	service.mu.Lock()
	defer service.mu.Unlock()
	if cached, ok := service.entries[key]; ok && cached.configuration == configuration {
		return cached.instance, cached.err
	}
	instance, buildErr := buildSAMLServiceProvider(ctx, cfg, db, provider, request)
	service.entries[key] = samlProviderCacheEntry{configuration: configuration, instance: instance, err: buildErr}
	return instance, buildErr
}

// InitializeSAMLProviderService constructs and caches one SP instance for every enabled provider.
func InitializeSAMLProviderService(ctx context.Context, cfg *config.Config, db *gorm.DB) []error {
	if cfg == nil {
		return []error{errors.New("SAML provider service configuration is unavailable")}
	}
	var failures []error
	for _, provider := range cfg.Auth.SAML.Providers {
		if !provider.Enabled {
			defaultSAMLProviderService.invalidate(cfg, db, provider.Name)
			continue
		}
		if _, err := defaultSAMLProviderService.get(ctx, cfg, db, provider); err != nil {
			failures = append(failures, fmt.Errorf("SAML provider %s: %w", provider.Name, err))
		}
	}
	return failures
}

// RefreshSAMLProviderService replaces the cached SP after a provider change.
func RefreshSAMLProviderService(ctx context.Context, cfg *config.Config, db *gorm.DB, providerName string) error {
	if cfg == nil {
		return errors.New("SAML provider service configuration is unavailable")
	}
	defaultSAMLProviderService.invalidate(cfg, db, providerName)
	for _, provider := range cfg.Auth.SAML.Providers {
		if provider.Name != providerName {
			continue
		}
		if !provider.Enabled {
			return nil
		}
		_, err := defaultSAMLProviderService.get(ctx, cfg, db, provider)
		return err
	}
	return errors.New("SAML provider does not exist")
}

// DisableSAMLProviderService removes the cached instance but preserves its encrypted keypair.
func DisableSAMLProviderService(cfg *config.Config, db *gorm.DB, providerName string) {
	defaultSAMLProviderService.invalidate(cfg, db, providerName)
}

// DeleteSAMLProviderService invalidates the cached instance and removes its encrypted keypair.
func DeleteSAMLProviderService(cfg *config.Config, db *gorm.DB, providerName string) error {
	defaultSAMLProviderService.invalidate(cfg, db, providerName)
	return model.DeleteSAMLServiceProviderKey(db, providerName)
}

// RotateSAMLProviderCertificates performs one daily rotation pass for generated keys.
func RotateSAMLProviderCertificates(ctx context.Context, cfg *config.Config, db *gorm.DB, now time.Time) error {
	if cfg == nil || db == nil {
		return errors.New("SAML certificate rotation is unavailable")
	}
	var failures []error
	for _, provider := range cfg.Auth.SAML.Providers {
		if !provider.Enabled || !provider.AutoGenerateCert {
			continue
		}
		key, err := externalAuthKey(cfg)
		if err != nil {
			failures = append(failures, fmt.Errorf("SAML provider %s: %w", provider.Name, err))
			continue
		}
		state, err := model.RotateSAMLServiceProviderKey(db, provider.Name, key, provider.CertExpiryDays, now)
		if err != nil {
			failures = append(failures, fmt.Errorf("SAML provider %s: %w", provider.Name, err))
			continue
		}
		if state.Promoted {
			if err := RefreshSAMLProviderService(ctx, cfg, db, provider.Name); err != nil {
				failures = append(failures, fmt.Errorf("SAML provider %s: %w", provider.Name, err))
			}
		}
	}
	return errors.Join(failures...)
}

func (service *samlProviderService) invalidate(cfg *config.Config, db *gorm.DB, providerName string) {
	service.mu.Lock()
	defer service.mu.Unlock()
	key := fmt.Sprintf("%p:%p:%s", cfg, db, providerName)
	delete(service.entries, key)
}
