package model

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SAMLServiceProviderKey stores a public signing certificate and encrypted key.
type SAMLServiceProviderKey struct {
	Base
	ProviderName             string    `gorm:"not null;uniqueIndex;size:128" json:"-"`
	CertificatePEM           string    `gorm:"type:text;not null" json:"-"`
	PrivateKeyCiphertext     string    `gorm:"type:text;not null" json:"-"`
	ExpiresAt                time.Time `gorm:"not null;index" json:"-"`
	NextCertificatePEM       string    `gorm:"type:text" json:"-"`
	NextPrivateKeyCiphertext string    `gorm:"type:text" json:"-"`
	NextExpiresAt            time.Time `json:"-"`
	ActivateNextAt           time.Time `json:"-"`
}

// GetOrCreateSAMLServiceProviderKey returns a stable encrypted self-signed keypair.
func GetOrCreateSAMLServiceProviderKey(db *gorm.DB, providerName string, encryptionKey []byte, expiryDays int) (string, string, error) {
	return GetOrCreateSAMLServiceProviderKeyFromPEM(db, providerName, encryptionKey, expiryDays, "", "")
}

// GetOrCreateSAMLServiceProviderKeyFromPEM stores or returns one stable keypair.
// Initial PEM values are accepted only to migrate a legacy in-memory provider
// configuration into the encrypted database store.
func GetOrCreateSAMLServiceProviderKeyFromPEM(db *gorm.DB, providerName string, encryptionKey []byte, expiryDays int, initialCertificate, initialPrivateKey string) (string, string, error) {
	if providerName == "" || len(encryptionKey) != 32 {
		return "", "", errors.New("invalid SAML provider key request")
	}
	if db == nil {
		return "", "", errors.New("SAML provider key database is unavailable")
	}
	if expiryDays <= 0 {
		expiryDays = 3650
	}
	var certificatePEM, privatePEM string
	var transactionErr error
	for attempt := 0; attempt < 5; attempt++ {
		transactionErr = db.Transaction(func(tx *gorm.DB) error {
			var stored SAMLServiceProviderKey
			err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("provider_name = ?", providerName).First(&stored).Error
			if err == nil {
				privatePEM, err = openExternalAuthSecret(encryptionKey, stored.PrivateKeyCiphertext)
				if err != nil {
					return err
				}
				certificatePEM = stored.CertificatePEM
				return nil
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			certificate, privateKey, expiresAt, err := generateSAMLServiceProviderKey(providerName, expiryDays, initialCertificate, initialPrivateKey)
			if err != nil {
				return err
			}
			ciphertext, err := sealExternalAuthSecret(encryptionKey, privateKey)
			if err != nil {
				return err
			}
			candidate := SAMLServiceProviderKey{ProviderName: providerName, CertificatePEM: certificate, PrivateKeyCiphertext: ciphertext, ExpiresAt: expiresAt}
			if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "provider_name"}}, DoNothing: true}).Create(&candidate).Error; err != nil {
				return err
			}
			if err := tx.Where("provider_name = ?", providerName).First(&stored).Error; err != nil {
				return err
			}
			privatePEM, err = openExternalAuthSecret(encryptionKey, stored.PrivateKeyCiphertext)
			if err != nil {
				return err
			}
			certificatePEM = stored.CertificatePEM
			return nil
		})
		if transactionErr == nil || !retrySAMLKeyTransaction(transactionErr) || attempt == 4 {
			break
		}
		time.Sleep(time.Duration(10*(1<<attempt)) * time.Millisecond)
	}
	if transactionErr != nil {
		return "", "", transactionErr
	}
	return certificatePEM, privatePEM, nil
}

// RegenerateSAMLServiceProviderKey replaces a provider's keypair atomically.
func RegenerateSAMLServiceProviderKey(db *gorm.DB, providerName string, encryptionKey []byte, expiryDays int) (string, string, error) {
	if providerName == "" || len(encryptionKey) != 32 || db == nil {
		return "", "", errors.New("invalid SAML provider key request")
	}
	var certificatePEM, privatePEM string
	err := db.Transaction(func(tx *gorm.DB) error {
		var stored SAMLServiceProviderKey
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("provider_name = ?", providerName).First(&stored).Error; err != nil {
			return err
		}
		var expiresAt time.Time
		var err error
		certificatePEM, privatePEM, expiresAt, err = generateSAMLServiceProviderKey(providerName, expiryDays, "", "")
		if err != nil {
			return err
		}
		ciphertext, err := sealExternalAuthSecret(encryptionKey, privatePEM)
		if err != nil {
			return err
		}
		stored.NextCertificatePEM, stored.NextPrivateKeyCiphertext, stored.NextExpiresAt = certificatePEM, ciphertext, expiresAt
		stored.ActivateNextAt = time.Now().UTC().Add(7 * 24 * time.Hour)
		return tx.Save(&stored).Error
	})
	if err != nil {
		return "", "", err
	}
	return certificatePEM, privatePEM, nil
}

// DeleteSAMLServiceProviderKey removes one provider's private key material.
func DeleteSAMLServiceProviderKey(db *gorm.DB, providerName string) error {
	if db == nil || strings.TrimSpace(providerName) == "" {
		return errors.New("SAML provider key database and name are required")
	}
	return db.Transaction(func(tx *gorm.DB) error {
		return tx.Where("provider_name = ?", providerName).Delete(&SAMLServiceProviderKey{}).Error
	})
}

// SAMLServiceProviderKeyState is the public certificate state used by the SP service.
type SAMLServiceProviderKeyState struct {
	CertificatePEM     string
	PrivateKeyPEM      string
	ExpiresAt          time.Time
	NextCertificatePEM string
	NextExpiresAt      time.Time
	ActivateNextAt     time.Time
	Promoted           bool
	Staged             bool
}

// RotateSAMLServiceProviderKey stages a new key for seven days before activating it.
func RotateSAMLServiceProviderKey(db *gorm.DB, providerName string, encryptionKey []byte, expiryDays int, now time.Time) (SAMLServiceProviderKeyState, error) {
	if db == nil || strings.TrimSpace(providerName) == "" || len(encryptionKey) != 32 {
		return SAMLServiceProviderKeyState{}, errors.New("invalid SAML provider key rotation request")
	}
	if expiryDays <= 0 {
		expiryDays = 3650
	}
	state := SAMLServiceProviderKeyState{}
	err := db.Transaction(func(tx *gorm.DB) error {
		var row SAMLServiceProviderKey
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("provider_name = ?", providerName).First(&row).Error; err != nil {
			return err
		}
		if row.NextCertificatePEM != "" && !row.ActivateNextAt.After(now) {
			row.CertificatePEM, row.PrivateKeyCiphertext, row.ExpiresAt = row.NextCertificatePEM, row.NextPrivateKeyCiphertext, row.NextExpiresAt
			row.NextCertificatePEM, row.NextPrivateKeyCiphertext, row.NextExpiresAt, row.ActivateNextAt = "", "", time.Time{}, time.Time{}
			if err := tx.Save(&row).Error; err != nil {
				return err
			}
			state.Promoted = true
		} else if row.NextCertificatePEM == "" {
			threshold := 30 * 24 * time.Hour
			shorterThreshold := time.Duration(expiryDays) * 24 * time.Hour / 10
			if shorterThreshold < threshold {
				threshold = shorterThreshold
			}
			if !row.ExpiresAt.After(now.Add(threshold)) {
				certificate, privatePEM, expiresAt, err := generateSAMLServiceProviderKey(providerName, expiryDays, "", "")
				if err != nil {
					return err
				}
				ciphertext, err := sealExternalAuthSecret(encryptionKey, privatePEM)
				if err != nil {
					return err
				}
				row.NextCertificatePEM, row.NextPrivateKeyCiphertext, row.NextExpiresAt = certificate, ciphertext, expiresAt
				row.ActivateNextAt = now.Add(7 * 24 * time.Hour)
				if err := tx.Save(&row).Error; err != nil {
					return err
				}
				state.Staged = true
			}
		}
		privatePEM, err := openExternalAuthSecret(encryptionKey, row.PrivateKeyCiphertext)
		if err != nil {
			return err
		}
		state.CertificatePEM, state.PrivateKeyPEM, state.ExpiresAt = row.CertificatePEM, privatePEM, row.ExpiresAt
		state.NextCertificatePEM, state.NextExpiresAt, state.ActivateNextAt = row.NextCertificatePEM, row.NextExpiresAt, row.ActivateNextAt
		return nil
	})
	return state, err
}

// GetSAMLServiceProviderKeyState reads the current and staged public key state.
func GetSAMLServiceProviderKeyState(db *gorm.DB, providerName string, encryptionKey []byte) (SAMLServiceProviderKeyState, error) {
	var row SAMLServiceProviderKey
	if db == nil || len(encryptionKey) != 32 {
		return SAMLServiceProviderKeyState{}, errors.New("invalid SAML provider key request")
	}
	if err := db.Where("provider_name = ?", providerName).First(&row).Error; err != nil {
		return SAMLServiceProviderKeyState{}, err
	}
	privatePEM, err := openExternalAuthSecret(encryptionKey, row.PrivateKeyCiphertext)
	if err != nil {
		return SAMLServiceProviderKeyState{}, err
	}
	return SAMLServiceProviderKeyState{CertificatePEM: row.CertificatePEM, PrivateKeyPEM: privatePEM, ExpiresAt: row.ExpiresAt, NextCertificatePEM: row.NextCertificatePEM, NextExpiresAt: row.NextExpiresAt, ActivateNextAt: row.ActivateNextAt}, nil
}

func generateSAMLServiceProviderKey(providerName string, expiryDays int, suppliedCertificate, suppliedPrivateKey string) (string, string, time.Time, error) {
	if suppliedCertificate != "" || suppliedPrivateKey != "" {
		if suppliedCertificate == "" || suppliedPrivateKey == "" {
			return "", "", time.Time{}, errors.New("SAML SP certificate and private key must be supplied together")
		}
		certificateBlock, _ := pem.Decode([]byte(suppliedCertificate))
		keyBlock, _ := pem.Decode([]byte(suppliedPrivateKey))
		if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" || keyBlock == nil {
			return "", "", time.Time{}, errors.New("SAML SP keypair is invalid")
		}
		certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
		if err != nil {
			return "", "", time.Time{}, err
		}
		privateKey, err := parseSAMLPrivateKey(keyBlock.Bytes)
		if err != nil || !privateKey.PublicKey.Equal(certificate.PublicKey) || privateKey.Validate() != nil {
			return "", "", time.Time{}, errors.New("SAML SP certificate and key do not match")
		}
		return suppliedCertificate, suppliedPrivateKey, certificate.NotAfter.UTC(), nil
	}
	if expiryDays <= 0 {
		expiryDays = 3650
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", time.Time{}, err
	}
	now := time.Now().UTC()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", time.Time{}, err
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "casreg SAML " + providerName}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(time.Duration(expiryDays) * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return "", "", time.Time{}, err
	}
	certificatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)}))
	return certificatePEM, privatePEM, template.NotAfter.UTC(), nil
}

func parseSAMLPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	privateKey, err := x509.ParsePKCS1PrivateKey(der)
	if err == nil {
		return privateKey, nil
	}
	parsed, pkcs8Err := x509.ParsePKCS8PrivateKey(der)
	if pkcs8Err != nil {
		return nil, err
	}
	privateKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("SAML SP key must be RSA")
	}
	return privateKey, nil
}

func retrySAMLKeyTransaction(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database is locked") || strings.Contains(message, "database table is locked") || strings.Contains(message, "deadlock detected")
}
