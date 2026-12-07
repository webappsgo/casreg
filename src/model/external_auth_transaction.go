package model

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const ExternalAuthTransactionTTL = 5 * time.Minute

var ErrExternalAuthTransaction = errors.New("external authentication transaction is invalid or expired")
var ErrExternalAuthTransactionExpired = errors.New("external authentication transaction expired")

// ExternalAuthIdentity is the verified provider identity staged until local
// account mapping and any first-login username confirmation are complete.
type ExternalAuthIdentity struct {
	ProviderType     string   `json:"provider_type"`
	ProviderName     string   `json:"provider_name"`
	ExternalID       string   `json:"external_id"`
	Username         string   `json:"username"`
	Email            string   `json:"email"`
	DisplayName      string   `json:"display_name"`
	Groups           []string `json:"groups"`
	AccountType      string   `json:"account_type"`
	SAMLNameID       string   `json:"saml_name_id,omitempty"`
	SAMLSessionIndex string   `json:"saml_session_index,omitempty"`
}

// ExternalAuthTransaction binds a native client login to its browser protocol flow.
// Protocol secrets are stored only as hashes or encrypted ciphertext.
type ExternalAuthTransaction struct {
	Base
	RequestIDHash          string     `gorm:"uniqueIndex;not null" json:"-"`
	ProviderType           string     `gorm:"not null;index:idx_external_auth_provider,priority:1" json:"-"`
	ProviderName           string     `gorm:"not null;index:idx_external_auth_provider,priority:2" json:"-"`
	ClientMode             string     `gorm:"not null;default:native;size:16" json:"-"`
	ProtocolRequestID      string     `gorm:"index;size:128" json:"-"`
	StateHash              string     `gorm:"not null;uniqueIndex" json:"-"`
	NonceHash              string     `gorm:"not null" json:"-"`
	PKCEVerifierCiphertext string     `gorm:"type:text;not null" json:"-"`
	Status                 string     `gorm:"not null;index" json:"-"`
	CompletionCodeHash     string     `gorm:"uniqueIndex:idx_external_auth_completion_code,where:completion_code_hash <> ''" json:"-"`
	IdentityCiphertext     string     `gorm:"type:text" json:"-"`
	BrowserBindingHash     string     `json:"-"`
	UserType               string     `json:"-"`
	UserID                 uint       `json:"-"`
	ExpiresAt              time.Time  `gorm:"not null;index" json:"-"`
	CompletedAt            *time.Time `json:"-"`
	ConsumedAt             *time.Time `json:"-"`
}

// CreateExternalAuthTransaction starts a five-minute OIDC or SAML browser login
// and returns the 256-bit request ID and the 256-bit state value once.
func CreateExternalAuthTransaction(db *gorm.DB, providerType, providerName string, encryptionKey []byte) (ExternalAuthTransaction, string, string, string, string, error) {
	if (providerType != "oidc" && providerType != "saml" && providerType != "ldap") || providerName == "" || len(encryptionKey) != 32 {
		return ExternalAuthTransaction{}, "", "", "", "", ErrExternalAuthTransaction
	}
	requestID, err := randomExternalAuthValue()
	if err != nil {
		return ExternalAuthTransaction{}, "", "", "", "", err
	}
	state, err := randomExternalAuthValue()
	if err != nil {
		return ExternalAuthTransaction{}, "", "", "", "", err
	}
	nonce, err := randomExternalAuthValue()
	if err != nil {
		return ExternalAuthTransaction{}, "", "", "", "", err
	}
	verifier, err := randomExternalAuthValue()
	if err != nil {
		return ExternalAuthTransaction{}, "", "", "", "", err
	}
	ciphertext, err := sealExternalAuthSecret(encryptionKey, verifier)
	if err != nil {
		return ExternalAuthTransaction{}, "", "", "", "", err
	}
	transaction := ExternalAuthTransaction{
		RequestIDHash:          HashToken(requestID),
		ProviderType:           providerType,
		ProviderName:           providerName,
		StateHash:              HashToken(state),
		NonceHash:              HashToken(nonce),
		PKCEVerifierCiphertext: ciphertext,
		Status:                 "pending",
		ExpiresAt:              time.Now().UTC().Add(ExternalAuthTransactionTTL),
	}
	if err := db.Create(&transaction).Error; err != nil {
		return ExternalAuthTransaction{}, "", "", "", "", err
	}
	return transaction, requestID, state, nonce, verifier, nil
}

// ExternalAuthPKCEChallenge returns the S256 challenge for a PKCE verifier.
func ExternalAuthPKCEChallenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// ExternalAuthPKCEVerifier decrypts the verifier held by an active transaction.
func (transaction *ExternalAuthTransaction) ExternalAuthPKCEVerifier(encryptionKey []byte) (string, error) {
	if transaction == nil || transaction.Status != "pending" || !transaction.ExpiresAt.After(time.Now().UTC()) {
		return "", ErrExternalAuthTransaction
	}
	return openExternalAuthSecret(encryptionKey, transaction.PKCEVerifierCiphertext)
}

// FindExternalAuthTransactionByState resolves an unexpired OIDC callback state
// without exposing or storing the raw state value.
func FindExternalAuthTransactionByState(db *gorm.DB, providerType, providerName, state string) (ExternalAuthTransaction, error) {
	if state == "" || (providerType != "oidc" && providerType != "saml" && providerType != "ldap") || providerName == "" {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	var transaction ExternalAuthTransaction
	err := db.Where("provider_type = ? AND provider_name = ? AND state_hash = ? AND status = ? AND expires_at > ?", providerType, providerName, HashToken(state), "pending", time.Now().UTC()).First(&transaction).Error
	if err != nil {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	return transaction, nil
}

// SetExternalAuthClientMode records whether the transaction began in a system
// browser or a native client, affecting only the final session presentation.
func SetExternalAuthClientMode(db *gorm.DB, transactionID uint, mode string) error {
	if transactionID == 0 || mode != "browser" && mode != "native" {
		return ErrExternalAuthTransaction
	}
	result := db.Model(&ExternalAuthTransaction{}).Where("id = ? AND status = ? AND expires_at > ?", transactionID, "pending", time.Now().UTC()).Update("client_mode", mode)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExternalAuthTransaction
	}
	return nil
}

// SetExternalAuthProtocolRequestID binds SAML InResponseTo to a login transaction.
func SetExternalAuthProtocolRequestID(db *gorm.DB, transactionID uint, protocolRequestID string) error {
	if transactionID == 0 || protocolRequestID == "" {
		return ErrExternalAuthTransaction
	}
	result := db.Model(&ExternalAuthTransaction{}).Where("id = ? AND status = ? AND expires_at > ?", transactionID, "pending", time.Now().UTC()).Update("protocol_request_id", protocolRequestID)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExternalAuthTransaction
	}
	return nil
}

// FindExternalAuthTransactionByRequestID resolves a pending SAML AuthnRequest.
func FindExternalAuthTransactionByRequestID(db *gorm.DB, providerName, requestID string) (ExternalAuthTransaction, error) {
	if providerName == "" || requestID == "" {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	var transaction ExternalAuthTransaction
	err := db.Where("provider_type = ? AND provider_name = ? AND protocol_request_id = ? AND status = ? AND expires_at > ?", "saml", providerName, requestID, "pending", time.Now().UTC()).First(&transaction).Error
	if err != nil {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	return transaction, nil
}

// FindExternalAuthTransactionByRequestIDHash resolves a pending browser/native
// flow from the request capability carried in RelayState.
func FindExternalAuthTransactionByRequestIDHash(db *gorm.DB, providerType, providerName, requestID string) (ExternalAuthTransaction, error) {
	if providerType != "oidc" && providerType != "ldap" && providerType != "saml" || providerName == "" || requestID == "" {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	var transaction ExternalAuthTransaction
	err := db.Where("provider_type = ? AND provider_name = ? AND request_id_hash = ? AND status = ? AND expires_at > ?", providerType, providerName, HashToken(requestID), "pending", time.Now().UTC()).First(&transaction).Error
	if err != nil {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	return transaction, nil
}

// StageExternalAuthIdentity encrypts a verified identity and binds it to the
// browser's pre-auth secret without persisting provider credentials or claims.
func StageExternalAuthIdentity(db *gorm.DB, requestID, browserBinding string, key []byte, identity ExternalAuthIdentity) error {
	if requestID == "" || browserBinding == "" || len(key) != 32 || identity.ExternalID == "" || identity.ProviderName == "" || identity.ProviderType != "oidc" && identity.ProviderType != "ldap" && identity.ProviderType != "saml" || identity.AccountType != "user" && identity.AccountType != "server_admin" {
		return ErrExternalAuthTransaction
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return ErrExternalAuthTransaction
	}
	ciphertext, err := sealExternalAuthSecret(key, string(encoded))
	if err != nil {
		return err
	}
	result := db.Model(&ExternalAuthTransaction{}).Where("request_id_hash = ? AND provider_type = ? AND provider_name = ? AND status = ? AND expires_at > ?", HashToken(requestID), identity.ProviderType, identity.ProviderName, "pending", time.Now().UTC()).Updates(map[string]any{
		"identity_ciphertext":  ciphertext,
		"browser_binding_hash": HashToken(browserBinding),
	})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExternalAuthTransaction
	}
	return nil
}

// StageExternalAuthIdentityByState binds a verified browser identity to the
// transaction found through the provider callback's state value.
func StageExternalAuthIdentityByState(db *gorm.DB, providerType, providerName, state, browserBinding string, key []byte, identity ExternalAuthIdentity) error {
	if state == "" || browserBinding == "" || len(key) != 32 || identity.ProviderType != providerType || identity.ProviderName != providerName || identity.ExternalID == "" || identity.AccountType != "user" && identity.AccountType != "server_admin" {
		return ErrExternalAuthTransaction
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return ErrExternalAuthTransaction
	}
	ciphertext, err := sealExternalAuthSecret(key, string(encoded))
	if err != nil {
		return err
	}
	result := db.Model(&ExternalAuthTransaction{}).Where("provider_type = ? AND provider_name = ? AND state_hash = ? AND status = ? AND expires_at > ?", providerType, providerName, HashToken(state), "pending", time.Now().UTC()).Updates(map[string]any{"identity_ciphertext": ciphertext, "browser_binding_hash": HashToken(browserBinding)})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExternalAuthTransaction
	}
	return nil
}

// StageExternalAuthIdentityForRequest stores a verified identity before an
// LDAP API client opens the browser onboarding URL.
func StageExternalAuthIdentityForRequest(db *gorm.DB, providerType, providerName, requestID string, key []byte, identity ExternalAuthIdentity) error {
	if requestID == "" || len(key) != 32 || identity.ProviderType != providerType || identity.ProviderName != providerName || identity.ExternalID == "" || identity.AccountType != "user" && identity.AccountType != "server_admin" {
		return ErrExternalAuthTransaction
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return ErrExternalAuthTransaction
	}
	ciphertext, err := sealExternalAuthSecret(key, string(encoded))
	if err != nil {
		return err
	}
	result := db.Model(&ExternalAuthTransaction{}).Where("request_id_hash = ? AND provider_type = ? AND provider_name = ? AND status = ? AND expires_at > ?", HashToken(requestID), providerType, providerName, "pending", time.Now().UTC()).Updates(map[string]any{"identity_ciphertext": ciphertext})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExternalAuthTransaction
	}
	return nil
}

// StageExternalAuthIdentityByID stores identity for a browser-only transaction
// after its random binding secret has been generated.
func StageExternalAuthIdentityByID(db *gorm.DB, transactionID uint, browserBinding string, key []byte, identity ExternalAuthIdentity) error {
	if transactionID == 0 || browserBinding == "" || len(key) != 32 || identity.ExternalID == "" || identity.ProviderName == "" || identity.ProviderType != "oidc" && identity.ProviderType != "ldap" && identity.ProviderType != "saml" || identity.AccountType != "user" && identity.AccountType != "server_admin" {
		return ErrExternalAuthTransaction
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return ErrExternalAuthTransaction
	}
	ciphertext, err := sealExternalAuthSecret(key, string(encoded))
	if err != nil {
		return err
	}
	result := db.Model(&ExternalAuthTransaction{}).Where("id = ? AND status = ? AND expires_at > ?", transactionID, "pending", time.Now().UTC()).Updates(map[string]any{"identity_ciphertext": ciphertext, "browser_binding_hash": HashToken(browserBinding)})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExternalAuthTransaction
	}
	return nil
}

// FindPendingExternalAuthByBrowserBinding resolves the unique active transaction
// attached to a short-lived pre-auth browser secret.
func FindPendingExternalAuthByBrowserBinding(db *gorm.DB, browserBinding string) (ExternalAuthTransaction, error) {
	if browserBinding == "" {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	var transaction ExternalAuthTransaction
	err := db.Where("browser_binding_hash = ? AND status = ? AND expires_at > ?", HashToken(browserBinding), "pending", time.Now().UTC()).First(&transaction).Error
	if err != nil {
		return ExternalAuthTransaction{}, ErrExternalAuthTransaction
	}
	return transaction, nil
}

// BindExternalAuthBrowser attaches an LDAP native handoff's request to the
// first browser that presents the 256-bit request secret.
func BindExternalAuthBrowser(db *gorm.DB, requestID, browserBinding string) error {
	if requestID == "" || browserBinding == "" {
		return ErrExternalAuthTransaction
	}
	result := db.Model(&ExternalAuthTransaction{}).Where("request_id_hash = ? AND status = ? AND expires_at > ? AND browser_binding_hash = ''", HashToken(requestID), "pending", time.Now().UTC()).Update("browser_binding_hash", HashToken(browserBinding))
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExternalAuthTransaction
	}
	return nil
}

// CompleteExternalAuthTransactionByID is the browser callback counterpart of
// CompleteExternalAuthTransaction when the raw native request ID is unavailable.
func CompleteExternalAuthTransactionByID(db *gorm.DB, id uint, userType string, userID uint) (string, error) {
	if id == 0 || userID == 0 || userType != "user" && userType != "server_admin" {
		return "", ErrExternalAuthTransaction
	}
	code, err := randomExternalAuthValue()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	result := db.Model(&ExternalAuthTransaction{}).Where("id = ? AND status = ? AND expires_at > ?", id, "pending", now).Updates(map[string]any{"status": "complete", "completion_code_hash": HashToken(code), "user_type": userType, "user_id": userID, "completed_at": now})
	if result.Error != nil {
		return "", result.Error
	}
	if result.RowsAffected != 1 {
		return "", ErrExternalAuthTransaction
	}
	return code, nil
}

// LoadStagedExternalAuthIdentity decrypts a staged identity only for the
// transaction's bound browser and only while the transaction is pending.
func LoadStagedExternalAuthIdentity(db *gorm.DB, requestID, browserBinding string, key []byte) (ExternalAuthIdentity, error) {
	if requestID == "" || browserBinding == "" || len(key) != 32 {
		return ExternalAuthIdentity{}, ErrExternalAuthTransaction
	}
	var transaction ExternalAuthTransaction
	err := db.Where("request_id_hash = ? AND browser_binding_hash = ? AND status = ? AND expires_at > ? AND identity_ciphertext <> ''", HashToken(requestID), HashToken(browserBinding), "pending", time.Now().UTC()).First(&transaction).Error
	if err != nil {
		return ExternalAuthIdentity{}, ErrExternalAuthTransaction
	}
	plaintext, err := openExternalAuthSecret(key, transaction.IdentityCiphertext)
	if err != nil {
		return ExternalAuthIdentity{}, err
	}
	var identity ExternalAuthIdentity
	if err := json.Unmarshal([]byte(plaintext), &identity); err != nil || identity.ProviderType != transaction.ProviderType || identity.ProviderName != transaction.ProviderName {
		return ExternalAuthIdentity{}, ErrExternalAuthTransaction
	}
	return identity, nil
}

// LoadStagedExternalAuthIdentityByBinding loads the staged identity for a bound
// first-login browser without accepting a transaction identifier from the URL.
func LoadStagedExternalAuthIdentityByBinding(db *gorm.DB, browserBinding string, key []byte) (ExternalAuthTransaction, ExternalAuthIdentity, error) {
	transaction, err := FindPendingExternalAuthByBrowserBinding(db, browserBinding)
	if err != nil {
		return ExternalAuthTransaction{}, ExternalAuthIdentity{}, err
	}
	plaintext, err := openExternalAuthSecret(key, transaction.IdentityCiphertext)
	if err != nil {
		return ExternalAuthTransaction{}, ExternalAuthIdentity{}, err
	}
	var identity ExternalAuthIdentity
	if err := json.Unmarshal([]byte(plaintext), &identity); err != nil || identity.ProviderType != transaction.ProviderType || identity.ProviderName != transaction.ProviderName {
		return ExternalAuthTransaction{}, ExternalAuthIdentity{}, ErrExternalAuthTransaction
	}
	return transaction, identity, nil
}

// CompleteExternalAuthTransaction records the authenticated local account and
// mints the one-time code used by a native client to collect its session.
func CompleteExternalAuthTransaction(db *gorm.DB, requestID string, userType string, userID uint) (string, error) {
	if requestID == "" || userID == 0 || (userType != "user" && userType != "server_admin") {
		return "", ErrExternalAuthTransaction
	}
	code, err := randomExternalAuthValue()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	err = db.Transaction(func(tx *gorm.DB) error {
		var transaction ExternalAuthTransaction
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("request_id_hash = ? AND status = ? AND expires_at > ?", HashToken(requestID), "pending", now).First(&transaction).Error; err != nil {
			return ErrExternalAuthTransaction
		}
		result := tx.Model(&transaction).Where("status = ?", "pending").Updates(map[string]any{
			"status":               "complete",
			"completion_code_hash": HashToken(code),
			"user_type":            userType,
			"user_id":              userID,
			"completed_at":         now,
		})
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrExternalAuthTransaction
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// ConsumeExternalAuthTransaction returns the completed account exactly once.
// A supplied deep-link code is an additional proof; requestID remains required.
func ConsumeExternalAuthTransaction(db *gorm.DB, requestID, code string) (string, uint, error) {
	if requestID == "" {
		return "", 0, ErrExternalAuthTransaction
	}
	now := time.Now().UTC()
	var userType string
	var userID uint
	pending := false
	invalidCode := false
	err := db.Transaction(func(tx *gorm.DB) error {
		var transaction ExternalAuthTransaction
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("request_id_hash = ? AND expires_at > ?", HashToken(requestID), now).First(&transaction).Error; err != nil {
			var expired ExternalAuthTransaction
			if loadErr := tx.Where("request_id_hash = ?", HashToken(requestID)).First(&expired).Error; loadErr == nil && !expired.ExpiresAt.After(now) && expired.Status != "consumed" {
				return fmt.Errorf("%w: %w", ErrExternalAuthTransactionExpired, ErrExternalAuthTransaction)
			}
			return ErrExternalAuthTransaction
		}
		if transaction.Status == "pending" {
			pending = true
			return nil
		}
		if transaction.Status != "complete" || transaction.UserID == 0 || transaction.UserType == "" {
			return ErrExternalAuthTransaction
		}
		if code != "" && !constantTimeTokenEqual(transaction.CompletionCodeHash, HashToken(code)) {
			if err := tx.Model(&transaction).Updates(map[string]any{"status": "failed", "completion_code_hash": ""}).Error; err != nil {
				return err
			}
			invalidCode = true
			return nil
		}
		result := tx.Model(&transaction).Where("status = ? AND consumed_at IS NULL", "complete").Updates(map[string]any{"status": "consumed", "consumed_at": now})
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrExternalAuthTransaction
		}
		userType, userID = transaction.UserType, transaction.UserID
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	if invalidCode {
		return "", 0, ErrExternalAuthTransaction
	}
	if pending {
		return "pending", 0, nil
	}
	return userType, userID, nil
}

func randomExternalAuthValue() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func sealExternalAuthSecret(key []byte, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func openExternalAuthSecret(key []byte, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", ErrExternalAuthTransaction
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrExternalAuthTransaction
	}
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(sealed) < aead.NonceSize() {
		return "", ErrExternalAuthTransaction
	}
	plaintext, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
	if err != nil {
		return "", ErrExternalAuthTransaction
	}
	return string(plaintext), nil
}

func constantTimeTokenEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	a, b := sha256.Sum256([]byte(left)), sha256.Sum256([]byte(right))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
