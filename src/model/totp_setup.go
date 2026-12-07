package model

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const totpEnrollmentLifetime = 15 * time.Minute

var errTOTPEnrollment = errors.New("TOTP enrollment is invalid or expired")

func freshTOTPDB(db *gorm.DB) *gorm.DB {
	value, ok := db.Get("casreg:encryption_key")
	fresh := cleanModelDB(db)
	if ok {
		fresh = fresh.Set("casreg:encryption_key", value)
	}
	return fresh
}

type TOTPEnrollment struct {
	Base
	UserType            string     `gorm:"not null;uniqueIndex:idx_totp_enrollment_owner,priority:1" json:"-"`
	UserID              uint       `gorm:"not null;uniqueIndex:idx_totp_enrollment_owner,priority:2" json:"-"`
	EncryptedSecret     string     `gorm:"not null;type:text" json:"-"`
	ExpiresAt           time.Time  `gorm:"not null;index" json:"-"`
	RecoveryKeyHashes   string     `gorm:"type:text" json:"-"`
	RecoveryKeySetHash  string     `json:"-"`
	AcknowledgementHash string     `gorm:"index" json:"-"`
	VerifiedAt          *time.Time `json:"-"`
}

type TOTPRecoveryKey struct {
	Base
	UserType string     `gorm:"not null;uniqueIndex:idx_totp_recovery_owner_hash,priority:1" json:"-"`
	UserID   uint       `gorm:"not null;uniqueIndex:idx_totp_recovery_owner_hash,priority:2" json:"-"`
	KeyHash  string     `gorm:"not null;uniqueIndex:idx_totp_recovery_owner_hash,priority:3" json:"-"`
	UsedAt   *time.Time `json:"-"`
}

// StartTOTPEnrollment replaces the owner's previous pending setup and returns
// the secret and standards-compliant authenticator URI once.
func StartTOTPEnrollment(db *gorm.DB, userType string, userID uint, issuer, account string) (string, string, error) {
	if !validTOTPOwner(userType, userID) {
		return "", "", errors.New("invalid TOTP owner")
	}
	secretBytes := make([]byte, 20)
	if _, err := rand.Read(secretBytes); err != nil {
		return "", "", err
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secretBytes)
	encrypted, err := encryptTOTPSecret(db, secret)
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	enrollment := TOTPEnrollment{UserType: userType, UserID: userID, EncryptedSecret: encrypted, ExpiresAt: now.Add(totpEnrollmentLifetime)}
	if err := freshTOTPDB(db).Transaction(func(tx *gorm.DB) error {
		expires := enrollment.ExpiresAt.Unix()
		secretRow := TOTPSecret{UserType: userType, UserID: userID, Secret: encrypted, State: "pending_setup", PendingExpiresAt: &expires, BackupCodes: "[]", CreatedAt: now}
		var existing TOTPSecret
		lookupErr := tx.Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ?", userType, userID).First(&existing).Error
		if lookupErr == nil {
			if existing.State == "active" {
				return errors.New("TOTP is already enabled")
			}
			secretRow.ID = existing.ID
			if err := tx.Save(&secretRow).Error; err != nil {
				return err
			}
		} else if errors.Is(lookupErr, gorm.ErrRecordNotFound) {
			if err := tx.Create(&secretRow).Error; err != nil {
				return err
			}
		} else {
			return lookupErr
		}
		if err := tx.Model(&PendingPasskey{}).Where("user_type = ? AND user_id = ?", userType, userID).Delete(&PendingPasskey{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&Passkey{}).Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "pending_ack").Delete(&Passkey{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&WebAuthnChallenge{}).Where("purpose = ? AND user_type = ? AND user_id = ? AND used_at IS NULL", "register", userType, userID).Delete(&WebAuthnChallenge{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&PasskeyChallenge{}).Where("user_type = ? AND user_id = ?", userType, userID).Delete(&PasskeyChallenge{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&RecoveryKey{}).Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "pending_ack").Delete(&RecoveryKey{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&RecoveryAcknowledgement{}).Where("user_type = ? AND user_id = ? AND used_at IS NULL", userType, userID).Delete(&RecoveryAcknowledgement{}).Error; err != nil {
			return err
		}
		if err := tx.Model(&TOTPEnrollment{}).Where("user_type = ? AND user_id = ?", userType, userID).Delete(&TOTPEnrollment{}).Error; err != nil {
			return err
		}
		return tx.Create(&enrollment).Error
	}); err != nil {
		return "", "", err
	}
	if issuer == "" {
		issuer = "casreg"
	}
	if account == "" {
		account = strconv.FormatUint(uint64(userID), 10)
	}
	label := url.PathEscape(issuer + ":" + account)
	query := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return secret, "otpauth://totp/" + label + "?" + query.Encode(), nil
}

// VerifyTOTPEnrollment verifies the pending code and returns recovery keys and
// an acknowledgement ID exactly once.
func VerifyTOTPEnrollment(db *gorm.DB, userType string, userID uint, code string) ([]string, string, error) {
	if !validTOTPOwner(userType, userID) {
		return nil, "", errTOTPEnrollment
	}
	var enrollment TOTPEnrollment
	if err := freshTOTPDB(db).Model(&TOTPEnrollment{}).Where("user_type = ? AND user_id = ?", userType, userID).First(&enrollment).Error; err != nil {
		return nil, "", errTOTPEnrollment
	}
	if !enrollment.ExpiresAt.After(time.Now().UTC()) || enrollment.AcknowledgementHash != "" {
		return nil, "", errTOTPEnrollment
	}
	secret, err := decryptTOTPSecret(db, enrollment.EncryptedSecret)
	if err != nil || !ValidateTOTP(secret, code, time.Now()) {
		return nil, "", errTOTPEnrollment
	}
	keys := make([]string, 10)
	hashes := make([]string, len(keys))
	for index := range keys {
		keys[index], err = generateRecoveryKey()
		if err != nil {
			return nil, "", err
		}
		hashes[index] = HashToken(strings.ToLower(strings.ReplaceAll(keys[index], "-", "")))
	}
	acknowledgement := make([]byte, 32)
	if _, err := rand.Read(acknowledgement); err != nil {
		return nil, "", err
	}
	acknowledgementID := base64.RawURLEncoding.EncodeToString(acknowledgement)
	acknowledgementHash := sha256.Sum256([]byte(acknowledgementID))
	now := time.Now().UTC()
	setID, err := newRecoverySetID()
	if err != nil {
		return nil, "", err
	}
	expires := enrollment.ExpiresAt.Unix()
	if err := freshTOTPDB(db).Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&TOTPEnrollment{}).Where("id = ? AND expires_at > ? AND acknowledgement_hash = ''", enrollment.ID, now).Updates(map[string]any{"acknowledgement_hash": hex.EncodeToString(acknowledgementHash[:]), "verified_at": now})
		if result.Error != nil || result.RowsAffected != 1 {
			return errTOTPEnrollment
		}
		var secret TOTPSecret
		if err := tx.Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ?", userType, userID).First(&secret).Error; err != nil {
			return errTOTPEnrollment
		}
		result = tx.Model(&secret).Where("state = ?", "pending_setup").Updates(map[string]any{"secret": enrollment.EncryptedSecret, "state": "pending_ack", "pending_expires_at": expires})
		if result.Error != nil || result.RowsAffected != 1 {
			return errTOTPEnrollment
		}
		if err := insertRecoverySet(tx, userType, userID, hashes, "pending_ack", setID, now); err != nil {
			return err
		}
		return tx.Create(&RecoveryAcknowledgement{IDHash: hex.EncodeToString(acknowledgementHash[:]), UserType: userType, UserID: userID, CredentialKind: "totp", CredentialID: strconv.FormatUint(uint64(secret.ID), 10), SetID: setID, ExpiresAt: expires}).Error
	}); err != nil {
		return nil, "", err
	}
	return keys, acknowledgementID, nil
}

// AcknowledgeTOTPRecoveryKeys activates only the verified credential bound to
// this one-time acknowledgement and stores hashes of its recovery keys.
func AcknowledgeTOTPRecoveryKeys(db *gorm.DB, userType string, userID uint, acknowledgementID string, acknowledged bool) error {
	if !validTOTPOwner(userType, userID) || !acknowledged || acknowledgementID == "" {
		return errTOTPEnrollment
	}
	acknowledgementHash := sha256.Sum256([]byte(acknowledgementID))
	ackHash := hex.EncodeToString(acknowledgementHash[:])
	now := time.Now().UTC()
	return freshTOTPDB(db).Transaction(func(tx *gorm.DB) error {
		var enrollment TOTPEnrollment
		if err := tx.Model(&TOTPEnrollment{}).Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_type = ? AND user_id = ?", userType, userID).First(&enrollment).Error; err != nil {
			return errTOTPEnrollment
		}
		if !enrollment.ExpiresAt.After(now) || enrollment.VerifiedAt == nil || subtle.ConstantTimeCompare([]byte(enrollment.AcknowledgementHash), []byte(ackHash)) != 1 {
			return errTOTPEnrollment
		}
		var secret TOTPSecret
		if err := tx.Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ?", userType, userID).First(&secret).Error; err != nil {
			return errTOTPEnrollment
		}
		setID, err := acknowledgeRecoverySet(tx, userType, userID, acknowledgementID, "totp", strconv.FormatUint(uint64(secret.ID), 10), now)
		if err != nil {
			return errTOTPEnrollment
		}
		result := tx.Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ? AND state = ? AND pending_expires_at > ?", userType, userID, "pending_ack", now.Unix()).Updates(map[string]any{"state": "active", "pending_expires_at": nil})
		if result.Error != nil || result.RowsAffected != 1 {
			return errTOTPEnrollment
		}
		if err := activateRecoverySet(tx, userType, userID, setID); err != nil {
			return err
		}
		return tx.Delete(&enrollment).Error
	})
}

// ValidateTOTP checks a six-digit RFC 6238 SHA-1 code with one adjacent time step.
func ValidateTOTP(secret, code string, now time.Time) bool {
	if len(code) != 6 {
		return false
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(decoded) == 0 {
		return false
	}
	current := uint64(now.Unix() / 30)
	for drift := int64(-1); drift <= 1; drift++ {
		if drift < 0 && current == 0 {
			continue
		}
		counter := uint64(int64(current) + drift)
		var message [8]byte
		binary.BigEndian.PutUint64(message[:], counter)
		mac := hmac.New(sha1.New, decoded)
		_, _ = mac.Write(message[:])
		digest := mac.Sum(nil)
		offset := digest[len(digest)-1] & 0x0f
		value := (uint32(digest[offset])&0x7f)<<24 | uint32(digest[offset+1])<<16 | uint32(digest[offset+2])<<8 | uint32(digest[offset+3])
		candidate := fmt.Sprintf("%06d", value%1_000_000)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// VerifyTOTPSecret validates a code against the owner's enabled credential.
func VerifyTOTPSecret(db *gorm.DB, userType string, userID uint, code string) bool {
	var secret TOTPSecret
	if freshTOTPDB(db).Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "active").First(&secret).Error != nil {
		return false
	}
	plaintext, err := decryptTOTPSecret(db, secret.Secret)
	return err == nil && ValidateTOTP(plaintext, code, time.Now())
}

// HasEnabledTOTP reports whether an account has completed and enabled TOTP enrollment.
func HasEnabledTOTP(db *gorm.DB, userType string, userID uint) (bool, error) {
	if !validTOTPOwner(userType, userID) {
		return false, nil
	}
	var count int64
	err := freshTOTPDB(db).Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "active").Count(&count).Error
	return count == 1, err
}

// ConsumeTOTPRecoveryKey consumes a recovery key once for its account.
func ConsumeTOTPRecoveryKey(db *gorm.DB, userType string, userID uint, key string) bool {
	if !validTOTPOwner(userType, userID) {
		return false
	}
	used := false
	if freshTOTPDB(db).Transaction(func(tx *gorm.DB) error { used = consumeRecoveryKey(tx, userType, userID, key); return nil }) != nil {
		return false
	}
	return used
}

// CountTOTPRecoveryKeys returns the number of unused active recovery keys.
func CountTOTPRecoveryKeys(db *gorm.DB, userType string, userID uint) (int64, error) {
	if !validTOTPOwner(userType, userID) {
		return 0, errTOTPEnrollment
	}
	var count int64
	err := freshTOTPDB(db).Model(&RecoveryKey{}).Where("user_type = ? AND user_id = ? AND state = ? AND used_at IS NULL", userType, userID, "active").Count(&count).Error
	return count, err
}

// DisableTOTP disables an enrolled factor only after valid TOTP or recovery proof.
func DisableTOTP(db *gorm.DB, userType string, userID uint, proof string) error {
	return freshTOTPDB(db).Transaction(func(tx *gorm.DB) error {
		var active TOTPSecret
		if err := tx.Model(&TOTPSecret{}).Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "active").First(&active).Error; err != nil {
			return errTOTPEnrollment
		}
		if !VerifyTOTPSecret(tx, userType, userID, proof) && !ConsumeTOTPRecoveryKey(tx, userType, userID, proof) {
			return errTOTPEnrollment
		}
		if err := tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&TOTPSecret{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&TOTPEnrollment{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&RecoveryKey{}).Error; err != nil {
			return err
		}
		return tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&TOTPRecoveryKey{}).Error
	})
}

// RegenerateTOTPRecoveryKeys replaces the full key set after valid TOTP or recovery proof.
func RegenerateTOTPRecoveryKeys(db *gorm.DB, userType string, userID uint, proof string) ([]string, error) {
	keys := make([]string, 10)
	err := freshTOTPDB(db).Transaction(func(tx *gorm.DB) error {
		if !validTOTPOwner(userType, userID) {
			return errTOTPEnrollment
		}
		if !VerifyTOTPSecret(tx, userType, userID, proof) && !ConsumeTOTPRecoveryKey(tx, userType, userID, proof) {
			return errTOTPEnrollment
		}
		hashes := make([]string, len(keys))
		for index := range keys {
			key, err := generateRecoveryKey()
			if err != nil {
				return err
			}
			keys[index] = key
			hashes[index] = HashToken(strings.ToLower(strings.ReplaceAll(key, "-", "")))
		}
		setID, err := newRecoverySetID()
		if err != nil {
			return err
		}
		if err := insertRecoverySet(tx, userType, userID, hashes, "active", setID, time.Now().UTC()); err != nil {
			return err
		}
		return tx.Where("user_type = ? AND user_id = ? AND set_id <> ?", userType, userID, setID).Delete(&RecoveryKey{}).Error
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

func validTOTPOwner(userType string, userID uint) bool {
	return userID != 0 && (userType == "user" || userType == "server_admin")
}

func encryptTOTPSecret(db *gorm.DB, secret string) (string, error) {
	key, err := configuredEncryptionKey(db)
	if err != nil {
		return "", err
	}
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
	sealed := aead.Seal(nonce, nonce, []byte(secret), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptTOTPSecret(db *gorm.DB, encrypted string) (string, error) {
	legacy := !strings.HasPrefix(encrypted, "enc:v1:")
	var key []byte
	var err error
	if legacy {
		key, err = GetOrCreateAppSecret(db, "totp_encryption_key")
	} else {
		key, err = configuredEncryptionKey(db)
	}
	if err != nil {
		return "", err
	}
	value, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encrypted, "enc:v1:"))
	if legacy {
		value, err = base64.RawStdEncoding.DecodeString(encrypted)
	}
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(value) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("invalid encrypted TOTP secret")
	}
	nonce, ciphertext := value[:aead.NonceSize()], value[aead.NonceSize():]
	var plaintext []byte
	if legacy {
		plaintext, err = aead.Open(nil, nonce, ciphertext, []byte("casreg-totp-secret-v1"))
	} else {
		plaintext, err = aead.Open(nil, nonce, ciphertext, nil)
	}
	return string(plaintext), err
}

func configuredEncryptionKey(db *gorm.DB) ([]byte, error) {
	value, ok := db.Get("casreg:encryption_key")
	encoded, _ := value.(string)
	if !ok || encoded == "" {
		return nil, errors.New("server encryption key is unavailable")
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("server encryption key is invalid")
	}
	return key, nil
}

func generateRecoveryKey() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var value [12]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	var key strings.Builder
	key.Grow(14)
	for index, item := range value {
		key.WriteByte(alphabet[int(item)%len(alphabet)])
		if index == 3 || index == 7 {
			key.WriteByte('-')
		}
	}
	return key.String(), nil
}
