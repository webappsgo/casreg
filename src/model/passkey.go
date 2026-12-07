package model

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	PasskeyChallengeLifetime = 5 * time.Minute
	PendingPasskeyLifetime   = 15 * time.Minute
)

var ErrPasskeyCeremony = errors.New("passkey ceremony is invalid or expired")

type Passkey struct {
	ID               string     `gorm:"primaryKey;size:36" json:"id"`
	CredentialID     string     `gorm:"uniqueIndex;not null" json:"-"`
	UserType         string     `gorm:"not null;index:idx_passkey_owner,priority:1" json:"-"`
	UserID           uint       `gorm:"not null;index:idx_passkey_owner,priority:2" json:"-"`
	Name             string     `gorm:"not null;size:64" json:"name"`
	PublicKey        string     `gorm:"not null;type:text" json:"-"`
	SignCount        uint32     `gorm:"not null;default:0" json:"-"`
	Transports       string     `gorm:"type:text" json:"-"`
	AAGUID           string     `gorm:"size:36" json:"-"`
	State            string     `gorm:"not null;default:active;check:state IN ('pending_ack','active')" json:"state"`
	PendingExpiresAt *int64     `json:"pending_expires_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	LastUsed         *time.Time `json:"last_used_at,omitempty"`
}

// WebAuthnChallenge stores all WebAuthn ceremonies in their shared table.
type WebAuthnChallenge struct {
	ID        string  `gorm:"primaryKey;size:64"`
	Purpose   string  `gorm:"not null;check:purpose IN ('register','login','reauth')"`
	UserType  *string `gorm:"size:32"`
	UserID    *uint
	Binding   *string `gorm:"size:64"`
	Challenge string  `gorm:"not null;type:text"`
	RPID      string  `gorm:"not null;size:255"`
	Origin    string  `gorm:"not null;size:512"`
	ExpiresAt int64   `gorm:"not null;index"`
	UsedAt    *int64
}

func (WebAuthnChallenge) TableName() string { return "webauthn_challenges" }

// ReauthProof stores a one-use proof bound to an account and session fingerprint.
type ReauthProof struct {
	ID        string `gorm:"primaryKey;size:36"`
	UserID    uint   `gorm:"not null;index:idx_reauth_proofs_user"`
	Binding   string `gorm:"not null;size:64"`
	ExpiresAt int64  `gorm:"not null"`
	UsedAt    *int64
}

func (ReauthProof) TableName() string { return "reauth_proofs" }

type PasskeyChallenge struct {
	ID          string    `gorm:"primaryKey;size:36"`
	ChallengeID string    `gorm:"uniqueIndex;not null;size:64"`
	UserType    string    `gorm:"not null;index:idx_passkey_challenge_owner,priority:1"`
	UserID      uint      `gorm:"not null;index:idx_passkey_challenge_owner,priority:2"`
	Origin      string    `gorm:"not null;size:512"`
	RPID        string    `gorm:"not null;size:255"`
	SessionData string    `gorm:"not null;type:text"`
	ExpiresAt   time.Time `gorm:"not null;index"`
}

type PasskeyAssertionChallenge struct {
	ID          string    `gorm:"primaryKey;size:36"`
	ChallengeID string    `gorm:"uniqueIndex;not null;size:64"`
	Purpose     string    `gorm:"not null;index"`
	UserType    string    `gorm:"not null;default:'';index:idx_assertion_owner,priority:1"`
	UserID      uint      `gorm:"not null;default:0;index:idx_assertion_owner,priority:2"`
	BindingHash string    `gorm:"not null;default:'';size:64"`
	Origin      string    `gorm:"not null;size:512"`
	RPID        string    `gorm:"not null;size:255"`
	SessionData string    `gorm:"not null;type:text"`
	ExpiresAt   time.Time `gorm:"not null;index"`
}

type PasskeyReauthProof struct {
	ID          string    `gorm:"primaryKey;size:36"`
	UserID      uint      `gorm:"not null;uniqueIndex:idx_passkey_reauth_user_binding,priority:1"`
	BindingHash string    `gorm:"not null;uniqueIndex:idx_passkey_reauth_user_binding,priority:2;size:64"`
	ExpiresAt   time.Time `gorm:"not null;index"`
	ConsumedAt  *time.Time
}

type PendingPasskey struct {
	ID                  string    `gorm:"primaryKey;size:36"`
	UserType            string    `gorm:"not null;index:idx_pending_passkey_owner,priority:1"`
	UserID              uint      `gorm:"not null;index:idx_pending_passkey_owner,priority:2"`
	Credential          string    `gorm:"not null;type:text"`
	Name                string    `gorm:"not null;size:64"`
	RecoveryKeyHashes   string    `gorm:"not null;type:text"`
	RecoveryKeySetHash  string    `gorm:"not null;size:64"`
	AcknowledgementHash string    `gorm:"not null;uniqueIndex;size:64"`
	ExpiresAt           time.Time `gorm:"not null;index"`
}

type PasskeyCredentialView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used_at,omitempty"`
}

func CreatePasskeyChallenge(db *gorm.DB, userType string, userID uint, origin, rpID string, session *webauthn.SessionData, sessionBindings ...string) (string, error) {
	if !validTOTPOwner(userType, userID) || origin == "" || rpID == "" || session == nil {
		return "", ErrPasskeyCeremony
	}
	challengeIDBytes := make([]byte, 32)
	if _, err := rand.Read(challengeIDBytes); err != nil {
		return "", err
	}
	challengeID := base64.RawURLEncoding.EncodeToString(challengeIDBytes)
	var userTypeValue *string
	userTypeCopy := userType
	userTypeValue = &userTypeCopy
	userIDCopy := userID
	row := WebAuthnChallenge{ID: challengeID, Purpose: "register", UserType: userTypeValue, UserID: &userIDCopy, Challenge: session.Challenge, RPID: rpID, Origin: origin, ExpiresAt: time.Now().UTC().Add(PasskeyChallengeLifetime).Unix()}
	if len(sessionBindings) > 0 && sessionBindings[0] != "" {
		binding := HashToken(sessionBindings[0])
		row.Binding = &binding
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("purpose = ? AND user_type = ? AND user_id = ? AND used_at IS NULL", "register", userType, userID).Delete(&WebAuthnChallenge{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&PendingPasskey{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&TOTPEnrollment{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "pending_ack").Delete(&RecoveryKey{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ? AND used_at IS NULL", userType, userID).Delete(&RecoveryAcknowledgement{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "pending_setup").Delete(&TOTPSecret{}).Error; err != nil {
			return err
		}
		if err := tx.Where("expires_at <= ? OR used_at IS NOT NULL", time.Now().UTC().Unix()).Delete(&WebAuthnChallenge{}).Error; err != nil {
			return err
		}
		return tx.Create(&row).Error
	}); err != nil {
		return "", err
	}
	return challengeID, nil
}

func ConsumePasskeyChallenge(db *gorm.DB, challengeID, userType string, userID uint, sessionBindings ...string) (webauthn.SessionData, string, string, error) {
	if challengeID == "" || !validTOTPOwner(userType, userID) {
		return webauthn.SessionData{}, "", "", ErrPasskeyCeremony
	}
	var row WebAuthnChallenge
	binding := ""
	if len(sessionBindings) > 0 && sessionBindings[0] != "" {
		binding = HashToken(sessionBindings[0])
	}
	now := time.Now().UTC().Unix()
	err := db.Transaction(func(tx *gorm.DB) error {
		query := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND purpose = ? AND user_type = ? AND user_id = ? AND used_at IS NULL AND expires_at > ?", challengeID, "register", userType, userID, now)
		if binding == "" {
			query = query.Where("binding IS NULL")
		} else {
			query = query.Where("binding = ?", binding)
		}
		if err := query.First(&row).Error; err != nil {
			return ErrPasskeyCeremony
		}
		result := tx.Model(&WebAuthnChallenge{}).Where("id = ? AND used_at IS NULL AND expires_at > ?", row.ID, now).Update("used_at", now)
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPasskeyCeremony
		}
		return nil
	})
	if err != nil {
		return webauthn.SessionData{}, "", "", ErrPasskeyCeremony
	}
	session, err := reconstructWebAuthnSession(db, row)
	if err != nil {
		return webauthn.SessionData{}, "", "", ErrPasskeyCeremony
	}
	return session, row.Origin, row.RPID, nil
}

func CreatePasskeyAssertionChallenge(db *gorm.DB, purpose, userType string, userID uint, binding, origin, rpID string, session *webauthn.SessionData) (string, error) {
	if (purpose != "login" && purpose != "reauth") || origin == "" || rpID == "" || session == nil {
		return "", ErrPasskeyCeremony
	}
	if purpose == "reauth" && !validTOTPOwner(userType, userID) || purpose == "login" && (userType == "" && userID != 0 || userType != "" && !validTOTPOwner(userType, userID)) {
		return "", ErrPasskeyCeremony
	}
	if purpose == "reauth" && binding == "" {
		return "", ErrPasskeyCeremony
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	challengeID := base64.RawURLEncoding.EncodeToString(secret)
	var userTypeValue *string
	var userIDValue *uint
	if userType != "" {
		userTypeCopy, userIDCopy := userType, userID
		userTypeValue, userIDValue = &userTypeCopy, &userIDCopy
	}
	row := WebAuthnChallenge{ID: challengeID, Purpose: purpose, UserType: userTypeValue, UserID: userIDValue, Challenge: session.Challenge, RPID: rpID, Origin: origin, ExpiresAt: time.Now().UTC().Add(PasskeyChallengeLifetime).Unix()}
	if binding != "" {
		bindingHash := HashToken(binding)
		row.Binding = &bindingHash
	}
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("expires_at <= ? OR used_at IS NOT NULL", time.Now().UTC().Unix()).Delete(&WebAuthnChallenge{}).Error; err != nil {
			return err
		}
		return tx.Create(&row).Error
	}); err != nil {
		return "", err
	}
	return challengeID, nil
}

func ConsumePasskeyAssertionChallenge(db *gorm.DB, challengeID, purpose, binding string) (PasskeyAssertionChallenge, webauthn.SessionData, error) {
	if challengeID == "" || purpose == "" {
		return PasskeyAssertionChallenge{}, webauthn.SessionData{}, ErrPasskeyCeremony
	}
	var row WebAuthnChallenge
	now := time.Now().UTC().Unix()
	err := db.Transaction(func(tx *gorm.DB) error {
		query := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND purpose = ?", challengeID, purpose)
		bindingHash := ""
		if binding != "" {
			bindingHash = HashToken(binding)
		}
		if bindingHash == "" {
			query = query.Where("binding IS NULL")
		} else {
			query = query.Where("binding = ?", bindingHash)
		}
		query = query.Where("used_at IS NULL AND expires_at > ?", now)
		if err := query.First(&row).Error; err != nil {
			return ErrPasskeyCeremony
		}
		consume := tx.Model(&WebAuthnChallenge{}).Where("id = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?", row.ID, purpose, now)
		if bindingHash == "" {
			consume = consume.Where("binding IS NULL")
		} else {
			consume = consume.Where("binding = ?", bindingHash)
		}
		result := consume.Update("used_at", now)
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPasskeyCeremony
		}
		return nil
	})
	if err != nil {
		return PasskeyAssertionChallenge{}, webauthn.SessionData{}, ErrPasskeyCeremony
	}
	session, err := reconstructWebAuthnSession(db, row)
	if err != nil {
		return PasskeyAssertionChallenge{}, webauthn.SessionData{}, ErrPasskeyCeremony
	}
	legacyView := PasskeyAssertionChallenge{Origin: row.Origin, RPID: row.RPID}
	if row.UserType != nil {
		legacyView.UserType = *row.UserType
	}
	if row.UserID != nil {
		legacyView.UserID = *row.UserID
	}
	return legacyView, session, nil
}

func reconstructWebAuthnSession(db *gorm.DB, row WebAuthnChallenge) (webauthn.SessionData, error) {
	if row.Challenge == "" || row.RPID == "" || row.Origin == "" || row.ExpiresAt <= time.Now().UTC().Unix() {
		return webauthn.SessionData{}, ErrPasskeyCeremony
	}
	session := webauthn.SessionData{Challenge: row.Challenge, RelyingPartyID: row.RPID, Origin: row.Origin, Expires: time.Unix(row.ExpiresAt, 0).UTC(), UserVerification: protocol.VerificationRequired}
	if row.UserType == nil || row.UserID == nil {
		if row.Purpose == "register" || row.Purpose == "reauth" {
			return webauthn.SessionData{}, ErrPasskeyCeremony
		}
		return session, nil
	}
	ownerType, ownerID := *row.UserType, *row.UserID
	if !validTOTPOwner(ownerType, ownerID) {
		return webauthn.SessionData{}, ErrPasskeyCeremony
	}
	ownerName := "user"
	if ownerType == "server_admin" {
		ownerName = "server_admin"
	}
	userHandle := sha256.Sum256([]byte("casreg:" + ownerName + ":" + strconv.FormatUint(uint64(ownerID), 10)))
	session.UserID = userHandle[:]
	var rows []Passkey
	if err := db.Where("user_type = ? AND user_id = ? AND state = ?", ownerType, ownerID, "active").Find(&rows).Error; err != nil {
		return webauthn.SessionData{}, err
	}
	for _, passkey := range rows {
		credentialID, err := base64.RawURLEncoding.DecodeString(passkey.CredentialID)
		if err != nil || len(credentialID) == 0 {
			return webauthn.SessionData{}, ErrPasskeyCeremony
		}
		session.AllowedCredentialIDs = append(session.AllowedCredentialIDs, credentialID)
	}
	return session, nil
}

func UpdatePasskeyUsage(db *gorm.DB, credentialID []byte, counter uint32, now time.Time) error {
	id := base64.RawURLEncoding.EncodeToString(credentialID)
	result := db.Model(&Passkey{}).Where("credential_id = ? AND state = ?", id, "active").Updates(map[string]any{"sign_count": counter, "last_used": now.UTC()})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrPasskeyCeremony
	}
	return nil
}

func StorePasskeyReauthProof(db *gorm.DB, userID uint, binding string, expiresAt time.Time) error {
	if userID == 0 || binding == "" || !expiresAt.After(time.Now().UTC()) {
		return ErrPasskeyCeremony
	}
	proof := ReauthProof{ID: uuid.NewString(), UserID: userID, Binding: HashToken(binding), ExpiresAt: expiresAt.UTC().Unix()}
	return db.Create(&proof).Error
}

func ConsumePasskeyReauthProof(db *gorm.DB, userID uint, binding string, now time.Time) error {
	if userID == 0 || binding == "" {
		return ErrPasskeyCeremony
	}
	now = now.UTC()
	var proof ReauthProof
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL", userID, HashToken(binding), now.Unix()).Order("expires_at DESC").First(&proof).Error; err != nil {
			return ErrPasskeyCeremony
		}
		result := tx.Model(&ReauthProof{}).Where("id = ? AND used_at IS NULL AND expires_at > ?", proof.ID, now.Unix()).Update("used_at", now.Unix())
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPasskeyCeremony
		}
		return nil
	})
	if errors.Is(err, ErrPasskeyCeremony) {
		return ErrPasskeyCeremony
	}
	return err
}

func BeginPendingPasskey(db *gorm.DB, userType string, userID uint, name string, credential *webauthn.Credential) ([]string, string, error) {
	name = strings.TrimSpace(name)
	if !validTOTPOwner(userType, userID) || credential == nil || len(credential.ID) == 0 || len(credential.PublicKey) == 0 || !credential.Flags.UserVerified || len([]rune(name)) < 1 || len([]rune(name)) > 64 || containsControlCharacter(name) {
		return nil, "", ErrPasskeyCeremony
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	var existing int64
	if err := db.Model(&Passkey{}).Where("credential_id = ?", credentialID).Count(&existing).Error; err != nil {
		return nil, "", err
	}
	if existing != 0 {
		return nil, "", ErrPasskeyCeremony
	}
	credentialData, err := json.Marshal(credential)
	if err != nil {
		return nil, "", err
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
	encodedHashes, err := json.Marshal(hashes)
	if err != nil {
		return nil, "", err
	}
	setDigest := sha256.Sum256(encodedHashes)
	ackBytes := make([]byte, 32)
	if _, err := rand.Read(ackBytes); err != nil {
		return nil, "", err
	}
	acknowledgementID := base64.RawURLEncoding.EncodeToString(ackBytes)
	ackDigest := sha256.Sum256([]byte(acknowledgementID))
	now := time.Now().UTC()
	setID, err := newRecoverySetID()
	if err != nil {
		return nil, "", err
	}
	pending := PendingPasskey{ID: uuid.NewString(), UserType: userType, UserID: userID, Credential: string(credentialData), Name: name, RecoveryKeyHashes: string(encodedHashes), RecoveryKeySetHash: hex.EncodeToString(setDigest[:]), AcknowledgementHash: hex.EncodeToString(ackDigest[:]), ExpiresAt: now.Add(PendingPasskeyLifetime)}
	transports, err := json.Marshal(credential.Transport)
	if err != nil {
		return nil, "", err
	}
	expires := pending.ExpiresAt.Unix()
	passkey := Passkey{ID: uuid.NewString(), CredentialID: credentialID, UserType: userType, UserID: userID, Name: name, PublicKey: base64.StdEncoding.EncodeToString(credential.PublicKey), SignCount: credential.Authenticator.SignCount, Transports: string(transports), AAGUID: hex.EncodeToString(credential.Authenticator.AAGUID), State: "pending_ack", PendingExpiresAt: &expires, CreatedAt: now}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "pending_ack").Delete(&Passkey{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&PendingPasskey{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ?", userType, userID).Delete(&TOTPEnrollment{}).Error; err != nil {
			return err
		}
		if err := tx.Where("expires_at <= ?", time.Now().UTC()).Delete(&PendingPasskey{}).Error; err != nil {
			return err
		}
		if err := tx.Create(&passkey).Error; err != nil {
			return err
		}
		if err := tx.Create(&pending).Error; err != nil {
			return err
		}
		if err := insertRecoverySet(tx, userType, userID, hashes, "pending_ack", setID, now); err != nil {
			return err
		}
		return tx.Create(&RecoveryAcknowledgement{IDHash: hex.EncodeToString(ackDigest[:]), UserType: userType, UserID: userID, CredentialKind: "passkey", CredentialID: passkey.ID, SetID: setID, ExpiresAt: expires}).Error
	})
	if err != nil {
		return nil, "", err
	}
	return keys, acknowledgementID, nil
}

func AcknowledgePendingPasskey(db *gorm.DB, userType string, userID uint, acknowledgementID string, acknowledged bool) error {
	if !validTOTPOwner(userType, userID) || !acknowledged || acknowledgementID == "" {
		return ErrPasskeyCeremony
	}
	ackDigest := sha256.Sum256([]byte(acknowledgementID))
	ackHash := hex.EncodeToString(ackDigest[:])
	now := time.Now().UTC()
	return db.Transaction(func(tx *gorm.DB) error {
		var pending PendingPasskey
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_type = ? AND user_id = ? AND acknowledgement_hash = ?", userType, userID, ackHash).First(&pending).Error; err != nil {
			return ErrPasskeyCeremony
		}
		if !pending.ExpiresAt.After(now) {
			return ErrPasskeyCeremony
		}
		var credential webauthn.Credential
		if err := json.Unmarshal([]byte(pending.Credential), &credential); err != nil || len(credential.ID) == 0 || !credential.Flags.UserVerified {
			return ErrPasskeyCeremony
		}
		var hashes []string
		if err := json.Unmarshal([]byte(pending.RecoveryKeyHashes), &hashes); err != nil || len(hashes) != 10 {
			return ErrPasskeyCeremony
		}
		encodedHashes, err := json.Marshal(hashes)
		if err != nil {
			return err
		}
		setDigest := sha256.Sum256(encodedHashes)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(setDigest[:])), []byte(pending.RecoveryKeySetHash)) != 1 {
			return ErrPasskeyCeremony
		}
		credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
		var passkey Passkey
		if err := tx.Where("credential_id = ? AND user_type = ? AND user_id = ? AND state = ?", credentialID, userType, userID, "pending_ack").First(&passkey).Error; err != nil {
			return ErrPasskeyCeremony
		}
		setID, err := acknowledgeRecoverySet(tx, userType, userID, acknowledgementID, "passkey", passkey.ID, now)
		if err != nil {
			return ErrPasskeyCeremony
		}
		result := tx.Model(&Passkey{}).Where("credential_id = ? AND user_type = ? AND user_id = ? AND state = ? AND pending_expires_at > ?", credentialID, userType, userID, "pending_ack", now.Unix()).Updates(map[string]any{"state": "active", "pending_expires_at": nil})
		if result.Error != nil || result.RowsAffected != 1 {
			return ErrPasskeyCeremony
		}
		if err := activateRecoverySet(tx, userType, userID, setID); err != nil {
			return err
		}
		return tx.Delete(&pending).Error
	})
}

func ListPasskeys(db *gorm.DB, userType string, userID uint) ([]PasskeyCredentialView, error) {
	if !validTOTPOwner(userType, userID) {
		return nil, ErrPasskeyCeremony
	}
	var rows []Passkey
	if err := db.Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "active").Order("created_at DESC, id ASC").Find(&rows).Error; err != nil {
		return nil, err
	}
	result := make([]PasskeyCredentialView, 0, len(rows))
	for _, row := range rows {
		result = append(result, PasskeyCredentialView{ID: row.ID, Name: row.Name, CreatedAt: row.CreatedAt, LastUsed: row.LastUsed})
	}
	return result, nil
}

func HasPasskeys(db *gorm.DB, userType string, userID uint) (bool, error) {
	if !validTOTPOwner(userType, userID) {
		return false, ErrPasskeyCeremony
	}
	var count int64
	if err := db.Model(&Passkey{}).Where("user_type = ? AND user_id = ? AND state = ?", userType, userID, "active").Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

func RenamePasskey(db *gorm.DB, userType string, userID uint, id, name string) (string, error) {
	name = strings.TrimSpace(name)
	if !validTOTPOwner(userType, userID) || id == "" || len([]rune(name)) < 1 || len([]rune(name)) > 64 || containsControlCharacter(name) {
		return "", ErrPasskeyCeremony
	}
	var previous string
	err := db.Transaction(func(tx *gorm.DB) error {
		var passkey Passkey
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ? AND user_type = ? AND user_id = ?", id, userType, userID).First(&passkey).Error; err != nil {
			return gorm.ErrRecordNotFound
		}
		previous = passkey.Name
		return tx.Model(&passkey).Update("name", name).Error
	})
	return previous, err
}

func RevokePasskey(db *gorm.DB, userType string, userID uint, id string) error {
	if !validTOTPOwner(userType, userID) || id == "" {
		return gorm.ErrRecordNotFound
	}
	result := db.Where("id = ? AND user_type = ? AND user_id = ?", id, userType, userID).Delete(&Passkey{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func containsControlCharacter(value string) bool {
	return strings.IndexFunc(value, unicode.IsControl) >= 0
}
