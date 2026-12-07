package model

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// User represents a system user
type User struct {
	Base
	Username                  string     `gorm:"uniqueIndex;not null" json:"username"`
	Email                     string     `gorm:"uniqueIndex;not null" json:"email"`
	EmailVerified             bool       `gorm:"not null;default:false" json:"email_verified"`
	NotificationEmail         string     `gorm:"size:320" json:"-"`
	NotificationEmailVerified bool       `gorm:"not null;default:false" json:"-"`
	PasswordHash              string     `gorm:"not null" json:"-"`
	IdentitySource            string     `gorm:"not null;default:local;uniqueIndex:idx_user_external_identity,priority:1,where:external_id <> ''" json:"-"`
	ExternalID                string     `gorm:"uniqueIndex:idx_user_external_identity,priority:2,where:external_id <> ''" json:"-"`
	ExternalGroups            string     `gorm:"type:text;not null;default:'[]'" json:"-"`
	ExternalLastSync          *time.Time `json:"-"`
	FirstName                 string     `json:"first_name"`
	LastName                  string     `json:"last_name"`
	DisplayName               string     `gorm:"size:100" json:"display_name"`
	AvatarType                string     `gorm:"not null;default:gravatar;size:16" json:"avatar_type"`
	AvatarURL                 string     `gorm:"size:2048" json:"avatar_url,omitempty"`
	AvatarFiles               string     `gorm:"type:text;not null;default:'{}'" json:"-"`
	Bio                       string     `gorm:"size:500" json:"bio"`
	Location                  string     `gorm:"size:120" json:"location"`
	Website                   string     `gorm:"size:2048" json:"website"`
	Visibility                string     `gorm:"not null;default:public;size:16" json:"visibility"`
	OrgVisibility             bool       `gorm:"not null;default:true" json:"org_visibility"`
	Timezone                  string     `gorm:"size:128" json:"timezone"`
	Role                      string     `gorm:"not null;default:'user'" json:"role"`
	RoleID                    uint       `gorm:"not null;default:3;index" json:"role_id"`
	IsActive                  bool       `gorm:"not null;default:true" json:"is_active"`
	Theme                     string     `gorm:"default:'dark'" json:"theme"`
	QuotaLimit                int64      `gorm:"default:0" json:"quota_limit"` // 0 = unlimited
	QuotaUsed                 int64      `gorm:"default:0" json:"quota_used"`
	LastLogin                 *time.Time `json:"last_login,omitempty"`
	FailedLogins              int        `gorm:"default:0" json:"-"`
	LockedUntil               *time.Time `json:"-"`
	Status                    string     `gorm:"not null;default:active;index" json:"status"`
	PasswordChangedAt         *time.Time `json:"password_changed_at,omitempty"`
	MustChangePassword        bool       `gorm:"not null;default:false" json:"-"`
	DeletionScheduledAt       *time.Time `gorm:"index" json:"deletion_scheduled_at,omitempty"`

	// Relationships
	Tokens        []Token        `gorm:"foreignKey:UserID" json:"-"`
	Organizations []Organization `gorm:"many2many:organization_members;" json:"-"`
	Registries    []Registry     `gorm:"foreignKey:OwnerID;-:migration" json:"-"`
	Tickets       []Ticket       `gorm:"foreignKey:UserID" json:"-"`
}

// UserPreference stores the account-owned privacy and appearance settings.
type UserPreference struct {
	ID            uint   `gorm:"primaryKey" json:"id"`
	UserID        uint   `gorm:"not null;uniqueIndex:idx_user_preferences_user" json:"user_id"`
	ShowEmail     bool   `gorm:"not null;default:false" json:"show_email"`
	ShowActivity  bool   `gorm:"not null;default:true" json:"show_activity"`
	ShowOrgs      bool   `gorm:"not null;default:true" json:"show_orgs"`
	Searchable    bool   `gorm:"not null;default:true" json:"searchable"`
	Theme         string `gorm:"not null;default:dark;size:16" json:"theme"`
	FontSize      string `gorm:"not null;default:medium;size:16" json:"font_size"`
	ReduceMotion  bool   `gorm:"not null;default:false" json:"reduce_motion"`
	DateFormat    string `gorm:"not null;default:auto;size:16" json:"date_format"`
	TimeFormat    string `gorm:"not null;default:auto;size:8" json:"time_format"`
	Notifications string `gorm:"type:text;not null;default:'{}'" json:"notifications"`
	CreatedAt     int64  `gorm:"autoCreateTime" json:"created_at"`
	UpdatedAt     int64  `gorm:"autoUpdateTime" json:"updated_at"`
}

// TableName returns the canonical account preference table name.
func (UserPreference) TableName() string { return "user_preferences" }

// GetOrCreateUserPreference lazily creates the user's preference row while
// preserving a theme selected before account preferences were introduced.
func GetOrCreateUserPreference(db *gorm.DB, user *User) (UserPreference, error) {
	var preference UserPreference
	if err := db.Where("user_id = ?", user.ID).First(&preference).Error; err == nil {
		return preference, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return UserPreference{}, err
	}
	preference = UserPreference{UserID: user.ID, Theme: validPreferenceTheme(user.Theme), DateFormat: "auto", TimeFormat: "auto"}
	if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "user_id"}}, DoNothing: true}).Create(&preference).Error; err != nil {
		return UserPreference{}, err
	}
	if err := db.Where("user_id = ?", user.ID).First(&preference).Error; err != nil {
		return UserPreference{}, err
	}
	return preference, nil
}

func validPreferenceTheme(theme string) string {
	if theme == "light" || theme == "auto" {
		return theme
	}
	return "dark"
}

type UserActivation struct {
	ID        uint       `gorm:"primaryKey" json:"id"`
	TokenHash string     `gorm:"uniqueIndex;not null" json:"-"`
	UserID    uint       `gorm:"not null;index" json:"user_id"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `gorm:"not null;index" json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
}

type EmailVerification struct {
	ID         uint       `gorm:"primaryKey" json:"id"`
	TokenHash  string     `gorm:"uniqueIndex;not null" json:"-"`
	UserType   string     `gorm:"not null;index:idx_email_verification_owner,priority:1" json:"user_type"`
	UserID     uint       `gorm:"not null;index:idx_email_verification_owner,priority:2" json:"user_id"`
	Purpose    string     `gorm:"size:32" json:"-"`
	Email      string     `gorm:"not null" json:"email"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `gorm:"not null;index" json:"expires_at"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
}

type PasswordReset struct {
	Base
	TokenHash string     `gorm:"uniqueIndex;not null" json:"-"`
	UserType  string     `gorm:"not null;index:idx_password_reset_owner,priority:1" json:"-"`
	UserID    uint       `gorm:"not null;index:idx_password_reset_owner,priority:2" json:"-"`
	ExpiresAt time.Time  `gorm:"not null;index" json:"-"`
	UsedAt    *time.Time `json:"-"`
}

var ErrInvalidCurrentPassword = errors.New("current password is invalid")
var ErrInvalidNewPassword = errors.New("new password is invalid")
var ErrPasswordChangeFailed = errors.New("password change failed")

// ChangeUserPassword changes an account password and revokes all existing credentials atomically.
func ChangeUserPassword(db *gorm.DB, userID uint, currentPassword, newPassword string) error {
	if userID == 0 {
		return ErrInvalidCurrentPassword
	}
	now := time.Now().UTC()
	return db.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := tx.First(&user, userID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if user.CheckPassword(currentPassword) != nil {
			return ErrInvalidCurrentPassword
		}
		if err := user.SetPassword(newPassword); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidNewPassword, err)
		}
		if err := tx.Model(&user).Updates(map[string]any{"password_hash": user.PasswordHash, "password_changed_at": now}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Where("user_id = ?", user.ID).Delete(&UserSession{}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Where("user_type = ? AND user_id = ?", "user", user.ID).Delete(&PartialSession{}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Model(&Token{}).Where("user_id = ? AND is_active = ?", user.ID, true).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return nil
	})
}

// CreatePasswordReset issues a single active password-reset token for a user.
func CreatePasswordReset(db *gorm.DB, userID uint, lifetime time.Duration) (string, error) {
	if userID == 0 || lifetime <= 0 {
		return "", errors.New("invalid password reset request")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now().UTC()
	reset := PasswordReset{TokenHash: HashToken(token), UserType: "user", UserID: userID, ExpiresAt: now.Add(lifetime)}
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&PasswordReset{}).Where("user_type = ? AND user_id = ? AND used_at IS NULL", "user", userID).Update("used_at", now).Error; err != nil {
			return err
		}
		return tx.Create(&reset).Error
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// PasswordResetValid checks a reset token without consuming it.
func PasswordResetValid(db *gorm.DB, token string) bool {
	if token == "" {
		return false
	}
	var resets []PasswordReset
	if db.Where("user_type = ? AND used_at IS NULL AND expires_at > ?", "user", time.Now().UTC()).Find(&resets).Error != nil {
		return false
	}
	candidate := HashToken(token)
	valid := 0
	for _, reset := range resets {
		valid |= subtle.ConstantTimeCompare([]byte(candidate), []byte(reset.TokenHash))
	}
	return valid == 1
}

// InvalidatePasswordReset consumes a token after its email could not be delivered.
func InvalidatePasswordReset(db *gorm.DB, token string) error {
	if token == "" {
		return errors.New("invalid password reset token")
	}
	var resets []PasswordReset
	if err := db.Where("user_type = ? AND used_at IS NULL", "user").Find(&resets).Error; err != nil {
		return err
	}
	candidate := HashToken(token)
	var matched *PasswordReset
	valid := 0
	for i := range resets {
		match := subtle.ConstantTimeCompare([]byte(candidate), []byte(resets[i].TokenHash))
		valid |= match
		if match == 1 {
			matched = &resets[i]
		}
	}
	if valid != 1 || matched == nil {
		return errors.New("invalid password reset token")
	}
	now := time.Now().UTC()
	return db.Model(&PasswordReset{}).Where("id = ? AND used_at IS NULL", matched.ID).Update("used_at", now).Error
}

// ConsumePasswordReset changes the password and invalidates all existing user sessions and tokens atomically.
func ConsumePasswordReset(db *gorm.DB, token, password string) error {
	return ConsumePasswordResetWithPolicy(db, token, password, PasswordPolicy{MinLength: 8})
}

// ConsumePasswordResetWithPolicy atomically validates and consumes a reset
// token, applies the configured password policy, and revokes old credentials.
func ConsumePasswordResetWithPolicy(db *gorm.DB, token, password string, policy PasswordPolicy) error {
	if token == "" {
		return errors.New("invalid password reset token")
	}
	now := time.Now().UTC()
	return db.Transaction(func(tx *gorm.DB) error {
		var resets []PasswordReset
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_type = ? AND used_at IS NULL AND expires_at > ?", "user", now).Find(&resets).Error; err != nil {
			return errors.New("invalid password reset token")
		}
		candidate := HashToken(token)
		var reset *PasswordReset
		matched := 0
		for i := range resets {
			match := subtle.ConstantTimeCompare([]byte(candidate), []byte(resets[i].TokenHash))
			matched |= match
			if match == 1 {
				reset = &resets[i]
			}
		}
		if matched != 1 || reset == nil {
			return errors.New("invalid password reset token")
		}
		result := tx.Model(&PasswordReset{}).Where("id = ? AND used_at IS NULL AND expires_at > ?", reset.ID, now).Update("used_at", now)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errors.New("invalid password reset token")
		}
		var user User
		if err := tx.First(&user, reset.UserID).Error; err != nil {
			return err
		}
		if err := replaceUserPassword(tx, &user, password, policy); err != nil {
			return err
		}
		if err := tx.Model(&user).Updates(map[string]any{"password_hash": user.PasswordHash, "password_changed_at": now, "must_change_password": false}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_id = ?", user.ID).Delete(&UserSession{}).Error; err != nil {
			return err
		}
		if err := tx.Where("user_type = ? AND user_id = ?", "user", user.ID).Delete(&PartialSession{}).Error; err != nil {
			return err
		}
		return tx.Model(&Token{}).Where("user_id = ? AND is_active = ?", user.ID, true).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error
	})
}

type UserActivity struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	UserID     uint      `gorm:"not null;index:idx_user_activity_user_time,priority:1" json:"user_id"`
	EventType  string    `gorm:"not null;index" json:"event_type"`
	OccurredAt time.Time `gorm:"not null;index:idx_user_activity_user_time,priority:2" json:"occurred_at"`
	Result     string    `gorm:"not null" json:"result"`
}

type UserSession struct {
	ID                 uint       `gorm:"primaryKey" json:"id"`
	UserID             uint       `gorm:"not null;index" json:"user_id"`
	Source             string     `gorm:"not null;default:local;index" json:"source"`
	AuthMethod         string     `gorm:"not null;default:password" json:"auth_method"`
	SAMLNameID         string     `gorm:"size:512" json:"-"`
	SAMLSessionIndex   string     `gorm:"size:512" json:"-"`
	TokenHash          string     `gorm:"uniqueIndex;not null" json:"-"`
	IPAddress          string     `gorm:"column:ip_address;not null;default:''" json:"ip_address"`
	UserAgent          string     `gorm:"column:user_agent;not null;default:''" json:"user_agent"`
	Location           string     `gorm:"not null;default:''" json:"location"`
	StartedAt          time.Time  `gorm:"not null" json:"started_at"`
	LastActiveAt       time.Time  `gorm:"not null" json:"last_active_at"`
	ExpiresAt          time.Time  `gorm:"not null;index" json:"expires_at"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
	MustChangePassword bool       `gorm:"not null;default:false" json:"-"`
}

type UserDeletion struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	UserID     uint      `gorm:"not null;uniqueIndex" json:"user_id"`
	ActorID    uint      `gorm:"not null" json:"actor_id"`
	Reason     string    `gorm:"not null" json:"reason"`
	PurgeAfter time.Time `gorm:"not null;index" json:"purge_after"`
	CreatedAt  time.Time `json:"created_at"`
}

type TOTPSecret struct {
	ID               uint       `gorm:"primaryKey;autoIncrement" json:"id"`
	UserType         string     `gorm:"not null;uniqueIndex:idx_totp_user,priority:1" json:"user_type"`
	UserID           uint       `gorm:"not null;uniqueIndex:idx_totp_user,priority:2" json:"user_id"`
	Secret           string     `gorm:"not null;type:text;default:''" json:"-"`
	State            string     `gorm:"not null;default:pending_setup;check:state IN ('pending_setup','pending_ack','active')" json:"state"`
	PendingExpiresAt *int64     `json:"pending_expires_at,omitempty"`
	BackupCodes      string     `gorm:"type:text" json:"-"`
	CreatedAt        time.Time  `json:"created_at"`
	LastUsed         *time.Time `json:"last_used,omitempty"`
}

func (TOTPSecret) TableName() string { return "totp_secrets" }

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024
	argonThreads uint8  = 4
	argonKeyLen         = 32
	argonSaltLen        = 16
)

// SetPassword hashes and sets the user's password
func (u *User) SetPassword(password string) error {
	if strings.TrimSpace(password) != password {
		return errors.New("password must not begin or end with whitespace")
	}
	if utf8.RuneCountInString(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}

	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("generate password salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	u.PasswordHash = fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash))
	return nil
}

func verifyArgon2id(encoded, password string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, errors.New("invalid password hash")
	}
	if parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", argonMemory, argonTime, argonThreads) {
		return false, errors.New("unsupported password hash parameters")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errors.New("invalid password hash salt")
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(salt) != argonSaltLen || len(expected) != argonKeyLen {
		return false, errors.New("invalid password hash digest")
	}
	actual := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

// CheckPassword verifies the provided password against the stored hash
func (u *User) CheckPassword(password string) error {
	if strings.TrimSpace(password) != password {
		return errors.New("invalid credentials")
	}
	if strings.HasPrefix(u.PasswordHash, "$argon2id$") {
		valid, err := verifyArgon2id(u.PasswordHash, password)
		if err != nil {
			return err
		}
		if !valid {
			return errors.New("invalid credentials")
		}
		return nil
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return errors.New("invalid credentials")
	}
	return u.SetPassword(password)
}

// IsAdmin returns true if the user has admin role
func (u *User) IsAdmin() bool {
	return u.Role == RoleAdmin
}

func (u *User) IsSupport() bool {
	return u.Role == RoleSupport
}

// IsLocked returns true if the user account is currently locked
func (u *User) IsLocked() bool {
	if u.LockedUntil == nil {
		return false
	}
	return time.Now().Before(*u.LockedUntil)
}

// IncrementFailedLogins increments the failed login counter and locks account if threshold exceeded
func (u *User) IncrementFailedLogins(db *gorm.DB) error {
	u.FailedLogins++

	// Lock account for 15 minutes after 5 failed attempts
	if u.FailedLogins >= 5 {
		lockUntil := time.Now().Add(15 * time.Minute)
		u.LockedUntil = &lockUntil
	}

	return db.Save(u).Error
}

// ResetFailedLogins resets the failed login counter
func (u *User) ResetFailedLogins(db *gorm.DB) error {
	u.FailedLogins = 0
	u.LockedUntil = nil
	now := time.Now()
	u.LastLogin = &now
	return db.Save(u).Error
}

// HasQuotaSpace returns true if the user has quota space available
func (u *User) HasQuotaSpace(additionalSize int64) bool {
	if u.QuotaLimit == 0 {
		return true // unlimited
	}
	return u.QuotaUsed+additionalSize <= u.QuotaLimit
}

// UpdateQuotaUsage updates the user's quota usage
func (u *User) UpdateQuotaUsage(db *gorm.DB, delta int64) error {
	u.QuotaUsed += delta
	if u.QuotaUsed < 0 {
		u.QuotaUsed = 0
	}
	return db.Save(u).Error
}
