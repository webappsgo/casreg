package model

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/casreg/src/config"
	"gorm.io/gorm"
)

var ErrPasswordRecentlyUsed = errors.New("password was used recently")

func PasswordPolicyErrorMessage(err error) string {
	if errors.Is(err, ErrPasswordRecentlyUsed) {
		return "Password was used recently"
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

type PasswordPolicy struct {
	MinLength        int
	RequireUppercase bool
	RequireLowercase bool
	RequireNumber    bool
	RequireSpecial   bool
	MaxAgeDays       int
	HistoryCount     int
}

type PasswordHistory struct {
	ID          uint      `gorm:"primaryKey" json:"-"`
	AccountKind string    `gorm:"not null;index:idx_password_history_owner,priority:1" json:"-"`
	AccountID   uint      `gorm:"not null;index:idx_password_history_owner,priority:2" json:"-"`
	Hash        string    `gorm:"not null" json:"-"`
	CreatedAt   time.Time `gorm:"not null;index:idx_password_history_owner,priority:3" json:"-"`
}

func (PasswordHistory) TableName() string { return "password_history" }

func PasswordPolicyFromConfig(cfg *config.Config) PasswordPolicy {
	policy := PasswordPolicy{MinLength: 8}
	if cfg == nil {
		return policy
	}
	password := cfg.Security.Password
	policy = PasswordPolicy{
		MinLength:        password.MinLength,
		RequireUppercase: password.RequireUppercase,
		RequireLowercase: password.RequireLowercase,
		RequireNumber:    password.RequireNumber,
		RequireSpecial:   password.RequireSpecial,
		MaxAgeDays:       password.MaxAgeDays,
		HistoryCount:     password.HistoryCount,
	}
	if policy.MinLength < 8 {
		policy.MinLength = 8
	}
	if cfg.Compliance.HIPAA || cfg.Compliance.SOC2 || cfg.Compliance.PCIDSS {
		if policy.MinLength < 12 {
			policy.MinLength = 12
		}
		policy.RequireUppercase = true
		policy.RequireLowercase = true
		policy.RequireNumber = true
		policy.RequireSpecial = true
		if policy.MaxAgeDays < 90 {
			policy.MaxAgeDays = 90
		}
		if policy.HistoryCount < 12 {
			policy.HistoryCount = 12
		}
	}
	return policy
}

func ValidatePasswordPolicy(password string, policy PasswordPolicy) error {
	if policy.MinLength < 8 {
		policy.MinLength = 8
	}
	if policy.MinLength > 1024 || utf8.RuneCountInString(password) < policy.MinLength {
		return fmt.Errorf("password must be at least %d characters", policy.MinLength)
	}
	if strings.TrimSpace(password) != password {
		return errors.New("password must not begin or end with whitespace")
	}
	var uppercase, lowercase, number, special bool
	for _, character := range password {
		uppercase = uppercase || unicode.IsUpper(character)
		lowercase = lowercase || unicode.IsLower(character)
		number = number || unicode.IsDigit(character)
		special = special || unicode.IsPunct(character) || unicode.IsSymbol(character)
	}
	if policy.RequireUppercase && !uppercase {
		return errors.New("password must include an uppercase letter")
	}
	if policy.RequireLowercase && !lowercase {
		return errors.New("password must include a lowercase letter")
	}
	if policy.RequireNumber && !number {
		return errors.New("password must include a number")
	}
	if policy.RequireSpecial && !special {
		return errors.New("password must include a special character")
	}
	return nil
}

func PasswordExpired(changedAt *time.Time, policy PasswordPolicy, now time.Time) bool {
	if policy.MaxAgeDays <= 0 {
		return false
	}
	if changedAt == nil || changedAt.IsZero() {
		return true
	}
	return !changedAt.AddDate(0, 0, policy.MaxAgeDays).After(now)
}

func PasswordChangeRequired(changedAt *time.Time, mustChange bool, policy PasswordPolicy, now time.Time) bool {
	return mustChange || PasswordExpired(changedAt, policy, now)
}

func ChangeUserPasswordWithPolicy(db *gorm.DB, userID uint, currentPassword, newPassword string, policy PasswordPolicy) error {
	if userID == 0 {
		return ErrInvalidCurrentPassword
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := tx.First(&user, userID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if user.CheckPassword(currentPassword) != nil {
			return ErrInvalidCurrentPassword
		}
		if err := replaceUserPassword(tx, &user, newPassword, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&user).Updates(map[string]any{"password_hash": user.PasswordHash, "password_changed_at": now, "must_change_password": false}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return revokeUserCredentials(tx, user.ID, now, 0)
	})
}

func ChangeUserPasswordForSession(db *gorm.DB, userID uint, newPassword string, policy PasswordPolicy, sessionID uint) error {
	return changeUserPasswordForSession(db, userID, newPassword, policy, sessionID, true)
}

func ChangeUserPasswordForToken(db *gorm.DB, userID uint, newPassword string, policy PasswordPolicy, sessionID uint) error {
	return changeUserPasswordForSession(db, userID, newPassword, policy, sessionID, false)
}

func changeUserPasswordForSession(db *gorm.DB, userID uint, newPassword string, policy PasswordPolicy, sessionID uint, rotateSessionID bool) error {
	if userID == 0 || sessionID == 0 {
		return ErrPasswordChangeFailed
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := tx.First(&user, userID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		var session UserSession
		if err := tx.Where("id = ? AND user_id = ? AND must_change_password = ?", sessionID, userID, true).First(&session).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := replaceUserPassword(tx, &user, newPassword, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&user).Updates(map[string]any{"password_hash": user.PasswordHash, "password_changed_at": now, "must_change_password": false}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := revokeUserCredentials(tx, user.ID, now, session.ID); err != nil {
			return err
		}
		if !rotateSessionID {
			if err := tx.Model(&session).Update("must_change_password", false).Error; err != nil {
				return ErrPasswordChangeFailed
			}
			return nil
		}
		replacement := session
		replacement.ID = 0
		replacement.TokenHash = HashSessionToken(fmt.Sprintf("password-change:%d:%d", user.ID, now.UnixNano()))
		replacement.StartedAt = now
		replacement.LastActiveAt = now
		replacement.MustChangePassword = false
		if err := tx.Create(&replacement).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Delete(&session).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return tx.Model(&replacement).Update("token_hash", session.TokenHash).Error
	})
}

func SetUserPasswordWithPolicy(db *gorm.DB, userID uint, password string, policy PasswordPolicy, mustChange bool) error {
	if userID == 0 {
		return ErrPasswordChangeFailed
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var user User
		if err := tx.First(&user, userID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := replaceUserPassword(tx, &user, password, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&user).Updates(map[string]any{"password_hash": user.PasswordHash, "password_changed_at": now, "must_change_password": mustChange}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return revokeUserCredentials(tx, user.ID, now, 0)
	})
}

func ChangeAdminPasswordWithPolicy(db *gorm.DB, adminID uint, currentPassword, newPassword string, policy PasswordPolicy) error {
	if adminID == 0 {
		return ErrInvalidCurrentPassword
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var admin ServerAdmin
		if err := tx.First(&admin, adminID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if admin.CheckPassword(currentPassword) != nil {
			return ErrInvalidCurrentPassword
		}
		if err := replaceAdminPassword(tx, &admin, newPassword, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&admin).Updates(map[string]any{"password_hash": admin.PasswordHash, "password_changed_at": now, "must_change_password": false}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return revokeAdminCredentials(tx, admin.ID, now, 0)
	})
}

// ChangeAdminPasswordFromAPI applies password policy and revokes browser
// sessions while keeping the API token that authenticated the password change.
func ChangeAdminPasswordFromAPI(db *gorm.DB, adminID uint, currentPassword, newPassword string, policy PasswordPolicy, audit AuditLog) error {
	if adminID == 0 {
		return ErrInvalidCurrentPassword
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var admin ServerAdmin
		if err := tx.First(&admin, adminID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if admin.CheckPassword(currentPassword) != nil {
			return ErrInvalidCurrentPassword
		}
		if err := replaceAdminPassword(tx, &admin, newPassword, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&admin).Updates(map[string]any{"password_hash": admin.PasswordHash, "password_changed_at": now, "must_change_password": false}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Where("admin_id = ?", admin.ID).Delete(&AdminSession{}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Where("user_type = ? AND user_id = ?", "server_admin", admin.ID).Delete(&PartialSession{}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		audit.ActorKind, audit.ActorID = "admin", admin.ID
		audit.Action, audit.EntityType, audit.EntityID, audit.EntityName = "admin.password_changed", "admin", admin.ID, admin.Username
		audit.Description, audit.Severity, audit.Category, audit.Source = "Administrator password changed", AuditSeverityInfo, AuditCategorySecurity, "api"
		if err := tx.Create(&audit).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return nil
	})
}

// ChangeAdminPasswordInSession changes an administrator password while keeping
// the browser session that authenticated the request.
func ChangeAdminPasswordInSession(db *gorm.DB, adminID uint, currentPassword, newPassword string, policy PasswordPolicy, sessionID uint, audit AuditLog) error {
	if adminID == 0 || sessionID == 0 {
		return ErrInvalidCurrentPassword
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var admin ServerAdmin
		if err := tx.First(&admin, adminID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		var session AdminSession
		if err := tx.Where("id = ? AND admin_id = ? AND expires_at > ?", sessionID, adminID, time.Now()).First(&session).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if admin.CheckPassword(currentPassword) != nil {
			return ErrInvalidCurrentPassword
		}
		if err := replaceAdminPassword(tx, &admin, newPassword, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&admin).Updates(map[string]any{"password_hash": admin.PasswordHash, "password_changed_at": now, "must_change_password": false}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Where("admin_id = ? AND id <> ?", admin.ID, session.ID).Delete(&AdminSession{}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Where("user_type = ? AND user_id = ?", "server_admin", admin.ID).Delete(&PartialSession{}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		audit.ActorKind, audit.ActorID = "admin", admin.ID
		audit.Action, audit.EntityType, audit.EntityID, audit.EntityName = "admin.password_changed", "admin", admin.ID, admin.Username
		audit.Description, audit.Severity, audit.Category, audit.Source = "Administrator password changed", AuditSeverityInfo, AuditCategorySecurity, "web"
		if err := tx.Create(&audit).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return nil
	})
}

func ChangeAdminPasswordForSession(db *gorm.DB, adminID uint, newPassword string, policy PasswordPolicy, sessionID uint) error {
	return changeAdminPasswordForSession(db, adminID, newPassword, policy, sessionID, true)
}

func ChangeAdminPasswordForToken(db *gorm.DB, adminID uint, newPassword string, policy PasswordPolicy, sessionID uint) error {
	return changeAdminPasswordForSession(db, adminID, newPassword, policy, sessionID, false)
}

func changeAdminPasswordForSession(db *gorm.DB, adminID uint, newPassword string, policy PasswordPolicy, sessionID uint, rotateSessionID bool) error {
	if adminID == 0 || sessionID == 0 {
		return ErrPasswordChangeFailed
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var admin ServerAdmin
		if err := tx.First(&admin, adminID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		var session AdminSession
		if err := tx.Where("id = ? AND admin_id = ? AND must_change_password = ?", sessionID, adminID, true).First(&session).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := replaceAdminPassword(tx, &admin, newPassword, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&admin).Updates(map[string]any{"password_hash": admin.PasswordHash, "password_changed_at": now, "must_change_password": false}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := revokeAdminCredentials(tx, admin.ID, now, session.ID); err != nil {
			return err
		}
		if !rotateSessionID {
			if err := tx.Model(&session).Update("must_change_password", false).Error; err != nil {
				return ErrPasswordChangeFailed
			}
			return nil
		}
		replacement := session
		replacement.ID = 0
		replacement.TokenHash = HashSessionToken(fmt.Sprintf("password-change:%d:%d", admin.ID, now.UnixNano()))
		replacement.MustChangePassword = false
		if err := tx.Create(&replacement).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := tx.Unscoped().Delete(&session).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return tx.Model(&replacement).Update("token_hash", session.TokenHash).Error
	})
}

func SetAdminPasswordWithPolicy(db *gorm.DB, adminID uint, password string, policy PasswordPolicy, mustChange bool) error {
	if adminID == 0 {
		return ErrPasswordChangeFailed
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var admin ServerAdmin
		if err := tx.First(&admin, adminID).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		if err := replaceAdminPassword(tx, &admin, password, policy); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := tx.Model(&admin).Updates(map[string]any{"password_hash": admin.PasswordHash, "password_changed_at": now, "must_change_password": mustChange}).Error; err != nil {
			return ErrPasswordChangeFailed
		}
		return revokeAdminCredentials(tx, admin.ID, now, 0)
	})
}

func replaceUserPassword(tx *gorm.DB, user *User, password string, policy PasswordPolicy) error {
	if err := ValidatePasswordPolicy(password, policy); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidNewPassword, err)
	}
	if err := rejectPasswordReuse(tx, "user", user.ID, user.PasswordHash, password, policy.HistoryCount); err != nil {
		return err
	}
	if err := recordPasswordHistory(tx, "user", user.ID, user.PasswordHash, policy.HistoryCount); err != nil {
		return ErrPasswordChangeFailed
	}
	return user.SetPassword(password)
}

func replaceAdminPassword(tx *gorm.DB, admin *ServerAdmin, password string, policy PasswordPolicy) error {
	if err := ValidatePasswordPolicy(password, policy); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidNewPassword, err)
	}
	if err := rejectPasswordReuse(tx, "admin", admin.ID, admin.PasswordHash, password, policy.HistoryCount); err != nil {
		return err
	}
	if err := recordPasswordHistory(tx, "admin", admin.ID, admin.PasswordHash, policy.HistoryCount); err != nil {
		return ErrPasswordChangeFailed
	}
	return admin.SetPassword(password)
}

func rejectPasswordReuse(tx *gorm.DB, kind string, accountID uint, currentHash, password string, historyCount int) error {
	if passwordHashMatches(currentHash, password) {
		return ErrPasswordRecentlyUsed
	}
	if historyCount <= 0 {
		return nil
	}
	var history []PasswordHistory
	if err := tx.Where("account_kind = ? AND account_id = ?", kind, accountID).Order("created_at DESC, id DESC").Limit(historyCount).Find(&history).Error; err != nil {
		return ErrPasswordChangeFailed
	}
	for _, entry := range history {
		if passwordHashMatches(entry.Hash, password) {
			return ErrPasswordRecentlyUsed
		}
	}
	return nil
}

func passwordHashMatches(hash, password string) bool {
	if hash == "" {
		return false
	}
	if strings.HasPrefix(hash, "$argon2id$") {
		valid, err := verifyArgon2id(hash, password)
		return err != nil || valid
	}
	user := User{PasswordHash: hash}
	return user.CheckPassword(password) == nil
}

func recordPasswordHistory(tx *gorm.DB, kind string, accountID uint, hash string, historyCount int) error {
	if historyCount <= 0 || !strings.HasPrefix(hash, "$argon2id$") {
		return nil
	}
	if err := tx.Create(&PasswordHistory{AccountKind: kind, AccountID: accountID, Hash: hash, CreatedAt: time.Now().UTC()}).Error; err != nil {
		return err
	}
	var entries []PasswordHistory
	if err := tx.Select("id").Where("account_kind = ? AND account_id = ?", kind, accountID).Order("created_at DESC, id DESC").Find(&entries).Error; err != nil {
		return err
	}
	if len(entries) <= historyCount {
		return nil
	}
	ids := make([]uint, 0, len(entries)-historyCount)
	for _, entry := range entries[historyCount:] {
		ids = append(ids, entry.ID)
	}
	return tx.Where("id IN ?", ids).Delete(&PasswordHistory{}).Error
}

func revokeUserCredentials(tx *gorm.DB, userID uint, now time.Time, keepSessionID uint) error {
	sessions := tx.Where("user_id = ?", userID)
	if keepSessionID != 0 {
		sessions = sessions.Where("id <> ?", keepSessionID)
	}
	if err := sessions.Delete(&UserSession{}).Error; err != nil {
		return ErrPasswordChangeFailed
	}
	if err := tx.Where("user_type = ? AND user_id = ?", "user", userID).Delete(&PartialSession{}).Error; err != nil {
		return ErrPasswordChangeFailed
	}
	if err := tx.Model(&Token{}).Where("user_id = ? AND is_active = ?", userID, true).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error; err != nil {
		return ErrPasswordChangeFailed
	}
	return nil
}

func revokeAdminCredentials(tx *gorm.DB, adminID uint, now time.Time, keepSessionID uint) error {
	sessions := tx.Where("admin_id = ?", adminID)
	if keepSessionID != 0 {
		sessions = sessions.Where("id <> ?", keepSessionID)
	}
	if err := sessions.Delete(&AdminSession{}).Error; err != nil {
		return ErrPasswordChangeFailed
	}
	if err := tx.Where("user_type = ? AND user_id = ?", "server_admin", adminID).Delete(&PartialSession{}).Error; err != nil {
		return ErrPasswordChangeFailed
	}
	if err := tx.Model(&ServerAdminAPIToken{}).Where("admin_id = ? AND revoked_at IS NULL", adminID).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error; err != nil {
		return ErrPasswordChangeFailed
	}
	return nil
}
