package model

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestValidatePasswordPolicy(t *testing.T) {
	policy := PasswordPolicy{MinLength: 10, RequireUppercase: true, RequireLowercase: true, RequireNumber: true, RequireSpecial: true}
	if err := ValidatePasswordPolicy("StrongPass9!", policy); err != nil {
		t.Fatalf("valid password was rejected: %v", err)
	}
	for _, password := range []string{"short1!Aa", "longpassword1!", "LongPassword!", "LongPassword1", " LongPassword1!", "LongPassword1! "} {
		if err := ValidatePasswordPolicy(password, policy); err == nil {
			t.Errorf("invalid password %q was accepted", password)
		}
	}
	if err := ValidatePasswordPolicy("Abcdefg1!é", PasswordPolicy{MinLength: 10}); err != nil {
		t.Fatalf("unicode rune length was not accepted: %v", err)
	}
}

func TestPasswordPolicyFromConfigAppliesComplianceMinimums(t *testing.T) {
	cfg := &config.Config{
		Security:   config.SecurityConfig{Password: config.PasswordPolicyConfig{MinLength: 10, MaxAgeDays: 30, HistoryCount: 4}},
		Compliance: config.ComplianceConfig{HIPAA: true},
	}
	policy := PasswordPolicyFromConfig(cfg)
	if policy.MinLength != 12 || policy.MaxAgeDays != 90 || policy.HistoryCount != 12 || !policy.RequireUppercase || !policy.RequireLowercase || !policy.RequireNumber || !policy.RequireSpecial {
		t.Fatalf("compliance policy minimums = %+v", policy)
	}
}

func TestPasswordExpiryAndForcedChange(t *testing.T) {
	policy := PasswordPolicy{MaxAgeDays: 90}
	now := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	old := now.AddDate(0, 0, -90)
	recent := now.AddDate(0, 0, -89)
	if !PasswordExpired(nil, policy, now) || !PasswordExpired(&old, policy, now) || PasswordExpired(&recent, policy, now) {
		t.Fatal("password expiry calculation did not honor the configured age")
	}
	if PasswordExpired(nil, PasswordPolicy{}, now) || !PasswordChangeRequired(&recent, true, policy, now) {
		t.Fatal("password expiry and temporary-change flags were not combined correctly")
	}
}

func TestForcedUserPasswordChangeKeepsOnlyCurrentSessionAndEnforcesHistory(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&User{}, &PasswordHistory{}, &UserSession{}, &PartialSession{}, &Token{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	user := User{Username: "policy-user", Email: "policy@example.test", Role: RoleUser, IsActive: true, Status: "active", MustChangePassword: true}
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	current := UserSession{UserID: user.ID, TokenHash: HashSessionToken(testutil.Credential(t, "")), StartedAt: time.Now().UTC(), LastActiveAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour), MustChangePassword: true}
	other := UserSession{UserID: user.ID, TokenHash: HashSessionToken(testutil.Credential(t, "")), StartedAt: time.Now().UTC(), LastActiveAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.Create(&current).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := CreatePartialSession(db, "user", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&Token{UserID: user.ID, Name: "api", TokenHash: HashToken(testutil.Credential(t, "")), Scopes: ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	policy := PasswordPolicy{MinLength: 8, HistoryCount: 2}
	if err := ChangeUserPasswordForSession(db, user.ID, newPassword, policy, current.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&user, user.ID).Error; err != nil || user.MustChangePassword || user.PasswordChangedAt == nil || user.CheckPassword(newPassword) != nil {
		t.Fatalf("forced password change did not update the account: err=%v", err)
	}
	var rotated UserSession
	if err := db.Where("token_hash = ?", current.TokenHash).First(&rotated).Error; err != nil || rotated.ID == current.ID || rotated.MustChangePassword {
		t.Fatalf("current session was not retained with a new id and unrestricted: session=%+v err=%v", rotated, err)
	}
	if err := db.First(&other, other.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("other browser session remains after forced change: %v", err)
	}
	var partialCount, activeTokenCount int64
	if err := db.Model(&PartialSession{}).Count(&partialCount).Error; err != nil || partialCount != 0 {
		t.Fatalf("partial sessions remain: count=%d err=%v", partialCount, err)
	}
	if err := db.Model(&Token{}).Where("is_active = ?", true).Count(&activeTokenCount).Error; err != nil || activeTokenCount != 0 {
		t.Fatalf("active tokens remain: count=%d err=%v", activeTokenCount, err)
	}
	if err := SetUserPasswordWithPolicy(db, user.ID, oldPassword, policy, false); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("recent password reuse error = %v", err)
	}
}

func TestUserPasswordChangeWithPolicyValidatesAndRevokesCredentials(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&User{}, &PasswordHistory{}, &UserSession{}, &PartialSession{}, &Token{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	user := User{Username: "policy-change", Email: "policy-change@example.test", Role: RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	session := UserSession{UserID: user.ID, TokenHash: HashSessionToken(testutil.Credential(t, "")), StartedAt: time.Now().UTC(), LastActiveAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&Token{UserID: user.ID, Name: "existing", TokenHash: HashToken(testutil.Credential(t, "")), Scopes: ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	policy := PasswordPolicy{MinLength: 16, HistoryCount: 2}
	if err := ChangeUserPasswordWithPolicy(db, user.ID, oldPassword, "short-password", policy); !errors.Is(err, ErrInvalidNewPassword) {
		t.Fatalf("short password error = %v", err)
	}
	if err := ChangeUserPasswordWithPolicy(db, user.ID, "wrong-current", newPassword, policy); !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("wrong current password error = %v", err)
	}
	if err := ChangeUserPasswordWithPolicy(db, user.ID, oldPassword, newPassword, policy); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&user, user.ID).Error; err != nil || user.PasswordChangedAt == nil || user.MustChangePassword || user.CheckPassword(newPassword) != nil {
		t.Fatalf("user password change was not persisted: user=%+v err=%v", user, err)
	}
	if err := db.First(&session, session.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("old user session was not revoked: %v", err)
	}
	var activeTokens int64
	if err := db.Model(&Token{}).Where("is_active = ?", true).Count(&activeTokens).Error; err != nil || activeTokens != 0 {
		t.Fatalf("old API token was not revoked: count=%d err=%v", activeTokens, err)
	}
	if err := ChangeUserPasswordWithPolicy(db, user.ID, newPassword, oldPassword, policy); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("recent password reuse error = %v", err)
	}
}

func TestAdminPasswordChangeHelpersRotateSessionsAndEnforceHistory(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&ServerAdmin{}, &AdminSession{}, &ServerAdminAPIToken{}, &PartialSession{}, &PasswordHistory{}); err != nil {
		t.Fatal(err)
	}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	secondPassword := testutil.Credential(t, "")
	finalPassword := testutil.Credential(t, "")
	admin := ServerAdmin{Username: "policy-admin", IsPrimary: true, IsActive: true, MustChangePassword: true}
	if err := admin.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	token := testutil.Credential(t, "")
	now := time.Now().UTC()
	session := AdminSession{AdminID: admin.ID, TokenHash: HashSessionToken(token), AuthMethod: "password", ExpiresAt: now.Add(time.Hour), MustChangePassword: true}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	other := AdminSession{AdminID: admin.ID, TokenHash: HashSessionToken(testutil.Credential(t, "")), AuthMethod: "password", ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&ServerAdminAPIToken{AdminID: admin.ID, Name: "old-token", TokenHash: HashToken(testutil.Credential(t, "")), Scopes: ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := CreatePartialSession(db, "server_admin", admin.ID); err != nil {
		t.Fatal(err)
	}
	policy := PasswordPolicy{MinLength: 8, HistoryCount: 3}
	if err := ChangeAdminPasswordForSession(db, admin.ID, newPassword, policy, session.ID); err != nil {
		t.Fatal(err)
	}
	var rotated AdminSession
	if err := db.Where("token_hash = ?", HashSessionToken(token)).First(&rotated).Error; err != nil || rotated.ID == session.ID || rotated.MustChangePassword {
		t.Fatalf("admin session was not rotated and unrestricted: session=%+v err=%v", rotated, err)
	}
	if err := db.First(&other, other.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("other admin session remains: %v", err)
	}
	var activeTokens, partialSessions int64
	if err := db.Model(&ServerAdminAPIToken{}).Where("is_active = ?", true).Count(&activeTokens).Error; err != nil || activeTokens != 0 {
		t.Fatalf("admin API token was not revoked: count=%d err=%v", activeTokens, err)
	}
	if err := db.Model(&PartialSession{}).Count(&partialSessions).Error; err != nil || partialSessions != 0 {
		t.Fatalf("admin partial session was not revoked: count=%d err=%v", partialSessions, err)
	}
	if err := ChangeAdminPasswordWithPolicy(db, admin.ID, newPassword, secondPassword, policy); err != nil {
		t.Fatal(err)
	}
	if err := ChangeAdminPasswordWithPolicy(db, admin.ID, secondPassword, oldPassword, policy); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("reused admin password was accepted: %v", err)
	}
	if err := SetAdminPasswordWithPolicy(db, admin.ID, finalPassword, policy, true); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&admin, admin.ID).Error; err != nil || !admin.MustChangePassword || admin.CheckPassword(finalPassword) != nil {
		t.Fatalf("temporary admin password was not persisted: admin=%+v err=%v", admin, err)
	}
}

func TestPasswordHistoryIsScopedByAccountKindAndOwner(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&PasswordHistory{}); err != nil {
		t.Fatal(err)
	}
	password := testutil.Credential(t, "")
	userHash := User{}
	adminHash := User{}
	if err := userHash.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if err := adminHash.SetPassword(testutil.Credential(t, "")); err != nil {
		t.Fatal(err)
	}
	if err := recordPasswordHistory(db, "user", 1, userHash.PasswordHash, 2); err != nil {
		t.Fatal(err)
	}
	if err := recordPasswordHistory(db, "admin", 1, adminHash.PasswordHash, 2); err != nil {
		t.Fatal(err)
	}
	if err := rejectPasswordReuse(db, "user", 1, "", password, 2); !errors.Is(err, ErrPasswordRecentlyUsed) {
		t.Fatalf("same user password was not rejected: %v", err)
	}
	if err := rejectPasswordReuse(db, "user", 2, "", password, 2); err != nil {
		t.Fatalf("password history leaked across owners: %v", err)
	}
	if err := rejectPasswordReuse(db, "admin", 1, "", password, 2); err != nil {
		t.Fatalf("password history leaked across account kinds: %v", err)
	}
	if strings.TrimSpace(ErrPasswordRecentlyUsed.Error()) != "password was used recently" || PasswordPolicyErrorMessage(ErrPasswordRecentlyUsed) != "Password was used recently" {
		t.Fatalf("password reuse message = %q", ErrPasswordRecentlyUsed.Error())
	}
}
