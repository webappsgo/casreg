package model

import (
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/tests/testutil"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func TestSetPasswordUsesArgon2idAndVerifies(t *testing.T) {
	user := &User{}
	password := testutil.Credential(t, "")
	if err := user.SetPassword(password); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(user.PasswordHash, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("unexpected password hash format: %q", user.PasswordHash)
	}
	if err := user.CheckPassword(password); err != nil {
		t.Fatalf("correct password rejected: %v", err)
	}
	if err := user.CheckPassword(testutil.Credential(t, "")); err == nil {
		t.Fatal("incorrect password was accepted")
	}
}

func TestSetPasswordRejectsWhitespaceAndShortPasswords(t *testing.T) {
	for _, password := range []string{" shortpassword", "shortpassword ", "short", "ééééééé"} {
		if err := (&User{}).SetPassword(password); err == nil {
			t.Errorf("SetPassword(%q) succeeded", password)
		}
	}
}

func TestLegacyBcryptPasswordIsRehashed(t *testing.T) {
	legacyPassword := testutil.Credential(t, "")
	legacy, err := bcrypt.GenerateFromPassword([]byte(legacyPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	user := &User{PasswordHash: string(legacy)}
	if err := user.CheckPassword(legacyPassword); err != nil {
		t.Fatalf("legacy password rejected: %v", err)
	}
	if !strings.HasPrefix(user.PasswordHash, "$argon2id$") {
		t.Fatalf("legacy password was not rehashed: %q", user.PasswordHash)
	}
}

func TestMalformedArgon2idHashFailsClosed(t *testing.T) {
	for _, hash := range []string{
		"$argon2id$v=19$m=999999,t=3,p=4$bad$bad",
		"$argon2id$v=19$m=65536,t=3,p=4,extra$bad$bad",
	} {
		user := &User{PasswordHash: hash}
		if err := user.CheckPassword(testutil.Credential(t, "")); err == nil {
			t.Fatalf("malformed password hash was accepted: %q", hash)
		}
	}
}

func TestHashTokenUsesSHA256(t *testing.T) {
	plainToken := testutil.Credential(t, "")
	got := HashToken(plainToken)
	if got == plainToken || len(got) != 64 {
		t.Fatalf("unexpected token hash %q", got)
	}
}

func TestNewUserThemeDefaultsToDark(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&User{}); err != nil {
		t.Fatal(err)
	}
	user := User{Username: "theme-user", Email: "theme@example.test", PasswordHash: "hash"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if user.Theme != "dark" {
		t.Fatalf("new user theme = %q, want dark", user.Theme)
	}
}

func TestUserSessionMetadataMigrationAddsColumns(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	legacySchema := `CREATE TABLE user_sessions (
		id integer PRIMARY KEY AUTOINCREMENT,
		user_id integer NOT NULL,
		token_hash text NOT NULL,
		started_at datetime NOT NULL,
		last_active_at datetime NOT NULL,
		expires_at datetime NOT NULL,
		revoked_at datetime,
		must_change_password numeric NOT NULL DEFAULT false
	)`
	if err := db.Exec(legacySchema).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&UserSession{}); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"ip_address", "user_agent", "location"} {
		if !db.Migrator().HasColumn(&UserSession{}, column) {
			t.Errorf("additive migration did not add %q", column)
		}
	}
}

func TestPasswordResetIsSingleUseAndRevokesSessionsAndTokens(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&User{}, &PasswordReset{}, &UserSession{}, &PartialSession{}, &Token{}); err != nil {
		t.Fatal(err)
	}
	user := User{Username: "reset-user", Email: "reset@example.test", Role: RoleUser, IsActive: true, Status: "active"}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&UserSession{UserID: user.ID, TokenHash: HashSessionToken(testutil.Credential(t, "")), StartedAt: time.Now(), LastActiveAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := CreatePartialSession(db, "user", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&Token{UserID: user.ID, Name: "automation", TokenHash: HashToken(testutil.Credential(t, "")), Scopes: ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	first, err := CreatePasswordReset(db, user.ID, time.Hour)
	if err != nil || !PasswordResetValid(db, first) {
		t.Fatalf("first reset token valid=%v err=%v", PasswordResetValid(db, first), err)
	}
	second, err := CreatePasswordReset(db, user.ID, time.Hour)
	if err != nil || PasswordResetValid(db, first) || !PasswordResetValid(db, second) {
		t.Fatalf("replacement reset token err=%v", err)
	}
	if err := ConsumePasswordReset(db, second, newPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&user, user.ID).Error; err != nil || user.CheckPassword(newPassword) != nil || user.PasswordChangedAt == nil {
		t.Fatalf("password was not changed: err=%v", err)
	}
	var sessions int64
	var partialSessions int64
	var activeTokens int64
	if err := db.Model(&UserSession{}).Where("user_id = ?", user.ID).Count(&sessions).Error; err != nil || sessions != 0 {
		t.Fatalf("active sessions remain: count=%d err=%v", sessions, err)
	}
	if err := db.Model(&PartialSession{}).Where("user_type = ? AND user_id = ?", "user", user.ID).Count(&partialSessions).Error; err != nil || partialSessions != 0 {
		t.Fatalf("partial sessions remain: count=%d err=%v", partialSessions, err)
	}
	if err := db.Model(&Token{}).Where("user_id = ? AND is_active = ?", user.ID, true).Count(&activeTokens).Error; err != nil || activeTokens != 0 {
		t.Fatalf("active API tokens remain: count=%d err=%v", activeTokens, err)
	}
	if PasswordResetValid(db, second) || ConsumePasswordReset(db, second, testutil.Credential(t, "")) == nil {
		t.Fatal("password-reset token was reusable")
	}
}

func TestChangeUserPasswordRevokesAllCredentials(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&User{}, &UserSession{}, &PartialSession{}, &Token{}); err != nil {
		t.Fatal(err)
	}
	user := User{Username: "change-user", Email: "change@example.test", Role: RoleUser, IsActive: true, Status: "active"}
	oldPassword := testutil.Credential(t, "")
	newPassword := testutil.Credential(t, "")
	if err := user.SetPassword(oldPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&UserSession{UserID: user.ID, TokenHash: HashSessionToken(testutil.Credential(t, "")), StartedAt: time.Now(), LastActiveAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := CreatePartialSession(db, "user", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&Token{UserID: user.ID, Name: "api", TokenHash: HashToken(testutil.Credential(t, "")), Scopes: ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	if err := ChangeUserPassword(db, user.ID, testutil.Credential(t, ""), newPassword); err != ErrInvalidCurrentPassword {
		t.Fatalf("wrong current password error = %v", err)
	}
	if err := ChangeUserPassword(db, user.ID, oldPassword, "short"); err == nil {
		t.Fatal("short new password was accepted")
	}
	if err := ChangeUserPassword(db, user.ID, oldPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&user, user.ID).Error; err != nil || user.CheckPassword(newPassword) != nil || user.PasswordChangedAt == nil {
		t.Fatalf("password change did not persist: %v", err)
	}
	for _, table := range []struct {
		model any
		query string
	}{
		{model: &UserSession{}, query: "user_id = ?"},
		{model: &PartialSession{}, query: "user_type = ? AND user_id = ?"},
	} {
		var count int64
		var err error
		if table.model == nil {
			t.Fatal("missing credential model")
		}
		if table.query == "user_id = ?" {
			err = db.Model(table.model).Where(table.query, user.ID).Count(&count).Error
		} else {
			err = db.Model(table.model).Where(table.query, "user", user.ID).Count(&count).Error
		}
		if err != nil || count != 0 {
			t.Fatalf("credentials remain in %T: count=%d err=%v", table.model, count, err)
		}
	}
	var activeTokens int64
	if err := db.Model(&Token{}).Where("user_id = ? AND is_active = ?", user.ID, true).Count(&activeTokens).Error; err != nil || activeTokens != 0 {
		t.Fatalf("active tokens remain: count=%d err=%v", activeTokens, err)
	}
}

func TestInvalidatePasswordResetConsumesToken(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&User{}, &PasswordReset{}); err != nil {
		t.Fatal(err)
	}
	user := User{Username: "invalidate-user", Email: "invalidate@example.test", Role: RoleUser, IsActive: true, Status: "active"}
	if err := user.SetPassword(testutil.Credential(t, "")); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	token, err := CreatePasswordReset(db, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := InvalidatePasswordReset(db, token); err != nil {
		t.Fatal(err)
	}
	if PasswordResetValid(db, token) {
		t.Fatal("invalidated token remains usable")
	}
	if err := InvalidatePasswordReset(db, testutil.Credential(t, "")); err == nil {
		t.Fatal("unknown reset token was invalidated")
	}
}
