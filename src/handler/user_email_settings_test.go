package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func TestUserEmailSettingsRenderAccountAndNotificationAddresses(t *testing.T) {
	db := identityTestDB(t)
	user := createEmailSettingsUser(t, db)
	user.NotificationEmail = "alerts@example.test"
	user.NotificationEmailVerified = true
	if err := db.Save(&user).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, I18n: config.I18nConfig{AvailableLanguages: []string{"en"}}}
	request := httptest.NewRequest(http.MethodGet, "/users/settings/email", nil).WithContext(emailSettingsContext(&user))
	response := httptest.NewRecorder()
	UserEmailSettingsPage(cfg, db, server.Assets).ServeHTTP(response, request)
	for _, expected := range []string{"Email settings", user.Email, "alerts@example.test", "Verified", "/users/settings/email/account", "/users/settings/email/notification/remove", "name=\"csrf_token\"", "name=\"current_password\""} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), expected) {
			t.Fatalf("email settings page status=%d missing %q: %s", response.Code, expected, response.Body.String())
		}
	}
	for _, expected := range []string{`href="#navigation">Skip to navigation`, `id="navigation"`, `name="theme"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("email settings page missing shared navigation/theme contract %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), `name="use_account_email" value="on" checked`) {
		t.Fatal("separate notification address was incorrectly shown as using the account email")
	}
	if strings.Contains(response.Body.String(), "name=\"totp_code\"") {
		t.Fatal("email page requested a second factor when none is enabled")
	}
}

func TestUserEmailChangesRequirePasswordAndEnabledSecondFactor(t *testing.T) {
	db := identityTestDB(t)
	user := createEmailSettingsUser(t, db)
	if err := db.Create(&model.TOTPSecret{UserType: "user", UserID: user.ID, Secret: "invalid-test-ciphertext", State: "active", BackupCodes: "[]"}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Users: config.UsersConfig{RequireEmailVerification: false}}

	missingProof := postUserEmailAction(t, cfg, db, user, "account", url.Values{"email": {"new@example.test"}, "current_password": {"correct-horse-battery"}})
	if missingProof.Code != http.StatusSeeOther {
		t.Fatalf("missing second-factor proof status = %d", missingProof.Code)
	}
	var unchanged model.User
	if err := db.First(&unchanged, user.ID).Error; err != nil || unchanged.Email != user.Email {
		t.Fatalf("email changed without second-factor proof: user=%+v err=%v", unchanged, err)
	}

	if err := db.Create(&model.RecoveryKey{UserType: "user", UserID: user.ID, SetID: "email-settings-recovery", KeyHash: model.HashToken("validrecoverykey"), State: "active", CreatedAt: time.Now().Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	changed := postUserEmailAction(t, cfg, db, user, "account", url.Values{"email": {"new@example.test"}, "current_password": {"correct-horse-battery"}, "totp_code": {"valid-recovery-key"}})
	if changed.Code != http.StatusSeeOther || changed.Header().Get("Location") != "/users/settings/email?notice=updated" {
		t.Fatalf("email change with recovery key: status=%d location=%q", changed.Code, changed.Header().Get("Location"))
	}
	var saved model.User
	if err := db.First(&saved, user.ID).Error; err != nil || saved.Email != "new@example.test" || !saved.EmailVerified {
		t.Fatalf("verified email change was not applied: user=%+v err=%v", saved, err)
	}
	var key model.RecoveryKey
	if err := db.Where("user_id = ?", user.ID).First(&key).Error; err != nil || key.UsedAt == nil {
		t.Fatalf("recovery proof was not consumed: key=%+v err=%v", key, err)
	}
}

func TestNotificationEmailCanBeChangedRemovedAndResetToAccountAddress(t *testing.T) {
	db := identityTestDB(t)
	user := createEmailSettingsUser(t, db)
	cfg := &config.Config{Users: config.UsersConfig{RequireEmailVerification: false}}

	changed := postUserEmailAction(t, cfg, db, user, "notification", url.Values{"email": {"alerts@example.test"}})
	if changed.Header().Get("Location") != "/users/settings/email?notice=updated" {
		t.Fatalf("notification email change location = %q", changed.Header().Get("Location"))
	}
	var saved model.User
	if err := db.First(&saved, user.ID).Error; err != nil || saved.NotificationEmail != "alerts@example.test" || !saved.NotificationEmailVerified {
		t.Fatalf("notification email was not saved: user=%+v err=%v", saved, err)
	}

	removed := postUserEmailAction(t, cfg, db, user, "notification/remove", url.Values{})
	if removed.Header().Get("Location") != "/users/settings/email?notice=updated" {
		t.Fatalf("notification email remove location = %q", removed.Header().Get("Location"))
	}
	if err := db.First(&saved, user.ID).Error; err != nil || saved.NotificationEmail != "" || saved.NotificationEmailVerified {
		t.Fatalf("notification email removal was not saved: user=%+v err=%v", saved, err)
	}
}

func TestAccountEmailChangeKeepsOldAddressUntilVerification(t *testing.T) {
	db := identityTestDB(t)
	user := createEmailSettingsUser(t, db)
	port, messages := startEmailSettingsSMTP(t)
	cfg := &config.Config{
		Application: config.ApplicationConfig{Name: "Registry"},
		Server:      config.ServerConfig{PublicOrigin: "https://registry.example.com", BaseURL: "/prefix"},
		Users:       config.UsersConfig{RequireEmailVerification: true},
		Auth:        config.AuthConfig{EmailVerifyTTL: time.Hour},
		SMTP:        config.SMTPConfig{Enabled: true, Host: "127.0.0.1", Port: port, From: "noreply@example.test", FromName: "Registry"},
	}
	response := postUserEmailAction(t, cfg, db, user, "account", url.Values{"email": {"new@example.test"}, "current_password": {"correct-horse-battery"}})
	if response.Header().Get("Location") != "/prefix/users/settings/email?notice=account-verification-sent" {
		t.Fatalf("verification request location = %q", response.Header().Get("Location"))
	}
	var stillCurrent model.User
	if err := db.First(&stillCurrent, user.ID).Error; err != nil || stillCurrent.Email != user.Email || !stillCurrent.EmailVerified {
		t.Fatalf("old account address did not remain active: user=%+v err=%v", stillCurrent, err)
	}
	var verification model.EmailVerification
	if err := db.Where("user_type = ? AND user_id = ?", "user_email_change", user.ID).First(&verification).Error; err != nil {
		t.Fatal(err)
	}
	if verification.Email != "new@example.test" || verification.TokenHash == "" || verification.TokenHash == verification.Email {
		t.Fatalf("verification record contains invalid or unhashed data: %+v", verification)
	}
	message := <-messages
	tokenMatch := regexp.MustCompile(`/server/auth/verify/([a-f0-9]{64})`).FindStringSubmatch(message)
	if len(tokenMatch) != 2 || !strings.Contains(message, "https://registry.example.com/prefix/server/auth/verify/") {
		t.Fatalf("verification email has no correctly resolved link: %s", message)
	}
	var result struct {
		Data map[string]bool `json:"data"`
	}
	verify := httptest.NewRequest(http.MethodPost, "/server/auth/verify", strings.NewReader(`{"token":"`+tokenMatch[1]+`"}`))
	verified := httptest.NewRecorder()
	VerifyEmailAPI(db).ServeHTTP(verified, verify)
	if verified.Code != http.StatusOK || json.Unmarshal(verified.Body.Bytes(), &result) != nil || !result.Data["verified"] {
		t.Fatalf("verification response status=%d body=%s", verified.Code, verified.Body.String())
	}
	if err := db.First(&stillCurrent, user.ID).Error; err != nil || stillCurrent.Email != "new@example.test" || !stillCurrent.EmailVerified {
		t.Fatalf("verified address was not activated: user=%+v err=%v", stillCurrent, err)
	}
	replay := httptest.NewRecorder()
	VerifyEmailAPI(db).ServeHTTP(replay, httptest.NewRequest(http.MethodPost, "/server/auth/verify", strings.NewReader(`{"token":"`+tokenMatch[1]+`"}`)))
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("verification token replay status = %d", replay.Code)
	}
}

func TestNotificationEmailRemainsUnusedUntilVerification(t *testing.T) {
	db := identityTestDB(t)
	user := createEmailSettingsUser(t, db)
	port, messages := startEmailSettingsSMTP(t)
	cfg := &config.Config{
		Application: config.ApplicationConfig{Name: "Registry"},
		Server:      config.ServerConfig{PublicOrigin: "https://registry.example.com"},
		Users:       config.UsersConfig{RequireEmailVerification: true},
		Auth:        config.AuthConfig{EmailVerifyTTL: time.Hour},
		SMTP:        config.SMTPConfig{Enabled: true, Host: "127.0.0.1", Port: port, From: "noreply@example.test", FromName: "Registry"},
	}
	response := postUserEmailAction(t, cfg, db, user, "notification", url.Values{"email": {"alerts@example.test"}})
	if response.Header().Get("Location") != "/users/settings/email?notice=notification-verification-sent" {
		t.Fatalf("verification request location = %q", response.Header().Get("Location"))
	}
	var current model.User
	if err := db.First(&current, user.ID).Error; err != nil || current.NotificationEmail != "" || current.NotificationEmailVerified {
		t.Fatalf("notification address became active before verification: user=%+v err=%v", current, err)
	}
	var verification model.EmailVerification
	if err := db.Where("user_type = ? AND user_id = ?", "user_notification_email", user.ID).First(&verification).Error; err != nil {
		t.Fatal(err)
	}
	message := <-messages
	tokenMatch := regexp.MustCompile(`/server/auth/verify/([a-f0-9]{64})`).FindStringSubmatch(message)
	if len(tokenMatch) != 2 {
		t.Fatalf("verification email has no usable link: %s", message)
	}
	verify := httptest.NewRequest(http.MethodPost, "/server/auth/verify", strings.NewReader(`{"token":"`+tokenMatch[1]+`"}`))
	verified := httptest.NewRecorder()
	VerifyEmailAPI(db).ServeHTTP(verified, verify)
	if verified.Code != http.StatusOK {
		t.Fatalf("verification response status=%d body=%s", verified.Code, verified.Body.String())
	}
	if err := db.First(&current, user.ID).Error; err != nil || current.NotificationEmail != "alerts@example.test" || !current.NotificationEmailVerified {
		t.Fatalf("verified notification address was not activated: user=%+v err=%v", current, err)
	}
}

func createEmailSettingsUser(t *testing.T, db *gorm.DB) model.User {
	t.Helper()
	user := model.User{Username: "email-settings-user", Email: "user@example.test", EmailVerified: true, Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, Timezone: "UTC"}
	if err := user.SetPassword("correct-horse-battery"); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

func emailSettingsContext(user *model.User) context.Context {
	return context.WithValue(context.Background(), middleware.UserContextKey, user)
}

func postUserEmailAction(t *testing.T, cfg *config.Config, db *gorm.DB, user model.User, action string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/users/settings/email/"+action, strings.NewReader(form.Encode())).WithContext(emailSettingsContext(&user))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	UserEmailSettingsAction(cfg, db, action).ServeHTTP(response, request)
	return response
}

func startEmailSettingsSMTP(t *testing.T) (int, <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	messages := make(chan string, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		reader := bufio.NewReader(connection)
		writer := bufio.NewWriter(connection)
		respond := func(line string) bool {
			if _, err := fmt.Fprintf(writer, "%s\r\n", line); err != nil {
				return false
			}
			return writer.Flush() == nil
		}
		if !respond("220 localhost ESMTP") {
			return
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			command := strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(command, "EHLO ") || strings.HasPrefix(command, "HELO "):
				if !respond("250 localhost") {
					return
				}
			case strings.HasPrefix(command, "MAIL FROM:") || strings.HasPrefix(command, "RCPT TO:"):
				if !respond("250 accepted") {
					return
				}
			case command == "DATA":
				if !respond("354 continue") {
					return
				}
				var message strings.Builder
				for {
					dataLine, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					if strings.TrimSpace(dataLine) == "." {
						break
					}
					message.WriteString(dataLine)
				}
				messages <- message.String()
				if !respond("250 queued") {
					return
				}
			case command == "QUIT":
				_ = respond("221 bye")
				return
			default:
				if !respond("250 ok") {
					return
				}
			}
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, messages
}
