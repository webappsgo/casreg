package handler

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

const maxIdentityRequestBytes = 1 << 20
const maxUserSessionUserAgentBytes = 512

func newUserSessionRecord(r *http.Request, userID uint, token string, startedAt, expiresAt time.Time, mustChangePassword bool) model.UserSession {
	userAgent := strings.ToValidUTF8(r.UserAgent(), "")
	if len(userAgent) > maxUserSessionUserAgentBytes {
		userAgent = userAgent[:maxUserSessionUserAgentBytes]
		for !utf8.ValidString(userAgent) {
			userAgent = userAgent[:len(userAgent)-1]
		}
	}
	return model.UserSession{
		UserID:             userID,
		Source:             "local",
		AuthMethod:         "password",
		TokenHash:          model.HashSessionToken(token),
		IPAddress:          middleware.ClientIP(r),
		UserAgent:          userAgent,
		StartedAt:          startedAt,
		LastActiveAt:       startedAt,
		ExpiresAt:          expiresAt,
		MustChangePassword: mustChangePassword,
	}
}

type identityTokenResponse struct {
	Token     string     `json:"token"`
	ExpiresAt time.Time  `json:"expires_at"`
	User      model.User `json:"user"`
}

type registrationRequest struct {
	Username  string `json:"username"`
	Email     string `json:"email"`
	Password  string `json:"password"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

func Login(cfg *config.Config, db *gorm.DB, exporters ...*metrics.Exporter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		db = db.Session(&gorm.Session{NewDB: true, Context: r.Context()})
		authStatus := "failed"
		defer func() {
			if r.Method == http.MethodPost && len(exporters) > 0 {
				exporters[0].RecordAuthAttempt("password", authStatus)
			}
		}()
		var request struct {
			Identity string `json:"identity"`
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid identity and password are required", nil)
			return
		}
		identity := model.NormalizePublicName(request.Identity)
		if identity == "" {
			identity = model.NormalizePublicName(request.Username)
		}
		if identity == "" {
			identity = strings.ToLower(strings.TrimSpace(request.Email))
		}
		if identity == "" || request.Password == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid identity and password are required", nil)
			return
		}
		var user model.User
		if err := db.Where("username = ? OR email = ?", identity, identity).First(&user).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			var admin model.ServerAdmin
			if db.Where("username = ?", identity).First(&admin).Error != nil || !admin.IsActive || admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) || admin.CheckPassword(request.Password) != nil {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid identity or password", nil)
				return
			}
			if err := markAdminPasswordChangeRequired(cfg, db, &admin); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
				return
			}
			var totp model.TOTPSecret
			if err := db.Where("user_type = ? AND user_id = ? AND state = ?", "server_admin", admin.ID, "active").First(&totp).Error; err == nil {
				partialToken, err := model.CreatePartialSession(db, "server_admin", admin.ID)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to continue authentication", nil)
					return
				}
				authStatus = "success"
				writeSuccess(w, r, http.StatusOK, map[string]any{"requires_2fa": true, "partial_token": partialToken})
				return
			} else if !errors.Is(err, gorm.ErrRecordNotFound) {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
				return
			}
			if admin.MustChangePassword {
				writeRestrictedAPIAuthentication(w, r, cfg, db, "server_admin", admin.ID)
				return
			}
			token, err := model.GenerateTokenForRole(model.RoleAdmin)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a session", nil)
				return
			}
			expires := time.Now().UTC().Add(24 * time.Hour)
			apiToken := model.ServerAdminAPIToken{AdminID: admin.ID, Name: "Login", TokenHash: model.HashToken(token), Prefix: token[:8], Scopes: model.ScopeGlobal, IsActive: true, ExpiresAt: &expires}
			now := time.Now().UTC()
			admin.FailedLogins, admin.LockedUntil, admin.LastLogin = 0, nil, &now
			if err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Create(&apiToken).Error; err != nil {
					return err
				}
				return tx.Save(&admin).Error
			}); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create a session", nil)
				return
			}
			authStatus = "success"
			writeSuccess(w, r, http.StatusOK, map[string]any{"token": token, "expires_at": expires, "username": admin.Username})
			return
		} else if err != nil {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid identity or password", nil)
			return
		}
		if !user.IsActive || user.IsLocked() || user.Status != "" && user.Status != "active" {
			_ = db.Create(&model.UserActivity{UserID: user.ID, EventType: "login", OccurredAt: time.Now().UTC(), Result: "failure"}).Error
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid identity or password", nil)
			return
		}
		previousHash := user.PasswordHash
		if err := user.CheckPassword(request.Password); err != nil {
			_ = user.IncrementFailedLogins(db)
			_ = db.Create(&model.UserActivity{UserID: user.ID, EventType: "login", OccurredAt: time.Now().UTC(), Result: "failure"}).Error
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid identity or password", nil)
			return
		}
		if err := markUserPasswordChangeRequired(cfg, db, &user); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
			return
		}
		var totp model.TOTPSecret
		if err := db.Where("user_type = ? AND user_id = ? AND state = ?", "user", user.ID, "active").First(&totp).Error; err == nil {
			if user.PasswordHash != previousHash {
				if err := db.Model(&user).Update("password_hash", user.PasswordHash).Error; err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
					return
				}
			}
			if err := user.ResetFailedLogins(db); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
				return
			}
			partialToken, err := model.CreatePartialSession(db, "user", user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to continue authentication", nil)
				return
			}
			authStatus = "success"
			writeSuccess(w, r, http.StatusOK, map[string]any{"requires_2fa": true, "partial_token": partialToken})
			return
		} else if err != gorm.ErrRecordNotFound {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
			return
		}
		if user.MustChangePassword {
			writeRestrictedAPIAuthentication(w, r, cfg, db, "user", user.ID)
			return
		}
		if user.PasswordHash != previousHash {
			if err := db.Model(&user).Update("password_hash", user.PasswordHash).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
				return
			}
		}
		if err := user.ResetFailedLogins(db); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to authenticate", nil)
			return
		}
		token, err := model.GenerateUserToken()
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create API token", nil)
			return
		}
		now := time.Now().UTC()
		expires := now.Add(24 * time.Hour)
		apiToken := model.Token{UserID: user.ID, Name: "login", TokenHash: model.HashToken(token), Prefix: token[:8], Scopes: model.ScopeGlobal, IsActive: true, ExpiresAt: &expires}
		if err := db.Create(&apiToken).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to create session", nil)
			return
		}
		_ = db.Create(&model.UserActivity{UserID: user.ID, EventType: "login", OccurredAt: now, Result: "success"}).Error
		authStatus = "success"
		writeSuccess(w, r, http.StatusOK, identityTokenResponse{Token: token, ExpiresAt: expires, User: user})
	}
}

func Register(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !cfg.Users.Enabled || cfg.Users.RegistrationMode == "private" {
			http.NotFound(w, r)
			return
		}
		var request registrationRequest
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Registration details are invalid", nil)
			return
		}
		user, status, code, message := createRegisteredUser(cfg, db, r, request)
		if status != 0 {
			writeError(w, r, status, code, message, nil)
			return
		}
		writeSuccess(w, r, http.StatusCreated, map[string]any{"id": user.ID, "username": user.Username, "email": maskEmail(user.Email), "status": user.Status})
	}
}

func ServerRegistrationPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "auth_register.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !cfg.Users.Enabled || cfg.Users.RegistrationMode == "private" {
			http.NotFound(w, r)
			return
		}
		if parseErr != nil {
			http.Error(w, "Registration page unavailable", http.StatusInternalServerError)
			return
		}
		view := newAuthPageView(cfg, r, "auth.pages.register_title", "auth.pages.register_description")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if r.Method == http.MethodGet {
				_ = executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description))
			}
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Registration details are invalid", http.StatusBadRequest)
			return
		}
		user, status, code, message := createRegisteredUser(cfg, db, r, registrationRequest{Username: r.FormValue("username"), Email: r.FormValue("email"), Password: r.FormValue("password")})
		if status != 0 {
			view.Error = registrationErrorMessage(view.Language, code, message)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(status)
			_ = executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description))
			return
		}
		notice := "registered"
		if user.Status == "pending_verification" {
			notice = "verification-sent"
		}
		http.Redirect(w, r, view.BaseURL+"/server/auth/login?notice="+notice, http.StatusSeeOther)
	}
}

func registrationErrorMessage(language, code, message string) string {
	key := "auth.pages.registration_failed"
	switch code {
	case "ACCOUNT_EXISTS":
		key = "auth.pages.registration_exists"
	case "INVALID_PASSWORD":
		key = "auth.pages.password_policy_error"
	case "INVALID_REQUEST":
		if strings.Contains(message, "domain") {
			key = "auth.pages.registration_domain_error"
		} else {
			key = "auth.pages.registration_details_error"
		}
	}
	return i18n.Translate(language, key)
}

func createRegisteredUser(cfg *config.Config, db *gorm.DB, r *http.Request, request registrationRequest) (model.User, int, string, string) {
	request.Username = model.NormalizePublicName(request.Username)
	request.Email = strings.ToLower(strings.TrimSpace(request.Email))
	address, addressErr := mail.ParseAddress(request.Email)
	if model.IsReservedPublicName(request.Username) {
		return model.User{}, http.StatusConflict, "ACCOUNT_EXISTS", "Username or email address is already registered"
	}
	if !model.PublicNameSyntaxValid(request.Username) {
		return model.User{}, http.StatusBadRequest, "INVALID_REQUEST", "A valid username and email address are required"
	}
	if addressErr != nil || address.Address != request.Email {
		return model.User{}, http.StatusBadRequest, "INVALID_REQUEST", "A valid username and email address are required"
	}
	domain := strings.ToLower(strings.TrimSuffix(address.Address[strings.LastIndex(address.Address, "@")+1:], "."))
	for _, blocked := range cfg.Users.BlockedEmailDomains {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(blocked), "."), domain) {
			return model.User{}, http.StatusBadRequest, "INVALID_REQUEST", "Email domain is not allowed"
		}
	}
	if len(cfg.Users.AllowedEmailDomains) > 0 {
		allowed := false
		for _, candidate := range cfg.Users.AllowedEmailDomains {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(candidate), "."), domain) {
				allowed = true
				break
			}
		}
		if !allowed {
			return model.User{}, http.StatusBadRequest, "INVALID_REQUEST", "Email domain is not allowed"
		}
	}
	var existing int64
	if err := db.Model(&model.User{}).Where("LOWER(username) = ? OR email = ?", request.Username, request.Email).Count(&existing).Error; err != nil {
		return model.User{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to register account"
	}
	var organizationCount int64
	if err := db.Model(&model.Organization{}).Where("LOWER(name) = ?", request.Username).Count(&organizationCount).Error; err != nil {
		return model.User{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to register account"
	}
	if existing != 0 || organizationCount != 0 {
		return model.User{}, http.StatusConflict, "ACCOUNT_EXISTS", "Username or email address is already registered"
	}
	verificationRequired := cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled
	var rawToken string
	var verificationURL string
	if verificationRequired {
		_, ok := activationURLOrigin(cfg, r)
		if ok {
			token := make([]byte, 32)
			if _, err := rand.Read(token); err != nil {
				return model.User{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to register account"
			}
			rawToken = hex.EncodeToString(token)
			verificationURL = (&PublicPages{cfg: cfg}).buildURL(r, "/server/auth/verify/"+rawToken)
		} else {
			verificationRequired = false
		}
	}
	status := "active"
	if verificationRequired {
		status = "pending_verification"
	}
	user := model.User{Username: request.Username, Email: request.Email, FirstName: strings.TrimSpace(request.FirstName), LastName: strings.TrimSpace(request.LastName), Role: model.RoleUser, IsActive: !verificationRequired, EmailVerified: !verificationRequired, Status: status, Theme: "dark"}
	if err := model.ValidatePasswordPolicy(request.Password, model.PasswordPolicyFromConfig(cfg)); err != nil {
		return model.User{}, http.StatusBadRequest, "INVALID_PASSWORD", err.Error()
	}
	if err := user.SetPassword(request.Password); err != nil {
		return model.User{}, http.StatusBadRequest, "INVALID_PASSWORD", err.Error()
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		if rawToken == "" {
			return nil
		}
		digest := sha256.Sum256([]byte(rawToken))
		return tx.Create(&model.EmailVerification{TokenHash: hex.EncodeToString(digest[:]), UserType: "user", UserID: user.ID, Email: user.Email, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(cfg.Auth.EmailVerifyTTL)}).Error
	})
	if err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			return model.User{}, http.StatusConflict, "ACCOUNT_EXISTS", "Username or email address is already registered"
		}
		return model.User{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to register account"
	}
	if rawToken != "" {
		if err := sendVerificationEmail(cfg, user.Email, verificationURL); err != nil {
			now := time.Now().UTC()
			if err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Model(&user).Updates(map[string]any{"email_verified": true, "is_active": true, "status": "active"}).Error; err != nil {
					return err
				}
				return tx.Model(&model.EmailVerification{}).Where("user_type = ? AND user_id = ? AND verified_at IS NULL", "user", user.ID).Update("verified_at", now).Error
			}); err != nil {
				return model.User{}, http.StatusInternalServerError, "SERVER_ERROR", "Unable to register account"
			}
			user.EmailVerified, user.IsActive, user.Status = true, true, "active"
		}
	}
	return user, 0, "", ""
}

func VerifyEmailAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Token string `json:"token"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || !consumeEmailVerification(db, request.Token) {
			writeError(w, r, http.StatusBadRequest, "INVALID_VERIFICATION_TOKEN", "Verification token is invalid", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"verified": true})
	}
}

func VerifyEmailPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "auth_verify.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if parseErr != nil {
			http.Error(w, "Verification page unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		token := chi.URLParam(r, "token")
		if r.Method == http.MethodPost {
			if !emailVerificationAvailable(db, token) || !consumeEmailVerification(db, token) {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login?verified=1"), http.StatusSeeOther)
			return
		}
		if !emailVerificationAvailable(db, token) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			view := newAuthPageView(cfg, r, "auth.pages.verify_title", "auth.pages.verify_description")
			view.Token = token
			_ = executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, view.Title, view.Description))
		}
	}
}

func consumeEmailVerification(db *gorm.DB, token string) bool {
	hash, ok := emailVerificationTokenHash(token)
	if !ok {
		return false
	}
	now := time.Now().UTC()
	return db.Transaction(func(tx *gorm.DB) error {
		var verification model.EmailVerification
		if err := tx.Where("token_hash = ? AND user_type IN ? AND verified_at IS NULL AND expires_at > ?", hash, []string{"user", "user_email_change", "user_notification_email", "admin"}, now).First(&verification).Error; err != nil {
			return err
		}
		result := tx.Model(&model.EmailVerification{}).Where("id = ? AND verified_at IS NULL AND expires_at > ?", verification.ID, now).Update("verified_at", now)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		switch verification.UserType {
		case "user":
			result = tx.Model(&model.User{}).Where("id = ? AND email = ? AND status = ?", verification.UserID, verification.Email, "pending_verification").Updates(map[string]any{"email_verified": true, "is_active": true, "status": "active"})
		case "user_email_change":
			result = tx.Model(&model.User{}).Where("id = ?", verification.UserID).Updates(map[string]any{"email": verification.Email, "email_verified": true})
		case "user_notification_email":
			result = tx.Model(&model.User{}).Where("id = ?", verification.UserID).Updates(map[string]any{"notification_email": verification.Email, "notification_email_verified": true})
		case "admin":
			field := "email"
			verifiedField := "email_verified"
			if verification.Purpose == "notification" {
				field = "notification_email"
				verifiedField = "notification_email_verified"
			} else if err := ensureAdminEmailAvailable(tx, verification.Email, verification.UserID); err != nil {
				return err
			}
			result = tx.Model(&model.ServerAdmin{}).Where("id = ?", verification.UserID).Updates(map[string]any{field: verification.Email, verifiedField: true})
		default:
			return gorm.ErrRecordNotFound
		}
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		return nil
	}) == nil
}

func emailVerificationAvailable(db *gorm.DB, token string) bool {
	hash, ok := emailVerificationTokenHash(token)
	if !ok {
		return false
	}
	var count int64
	if err := db.Model(&model.EmailVerification{}).Where("token_hash = ? AND user_type IN ? AND verified_at IS NULL AND expires_at > ?", hash, []string{"user", "user_email_change", "user_notification_email", "admin"}, time.Now().UTC()).Count(&count).Error; err != nil {
		return false
	}
	return count == 1
}

func emailVerificationTokenHash(token string) (string, bool) {
	if len(token) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(token); err != nil {
		return "", false
	}
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:]), true
}

func RefreshToken(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Token string `json:"token"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || request.Token == "" {
			writeError(w, r, http.StatusUnauthorized, "INVALID_TOKEN", "A valid session token is required", nil)
			return
		}
		claims := &middleware.Claims{}
		parsed, err := jwt.ParseWithClaims(request.Token, claims, func(token *jwt.Token) (any, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, errors.New("unexpected signing method")
			}
			return []byte(cfg.Security.JWTSecret), nil
		})
		if err != nil || !parsed.Valid || claims.Type != "session" {
			writeError(w, r, http.StatusUnauthorized, "INVALID_TOKEN", "A valid session token is required", nil)
			return
		}
		var user model.User
		if err := db.First(&user, claims.UserID).Error; err != nil || !user.IsActive || user.IsLocked() || user.Status != "" && user.Status != "active" {
			writeError(w, r, http.StatusUnauthorized, "INVALID_TOKEN", "A valid session token is required", nil)
			return
		}
		var currentSession model.UserSession
		if err := db.Where("user_id = ? AND token_hash = ? AND revoked_at IS NULL AND expires_at > ?", user.ID, model.HashSessionToken(request.Token), time.Now().UTC()).First(&currentSession).Error; err != nil {
			writeError(w, r, http.StatusUnauthorized, "INVALID_TOKEN", "A valid session token is required", nil)
			return
		}
		token, err := middleware.GenerateJWT(&user, cfg, "session", 0)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to refresh session", nil)
			return
		}
		now := time.Now().UTC()
		if err := db.Transaction(func(tx *gorm.DB) error {
			result := tx.Model(&model.UserSession{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?", currentSession.ID, user.ID, now).Update("revoked_at", now)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return gorm.ErrRecordNotFound
			}
			refreshedSession := newUserSessionRecord(r, user.ID, token, now, now.Add(cfg.Security.JWTExpiration), currentSession.MustChangePassword)
			refreshedSession.IPAddress = currentSession.IPAddress
			refreshedSession.UserAgent = currentSession.UserAgent
			refreshedSession.Location = currentSession.Location
			if err := tx.Create(&refreshedSession).Error; err != nil {
				return err
			}
			return nil
		}); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				writeError(w, r, http.StatusUnauthorized, "INVALID_TOKEN", "A valid session token is required", nil)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to refresh session", nil)
			}
			return
		}
		writeSuccess(w, r, http.StatusOK, identityTokenResponse{Token: token, ExpiresAt: time.Now().Add(cfg.Security.JWTExpiration).UTC(), User: user})
	}
}

func GetCurrentUser(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var current model.User
		if err := db.First(&current, user.ID).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, current)
	}
}

func UpdateCurrentUser(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var request struct {
			FirstName string `json:"first_name"`
			LastName  string `json:"last_name"`
			Theme     string `json:"theme"`
		}
		if decodeIdentityRequest(w, r, &request) != nil || (request.Theme != "" && request.Theme != "dark" && request.Theme != "light" && request.Theme != "auto") {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Profile fields are invalid", nil)
			return
		}
		updates := map[string]any{"first_name": strings.TrimSpace(request.FirstName), "last_name": strings.TrimSpace(request.LastName)}
		if request.Theme != "" {
			updates["theme"] = request.Theme
		}
		if err := db.Model(&model.User{}).Where("id = ?", user.ID).Updates(updates).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update account", nil)
			return
		}
		var current model.User
		if err := db.First(&current, user.ID).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read account", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, current)
	}
}

func ChangePassword(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var request struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
			ConfirmPassword string `json:"confirm_password"`
		}
		if decodeIdentityRequest(w, r, &request) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Password fields are required", nil)
			return
		}
		if request.NewPassword != request.ConfirmPassword {
			writeError(w, r, http.StatusBadRequest, "INVALID_PASSWORD", "New password confirmation does not match", nil)
			return
		}
		err := model.ChangeUserPasswordWithPolicy(db, user.ID, request.CurrentPassword, request.NewPassword, model.PasswordPolicyFromConfig(cfg))
		if errors.Is(err, model.ErrInvalidCurrentPassword) {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
			return
		}
		if errors.Is(err, model.ErrInvalidNewPassword) {
			writeError(w, r, http.StatusBadRequest, "INVALID_PASSWORD", model.PasswordPolicyErrorMessage(err), nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to change password", nil)
			return
		}
		setPasswordRevocationHeaders(w)
		writeSuccess(w, r, http.StatusOK, map[string]string{"message": "Password changed"})
	}
}

func GetUser(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current := middleware.GetUserFromContext(r.Context())
		id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusBadRequest, "INVALID_USER_ID", "User identifier is invalid", nil)
			return
		}
		if current == nil || (current.ID != uint(id) && !current.IsAdmin()) {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Access to this account is denied", nil)
			return
		}
		var user model.User
		if err := db.First(&user, id).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User does not exist", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, user)
	}
}

func decodeIdentityRequest(w http.ResponseWriter, r *http.Request, target any) error {
	if r.Body == nil {
		return io.EOF
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxIdentityRequestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON value")
	}
	return nil
}
