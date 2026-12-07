package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
)

// UserContextKey is the context key for the authenticated user
type contextKey string

const UserContextKey contextKey = "user"

const UserSessionCookie = "user_session"

type notificationSummaryContextKey struct{}
type displayFormatContextKey struct{}

type DisplayFormatPreference struct {
	DateFormat string
	TimeFormat string
}

func GetDisplayFormatPreference(ctx context.Context) DisplayFormatPreference {
	preference, ok := ctx.Value(displayFormatContextKey{}).(DisplayFormatPreference)
	if !ok {
		return DisplayFormatPreference{DateFormat: "auto", TimeFormat: "auto"}
	}
	return preference
}

func withUserDisplayFormat(ctx context.Context, db *gorm.DB, userID uint) context.Context {
	preference := DisplayFormatPreference{DateFormat: "auto", TimeFormat: "auto"}
	if db != nil && userID != 0 {
		var stored model.UserPreference
		err := db.Select("date_format", "time_format").Where("user_id = ?", userID).First(&stored).Error
		if err == nil {
			preference.DateFormat, preference.TimeFormat = stored.DateFormat, stored.TimeFormat
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			logrus.WithError(err).Warn("could not load account date and time preferences")
		}
	}
	return context.WithValue(ctx, displayFormatContextKey{}, preference)
}

type NotificationSummary struct {
	Notifications []NotificationSummaryItem
	Count         int64
	CenterPath    string
	ReadAllPath   string
}

type NotificationSummaryItem struct {
	ID        uint
	Title     string
	Message   string
	Severity  string
	Link      string
	Read      bool
	Timestamp string
}

func GetNotificationSummary(ctx context.Context) (NotificationSummary, bool) {
	summary, ok := ctx.Value(notificationSummaryContextKey{}).(NotificationSummary)
	return summary, ok
}

func withUserNotificationSummary(ctx context.Context, r *http.Request, cfg *config.Config, db *gorm.DB, user *model.User) context.Context {
	var summary NotificationSummary
	summary.CenterPath = "/users/notifications"
	summary.ReadAllPath = summary.CenterPath + "/read-all"
	if user == nil || user.ID == 0 || db == nil {
		return ctx
	}
	userID := user.ID
	language := "en"
	serverTimezone := "America/New_York"
	if cfg != nil {
		if cfg.I18n.DefaultLanguage != "" {
			language = cfg.I18n.DefaultLanguage
		}
		if cfg.Server.Timezone != "" {
			serverTimezone = cfg.Server.Timezone
		}
	}
	language = i18n.LangFromRequestWithDefault(r, language)
	preference := GetDisplayFormatPreference(ctx)
	now := time.Now().UTC()
	db.Model(&model.Notification{}).Where("user_id = ? AND is_read = ? AND (expires_at IS NULL OR expires_at > ?)", userID, false, now).Count(&summary.Count)
	var rows []model.Notification
	db.Where("user_id = ? AND (expires_at IS NULL OR expires_at > ?)", userID, now).Order("created_at DESC, id DESC").Limit(5).Find(&rows)
	for _, row := range rows {
		summary.Notifications = append(summary.Notifications, NotificationSummaryItem{ID: row.ID, Title: row.Title, Message: row.Message, Severity: row.Severity, Link: row.Link, Read: row.IsRead, Timestamp: i18n.FormatTimeForRequestWithPreferences(row.CreatedAt, language, user.Timezone, IsTorRequest(r), preference.DateFormat, preference.TimeFormat, serverTimezone)})
	}
	return context.WithValue(ctx, notificationSummaryContextKey{}, summary)
}

// Claims represents JWT claims for authentication
type Claims struct {
	UserID   uint   `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	TokenID  uint   `json:"token_id,omitempty"` // For API tokens
	Type     string `json:"type"`               // "session", "api", "docker"
	jwt.RegisteredClaims
}

// Authenticate middleware validates JWT tokens and sets user context
func Authenticate(cfg *config.Config, db *gorm.DB, exporters ...*metrics.Exporter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, err := authenticateRequest(r, cfg, db)
			recordAuthenticationAttempt(exporters, r, err)
			if err != nil {
				logrus.WithError(err).Warn("Authentication failed")
				http.Error(w, `{"error":{"code":"UNAUTHORIZED","message":"Authentication required"}}`, http.StatusUnauthorized)
				return
			}
			if !authorizeUserTokenRequest(w, r, cfg, db) {
				return
			}

			// Set user in context
			ctx := context.WithValue(r.Context(), UserContextKey, user)
			if !strings.HasPrefix(r.URL.Path, "/api/") {
				ctx = withUserDisplayFormat(ctx, db, user.ID)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// OptionalAuth middleware attempts authentication but allows unauthenticated requests
func OptionalAuth(cfg *config.Config, db *gorm.DB, exporters ...*metrics.Exporter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user, err := authenticateRequest(r, cfg, db)
			recordAuthenticationAttempt(exporters, r, err)
			if err == nil && user != nil {
				if !authorizeUserTokenRequest(w, r, cfg, db) {
					return
				}
				// Set user in context if authentication succeeded
				ctx := context.WithValue(r.Context(), UserContextKey, user)
				if (r.Method == http.MethodGet || r.Method == http.MethodHead) && !strings.HasPrefix(r.URL.Path, "/api/") {
					ctx = withUserDisplayFormat(ctx, db, user.ID)
					ctx = withUserNotificationSummary(ctx, r, cfg, db, user)
				}
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			// Continue without authentication
			next.ServeHTTP(w, r)
		})
	}
}

// PasswordChangeGate makes restricted sessions usable only for logout and
// the forced password-change endpoint.
func PasswordChangeGate(db *gorm.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !restrictedPasswordSession(r, db) || passwordChangeAllowedRequest(r) {
				next.ServeHTTP(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("{\"error\":{\"code\":\"PASSWORD_CHANGE_REQUIRED\",\"message\":\"Update your password before continuing\"}}\n"))
				return
			}
			http.Redirect(w, r, "/server/auth/password/change-required", http.StatusSeeOther)
		})
	}
}

func restrictedPasswordSession(r *http.Request, db *gorm.DB) bool {
	if db == nil {
		return false
	}
	credential := ""
	if cookie, err := r.Cookie(UserSessionCookie); err == nil {
		credential = cookie.Value
	}
	if cookie, err := r.Cookie(AdminSessionCookie); err == nil && credential == "" {
		credential = cookie.Value
	}
	if credential == "" {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			credential = parts[1]
		}
	}
	if credential == "" {
		return false
	}
	hash := model.HashSessionToken(credential)
	now := time.Now().UTC()
	var userSession model.UserSession
	if db.Where("token_hash = ? AND revoked_at IS NULL", hash).First(&userSession).Error == nil && userSession.ExpiresAt.After(now) {
		var user model.User
		if db.Select("must_change_password").First(&user, userSession.UserID).Error == nil {
			return userSession.MustChangePassword || user.MustChangePassword
		}
	}
	var adminSession model.AdminSession
	if db.Where("token_hash = ?", hash).First(&adminSession).Error == nil && adminSession.IsValid(now) {
		var admin model.ServerAdmin
		if db.Select("must_change_password").First(&admin, adminSession.AdminID).Error == nil {
			return adminSession.MustChangePassword || admin.MustChangePassword
		}
	}
	return false
}

func passwordChangeAllowedRequest(r *http.Request) bool {
	path := r.URL.Path
	if path == "/server/auth/logout" {
		return r.Method == http.MethodPost
	}
	if path == "/server/auth/password/change-required" {
		return r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPost
	}
	return strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/auth/password/change-required") && r.Method == http.MethodPost
}

func authorizeUserTokenRequest(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB) bool {
	if cfg != nil && r.Method == http.MethodPost && strings.TrimSuffix(r.URL.Path, "/") == "/api/"+cfg.Server.APIVersion+"/server/auth/logout" {
		return true
	}
	credential := ""
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && strings.HasPrefix(parts[1], "usr_") {
		credential = parts[1]
	} else if _, password, ok := r.BasicAuth(); ok && strings.HasPrefix(password, "usr_") {
		credential = password
	}
	if credential == "" {
		return true
	}
	var token model.Token
	if err := db.Select("scopes").Where("token_hash = ?", model.HashToken(credential)).First(&token).Error; err != nil {
		http.Error(w, `{"error":{"code":"UNAUTHORIZED","message":"Authentication required"}}`, http.StatusUnauthorized)
		return false
	}
	if tokenAllowsRequest(token.GetScopesArray(), r.Method, r.URL.Path, cfg.Server.AdminPath, true) {
		return true
	}
	writeInsufficientScope(w, r)
	return false
}

func writeInsufficientScope(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Authorization")), "bearer ") {
		w.Header().Set("WWW-Authenticate", "Bearer error=\"insufficient_scope\"")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"INSUFFICIENT_SCOPE","message":"The token does not grant access to this operation"}}`))
		return
	}
	http.Error(w, "Token scope does not permit this operation", http.StatusForbidden)
}

func tokenAllowsRequest(scopes []string, method, path, adminPath string, denyAdminRoute bool) bool {
	readMethod := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	has := func(wanted string) bool {
		for _, scope := range scopes {
			if scope == wanted {
				return true
			}
		}
		return false
	}
	adminRoute := adminPath != "" && (strings.Contains(path, "/server/"+adminPath+"/") || strings.HasSuffix(path, "/server/"+adminPath))
	if denyAdminRoute && adminRoute {
		return false
	}
	if has(model.ScopeGlobal) {
		return true
	}
	if has(model.ScopeAgent) {
		return strings.Contains(path, "/agents/") || strings.HasSuffix(path, "/agents")
	}
	if (has(model.ScopeRead) || has(model.ScopeAPIReadonly)) && readMethod {
		return readMethod
	}
	if has(model.ScopeReadWrite) {
		return method != http.MethodDelete
	}
	registryRoute := strings.Contains(path, "/registr")
	organizationRoute := strings.Contains(path, "/organization") || strings.Contains(path, "/org/") || strings.Contains(path, "/orgs/")
	if has(model.ScopeRegistryAdmin) && registryRoute {
		return true
	}
	if has(model.ScopeOrgAdmin) && organizationRoute {
		return true
	}
	if has(model.ScopeRegistryWrite) && registryRoute && method != http.MethodDelete && !readMethod {
		return !readMethod && method != http.MethodDelete
	}
	if has(model.ScopeOrgWrite) && organizationRoute && method != http.MethodDelete && !readMethod {
		return !readMethod && method != http.MethodDelete
	}
	if has(model.ScopeRegistryRead) && registryRoute && readMethod || has(model.ScopeOrgRead) && organizationRoute && readMethod {
		return true
	}
	if has(model.ScopeUserProfile) {
		profileRoute := strings.HasSuffix(path, "/users") || strings.HasSuffix(path, "/users/me")
		settingsRoute := strings.HasSuffix(path, "/users/settings")
		avatarRoute := strings.HasSuffix(path, "/users/avatar")
		if profileRoute {
			return readMethod || method == http.MethodPatch || method == http.MethodPut
		}
		if avatarRoute {
			return readMethod || method == http.MethodPost || method == http.MethodPatch || method == http.MethodDelete
		}
		if settingsRoute {
			return readMethod || method == http.MethodPatch
		}
	}
	return false
}

func recordAuthenticationAttempt(exporters []*metrics.Exporter, r *http.Request, err error) {
	if len(exporters) == 0 {
		return
	}
	method := "api_token"
	if r.Header.Get("Authorization") == "" {
		if _, _, ok := r.BasicAuth(); !ok {
			return
		}
		method = "password"
	}
	status := "success"
	if err != nil {
		status = "failed"
	}
	exporters[0].RecordAuthAttempt(method, status)
}

// RequireAdmin middleware ensures the user has admin role
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := GetUserFromContext(r.Context())
		if user == nil {
			http.Error(w, `{"error":{"code":"UNAUTHORIZED","message":"Authentication required"}}`, http.StatusUnauthorized)
			return
		}

		if !user.IsAdmin() {
			http.Error(w, `{"error":{"code":"FORBIDDEN","message":"Admin access required"}}`, http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// authenticateRequest extracts and validates authentication credentials from request
func authenticateRequest(r *http.Request, cfg *config.Config, db *gorm.DB) (*model.User, error) {
	// Try Bearer token authentication first
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		if cookie, err := r.Cookie(UserSessionCookie); err == nil && cookie.Value != "" {
			authHeader = "Bearer " + cookie.Value
		}
	}
	if authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 && strings.ToLower(parts[0]) == "bearer" {
			if strings.HasPrefix(parts[1], "usr_") {
				return validateAPIToken(parts[1], cfg, db)
			}
			return validateBearerToken(parts[1], cfg, db)
		}
	}

	// Try Docker Registry basic auth (used by docker client)
	username, password, ok := r.BasicAuth()
	if ok {
		return validateBasicAuth(username, password, cfg, db)
	}

	return nil, fmt.Errorf("no valid authentication credentials provided")
}

// validateBearerToken validates a JWT bearer token
func validateBearerToken(tokenString string, cfg *config.Config, db *gorm.DB) (*model.User, error) {
	// Parse and validate JWT token
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		// Verify signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(cfg.Security.JWTSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Check token expiration
	if claims.ExpiresAt != nil && claims.ExpiresAt.Before(time.Now()) {
		return nil, fmt.Errorf("token expired")
	}

	// Load user from database
	var user model.User
	if err := db.First(&user, claims.UserID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, fmt.Errorf("user not found")
		}
		return nil, fmt.Errorf("database error: %w", err)
	}

	// Check if user is active
	if !user.IsActive {
		return nil, fmt.Errorf("user account is inactive")
	}
	if user.Status != "" && user.Status != "active" {
		return nil, fmt.Errorf("user account is inactive")
	}

	// Check if user is locked
	if user.IsLocked() {
		return nil, fmt.Errorf("user account is locked")
	}
	if claims.Type == "session" {
		now := time.Now().UTC()
		result := db.Model(&model.UserSession{}).Where("token_hash = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?", model.HashSessionToken(tokenString), user.ID, now).Update("last_active_at", now)
		if result.Error != nil || result.RowsAffected != 1 {
			return nil, fmt.Errorf("session revoked or expired")
		}
		_ = db.Create(&model.UserActivity{UserID: user.ID, EventType: "api", OccurredAt: now, Result: "success"}).Error
	}

	// If this is an API token, verify it still exists and is valid
	if claims.TokenID > 0 {
		var apiToken model.Token
		if err := db.First(&apiToken, claims.TokenID).Error; err != nil {
			return nil, fmt.Errorf("api token not found or revoked")
		}
		if !apiToken.IsValid() {
			return nil, fmt.Errorf("api token not found or revoked")
		}

		if err := apiToken.RecordUsage(db); err != nil {
			return nil, fmt.Errorf("record token usage: %w", err)
		}
	}

	return &user, nil
}

// validateBasicAuth validates username/password authentication (for Docker registry)
func validateBasicAuth(username, password string, cfg *config.Config, db *gorm.DB) (*model.User, error) {
	// First try API token authentication (username can be token name, password is token value)
	user, err := validateAPIToken(password, cfg, db)
	if err == nil {
		return user, nil
	}

	// Fall back to username/password authentication
	var user2 model.User
	if err := db.Where("username = ? OR email = ?", username, username).First(&user2).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, fmt.Errorf("invalid credentials")
		}
		return nil, fmt.Errorf("database error: %w", err)
	}

	// Check if user is active
	if !user2.IsActive {
		return nil, fmt.Errorf("user account is inactive")
	}

	// Check if user is locked
	if user2.IsLocked() {
		return nil, fmt.Errorf("user account is locked")
	}

	// Verify password and replace a legacy bcrypt hash after successful use.
	previousHash := user2.PasswordHash
	if err := user2.CheckPassword(password); err != nil {
		// Increment failed login counter
		if err := user2.IncrementFailedLogins(db); err != nil {
			return nil, fmt.Errorf("record failed login: %w", err)
		}
		return nil, fmt.Errorf("invalid credentials")
	}
	if user2.PasswordHash != previousHash {
		if err := db.Model(&user2).Update("password_hash", user2.PasswordHash).Error; err != nil {
			return nil, fmt.Errorf("upgrade password hash: %w", err)
		}
	}

	// Reset failed login counter on successful login
	if err := user2.ResetFailedLogins(db); err != nil {
		return nil, fmt.Errorf("reset failed login counter: %w", err)
	}

	return &user2, nil
}

// validateAPIToken validates an API token
func validateAPIToken(tokenString string, cfg *config.Config, db *gorm.DB) (*model.User, error) {
	var apiToken model.Token
	if err := db.Where("token_hash = ?", model.HashToken(tokenString)).First(&apiToken).Error; err != nil {
		return nil, fmt.Errorf("invalid token")
	}
	if !apiToken.IsActive {
		return nil, fmt.Errorf("token revoked")
	}

	// Check if token is expired
	if apiToken.ExpiresAt != nil && apiToken.ExpiresAt.Before(time.Now()) {
		return nil, fmt.Errorf("token expired")
	}

	// Load user
	var user model.User
	if err := db.First(&user, apiToken.UserID).Error; err != nil {
		return nil, fmt.Errorf("user not found")
	}

	// Check if user is active
	if !user.IsActive {
		return nil, fmt.Errorf("user account is inactive")
	}
	if user.IsLocked() {
		return nil, fmt.Errorf("user account is locked")
	}

	// Update last used timestamp
	now := time.Now()
	apiToken.LastUsed = &now
	if err := apiToken.RecordUsage(db); err != nil {
		return nil, fmt.Errorf("record token usage: %w", err)
	}

	return &user, nil
}

// GetUserFromContext retrieves the authenticated user from request context
func GetUserFromContext(ctx context.Context) *model.User {
	user, ok := ctx.Value(UserContextKey).(*model.User)
	if !ok {
		return nil
	}
	return user
}

// GenerateJWT generates a JWT token for a user
func GenerateJWT(user *model.User, cfg *config.Config, tokenType string, tokenID uint) (string, error) {
	jwtID := make([]byte, 16)
	if _, err := rand.Read(jwtID); err != nil {
		return "", fmt.Errorf("generate token id: %w", err)
	}
	now := time.Now()
	expiresAt := now.Add(cfg.Security.JWTExpiration)

	claims := &Claims{
		UserID:   user.ID,
		Username: user.Username,
		Role:     user.Role,
		TokenID:  tokenID,
		Type:     tokenType,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			Issuer:    "casreg",
			Subject:   user.Username,
			ID:        hex.EncodeToString(jwtID),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(cfg.Security.JWTSecret))
}
