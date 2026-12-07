package handler

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const setupProgressID uint = 1

type setupPageData struct {
	Step                int
	AdminPath           string
	Language            string
	Dir                 string
	Theme               string
	NextTheme           string
	CSRF                string
	SetupToken          string
	Error               string
	Username            string
	Email               string
	EmailVerified       bool
	EmailDelivery       string
	GeneratedPassword   string
	APIToken            string
	ApplicationName     string
	Domain              string
	Mode                string
	Timezone            string
	BackupPassword      string
	TOTPSecret          string
	TOTPQRCode          string
	RecoveryKeys        []string
	AcknowledgementID   string
	TwoFactorEnabled    bool
	TLSConfigured       bool
	TLSCertPath         string
	TLSKeyPath          string
	TLSLetsEncrypt      bool
	TLSLetsEncryptEmail string
	TLSChallenge        string
	TLSStaging          bool
	MultiUserEnabled    bool
}

type setupInput struct {
	SetupToken          string      `json:"setup_token"`
	Username            string      `json:"username"`
	Email               string      `json:"email"`
	Password            string      `json:"password"`
	PasswordConfirm     string      `json:"password_confirm"`
	ApplicationName     string      `json:"application_name"`
	Domain              string      `json:"domain"`
	Mode                string      `json:"mode"`
	Timezone            string      `json:"timezone"`
	BackupPassword      string      `json:"backup_password"`
	EnableTwoFactor     config.Bool `json:"enable_2fa"`
	TLSConfigured       config.Bool `json:"tls_configured"`
	TLSCertPath         string      `json:"tls_cert_path"`
	TLSKeyPath          string      `json:"tls_key_path"`
	TLSLetsEncrypt      config.Bool `json:"tls_letsencrypt_enabled"`
	TLSLetsEncryptEmail string      `json:"tls_letsencrypt_email"`
	TLSChallenge        string      `json:"tls_challenge"`
	TLSStaging          config.Bool `json:"tls_staging"`
	MultiUserEnabled    config.Bool `json:"multi_user_enabled"`
	AcknowledgeToken    config.Bool `json:"acknowledge_token"`
}

// ServerAdminSetup serves the token gate and the first setup wizard page.
func ServerAdminSetup(cfg *config.Config, db *gorm.DB, templates fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		progress, err := loadSetupProgress(db, cfg.Server.Timezone)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read setup progress", nil)
			return
		}
		if progress.CompletedAt != nil {
			http.NotFound(w, r)
			return
		}
		if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "setup_token.txt")); errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		} else if err != nil {
			http.Error(w, "Setup is unavailable", http.StatusInternalServerError)
			return
		}
		data := setupData(cfg, db, setupInput{Username: "steward"}, progress, 0, "", r)
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				renderSetupError(w, templates, r, cfg, data, http.StatusBadRequest, "Enter a valid setup token.")
				return
			}
			data.SetupToken = strings.TrimSpace(r.FormValue("setup_token"))
			if err := model.ValidateSetupToken(cfg.ConfigDir, data.SetupToken); err != nil {
				renderSetupError(w, templates, r, cfg, data, http.StatusUnauthorized, "The setup token is invalid.")
				return
			}
			generatedPassword := ""
			if progress.Step == 1 && progress.GeneratedPasswordHash == "" {
				generatedPassword, err = prepareGeneratedSetupPassword(cfg, db, &progress)
				if err != nil {
					renderSetupError(w, templates, r, cfg, data, http.StatusInternalServerError, "Unable to prepare a generated administrator password.")
					return
				}
			}
			data = setupData(cfg, db, setupInput{SetupToken: data.SetupToken}, progress, progress.Step, "", r)
			data.GeneratedPassword = generatedPassword
		}
		renderSetupPage(w, templates, data, r, cfg)
	}
}

// ServerAdminLanding selects the public setup entry or authenticated dashboard.
func ServerAdminLanding(cfg *config.Config, db *gorm.DB, templates fs.FS, dashboard http.HandlerFunc) http.HandlerFunc {
	setup := ServerAdminSetup(cfg, db, templates)
	adminDashboard := middleware.AdminAuthenticate(cfg, db)(dashboard)
	return func(w http.ResponseWriter, r *http.Request) {
		_, err := os.Stat(filepath.Join(cfg.ConfigDir, "setup_token.txt"))
		if err == nil {
			setup.ServeHTTP(w, r)
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			http.Error(w, "Administration is unavailable", http.StatusInternalServerError)
			return
		}
		adminDashboard.ServeHTTP(w, r)
	}
}

// ServerAdminSetupAPI returns setup status after validating a Bearer token.
func ServerAdminSetupAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		if !validSetupBearer(cfg, r) {
			writeError(w, r, http.StatusUnauthorized, "INVALID_SETUP", "Setup token is invalid", nil)
			return
		}
		progress, err := loadSetupProgress(db, cfg.Server.Timezone)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read setup progress", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, setupStatus(progress))
	}
}

// ServerAdminSetupVerify verifies the setup Bearer token without accepting it in a body.
func ServerAdminSetupVerify(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		if !validSetupBearer(cfg, r) {
			writeError(w, r, http.StatusUnauthorized, "INVALID_SETUP", "Setup token is invalid", nil)
			return
		}
		progress, err := loadSetupProgress(db, cfg.Server.Timezone)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read setup progress", nil)
			return
		}
		result := setupStatus(progress)
		if progress.Step == 1 && progress.GeneratedPasswordHash == "" {
			generatedPassword, err := prepareGeneratedSetupPassword(cfg, db, &progress)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to prepare an administrator password", nil)
				return
			}
			result["generated_password"] = generatedPassword
		}
		writeSuccess(w, r, http.StatusOK, result)
	}
}

// ServerAdminSetupAPIAction handles one ordered setup API action.
func ServerAdminSetupAPIAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
			return
		}
		if !validSetupBearer(cfg, r) {
			writeError(w, r, http.StatusUnauthorized, "INVALID_SETUP", "Setup token is invalid", nil)
			return
		}
		input, err := decodeSetupInput(w, r)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Setup details are invalid", nil)
			return
		}
		result, status, code, message := runSetupAction(cfg, db, action, input, r)
		if code != "" {
			writeError(w, r, status, code, message, nil)
			return
		}
		writeSuccess(w, r, status, result)
	}
}

// ServerAdminSetupWebAction handles a CSRF-protected, token-bearing form action.
func ServerAdminSetupWebAction(cfg *config.Config, db *gorm.DB, templates fs.FS, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Setup details are invalid", http.StatusBadRequest)
			return
		}
		var enableTwoFactor, tlsConfigured, tlsLetsEncrypt, tlsStaging, multiUserEnabled, acknowledgeToken bool
		booleanFields := map[string]*bool{
			"enable_2fa": &enableTwoFactor, "tls_configured": &tlsConfigured, "tls_letsencrypt_enabled": &tlsLetsEncrypt,
			"tls_staging": &tlsStaging, "multi_user_enabled": &multiUserEnabled, "acknowledge_token": &acknowledgeToken,
		}
		for field, target := range booleanFields {
			value, err := parseFormBool(r, field, false)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			*target = value
		}
		input := setupInput{
			SetupToken:          strings.TrimSpace(r.FormValue("setup_token")),
			Username:            r.FormValue("username"),
			Email:               r.FormValue("email"),
			Password:            r.FormValue("password"),
			PasswordConfirm:     r.FormValue("password_confirm"),
			ApplicationName:     r.FormValue("application_name"),
			Domain:              r.FormValue("domain"),
			Mode:                r.FormValue("mode"),
			Timezone:            r.FormValue("timezone"),
			BackupPassword:      r.FormValue("backup_password"),
			EnableTwoFactor:     config.Bool(enableTwoFactor),
			TLSConfigured:       config.Bool(tlsConfigured),
			TLSCertPath:         strings.TrimSpace(r.FormValue("tls_cert_path")),
			TLSKeyPath:          strings.TrimSpace(r.FormValue("tls_key_path")),
			TLSLetsEncrypt:      config.Bool(tlsLetsEncrypt),
			TLSLetsEncryptEmail: strings.TrimSpace(r.FormValue("tls_letsencrypt_email")),
			TLSChallenge:        strings.TrimSpace(r.FormValue("tls_challenge")),
			TLSStaging:          config.Bool(tlsStaging),
			MultiUserEnabled:    config.Bool(multiUserEnabled),
			AcknowledgeToken:    config.Bool(acknowledgeToken),
		}
		if err := model.ValidateSetupToken(cfg.ConfigDir, input.SetupToken); err != nil {
			progress, _ := loadSetupProgress(db, cfg.Server.Timezone)
			renderSetupError(w, templates, r, cfg, setupData(cfg, db, input, progress, progress.Step, "", r), http.StatusUnauthorized, "The setup token is invalid.")
			return
		}
		result, status, code, message := runSetupAction(cfg, db, action, input, r)
		if code != "" {
			progress, _ := loadSetupProgress(db, cfg.Server.Timezone)
			step := progress.Step
			if action == "complete" {
				step = 6
			}
			renderSetupError(w, templates, r, cfg, setupData(cfg, db, input, progress, step, "", r), status, message)
			return
		}
		step, _ := result["step"].(int)
		progress, _ := loadSetupProgress(db, cfg.Server.Timezone)
		data := setupData(cfg, db, input, progress, step, resultToken(result), r)
		if value, ok := result["generated_password"].(string); ok {
			data.GeneratedPassword = value
		}
		if value, ok := result["email_delivery"].(string); ok {
			data.EmailDelivery = value
		}
		if action == "complete" {
			adminID, _ := result["admin_id"].(uint)
			if adminID != 0 {
				if err := setAdminSetupSession(w, r, cfg, db, adminID); err != nil {
					http.Error(w, "Setup is complete. Sign in with the administrator account to continue.", http.StatusInternalServerError)
					return
				}
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath), http.StatusSeeOther)
			return
		}
		renderSetupPage(w, templates, data, r, cfg)
	}
}

func runSetupAction(cfg *config.Config, db *gorm.DB, action string, input setupInput, request *http.Request) (map[string]any, int, string, string) {
	progress, err := loadSetupProgress(db, cfg.Server.Timezone)
	if err != nil {
		return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read setup progress"
	}
	if progress.CompletedAt != nil {
		return nil, http.StatusConflict, "SETUP_COMPLETE", "Initial setup is already complete"
	}
	if progress.Step != setupActionStep(action) {
		return nil, http.StatusConflict, "SETUP_STEP_ORDER", "Complete setup steps in order"
	}
	result := map[string]any{}
	switch action {
	case "account":
		username := model.NormalizePublicName(input.Username)
		if username == "" {
			username = "steward"
		}
		if !validSetupAdminUsername(username) {
			return nil, http.StatusBadRequest, "INVALID_USERNAME", "Choose an available administrator username"
		}
		email, err := normalizedAccountEmail(input.Email)
		if err != nil {
			return nil, http.StatusBadRequest, "INVALID_EMAIL", "Enter a valid administrator email address"
		}
		if err := ensureAdminEmailAvailable(db, email, 0); err != nil {
			return nil, http.StatusConflict, "EMAIL_IN_USE", "This email address is unavailable"
		}
		needVerification := cfg.Users.RequireEmailVerification && cfg.SMTP.Enabled
		verificationURL, verificationToken := "", ""
		if needVerification {
			verificationURL, verificationToken = prepareUserEmailVerificationURL(cfg, request)
			if verificationURL == "" {
				return nil, http.StatusServiceUnavailable, "PUBLIC_ORIGIN_REQUIRED", "A public server origin is required to verify the administrator email"
			}
		}
		password := input.Password
		generatedPassword := ""
		if password == "" && input.PasswordConfirm == "" && progress.GeneratedPasswordHash == "" {
			var passwordErr error
			password, passwordErr = generateSetupPasswordForPolicy(model.PasswordPolicyFromConfig(cfg))
			if passwordErr != nil {
				return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to generate an administrator password"
			}
			generatedPassword = password
		} else if password != "" && password != input.PasswordConfirm || password == "" && input.PasswordConfirm != "" {
			return nil, http.StatusBadRequest, "PASSWORD_MISMATCH", "Passwords must match"
		}
		admin := model.ServerAdmin{Username: username, Email: email, EmailVerified: !needVerification, IsPrimary: true, IsActive: true}
		if password == "" {
			admin.PasswordHash = progress.GeneratedPasswordHash
		} else {
			if err := model.ValidatePasswordPolicy(password, model.PasswordPolicyFromConfig(cfg)); err != nil {
				return nil, http.StatusBadRequest, "INVALID_PASSWORD", err.Error()
			}
			if err := admin.SetPassword(password); err != nil {
				return nil, http.StatusBadRequest, "INVALID_PASSWORD", "Password does not meet the requirements"
			}
		}
		if admin.PasswordHash == "" {
			return nil, http.StatusBadRequest, "INVALID_PASSWORD", "Choose a password before continuing"
		}
		changedAt := time.Now().UTC()
		admin.PasswordChangedAt = &changedAt
		err = db.Transaction(func(tx *gorm.DB) error {
			var admins int64
			if err := tx.Model(&model.ServerAdmin{}).Count(&admins).Error; err != nil {
				return err
			}
			if admins != 0 || progress.Step != 1 {
				return gorm.ErrRecordNotFound
			}
			if err := tx.Create(&admin).Error; err != nil {
				return err
			}
			if needVerification {
				digest := sha256.Sum256([]byte(verificationToken))
				if err := tx.Create(&model.EmailVerification{TokenHash: hex.EncodeToString(digest[:]), UserType: "admin", UserID: admin.ID, Purpose: "account", Email: email, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(cfg.Auth.EmailVerifyTTL)}).Error; err != nil {
					return err
				}
			}
			progress.AdminID = admin.ID
			progress.Step = 2
			progress.GeneratedPasswordHash = ""
			return tx.Save(&progress).Error
		})
		if err != nil {
			return nil, http.StatusConflict, "SETUP_COMPLETE", "Administrator setup is no longer available"
		}
		result["email_verified"] = !needVerification
		if needVerification {
			if err := sendVerificationEmail(cfg, email, verificationURL); err != nil {
				if deleteErr := deleteAdminEmailVerification(db, admin.ID, "account", verificationToken); deleteErr != nil {
					return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to record email delivery status"
				}
				result["email_delivery"] = "unavailable"
			} else {
				result["email_delivery"] = "sent"
			}
		}
		result["username"] = username
		result["generated_password"] = generatedPassword
	case "token":
		if progress.AdminID == 0 {
			return nil, http.StatusConflict, "SETUP_INCOMPLETE", "Create the administrator account first"
		}
		if progress.AdminTokenCreated {
			if !bool(input.AcknowledgeToken) {
				return nil, http.StatusConflict, "TOKEN_ACKNOWLEDGEMENT_REQUIRED", "Acknowledge that you saved the one-time API token"
			}
			progress.Step = 3
			if err := saveSetupProgress(db, &progress); err != nil {
				return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save setup progress"
			}
			break
		}
		plainToken, err := model.GenerateTokenForRole(model.RoleAdmin)
		if err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to generate an API token"
		}
		apiToken := model.ServerAdminAPIToken{AdminID: progress.AdminID, Name: "Initial setup", TokenHash: model.HashToken(plainToken), Prefix: plainToken[:8], Scopes: model.ScopeGlobal, IsActive: true}
		err = db.Transaction(func(tx *gorm.DB) error {
			var current model.ServerSetupProgress
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&current, setupProgressID).Error; err != nil {
				return err
			}
			if current.Step != 2 || current.AdminTokenCreated {
				return gorm.ErrRecordNotFound
			}
			if err := tx.Create(&apiToken).Error; err != nil {
				return err
			}
			current.AdminTokenCreated = true
			return tx.Save(&current).Error
		})
		if err != nil {
			return nil, http.StatusConflict, "SETUP_TOKEN_CREATED", "The administrator API token could not be created"
		}
		result["api_token"] = plainToken
		result["awaiting_acknowledgement"] = true
	case "config":
		name := strings.TrimSpace(input.ApplicationName)
		if len(name) < 1 || len(name) > 100 {
			return nil, http.StatusBadRequest, "INVALID_APPLICATION_NAME", "Application name must contain 1 to 100 characters"
		}
		mode := input.Mode
		if mode != "production" && mode != "development" {
			return nil, http.StatusBadRequest, "INVALID_MODE", "Choose production or development mode"
		}
		domain, err := setupOrigin(input.Domain, mode)
		if err != nil {
			return nil, http.StatusBadRequest, "INVALID_DOMAIN", "Enter a valid domain name or HTTPS origin"
		}
		timezone := strings.TrimSpace(input.Timezone)
		if envTimezone := strings.TrimSpace(os.Getenv("TZ")); envTimezone != "" {
			timezone = envTimezone
		}
		if timezone == "" {
			timezone = cfg.Server.Timezone
		}
		if timezone == "" {
			timezone = "America/New_York"
		}
		if _, err := time.LoadLocation(timezone); err != nil {
			return nil, http.StatusBadRequest, "INVALID_TIMEZONE", "Choose a valid IANA time zone"
		}
		progress.ApplicationName, progress.Domain, progress.Mode, progress.Timezone = name, domain, mode, timezone
		if err := saveSetupProgress(db, &progress); err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save server configuration"
		}
		if err := writeSetupSettings(cfg.ConfigDir, progress); err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to persist server configuration"
		}
		cfg.Application.Name = name
		cfg.Server.Mode, cfg.Server.FQDN, cfg.Server.Timezone = mode, domain, timezone
		progress.Step = 4
		if err := saveSetupProgress(db, &progress); err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save setup progress"
		}
	case "security":
		if bool(input.EnableTwoFactor) && !progress.TwoFactorEnabled {
			return nil, http.StatusConflict, "TOTP_ENROLLMENT_REQUIRED", "Complete TOTP enrollment and acknowledge the recovery keys before continuing"
		}
		ciphertext, err := encryptSetupBackupPassword(db, input.BackupPassword)
		if err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to protect the backup encryption password"
		}
		progress.BackupPasswordCiphertext = ciphertext
		progress.Step = 5
		if err := saveSetupProgress(db, &progress); err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save security settings"
		}
	case "services":
		serverSettings := map[string]any{"server": map[string]any{
			"users": map[string]any{"enabled": bool(input.MultiUserEnabled)},
		}}
		if err := validateSetupTLS(cfg.ConfigDir, input); err != nil {
			return nil, http.StatusBadRequest, "INVALID_TLS_CONFIGURATION", err.Error()
		}
		if bool(input.TLSConfigured) {
			ssl := map[string]any{"enabled": true}
			if input.TLSCertPath != "" {
				ssl["cert"], ssl["key"] = input.TLSCertPath, input.TLSKeyPath
			}
			if bool(input.TLSLetsEncrypt) {
				ssl["letsencrypt"] = map[string]any{
					"enabled": true, "email": input.TLSLetsEncryptEmail,
					"challenge": input.TLSChallenge, "staging": bool(input.TLSStaging),
				}
			}
			serverSettings["server"].(map[string]any)["ssl"] = ssl
		}
		progress.TLSConfigured = bool(input.TLSConfigured)
		progress.MultiUserEnabled = bool(input.MultiUserEnabled)
		progress.ServicesConfigured = true
		if err := writeSetupSettings(cfg.ConfigDir, progress, serverSettings); err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to persist optional service settings"
		}
		cfg.Users.Enabled = bool(input.MultiUserEnabled)
		if bool(input.TLSConfigured) {
			cfg.Server.SSLEnabled = true
			if input.TLSCertPath != "" {
				cfg.Server.TLSCertPath, cfg.Server.TLSKeyPath = input.TLSCertPath, input.TLSKeyPath
			}
			if bool(input.TLSLetsEncrypt) {
				cfg.Server.LetsEncrypt.Enabled = true
				cfg.Server.LetsEncrypt.Email = input.TLSLetsEncryptEmail
				cfg.Server.LetsEncrypt.Challenge = input.TLSChallenge
				cfg.Server.LetsEncrypt.Staging = bool(input.TLSStaging)
			}
		}
		progress.Step = 6
		if err := saveSetupProgress(db, &progress); err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save setup progress"
		}
	case "complete":
		if progress.Step != 6 || progress.AdminID == 0 || !progress.AdminTokenCreated {
			return nil, http.StatusConflict, "SETUP_INCOMPLETE", "Complete each setup step before finishing"
		}
		now := time.Now().UTC()
		progress.Step = 7
		progress.CompletedAt = &now
		if err := saveSetupProgress(db, &progress); err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to complete setup"
		}
		if err := model.CompleteSetup(cfg.ConfigDir); err != nil {
			progress.Step, progress.CompletedAt = 6, nil
			_ = saveSetupProgress(db, &progress)
			return nil, http.StatusConflict, "SETUP_TOKEN_CONSUMED", "Setup token has already been consumed"
		}
		result["admin_id"] = progress.AdminID
	default:
		return nil, http.StatusNotFound, "NOT_FOUND", "Setup action does not exist"
	}
	if action != "complete" {
		progress, err = loadSetupProgress(db, cfg.Server.Timezone)
		if err != nil {
			return nil, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read setup progress"
		}
	}
	result["step"] = progress.Step
	return result, http.StatusOK, "", ""
}

func setupActionStep(action string) int {
	switch action {
	case "account":
		return 1
	case "token":
		return 2
	case "config":
		return 3
	case "security":
		return 4
	case "services":
		return 5
	case "complete":
		return 6
	default:
		return 0
	}
}

func setupData(cfg *config.Config, db *gorm.DB, input setupInput, progress model.ServerSetupProgress, step int, apiToken string, r *http.Request) setupPageData {
	csrf := middleware.CSRFTokenFromContext(r)
	if csrf == "" {
		csrf = r.FormValue("csrf_token")
	}
	username := input.Username
	email := input.Email
	emailVerified := false
	if progress.AdminID != 0 {
		var admin model.ServerAdmin
		if err := db.Select("username", "email", "email_verified").First(&admin, progress.AdminID).Error; err == nil {
			if username == "" {
				username = admin.Username
			}
			if email == "" {
				email = admin.Email
			}
			emailVerified = admin.EmailVerified
		}
	}
	applicationName := input.ApplicationName
	if applicationName == "" {
		applicationName = progress.ApplicationName
	}
	if applicationName == "" {
		applicationName = cfg.Application.Name
	}
	domain := input.Domain
	if domain == "" {
		domain = progress.Domain
	}
	mode := input.Mode
	if mode == "" {
		mode = progress.Mode
	}
	timezone := input.Timezone
	if timezone == "" {
		timezone = progress.Timezone
	}
	theme := validThemeCookie(r)
	language := accountLanguage(cfg, r)
	data := setupPageData{
		Step: step, AdminPath: cfg.Server.AdminPath, Language: language, Theme: theme, NextTheme: nextPublicTheme(theme), CSRF: csrf, SetupToken: input.SetupToken,
		Username: username, Email: email, EmailVerified: emailVerified, APIToken: apiToken, ApplicationName: applicationName,
		Domain: domain, Mode: mode, Timezone: timezone,
		TwoFactorEnabled: progress.TwoFactorEnabled, TLSConfigured: progress.TLSConfigured,
		MultiUserEnabled: progress.MultiUserEnabled,
		TLSCertPath:      input.TLSCertPath, TLSKeyPath: input.TLSKeyPath,
		TLSLetsEncrypt: bool(input.TLSLetsEncrypt), TLSLetsEncryptEmail: input.TLSLetsEncryptEmail,
		TLSChallenge: input.TLSChallenge, TLSStaging: bool(input.TLSStaging),
	}
	if data.TLSChallenge == "" {
		data.TLSChallenge = "http-01"
	}
	data.Dir = languageDirection(data.Language)
	return data
}

func resultToken(result map[string]any) string {
	if result == nil {
		return ""
	}
	value, _ := result["api_token"].(string)
	return value
}

func validSetupBearer(cfg *config.Config, r *http.Request) bool {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return false
	}
	return model.ValidateSetupToken(cfg.ConfigDir, parts[1]) == nil
}

func loadSetupProgress(db *gorm.DB, configuredTimezone ...string) (model.ServerSetupProgress, error) {
	timezone := "UTC"
	if len(configuredTimezone) > 0 && configuredTimezone[0] != "" {
		timezone = configuredTimezone[0]
	}
	progress := model.ServerSetupProgress{ID: setupProgressID, Step: 1, Mode: "production", Timezone: timezone}
	if err := db.FirstOrCreate(&progress, model.ServerSetupProgress{ID: setupProgressID}).Error; err != nil {
		return progress, err
	}
	if progress.Mode == "" {
		progress.Mode = "production"
	}
	if progress.Timezone == "" {
		progress.Timezone = "UTC"
	}
	return progress, nil
}

func saveSetupProgress(db *gorm.DB, progress *model.ServerSetupProgress) error {
	return db.Model(&model.ServerSetupProgress{}).Where("id = ?", setupProgressID).Select("Step", "AdminID", "AdminTokenCreated", "GeneratedPasswordHash", "ApplicationName", "Domain", "Mode", "Timezone", "BackupPasswordCiphertext", "TwoFactorEnabled", "TLSConfigured", "MultiUserEnabled", "ServicesConfigured", "CompletedAt").Updates(progress).Error
}

func prepareGeneratedSetupPassword(cfg *config.Config, db *gorm.DB, progress *model.ServerSetupProgress) (string, error) {
	password, err := generateSetupPasswordForPolicy(model.PasswordPolicyFromConfig(cfg))
	if err != nil {
		return "", err
	}
	admin := model.ServerAdmin{}
	if err := admin.SetPassword(password); err != nil {
		return "", err
	}
	progress.GeneratedPasswordHash = admin.PasswordHash
	if err := saveSetupProgress(db, progress); err != nil {
		return "", err
	}
	return password, nil
}

func generateSetupPasswordForPolicy(policy model.PasswordPolicy) (string, error) {
	length := policy.MinLength
	if length < 24 {
		length = 24
	}
	const uppercase = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	const lowercase = "abcdefghijkmnopqrstuvwxyz"
	const numbers = "23456789"
	const symbols = "!@#$%^&*"
	const alphabet = uppercase + lowercase + numbers + symbols
	classes := make([]string, 0, 4)
	if policy.RequireUppercase {
		classes = append(classes, uppercase)
	}
	if policy.RequireLowercase {
		classes = append(classes, lowercase)
	}
	if policy.RequireNumber {
		classes = append(classes, numbers)
	}
	if policy.RequireSpecial {
		classes = append(classes, symbols)
	}
	if len(classes) == 0 {
		classes = append(classes, uppercase, lowercase, numbers, symbols)
	}
	value := make([]byte, 0, length)
	for _, class := range classes {
		var random [1]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", err
		}
		value = append(value, class[int(random[0])%len(class)])
	}
	for len(value) < length {
		var random [1]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", err
		}
		value = append(value, alphabet[int(random[0])%len(alphabet)])
	}
	for index := len(value) - 1; index > 0; index-- {
		var random [1]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", err
		}
		swap := int(random[0]) % (index + 1)
		value[index], value[swap] = value[swap], value[index]
	}
	return string(value), nil
}

func setupStatus(progress model.ServerSetupProgress) map[string]any {
	return map[string]any{"complete": progress.CompletedAt != nil, "step": progress.Step, "username_created": progress.AdminID != 0, "api_token_created": progress.AdminTokenCreated}
}

func decodeSetupInput(w http.ResponseWriter, r *http.Request) (setupInput, error) {
	var input setupInput
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := decodeIdentityRequest(w, r, &input); err != nil {
			return input, err
		}
		if input.SetupToken != "" {
			return input, errors.New("setup token must not appear in the request body")
		}
		return input, nil
	}
	return input, errors.New("setup API requests require JSON")
}

func validSetupAdminUsername(value string) bool {
	if !validAdminUsername(value) || strings.EqualFold(value, "administrator") {
		return false
	}
	return true
}

func setupOrigin(value, mode string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if !strings.Contains(value, "://") {
		if strings.ContainsAny(value, "/?#@") {
			return "", errors.New("invalid domain")
		}
		value = "https://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("invalid HTTPS origin")
	}
	host := parsed.Hostname()
	if net.ParseIP(host) == nil {
		if len(host) > 253 {
			return "", errors.New("invalid host name")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", errors.New("invalid host name")
			}
			for _, character := range label {
				if (character < 'a' || character > 'z') && (character < 'A' || character > 'Z') && (character < '0' || character > '9') && character != '-' {
					return "", errors.New("invalid host name")
				}
			}
		}
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return "", errors.New("invalid port")
		}
	}
	host = strings.ToLower(host)
	if !config.IsValidHost(host, config.IsDevelopmentMode(mode), config.InternalName) {
		return "", errors.New("invalid host name")
	}
	return host, nil
}

func encryptSetupBackupPassword(db *gorm.DB, password string) (string, error) {
	if password == "" {
		return "", nil
	}
	key, err := model.GetOrCreateAppSecret(db, "backup_encryption_key")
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
	ciphertext := aead.Seal(nonce, nonce, []byte(password), []byte("casreg-backup-password-v1"))
	return base64.RawStdEncoding.EncodeToString(ciphertext), nil
}

func writeSetupSettings(configDir string, progress model.ServerSetupProgress, overrides ...map[string]any) error {
	domain := strings.TrimSpace(progress.Domain)
	if parsed, err := url.Parse(domain); err == nil && parsed.Hostname() != "" {
		domain = strings.ToLower(parsed.Hostname())
	}
	server := map[string]any{
		"mode": progress.Mode, "fqdn": domain,
		"users": map[string]any{"enabled": progress.MultiUserEnabled},
	}
	if strings.TrimSpace(os.Getenv("TZ")) == "" {
		server["timezone"] = progress.Timezone
	}
	serverSettings := map[string]any{"server": server}
	if len(overrides) > 0 {
		mergeSetupSettings(serverSettings, overrides[0])
	}
	brandingSettings := map[string]any{"server": map[string]any{"branding": map[string]any{
		"title": progress.ApplicationName,
	}}}
	return config.WriteSetupConfig(configDir, serverSettings, brandingSettings)
}

func validateSetupTLS(configDir string, input setupInput) error {
	if bool(input.TLSLetsEncrypt) && !bool(input.TLSConfigured) {
		return errors.New("enable HTTPS before configuring certificate renewal")
	}
	if (input.TLSCertPath == "") != (input.TLSKeyPath == "") {
		return errors.New("provide both certificate and private key paths, or leave both empty to use automatic certificate detection")
	}
	if input.TLSCertPath != "" {
		certPath, err := setupCertificatePath(configDir, input.TLSCertPath)
		if err != nil {
			return errors.New("certificate path must stay inside the config directory ssl folder")
		}
		keyPath, err := setupCertificatePath(configDir, input.TLSKeyPath)
		if err != nil {
			return errors.New("private key path must stay inside the config directory ssl folder")
		}
		if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
			return errors.New("certificate and private key could not be loaded as a matching pair")
		}
	}
	if bool(input.TLSLetsEncrypt) {
		address, err := mail.ParseAddress(input.TLSLetsEncryptEmail)
		if err != nil || address.Address != input.TLSLetsEncryptEmail {
			return errors.New("enter a valid email address for certificate notices")
		}
		switch input.TLSChallenge {
		case "http-01", "tls-alpn-01", "dns-01":
		default:
			return errors.New("choose HTTP-01, TLS-ALPN-01, or DNS-01 for the certificate challenge")
		}
	}
	return nil
}

func setupCertificatePath(configDir, value string) (string, error) {
	if filepath.IsAbs(value) {
		return "", errors.New("absolute certificate paths are not allowed")
	}
	root := filepath.Join(configDir, "ssl")
	path := filepath.Join(root, filepath.Clean(value))
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("certificate path escapes the ssl directory")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	resolvedRelative, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil || resolvedRelative == ".." || strings.HasPrefix(resolvedRelative, ".."+string(filepath.Separator)) {
		return "", errors.New("certificate symlink escapes the ssl directory")
	}
	return path, nil
}

func mergeSetupSettings(destination, source map[string]any) {
	for key, value := range source {
		if sourceMap, ok := value.(map[string]any); ok {
			destinationMap, ok := destination[key].(map[string]any)
			if !ok {
				destinationMap = make(map[string]any)
				destination[key] = destinationMap
			}
			mergeSetupSettings(destinationMap, sourceMap)
			continue
		}
		destination[key] = value
	}
}

func renderSetupPage(w http.ResponseWriter, templates fs.FS, data setupPageData, r *http.Request, cfg *config.Config) {
	page, err := parsePublicShellPage(templates, "setup.tmpl")
	if err != nil {
		http.Error(w, "Setup page unavailable", http.StatusInternalServerError)
		return
	}
	var output bytes.Buffer
	view := publicShellTemplateData(data, cfg, r, "Initial setup", "Create the primary administrator and configure this server.")
	view["Mode"] = "setup"
	if err := executePageTemplate(&output, page, view); err != nil {
		http.Error(w, "Setup page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = output.WriteTo(w)
}

func renderSetupError(w http.ResponseWriter, templates fs.FS, r *http.Request, cfg *config.Config, data setupPageData, status int, message string) {
	data.Error = message
	page, err := parsePublicShellPage(templates, "setup.tmpl")
	if err != nil {
		http.Error(w, "Setup page unavailable", http.StatusInternalServerError)
		return
	}
	var output bytes.Buffer
	view := publicShellTemplateData(data, cfg, r, "Initial setup", "Create the primary administrator and configure this server.")
	view["Mode"] = "setup"
	if err := executePageTemplate(&output, page, view); err != nil {
		http.Error(w, "Setup page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}

func setAdminSetupSession(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, adminID uint) error {
	token, err := model.GenerateTokenForRole(model.RoleAdmin)
	if err != nil {
		return err
	}
	session := model.AdminSession{AdminID: adminID, TokenHash: model.HashSessionToken(token), AuthMethod: "password", ExpiresAt: time.Now().Add(30 * 24 * time.Hour)}
	if err := db.Create(&session).Error; err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: middleware.AdminSessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: middleware.CookieSecure(r), SameSite: http.SameSiteStrictMode, Expires: session.ExpiresAt, MaxAge: int((30 * 24 * time.Hour).Seconds())})
	return nil
}
