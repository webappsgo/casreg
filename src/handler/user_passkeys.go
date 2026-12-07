package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type passkeyUser struct {
	user        model.User
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte {
	id := strconv.FormatUint(uint64(u.user.ID), 10)
	handle := sha256.Sum256([]byte("casreg:user:" + id))
	return handle[:]
}

func (u passkeyUser) WebAuthnName() string { return u.user.Username }

func (u passkeyUser) WebAuthnDisplayName() string {
	if strings.TrimSpace(u.user.DisplayName) != "" {
		return u.user.DisplayName
	}
	return u.user.Username
}

func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type userPasskeysView struct {
	ApplicationName string
	Tagline         string
	Username        string
	CSRF            string
	Theme           string
	NextTheme       string
	Language        string
	Dir             string
	Passkeys        []model.PasskeyCredentialView
	PasskeysEnabled bool
	Options         string
	ChallengeID     string
	RecoveryKeys    []string
	Acknowledgement string
	Notice          string
	Error           string
}

func UserPasskeysPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "user_passkeys.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if templateErr != nil {
			http.Error(w, "Passkey management page unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := userPasskeysView{ApplicationName: cfg.Application.Name, Tagline: cfg.Application.Tagline, Username: user.Username, CSRF: middleware.CSRFTokenFromContext(r), Theme: accountTheme(r, user), Language: language, Dir: languageDirection(language), PasskeysEnabled: cfg.Security.PasskeysEnabled}
		view.NextTheme = nextPublicTheme(view.Theme)
		switch {
		case r.Method == http.MethodPost && action == "start":
			if !cfg.Security.PasskeysEnabled {
				view.Error = "user_account.security.passkeys_disabled"
				break
			}
			if err := r.ParseForm(); err != nil {
				view.Error = "user_account.security.passkey_invalid"
				break
			}
			current, err := currentPasskeyUser(db, user.ID, r.FormValue("current_password"))
			if err != nil {
				view.Error = "user_account.messages.current_password_invalid"
				break
			}
			creation, challengeID, err := beginUserPasskey(r, cfg, db, current)
			if err != nil {
				view.Error = "user_account.security.passkey_failed"
				break
			}
			options, err := json.Marshal(creation.Response)
			if err != nil {
				view.Error = "user_account.security.passkey_failed"
				break
			}
			view.Options, view.ChallengeID = string(options), challengeID
		case r.Method == http.MethodPost && action == "complete":
			if err := r.ParseForm(); err != nil {
				view.Error = "user_account.security.passkey_invalid"
				break
			}
			credential, err := validPasskeyCredential(r.FormValue("credential"))
			if err != nil {
				view.Error = "user_account.security.passkey_invalid"
				break
			}
			keys, acknowledgementID, err := completeUserPasskey(r, cfg, db, user, r.FormValue("challenge_id"), credential, r.FormValue("name"))
			if err != nil {
				view.Error = "user_account.security.passkey_invalid"
				break
			}
			view.RecoveryKeys, view.Acknowledgement = keys, acknowledgementID
			view.Notice = "user_account.security.save_keys_notice"
		case r.Method == http.MethodPost && action == "revoke":
			if err := r.ParseForm(); err != nil {
				view.Error = "user_account.security.passkey_invalid"
				break
			}
			if _, err := currentPasskeyUser(db, user.ID, r.FormValue("current_password")); err != nil {
				view.Error = "user_account.messages.current_password_invalid"
				break
			}
			if err := model.RevokePasskey(db, "user", user.ID, chi.URLParam(r, "passkey_id")); err != nil {
				view.Error = "user_account.security.passkey_not_found"
				break
			}
			http.Redirect(w, r, pagePath(r, cfg, "/users/security/passkeys?notice=revoked"), http.StatusSeeOther)
			return
		}
		if view.RecoveryKeys == nil {
			passkeys, err := model.ListPasskeys(db, "user", user.ID)
			if err != nil {
				http.Error(w, "Account security data unavailable", http.StatusInternalServerError)
				return
			}
			view.Passkeys = passkeys
		}
		if r.Method == http.MethodGet && r.URL.Query().Get("notice") == "revoked" {
			view.Notice = "user_account.security.passkey_revoked"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, accountPageTranslate(language, "user_account.security.passkeys_title"), accountPageTranslate(language, "user_account.security.passkeys_description"))); err != nil {
			http.Error(w, "Passkey management page unavailable", http.StatusInternalServerError)
		}
	}
}

func UserPasskeyManagement(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch action {
		case "list":
			passkeys, err := model.ListPasskeys(db, "user", user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to load passkeys", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"passkeys": passkeys, "enabled": cfg.Security.PasskeysEnabled})
		case "start":
			if !cfg.Security.PasskeysEnabled {
				writeError(w, r, http.StatusForbidden, "FEATURE_DISABLED", "Passkey registration is disabled", nil)
				return
			}
			var input struct {
				Password string `json:"password"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || input.Password == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A current password is required", nil)
				return
			}
			current, err := currentPasskeyUser(db, user.ID, input.Password)
			if err != nil {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
				return
			}
			creation, challengeID, err := beginUserPasskey(r, cfg, db, current)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "PASSKEY_UNAVAILABLE", "Unable to begin passkey registration", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"challenge_id": challengeID, "public_key": creation.Response})
		case "complete":
			if !cfg.Security.PasskeysEnabled {
				writeError(w, r, http.StatusForbidden, "FEATURE_DISABLED", "Passkey registration is disabled", nil)
				return
			}
			var input struct {
				ChallengeID string          `json:"challenge_id"`
				Credential  json.RawMessage `json:"credential"`
				Name        string          `json:"name"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || input.ChallengeID == "" || len(input.Credential) == 0 {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Passkey registration details are invalid", nil)
				return
			}
			keys, acknowledgementID, err := completeUserPasskey(r, cfg, db, user, input.ChallengeID, input.Credential, input.Name)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "PASSKEY_INVALID", "Passkey registration could not be verified", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID, "status": "pending_ack"})
		case "revoke":
			var input struct {
				Password string `json:"current_password"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || input.Password == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A current password is required", nil)
				return
			}
			if _, err := currentPasskeyUser(db, user.ID, input.Password); err != nil {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
				return
			}
			if err := model.RevokePasskey(db, "user", user.ID, chi.URLParam(r, "passkey_id")); err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Passkey does not exist", nil)
				} else {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to revoke passkey", nil)
				}
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Passkey action does not exist", nil)
		}
	}
}

func currentPasskeyUser(db *gorm.DB, userID uint, password string) (*model.User, error) {
	var current model.User
	if err := db.First(&current, userID).Error; err != nil {
		return nil, errors.New("current password is invalid")
	}
	oldHash := current.PasswordHash
	if current.CheckPassword(password) != nil {
		return nil, errors.New("current password is invalid")
	}
	if current.PasswordHash != oldHash {
		if err := db.Model(&current).Update("password_hash", current.PasswordHash).Error; err != nil {
			return nil, errors.New("current password could not be verified")
		}
	}
	return &current, nil
}

func beginUserPasskey(r *http.Request, cfg *config.Config, db *gorm.DB, user *model.User) (*protocol.CredentialCreation, string, error) {
	if cfg == nil || !cfg.Security.PasskeysEnabled {
		return nil, "", errors.New("passkey registration is disabled")
	}
	origin, ok := (&PublicPages{cfg: cfg}).BuildOrigin(r)
	if !ok {
		return nil, "", errors.New("trusted WebAuthn origin is unavailable")
	}
	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Hostname() == "" || parsedOrigin.User != nil || parsedOrigin.RawQuery != "" || parsedOrigin.Fragment != "" {
		return nil, "", errors.New("trusted WebAuthn origin is unavailable")
	}
	rpID := parsedOrigin.Hostname()
	rpName := "casreg"
	if strings.TrimSpace(cfg.Application.Name) != "" {
		rpName = cfg.Application.Name
	}
	instance, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: rpName, RPOrigins: []string{origin}})
	if err != nil {
		return nil, "", err
	}
	wrapped, err := loadPasskeyUser(db, user)
	if err != nil {
		return nil, "", err
	}
	creation, session, err := instance.BeginRegistration(wrapped,
		webauthn.WithRegistrationOrigin(origin),
		webauthn.WithRegistrationRelyingPartyID(rpID),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification: protocol.VerificationRequired,
		}),
	)
	if err != nil {
		return nil, "", err
	}
	challengeID, err := model.CreatePasskeyChallenge(db, "user", user.ID, origin, rpID, session, passkeySessionBinding(r, "user"))
	if err != nil {
		return nil, "", err
	}
	return creation, challengeID, nil
}

func loadPasskeyUser(db *gorm.DB, user *model.User) (passkeyUser, error) {
	var rows []model.Passkey
	if err := db.Where("user_type = ? AND user_id = ? AND state = ?", "user", user.ID, "active").Find(&rows).Error; err != nil {
		return passkeyUser{}, err
	}
	wrapped := passkeyUser{user: *user, credentials: make([]webauthn.Credential, 0, len(rows))}
	for _, row := range rows {
		credentialID, idErr := base64.RawURLEncoding.DecodeString(row.CredentialID)
		publicKey, keyErr := base64.StdEncoding.DecodeString(row.PublicKey)
		var transports []protocol.AuthenticatorTransport
		var transportErr error
		if row.Transports != "" {
			transportErr = json.Unmarshal([]byte(row.Transports), &transports)
		}
		aaguid, aaguidErr := hex.DecodeString(row.AAGUID)
		if idErr != nil || keyErr != nil || transportErr != nil || aaguidErr != nil || len(credentialID) == 0 || len(publicKey) == 0 {
			return passkeyUser{}, errors.New("stored passkey is invalid")
		}
		credential := webauthn.Credential{ID: credentialID, PublicKey: publicKey, Transport: transports, Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: true}, Authenticator: webauthn.Authenticator{AAGUID: aaguid, SignCount: row.SignCount}}
		wrapped.credentials = append(wrapped.credentials, credential)
	}
	return wrapped, nil
}

func completeUserPasskey(r *http.Request, cfg *config.Config, db *gorm.DB, user *model.User, challengeID string, credentialJSON json.RawMessage, name string) ([]string, string, error) {
	if cfg == nil || !cfg.Security.PasskeysEnabled {
		return nil, "", errors.New("passkey registration is disabled")
	}
	var current model.User
	if err := db.First(&current, user.ID).Error; err != nil {
		return nil, "", err
	}
	session, origin, rpID, err := model.ConsumePasskeyChallenge(db, challengeID, "user", current.ID, passkeySessionBinding(r, "user"))
	if err != nil {
		return nil, "", err
	}
	rpName := "casreg"
	if cfg != nil && strings.TrimSpace(cfg.Application.Name) != "" {
		rpName = cfg.Application.Name
	}
	instance, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: rpName, RPOrigins: []string{origin}})
	if err != nil {
		return nil, "", err
	}
	wrapped, err := loadPasskeyUser(db, &current)
	if err != nil {
		return nil, "", err
	}
	request, err := http.NewRequest(http.MethodPost, origin, bytes.NewReader(credentialJSON))
	if err != nil {
		return nil, "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	result, err := instance.FinishRegistration(wrapped, session, request)
	if err != nil {
		return nil, "", err
	}
	if result == nil || !result.Flags.UserVerified {
		return nil, "", model.ErrPasskeyCeremony
	}
	return model.BeginPendingPasskey(db, "user", current.ID, name, result)
}

func validPasskeyCredential(raw string) (json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || !json.Valid([]byte(raw)) {
		return nil, errors.New("invalid WebAuthn credential response")
	}
	return json.RawMessage(raw), nil
}
