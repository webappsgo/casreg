package handler

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type passkeyPrincipal struct {
	ownerType   string
	ownerID     uint
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (p passkeyPrincipal) WebAuthnID() []byte {
	handle := sha256.Sum256([]byte("casreg:" + p.ownerType + ":" + strconv.FormatUint(uint64(p.ownerID), 10)))
	return handle[:]
}
func (p passkeyPrincipal) WebAuthnName() string                       { return p.name }
func (p passkeyPrincipal) WebAuthnDisplayName() string                { return p.displayName }
func (p passkeyPrincipal) WebAuthnCredentials() []webauthn.Credential { return p.credentials }

func loadPasskeyPrincipal(db *gorm.DB, ownerType string, ownerID uint) (passkeyPrincipal, error) {
	principal := passkeyPrincipal{ownerType: ownerType, ownerID: ownerID}
	switch ownerType {
	case "user":
		var user model.User
		if err := db.First(&user, ownerID).Error; err != nil || !user.IsActive || user.Status != "" && user.Status != "active" || user.IsLocked() {
			return passkeyPrincipal{}, model.ErrPasskeyCeremony
		}
		principal.name, principal.displayName = user.Username, user.DisplayName
		if strings.TrimSpace(principal.displayName) == "" {
			principal.displayName = user.Username
		}
	case "server_admin":
		var admin model.ServerAdmin
		if err := db.First(&admin, ownerID).Error; err != nil || !admin.IsActive || admin.LockedUntil != nil && time.Now().Before(*admin.LockedUntil) {
			return passkeyPrincipal{}, model.ErrPasskeyCeremony
		}
		principal.name, principal.displayName = admin.Username, admin.Username
	default:
		return passkeyPrincipal{}, model.ErrPasskeyCeremony
	}
	var rows []model.Passkey
	if err := db.Where("user_type = ? AND user_id = ? AND state = ?", ownerType, ownerID, "active").Find(&rows).Error; err != nil {
		return passkeyPrincipal{}, err
	}
	principal.credentials = make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		credential, err := storedPasskeyCredential(row)
		if err != nil {
			return passkeyPrincipal{}, err
		}
		principal.credentials = append(principal.credentials, credential)
	}
	return principal, nil
}

func beginPasskeyAssertion(r *http.Request, cfg *config.Config, db *gorm.DB, purpose, ownerType string, ownerID uint, binding string) (*protocol.CredentialAssertion, string, error) {
	origin, rpID, instance, err := webAuthnInstance(r, cfg)
	if err != nil {
		return nil, "", err
	}
	var assertion *protocol.CredentialAssertion
	var session *webauthn.SessionData
	if ownerType == "" {
		assertion, session, err = instance.BeginDiscoverableLogin(webauthn.WithLoginOrigin(origin), webauthn.WithLoginRelyingPartyID(rpID), webauthn.WithUserVerification(protocol.VerificationRequired))
	} else {
		principal, loadErr := loadPasskeyPrincipal(db, ownerType, ownerID)
		if loadErr != nil {
			return nil, "", loadErr
		}
		if len(principal.credentials) == 0 {
			return nil, "", model.ErrPasskeyCeremony
		}
		assertion, session, err = instance.BeginLogin(principal, webauthn.WithLoginOrigin(origin), webauthn.WithLoginRelyingPartyID(rpID), webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		return nil, "", err
	}
	challengeID, err := model.CreatePasskeyAssertionChallenge(db, purpose, ownerType, ownerID, binding, origin, rpID, session)
	return assertion, challengeID, err
}

// ServerPasskeyLogin serves discoverable primary login and passkey second-factor ceremonies.
func ServerPasskeyLogin(cfg *config.Config, db *gorm.DB, action string, api bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !cfg.Security.PasskeysEnabled {
			writePasskeyAuthError(w, r, api, http.StatusForbidden, "FEATURE_DISABLED", "Passkey authentication is disabled")
			return
		}
		if action == "challenge" {
			binding := ""
			ownerType, ownerID := "", uint(0)
			if api {
				var body struct {
					PartialToken string `json:"partial_token"`
				}
				if r.ContentLength > 0 {
					if decodeIdentityRequest(w, r, &body) != nil {
						writePasskeyAuthError(w, r, true, http.StatusBadRequest, "INVALID_REQUEST", "Request is invalid")
						return
					}
				}
				binding = body.PartialToken
				if binding != "" {
					var partial model.PartialSession
					if db.Where("token_hash = ? AND expires_at > ?", model.HashToken(binding), time.Now().UTC()).First(&partial).Error != nil {
						writePasskeyAuthError(w, r, true, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed")
						return
					}
					ownerType, ownerID = partial.UserType, partial.UserID
				}
			} else if cookie, err := r.Cookie(partialSessionCookie); err == nil {
				binding = cookie.Value
				var partial model.PartialSession
				if db.Where("token_hash = ? AND expires_at > ?", model.HashToken(binding), time.Now().UTC()).First(&partial).Error != nil {
					http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
					return
				}
				ownerType, ownerID = partial.UserType, partial.UserID
			}
			assertion, challengeID, err := beginPasskeyAssertion(r, cfg, db, "login", ownerType, ownerID, binding)
			if err != nil {
				writePasskeyAuthError(w, r, api, http.StatusUnprocessableEntity, "PASSKEY_UNAVAILABLE", "Unable to start passkey authentication")
				return
			}
			if api {
				writeSuccess(w, r, http.StatusOK, map[string]any{"challenge_id": challengeID, "public_key": assertion.Response})
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"challenge_id": challengeID, "public_key": assertion.Response})
			return
		}
		if action != "verify" {
			writePasskeyAuthError(w, r, api, http.StatusNotFound, "NOT_FOUND", "Passkey action does not exist")
			return
		}
		var input struct {
			ChallengeID  string          `json:"challenge_id"`
			PartialToken string          `json:"partial_token"`
			Credential   json.RawMessage `json:"credential"`
		}
		if api {
			if decodeIdentityRequest(w, r, &input) != nil {
				writePasskeyAuthError(w, r, true, http.StatusBadRequest, "INVALID_REQUEST", "Passkey response is invalid")
				return
			}
		} else {
			if err := r.ParseForm(); err != nil {
				renderSecondFactorPage(w, r, cfg, secondFactorPageData{Error: "Passkey response is invalid."}, http.StatusBadRequest)
				return
			}
			input.ChallengeID, input.PartialToken = r.FormValue("challenge_id"), r.FormValue("partial_token")
			if input.PartialToken == "" {
				if cookie, err := r.Cookie(partialSessionCookie); err == nil {
					input.PartialToken = cookie.Value
				}
			}
			input.Credential = json.RawMessage(r.FormValue("credential"))
		}
		if input.ChallengeID == "" || len(input.Credential) == 0 || len(input.Credential) > 1<<20 || !json.Valid(input.Credential) {
			writePasskeyAuthError(w, r, api, http.StatusBadRequest, "INVALID_REQUEST", "Passkey response is invalid")
			return
		}
		purpose, binding := "login", input.PartialToken
		if input.PartialToken == "" {
			binding = ""
		}
		challenge, session, err := model.ConsumePasskeyAssertionChallenge(db, input.ChallengeID, purpose, binding)
		if err != nil {
			recordPasskeyFailure(w, r, cfg, db, input.PartialToken, api)
			return
		}
		instance, err := webAuthnForStoredOrigin(cfg, challenge.Origin, challenge.RPID)
		if err != nil {
			recordPasskeyFailure(w, r, cfg, db, input.PartialToken, api)
			return
		}
		request, err := http.NewRequest(http.MethodPost, challenge.Origin, bytes.NewReader(input.Credential))
		if err != nil {
			recordPasskeyFailure(w, r, cfg, db, input.PartialToken, api)
			return
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", challenge.Origin)
		var principal passkeyPrincipal
		var credential *webauthn.Credential
		if challenge.UserType == "" {
			var loggedIn webauthn.User
			loggedIn, credential, err = instance.FinishPasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
				var stored model.Passkey
				id := base64.RawURLEncoding.EncodeToString(rawID)
				if db.Where("credential_id = ?", id).First(&stored).Error != nil {
					return nil, model.ErrPasskeyCeremony
				}
				found, loadErr := loadPasskeyPrincipal(db, stored.UserType, stored.UserID)
				if loadErr != nil || subtle.ConstantTimeCompare(found.WebAuthnID(), userHandle) != 1 {
					return nil, model.ErrPasskeyCeremony
				}
				return found, nil
			}, session, request)
			if err == nil {
				var ok bool
				principal, ok = loggedIn.(passkeyPrincipal)
				if !ok {
					err = model.ErrPasskeyCeremony
				}
			}
		} else {
			principal, err = loadPasskeyPrincipal(db, challenge.UserType, challenge.UserID)
			if err == nil {
				credential, err = instance.FinishLogin(principal, session, request)
			}
		}
		if err != nil || credential == nil || !credential.Flags.UserVerified || model.UpdatePasskeyUsage(db, credential.ID, credential.Authenticator.SignCount, time.Now().UTC()) != nil {
			recordPasskeyFailure(w, r, cfg, db, input.PartialToken, api)
			return
		}
		if challenge.UserType != "" {
			ownerType, ownerID, authMethod, err := model.ConsumePasskeyPartialSession(db, input.PartialToken)
			if err != nil || ownerType != principal.ownerType || ownerID != principal.ownerID {
				recordPasskeyFailure(w, r, cfg, db, input.PartialToken, api)
				return
			}
			if api {
				if strings.HasPrefix(authMethod, "oidc:") || strings.HasPrefix(authMethod, "ldap:") || strings.HasPrefix(authMethod, "saml:") {
					writeAPIAuthenticationFromSource(w, r, cfg, db, ownerType, ownerID, false, authMethod)
				} else {
					writeAPIAuthentication(w, r, cfg, db, ownerType, ownerID, false)
				}
				return
			}
			if issueBrowserSession(w, r, cfg, db, ownerType, ownerID, authMethod) != nil {
				http.Error(w, "Unable to complete sign-in", http.StatusInternalServerError)
				return
			}
			expirePartialCookie(w, r)
			redirectAfterLogin(w, r, cfg, db, ownerType, ownerID)
			return
		}
		if api {
			writeAPIAuthentication(w, r, cfg, db, principal.ownerType, principal.ownerID, false)
			return
		}
		if issueBrowserSession(w, r, cfg, db, principal.ownerType, principal.ownerID, "passkey") != nil {
			http.Error(w, "Unable to complete sign-in", http.StatusInternalServerError)
			return
		}
		redirectAfterLogin(w, r, cfg, db, principal.ownerType, principal.ownerID)
	}
}

func redirectAfterLogin(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, ownerType string, ownerID uint) {
	if passwordChangeRequiredForAccount(db, ownerType, ownerID) {
		http.Redirect(w, r, pagePath(r, cfg, "/server/auth/password/change-required"), http.StatusSeeOther)
		return
	}
	target := "/users"
	if ownerType == "server_admin" {
		target = "/server/" + cfg.Server.AdminPath
	}
	http.Redirect(w, r, pagePath(r, cfg, target), http.StatusSeeOther)
}

func recordPasskeyFailure(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, partial string, api bool) {
	if partial != "" {
		_ = model.RecordPartialSessionFailure(db, partial)
	}
	if !api && partial != "" {
		renderSecondFactorPage(w, r, cfg, secondFactorPageData{CSRF: middleware.CSRFTokenFromContext(r), Error: "The passkey is invalid or expired."}, http.StatusUnauthorized)
		return
	}
	writePasskeyAuthError(w, r, api, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Authentication could not be completed")
}

func writePasskeyAuthError(w http.ResponseWriter, r *http.Request, api bool, status int, code, message string) {
	if api {
		writeError(w, r, status, code, message, nil)
		return
	}
	if status == http.StatusUnauthorized {
		http.Redirect(w, r, "/server/auth/login?error=passkey", http.StatusSeeOther)
		return
	}
	http.Error(w, message, status)
}

func UserPasskeyReauthChallenge(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		binding := authenticatedSessionBinding(r)
		if user == nil || binding == "" {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		assertion, challengeID, err := beginPasskeyAssertion(r, cfg, db, "reauth", "user", user.ID, binding)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "PASSKEY_UNAVAILABLE", "Unable to start passkey verification", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"challenge_id": challengeID, "public_key": assertion.Response})
	}
}

func UserReauthenticate(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		binding := authenticatedSessionBinding(r)
		if user == nil || binding == "" {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var input struct {
			Password     string `json:"password"`
			SecondFactor *struct {
				Type        string          `json:"type"`
				Proof       json.RawMessage `json:"proof"`
				ChallengeID string          `json:"challenge_id"`
			} `json:"second_factor"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || input.Password == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Identity proof is invalid", nil)
			return
		}
		var current model.User
		if db.First(&current, user.ID).Error != nil || current.CheckPassword(input.Password) != nil {
			writeError(w, r, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Identity verification failed", nil)
			return
		}
		if current.PasswordHash != user.PasswordHash {
			if err := db.Model(&current).Update("password_hash", current.PasswordHash).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to verify identity", nil)
				return
			}
		}
		totpEnabled, err := model.HasEnabledTOTP(db, "user", current.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to verify identity", nil)
			return
		}
		passkeyEnabled, err := model.HasPasskeys(db, "user", current.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to verify identity", nil)
			return
		}
		if totpEnabled || passkeyEnabled {
			if input.SecondFactor == nil || !verifyUserReauthFactor(cfg, db, current.ID, binding, input.SecondFactor) {
				writeError(w, r, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Identity verification failed", nil)
				return
			}
		} else if input.SecondFactor != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A second factor is not required", nil)
			return
		}
		expires := time.Now().UTC().Add(15 * time.Minute)
		if err := model.StorePasskeyReauthProof(db, current.ID, binding, expires); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to store identity proof", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"verified": true, "expires_at": expires.Format(time.RFC3339)})
	}
}

func verifyUserReauthFactor(cfg *config.Config, db *gorm.DB, userID uint, binding string, factor *struct {
	Type        string          `json:"type"`
	Proof       json.RawMessage `json:"proof"`
	ChallengeID string          `json:"challenge_id"`
}) bool {
	switch factor.Type {
	case "totp":
		var proof string
		return factor.ChallengeID == "" && json.Unmarshal(factor.Proof, &proof) == nil && model.VerifyTOTPSecret(db, "user", userID, proof)
	case "recovery_key":
		var proof string
		return factor.ChallengeID == "" && json.Unmarshal(factor.Proof, &proof) == nil && model.ConsumeTOTPRecoveryKey(db, "user", userID, proof)
	case "passkey":
		if factor.ChallengeID == "" || len(factor.Proof) == 0 || !json.Valid(factor.Proof) {
			return false
		}
		challenge, session, err := model.ConsumePasskeyAssertionChallenge(db, factor.ChallengeID, "reauth", binding)
		if err != nil || challenge.UserType != "user" || challenge.UserID != userID {
			return false
		}
		instance, err := webAuthnForStoredOrigin(cfg, challenge.Origin, challenge.RPID)
		if err != nil {
			return false
		}
		principal, err := loadPasskeyPrincipal(db, "user", userID)
		if err != nil {
			return false
		}
		request, err := http.NewRequest(http.MethodPost, challenge.Origin, bytes.NewReader(factor.Proof))
		if err != nil {
			return false
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", challenge.Origin)
		credential, err := instance.FinishLogin(principal, session, request)
		if err != nil || credential == nil || !credential.Flags.UserVerified {
			return false
		}
		return model.UpdatePasskeyUsage(db, credential.ID, credential.Authenticator.SignCount, time.Now().UTC()) == nil
	default:
		return false
	}
}

func authenticatedSessionBinding(r *http.Request) string {
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(value), "bearer ") {
		value = strings.TrimSpace(value[len("Bearer "):])
	}
	if value == "" {
		if cookie, err := r.Cookie(middleware.UserSessionCookie); err == nil {
			value = cookie.Value
		}
	}
	if value == "" {
		return ""
	}
	return model.HashSessionToken(value)
}
