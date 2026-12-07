package handler

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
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

type passkeyAdmin struct {
	admin       model.ServerAdmin
	credentials []webauthn.Credential
}

func (a passkeyAdmin) WebAuthnID() []byte {
	handle := sha256.Sum256([]byte("casreg:server_admin:" + strconv.FormatUint(uint64(a.admin.ID), 10)))
	return handle[:]
}

func (a passkeyAdmin) WebAuthnName() string                       { return a.admin.Username }
func (a passkeyAdmin) WebAuthnDisplayName() string                { return a.admin.Username }
func (a passkeyAdmin) WebAuthnCredentials() []webauthn.Credential { return a.credentials }

// AdminPasskeyManagement provides an administrator's own passkey API.
func AdminPasskeyManagement(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator profile does not exist", nil)
			return
		}
		ownerType, ownerID := "server_admin", admin.ID
		switch action {
		case "status":
			passkeys, err := model.ListPasskeys(db, ownerType, ownerID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read passkey status", nil)
				return
			}
			totpEnabled, err := model.HasEnabledTOTP(db, ownerType, ownerID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read security status", nil)
				return
			}
			remaining, err := model.CountTOTPRecoveryKeys(db, ownerType, ownerID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read recovery status", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"totp_enabled": totpEnabled, "passkeys": passkeys, "recovery_keys_remaining": remaining})
		case "start":
			if !cfg.Security.PasskeysEnabled {
				writeError(w, r, http.StatusForbidden, "FEATURE_DISABLED", "Passkey registration is disabled", nil)
				return
			}
			var input struct {
				CurrentPassword string `json:"current_password"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || input.CurrentPassword == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A current password is required", nil)
				return
			}
			var current model.ServerAdmin
			if db.First(&current, ownerID).Error != nil || current.CheckPassword(input.CurrentPassword) != nil {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
				return
			}
			if current.PasswordHash != admin.PasswordHash {
				if err := db.Model(&current).Update("password_hash", current.PasswordHash).Error; err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to verify current password", nil)
					return
				}
			}
			creation, challengeID, err := beginAdminPasskey(r, cfg, db, &current)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "PASSKEY_UNAVAILABLE", "Unable to begin passkey registration", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"challenge_id": challengeID, "public_key": creation.Response})
		case "complete":
			var input struct {
				ChallengeID string          `json:"challenge_id"`
				Credential  json.RawMessage `json:"credential"`
				Name        string          `json:"name"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || input.ChallengeID == "" || len(input.Credential) == 0 {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Passkey registration details are invalid", nil)
				return
			}
			keys, ack, err := completeAdminPasskey(r, cfg, db, admin, input.ChallengeID, input.Credential, input.Name)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "PASSKEY_INVALID", "Passkey registration could not be verified", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"recovery_keys": keys, "acknowledgement_id": ack, "status": "pending_ack"})
		case "rename":
			var input struct {
				Name string `json:"name"`
			}
			if decodeIdentityRequest(w, r, &input) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Passkey name is invalid", nil)
				return
			}
			id := passkeyIDFromRequest(r)
			previous, err := model.RenamePasskey(db, ownerType, ownerID, id, input.Name)
			if err != nil {
				status := http.StatusUnprocessableEntity
				code := "INVALID_NAME"
				if errors.Is(err, gorm.ErrRecordNotFound) {
					status, code = http.StatusNotFound, "NOT_FOUND"
				}
				writeError(w, r, status, code, "Passkey does not exist or its name is invalid", nil)
				return
			}
			audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "admin.passkey_renamed", EntityType: "passkey", EntityName: id, Description: "Passkey renamed from " + previous + " to " + strings.TrimSpace(input.Name), IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
			if err := db.Create(&audit).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to record passkey update", nil)
				return
			}
			passkeys, _ := model.ListPasskeys(db, ownerType, ownerID)
			for _, passkey := range passkeys {
				if passkey.ID == id {
					writeSuccess(w, r, http.StatusOK, passkey)
					return
				}
			}
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read updated passkey", nil)
		case "revoke":
			var input struct {
				CurrentPassword string `json:"current_password"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || input.CurrentPassword == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A current password is required", nil)
				return
			}
			var current model.ServerAdmin
			if db.First(&current, ownerID).Error != nil || current.CheckPassword(input.CurrentPassword) != nil {
				writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is invalid", nil)
				return
			}
			if err := model.RevokePasskey(db, ownerType, ownerID, passkeyIDFromRequest(r)); err != nil {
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

func beginAdminPasskey(r *http.Request, cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin) (*protocol.CredentialCreation, string, error) {
	origin, rpID, instance, err := webAuthnInstance(r, cfg)
	if err != nil {
		return nil, "", err
	}
	wrapped, err := loadPasskeyAdmin(db, admin)
	if err != nil {
		return nil, "", err
	}
	creation, session, err := instance.BeginRegistration(wrapped,
		webauthn.WithRegistrationOrigin(origin), webauthn.WithRegistrationRelyingPartyID(rpID),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: protocol.ResidentKeyRequired(), UserVerification: protocol.VerificationRequired}),
	)
	if err != nil {
		return nil, "", err
	}
	challengeID, err := model.CreatePasskeyChallenge(db, "server_admin", admin.ID, origin, rpID, session, passkeySessionBinding(r, "server_admin"))
	return creation, challengeID, err
}

func loadPasskeyAdmin(db *gorm.DB, admin *model.ServerAdmin) (passkeyAdmin, error) {
	var rows []model.Passkey
	if err := db.Where("user_type = ? AND user_id = ? AND state = ?", "server_admin", admin.ID, "active").Find(&rows).Error; err != nil {
		return passkeyAdmin{}, err
	}
	wrapped := passkeyAdmin{admin: *admin, credentials: make([]webauthn.Credential, 0, len(rows))}
	for _, row := range rows {
		credential, err := storedPasskeyCredential(row)
		if err != nil {
			return passkeyAdmin{}, err
		}
		wrapped.credentials = append(wrapped.credentials, credential)
	}
	return wrapped, nil
}

func completeAdminPasskey(r *http.Request, cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin, challengeID string, credential json.RawMessage, name string) ([]string, string, error) {
	if cfg == nil || !cfg.Security.PasskeysEnabled {
		return nil, "", model.ErrPasskeyCeremony
	}
	session, origin, rpID, err := model.ConsumePasskeyChallenge(db, challengeID, "server_admin", admin.ID, passkeySessionBinding(r, "server_admin"))
	if err != nil {
		return nil, "", err
	}
	instance, err := webAuthnForStoredOrigin(cfg, origin, rpID)
	if err != nil {
		return nil, "", err
	}
	wrapped, err := loadPasskeyAdmin(db, admin)
	if err != nil {
		return nil, "", err
	}
	request, err := http.NewRequest(http.MethodPost, origin, strings.NewReader(string(credential)))
	if err != nil {
		return nil, "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	result, err := instance.FinishRegistration(wrapped, session, request)
	if err != nil || result == nil || !result.Flags.UserVerified {
		return nil, "", model.ErrPasskeyCeremony
	}
	return model.BeginPendingPasskey(db, "server_admin", admin.ID, name, result)
}
