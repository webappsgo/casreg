package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

// UserPrivacyDataAPI handles authenticated data export, request status, and account deletion APIs.
func UserPrivacyDataAPI(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		now := time.Now().UTC()
		switch action {
		case "request-export":
			if !consumeFreshPrivacyProof(db, user.ID, r, now) {
				writeError(w, r, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Identity verification is required", nil)
				return
			}
			request, _, created, err := model.CreatePrivacyDataRequest(db, user.ID, model.PrivacyRequestExport, now)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "REQUEST_FAILED", "Unable to create the data request", nil)
				return
			}
			if created {
				writeAuditPrivacyRequest(db, "compliance.data_export_requested", request)
			}
			writeSuccess(w, r, http.StatusAccepted, map[string]any{"request_id": request.ID, "status": request.Status, "status_url": pagePath(r, cfg, "/users/data/requests/"+request.ID)})
		case "download-export":
			request, err := model.RequestForOwner(db, user.ID, chi.URLParam(r, "export_id"))
			if err != nil || request.Kind != model.PrivacyRequestExport || request.Status != model.PrivacyRequestReady || request.ExportExpiresAt == nil || !now.Before(*request.ExportExpiresAt) {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Data export is unavailable", nil)
				return
			}
			key, err := privacyExportKey(cfg)
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "EXPORT_UNAVAILABLE", "Data export is unavailable", nil)
				return
			}
			payload, err := model.ReadEncryptedPrivacyExport(request.ExportPath, request.ID, key)
			if err != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Data export is unavailable", nil)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=casreg-data-%s.json", request.ID))
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "request-status":
			request, err := model.RequestForOwner(db, user.ID, chi.URLParam(r, "request_id"))
			if err != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Data request does not exist", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, privacyRequestPublicView(request))
		case "request-delete":
			var input struct {
				Confirm bool `json:"confirm"`
			}
			if decodeIdentityRequest(w, r, &input) != nil || !input.Confirm {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Explicit deletion confirmation is required", nil)
				return
			}
			if !consumeFreshPrivacyProof(db, user.ID, r, now) {
				writeError(w, r, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Identity verification is required", nil)
				return
			}
			owned, err := privacyOwnedOrganizations(db, user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "REQUEST_FAILED", "Unable to check organization ownership", nil)
				return
			}
			if len(owned) > 0 {
				writeError(w, r, http.StatusConflict, "ORG_OWNERSHIP_TRANSFER_REQUIRED", "Transfer ownership of each organization before deleting this account", map[string]any{"organizations": owned})
				return
			}
			request, capability, created, err := model.CreatePrivacyDataRequest(db, user.ID, model.PrivacyRequestDeletion, now)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "REQUEST_FAILED", "Unable to create the deletion request", nil)
				return
			}
			if created {
				if err := model.SetDeletionStatusCapabilityExpiry(db, request.ID, now.Add(24*time.Hour).Add(30*24*time.Hour)); err != nil {
					writeError(w, r, http.StatusInternalServerError, "REQUEST_FAILED", "Unable to create the deletion request", nil)
					return
				}
				writeAuditPrivacyRequest(db, "compliance.data_deletion_requested", request)
			}
			data := map[string]any{"request_id": request.ID, "status": request.Status, "not_before": request.NotBefore}
			if capability != "" {
				data["status_capability"] = capability
			}
			writeSuccess(w, r, http.StatusAccepted, data)
		case "cancel-delete":
			if !consumeFreshPrivacyProof(db, user.ID, r, now) {
				writeError(w, r, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Identity verification is required", nil)
				return
			}
			requestID := chi.URLParam(r, "request_id")
			if err := model.CancelPrivacyDeletion(db, user.ID, requestID, now); err != nil {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Deletion request cannot be cancelled", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"request_id": requestID, "status": model.PrivacyRequestCancelled})
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Data request action does not exist", nil)
		}
	}
}

type privacyRequestPageItem struct {
	ID          string
	Kind        string
	Status      string
	Created     string
	CreatedAt   string
	ExportReady bool
	CanCancel   bool
}

type userPrivacyDataPageView struct {
	CSRF             string
	APIVersion       string
	RequestID        string
	StatusCapability string
	StatusURL        string
	RequestStatus    string
	ExistingRequest  bool
	Notice           string
	Error            string
	Requests         []privacyRequestPageItem
}

// UserPrivacyDataPage renders the signed-in user's export and deletion request controls.
func UserPrivacyDataPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		var requests []model.PrivacyDataRequest
		if err := db.Where("user_id = ?", user.ID).Order("created_at DESC").Limit(20).Find(&requests).Error; err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		view := userPrivacyDataPageView{CSRF: middleware.CSRFTokenFromContext(r), APIVersion: cfg.Server.APIVersion, Notice: r.URL.Query().Get("notice"), Error: r.URL.Query().Get("error")}
		if view.Error != "" {
			view.Error = "user_data.error." + view.Error
		}
		for _, request := range requests {
			view.Requests = append(view.Requests, privacyRequestPageItem{ID: request.ID, Kind: request.Kind, Status: request.Status, Created: formatTimeForRequest(r, request.CreatedAt, accountLanguage(cfg, r), displayTimezone(cfg, user.Timezone), middleware.IsTorRequest(r), cfg.Server.Timezone), CreatedAt: request.CreatedAt.UTC().Format(time.RFC3339), ExportReady: request.Kind == model.PrivacyRequestExport && request.Status == model.PrivacyRequestReady, CanCancel: request.Kind == model.PrivacyRequestDeletion && request.Status == model.PrivacyRequestQueued})
		}
		page, err := parsePublicShellPage(assets, "user_data_requests.tmpl")
		if err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		language := accountLanguage(cfg, r)
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, i18n.Translate(language, "user_data.title"), i18n.Translate(language, "user_data.description"))); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

// UserPrivacyRequestPage shows the authenticated owner the state of one request.
func UserPrivacyRequestPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		request, err := model.RequestForOwner(db, user.ID, chi.URLParam(r, "request_id"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		view := userPrivacyDataPageView{RequestID: request.ID, RequestStatus: request.Status, ExistingRequest: true}
		page, err := parsePublicShellPage(assets, "user_data_requests.tmpl")
		if err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, i18n.Translate(language, "user_data.title"), i18n.Translate(language, "user_data.description"))); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

// UserPrivacyDataWebAction adapts the no-JavaScript account forms to the request API.
func UserPrivacyDataWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !verifyWebPrivacyIdentity(db, user.ID, r, time.Now().UTC()) {
			http.Redirect(w, r, pagePath(r, cfg, "/users/data/export?error=reauth"), http.StatusSeeOther)
			return
		}
		var request model.PrivacyDataRequest
		var token string
		var created bool
		var err error
		switch action {
		case "export":
			request, _, created, err = model.CreatePrivacyDataRequest(db, user.ID, model.PrivacyRequestExport, time.Now().UTC())
		case "delete":
			if !strings.EqualFold(r.FormValue("confirm"), "true") && r.FormValue("confirm") != "on" {
				http.Redirect(w, r, pagePath(r, cfg, "/users/data/export?error=confirm"), http.StatusSeeOther)
				return
			}
			owned, ownershipErr := privacyOwnedOrganizations(db, user.ID)
			if ownershipErr != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/users/data/export?error=ownership-check"), http.StatusSeeOther)
				return
			}
			if len(owned) > 0 {
				message := i18n.Translate(accountLanguage(cfg, r), "user_data.error.ownership")
				http.Error(w, message+" "+strings.Join(owned, ", "), http.StatusConflict)
				return
			}
			request, token, created, err = model.CreatePrivacyDataRequest(db, user.ID, model.PrivacyRequestDeletion, time.Now().UTC())
		case "cancel":
			requestID := chi.URLParam(r, "request_id")
			if err := model.CancelPrivacyDeletion(db, user.ID, requestID, time.Now().UTC()); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/users/data/export?error=cancel"), http.StatusSeeOther)
				return
			}
			request, err = model.RequestForOwner(db, user.ID, requestID)
			created = false
		default:
			http.Error(w, "Data request action does not exist.", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Redirect(w, r, pagePath(r, cfg, "/users/data/export?error=request"), http.StatusSeeOther)
			return
		}
		if created && action == "delete" {
			_ = model.SetDeletionStatusCapabilityExpiry(db, request.ID, request.NotBefore.Add(30*24*time.Hour))
		}
		if created {
			writeAuditPrivacyRequest(db, map[bool]string{true: "compliance.data_export_requested", false: "compliance.data_deletion_requested"}[action == "export"], request)
		}
		view := userPrivacyDataPageView{CSRF: middleware.CSRFTokenFromContext(r), RequestID: request.ID, StatusCapability: token, StatusURL: pagePath(r, cfg, "/users/data/requests/"+request.ID+"/status"), RequestStatus: request.Status}
		page, templateErr := parsePublicShellPage(server.Assets, "user_data_requests.tmpl")
		if templateErr != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		status := http.StatusAccepted
		if action == "cancel" {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		language := accountLanguage(cfg, r)
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, i18n.Translate(language, "user_data.title"), i18n.Translate(language, "user_data.description"))); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

// DeletionStatusCapabilityPage prompts for and consumes a one-time status capability.
type deletionStatusPageView struct {
	CSRF          string
	RequestID     string
	RequestStatus string
	Error         string
}

func DeletionStatusCapabilityPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		view := deletionStatusPageView{CSRF: middleware.CSRFTokenFromContext(r), RequestID: chi.URLParam(r, "request_id")}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			page, err := parsePublicShellPage(assets, "deletion_status.tmpl")
			if err != nil {
				http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
				return
			}
			if r.Method == http.MethodHead {
				return
			}
			language := accountLanguage(cfg, r)
			if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, i18n.Translate(language, "user_data.status_title"), i18n.Translate(language, "user_data.status_description"))); err != nil {
				http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
			}
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			http.Error(w, "Not found.", http.StatusNotFound)
			return
		}
		request, err := model.ConsumeDeletionStatusCapability(db, chi.URLParam(r, "request_id"), r.FormValue("capability"), time.Now().UTC())
		if err != nil {
			http.NotFound(w, r)
			return
		}
		view.RequestStatus = request.Status
		page, templateErr := parsePublicShellPage(assets, "deletion_status.tmpl")
		if templateErr != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, i18n.Translate(language, "user_data.status_title"), i18n.Translate(language, "user_data.status_description"))); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

func consumeFreshPrivacyProof(db *gorm.DB, userID uint, r *http.Request, now time.Time) bool {
	binding := authenticatedSessionBinding(r)
	return binding != "" && model.ConsumePrivacyReauthProof(db, userID, binding, now) == nil
}

func verifyWebPrivacyIdentity(db *gorm.DB, userID uint, r *http.Request, now time.Time) bool {
	var user model.User
	if db.First(&user, userID).Error != nil || user.CheckPassword(r.FormValue("password")) != nil {
		return false
	}
	binding := authenticatedSessionBinding(r)
	if binding == "" {
		return false
	}
	totpEnabled, err := model.HasEnabledTOTP(db, "user", userID)
	if err != nil {
		return false
	}
	passkeysEnabled, err := model.HasPasskeys(db, "user", userID)
	if err != nil {
		return false
	}
	if totpEnabled || passkeysEnabled {
		validFactor := false
		if code := strings.TrimSpace(r.FormValue("totp_code")); code != "" {
			validFactor = totpEnabled && model.VerifyTOTPSecret(db, "user", userID, code)
		}
		if !validFactor {
			if recovery := strings.TrimSpace(r.FormValue("recovery_key")); recovery != "" {
				validFactor = model.ConsumeTOTPRecoveryKey(db, "user", userID, recovery)
			}
		}
		if !validFactor && passkeysEnabled {
			validFactor = model.ConsumePrivacyReauthProof(db, userID, binding, now) == nil
			if validFactor {
				return true
			}
		}
		if !validFactor {
			return false
		}
	}
	if err := model.StorePasskeyReauthProof(db, userID, binding, now.Add(15*time.Minute)); err != nil {
		return false
	}
	return model.ConsumePrivacyReauthProof(db, userID, binding, now) == nil
}

func privacyExportKey(cfg *config.Config) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("privacy export encryption key is unavailable")
	}
	return key, nil
}

func privacyOwnedOrganizations(db *gorm.DB, userID uint) ([]string, error) {
	var names []string
	err := db.Model(&model.Organization{}).
		Select("organizations.name").
		Joins("JOIN organization_members ON organization_members.organization_id = organizations.id").
		Where("organization_members.user_id = ? AND organization_members.role = ?", userID, model.OrgRoleOwner).
		Order("organizations.name ASC").Pluck("organizations.name", &names).Error
	return names, err
}

func privacyRequestPublicView(request model.PrivacyDataRequest) map[string]any {
	view := map[string]any{"request_id": request.ID, "kind": request.Kind, "status": request.Status, "created_at": request.CreatedAt}
	if request.NotBefore != nil {
		view["not_before"] = request.NotBefore
	}
	if request.CompletedAt != nil {
		view["completed_at"] = request.CompletedAt
	}
	if request.ExportSize > 0 {
		view["export_size"] = request.ExportSize
	}
	if request.ErrorCode != "" {
		view["error_code"] = request.ErrorCode
	}
	return view
}

func writeAuditPrivacyRequest(db *gorm.DB, event string, request model.PrivacyDataRequest) {
	_ = db.Create(&model.AuditLog{ActorKind: "system", Action: event, EntityType: "privacy_request", EntityName: request.ID, Description: fmt.Sprintf("subject_id=%s request_id=%s state=%s", request.SubjectID, request.ID, request.Status), Severity: model.AuditSeverityInfo, Category: model.AuditCategoryCompliance}).Error
}

// PrivacyExportRoot returns the private request export directory below the data root.
func PrivacyExportRoot(cfg *config.Config) string {
	return filepath.Join(cfg.DataDir, "privacy", "exports")
}

// IsPrivacyRequestError classifies safe request-state failures.
func IsPrivacyRequestError(err error) bool { return errors.Is(err, model.ErrPrivacyRequest) }

// PrivacyRequestEnvelope returns a stable JSON representation for export workers.
func PrivacyRequestEnvelope(value any) ([]byte, error) {
	return json.Marshal(map[string]any{"format": 1, "data": value})
}

// UserConsentsAPI returns, appends, or imports account-bound consent history.
func UserConsentsAPI(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch action {
		case "get":
			latest, history, err := model.UserConsentHistory(db, user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read consent history", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"latest": latest, "history": history})
		case "patch":
			var input struct {
				Consents map[string]json.RawMessage `json:"consents"`
			}
			if decodeStrictPrivacyRequest(r, &input) != nil || len(input.Consents) == 0 {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Consent categories are invalid", nil)
				return
			}
			decisions := make(map[string]bool, len(input.Consents))
			for category, raw := range input.Consents {
				if category != "preferences" && category != "analytics" {
					writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Consent categories are invalid", nil)
					return
				}
				if string(bytes.TrimSpace(raw)) != "true" && string(bytes.TrimSpace(raw)) != "false" {
					writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Consent values must be JSON booleans", nil)
					return
				}
				value := string(bytes.TrimSpace(raw)) == "true"
				decisions[category] = value
			}
			if err := model.AppendUserConsentDecision(db, user.ID, decisions, consentPolicyVersion(cfg), "account_update", time.Now().UTC()); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to save consent decisions", nil)
				return
			}
			latest, history, err := model.UserConsentHistory(db, user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read consent history", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"latest": latest, "history": history})
		case "import":
			var input struct {
				CookieConsent string `json:"cookie_consent"`
			}
			if decodeStrictPrivacyRequest(r, &input) != nil || input.CookieConsent == "" || len(input.CookieConsent) > 4096 {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Cookie consent snapshot is invalid", nil)
				return
			}
			decoded, err := url.PathUnescape(input.CookieConsent)
			if err != nil || url.PathEscape(decoded) != input.CookieConsent {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Cookie consent snapshot is invalid", nil)
				return
			}
			var snapshot struct {
				Essential   *bool  `json:"essential"`
				Preferences *bool  `json:"preferences"`
				Analytics   *bool  `json:"analytics"`
				Timestamp   *int64 `json:"timestamp"`
			}
			if decodeStrictBytes([]byte(decoded), &snapshot) != nil || snapshot.Essential == nil || !*snapshot.Essential || snapshot.Preferences == nil || snapshot.Analytics == nil || snapshot.Timestamp == nil || *snapshot.Timestamp <= 0 || *snapshot.Timestamp > time.Now().Add(5*time.Minute).Unix() {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Cookie consent snapshot is invalid", nil)
				return
			}
			decisions := map[string]bool{"preferences": *snapshot.Preferences, "analytics": *snapshot.Analytics}
			if err := model.AppendUserConsentDecision(db, user.ID, decisions, consentPolicyVersion(cfg), "user_import", time.Now().UTC()); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to import consent snapshot", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"imported": true})
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Consent action does not exist", nil)
		}
	}
}

// UserConsentsPage renders and updates consent history with no JavaScript.
type userConsentsPageView struct {
	CSRF        string
	Preferences bool
	Analytics   bool
	History     []userConsentPageItem
	Notice      string
	Error       string
}

type userConsentPageItem struct {
	Category      string
	Granted       bool
	Timestamp     string
	OccurredAt    string
	PolicyVersion string
	Source        string
}

func UserConsentsPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/users/consents?error=invalid"), http.StatusSeeOther)
				return
			}
			preferences, err1 := config.ParseBool(r.FormValue("preferences"), false)
			analytics, err2 := config.ParseBool(r.FormValue("analytics"), false)
			if err1 != nil || err2 != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/users/consents?error=invalid"), http.StatusSeeOther)
				return
			}
			decisions := map[string]bool{"preferences": preferences, "analytics": analytics}
			if err := model.AppendUserConsentDecision(db, user.ID, decisions, consentPolicyVersion(cfg), "account_update", time.Now().UTC()); err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/users/consents?error=save"), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/users/consents?notice=updated"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		latest, history, err := model.UserConsentHistory(db, user.ID)
		if err != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		view := userConsentsPageView{CSRF: middleware.CSRFTokenFromContext(r), Preferences: latest["preferences"], Analytics: latest["analytics"], Notice: "", Error: ""}
		for _, item := range history {
			view.History = append(view.History, userConsentPageItem{Category: item.Category, Granted: item.Granted, Timestamp: formatTimeForRequest(r, item.OccurredAt, accountLanguage(cfg, r), displayTimezone(cfg, user.Timezone), middleware.IsTorRequest(r), cfg.Server.Timezone), OccurredAt: item.OccurredAt.UTC().Format(time.RFC3339), PolicyVersion: item.PolicyVersion, Source: item.Source})
		}
		if r.URL.Query().Get("notice") == "updated" {
			view.Notice = "user_data.notice.updated"
		}
		if r.URL.Query().Get("error") == "invalid" {
			view.Error = "user_data.error.invalid"
		}
		if r.URL.Query().Get("error") == "save" {
			view.Error = "user_data.error.save"
		}
		page, parseErr := parsePublicShellPage(assets, "user_consents.tmpl")
		if parseErr != nil {
			http.Error(w, i18n.Translate(accountLanguage(cfg, r), "errors.internal_server_error"), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodHead {
			return
		}
		language := accountLanguage(cfg, r)
		if err := executePageTemplate(w, page, publicShellTemplateData(view, cfg, r, i18n.Translate(language, "user_data.consent_title"), i18n.Translate(language, "user_data.consent_description"))); err != nil {
			http.Error(w, i18n.Translate(language, "errors.internal_server_error"), http.StatusInternalServerError)
		}
	}
}

func consentPolicyVersion(cfg *config.Config) string {
	if cfg == nil || cfg.Privacy.Consent.PolicyVersion == "" {
		return "1"
	}
	return cfg.Privacy.Consent.PolicyVersion
}

func decodeStrictPrivacyRequest(r *http.Request, target any) error {
	return decodeStrictBytesFromReader(r.Body, target)
}

func decodeStrictBytes(data []byte, target any) error {
	return decodeStrictBytesFromReader(bytes.NewReader(data), target)
}

func decodeStrictBytesFromReader(reader io.Reader, target any) error {
	data, err := io.ReadAll(io.LimitReader(reader, (1<<20)+1))
	if err != nil || len(data) > 1<<20 || hasDuplicateJSONKeys(data) {
		return errors.New("request JSON is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request contains multiple JSON values")
	}
	return nil
}

func hasDuplicateJSONKeys(data []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var readValue func() (bool, error)
	readValue = func() (bool, error) {
		token, err := decoder.Token()
		if err != nil {
			return false, err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return false, nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return false, err
				}
				key, ok := keyToken.(string)
				if !ok || seen[key] {
					return true, nil
				}
				seen[key] = true
				duplicate, err := readValue()
				if err != nil || duplicate {
					return duplicate, err
				}
			}
			_, err = decoder.Token()
			return false, err
		case '[':
			for decoder.More() {
				duplicate, err := readValue()
				if err != nil || duplicate {
					return duplicate, err
				}
			}
			_, err = decoder.Token()
			return false, err
		default:
			return false, errors.New("unexpected JSON delimiter")
		}
	}
	duplicate, err := readValue()
	if err != nil || duplicate {
		return true
	}
	_, err = decoder.Token()
	return err != io.EOF
}
