package handler

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminWebhookResponse struct {
	ID        uint      `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Events    []string  `json:"events"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

type adminWebhookCreateRequest struct {
	Name   string   `json:"name"`
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Secret string   `json:"secret"`
}

type adminWebhookPatchRequest struct {
	URL     *string  `json:"url"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled"`
}

// AdminWebhooksAPI implements the server administrator webhook endpoints.
func AdminWebhooksAPI(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch action {
		case "list":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, r, "GET, HEAD")
				return
			}
			if db == nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_UNAVAILABLE", "Webhooks are unavailable", nil)
				return
			}
			var webhooks []model.Webhook
			if err := db.Order("id ASC").Find(&webhooks).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "WEBHOOKS_UNAVAILABLE", "Webhooks could not be loaded", nil)
				return
			}
			result := make([]adminWebhookResponse, 0, len(webhooks))
			for i := range webhooks {
				result = append(result, safeAdminWebhook(&webhooks[i]))
			}
			writeSuccess(w, r, http.StatusOK, result)
		case "create":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, http.MethodPost)
				return
			}
			var request adminWebhookCreateRequest
			if decodeStrictRequest(w, r, &request) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Request body must be one valid JSON object", nil)
				return
			}
			request.Name = strings.TrimSpace(request.Name)
			request.URL = strings.TrimSpace(request.URL)
			request.Events = normalizeWebhookEvents(request.Events)
			if request.Name == "" || len(request.Name) > 100 || !validAdminWebhookURL(request.URL) || !validAdminWebhookEvents(request.Events) {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook name, HTTPS URL, or events are invalid", nil)
				return
			}
			if request.Secret == "" {
				secret := make([]byte, 32)
				if _, err := rand.Read(secret); err != nil {
					writeError(w, r, http.StatusInternalServerError, "SECRET_GENERATION_FAILED", "Webhook secret could not be generated", nil)
					return
				}
				request.Secret = hex.EncodeToString(secret)
			}
			if len(request.Secret) > 512 || strings.ContainsAny(request.Secret, "\r\n\x00") {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook secret is invalid", nil)
				return
			}
			if db == nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_UNAVAILABLE", "Webhooks are unavailable", nil)
				return
			}
			webhook := model.Webhook{Name: request.Name, URL: request.URL, Events: strings.Join(request.Events, ","), Secret: request.Secret, IsActive: true, EntityType: "server"}
			if err := db.Create(&webhook).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "WEBHOOK_CREATE_FAILED", "Webhook could not be created", nil)
				return
			}
			writeSuccess(w, r, http.StatusCreated, map[string]any{"webhook": safeAdminWebhook(&webhook), "secret": request.Secret})
		case "update":
			if r.Method != http.MethodPatch {
				methodNotAllowed(w, r, http.MethodPatch)
				return
			}
			var request adminWebhookPatchRequest
			if decodeStrictRequest(w, r, &request) != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Request body must be one valid JSON object", nil)
				return
			}
			if request.URL == nil && request.Events == nil && request.Enabled == nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "At least one webhook setting is required", nil)
				return
			}
			webhook, ok := findAdminWebhook(w, r, db)
			if !ok {
				return
			}
			if request.URL != nil {
				webhook.URL = strings.TrimSpace(*request.URL)
				if !validAdminWebhookURL(webhook.URL) {
					writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook URL must be a valid HTTPS URL", nil)
					return
				}
			}
			if request.Events != nil {
				request.Events = normalizeWebhookEvents(request.Events)
				if !validAdminWebhookEvents(request.Events) {
					writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook events are invalid", nil)
					return
				}
				webhook.Events = strings.Join(request.Events, ",")
			}
			if request.Enabled != nil {
				webhook.IsActive = *request.Enabled
			}
			if err := db.Save(&webhook).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "WEBHOOK_UPDATE_FAILED", "Webhook could not be updated", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, safeAdminWebhook(&webhook))
		case "delete":
			if r.Method != http.MethodDelete {
				methodNotAllowed(w, r, http.MethodDelete)
				return
			}
			webhook, ok := findAdminWebhook(w, r, db)
			if !ok {
				return
			}
			if err := db.Delete(&webhook).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "WEBHOOK_DELETE_FAILED", "Webhook could not be deleted", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"deleted": true, "id": webhook.ID})
		default:
			http.NotFound(w, r)
		}
	}
}

func safeAdminWebhook(webhook *model.Webhook) adminWebhookResponse {
	return adminWebhookResponse{ID: webhook.ID, Name: webhook.Name, URL: webhook.URL, Events: webhook.GetEventsArray(), Enabled: webhook.IsActive, CreatedAt: webhook.CreatedAt}
}

func findAdminWebhook(w http.ResponseWriter, r *http.Request, db *gorm.DB) (model.Webhook, bool) {
	if db == nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_UNAVAILABLE", "Webhooks are unavailable", nil)
		return model.Webhook{}, false
	}
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id == 0 {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Webhook not found", nil)
		return model.Webhook{}, false
	}
	var webhook model.Webhook
	if err := db.Where("id = ? AND entity_type = ?", id, "server").First(&webhook).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Webhook not found", nil)
		} else {
			writeError(w, r, http.StatusInternalServerError, "WEBHOOKS_UNAVAILABLE", "Webhook could not be loaded", nil)
		}
		return model.Webhook{}, false
	}
	return webhook, true
}

func normalizeWebhookEvents(events []string) []string {
	result := make([]string, 0, len(events))
	seen := make(map[string]bool, len(events))
	for _, event := range events {
		event = strings.TrimSpace(event)
		if event != "" && !seen[event] {
			seen[event] = true
			result = append(result, event)
		}
	}
	return result
}

func validAdminWebhookEvents(events []string) bool {
	if len(events) == 0 {
		return false
	}
	for _, event := range events {
		if !model.IsValidWebhookEvent(event) {
			return false
		}
	}
	return true
}

func validAdminWebhookURL(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || strings.Contains(value, "#") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return false
		}
	}
	return true
}
