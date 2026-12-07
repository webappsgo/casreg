package handler

import (
	"fmt"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// DownloadUserDataExport serves a ready, unexpired export to its requesting account.
func DownloadUserDataExport(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		if user == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Data export is unavailable", http.StatusServiceUnavailable)
			return
		}
		now := time.Now().UTC()
		request, err := model.RequestForOwner(db, user.ID, chi.URLParam(r, "id"))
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
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}
}
