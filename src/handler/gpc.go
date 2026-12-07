package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type privacySignalContextKey struct{}

// PrivacySignalMiddleware marks and audits requests carrying Global Privacy Control.
func PrivacySignalMiddleware(cfg *config.Config, db *gorm.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if guestGPCOptOut(r) {
				r = r.WithContext(context.WithValue(r.Context(), privacySignalContextKey{}, true))
				if db != nil {
					event := model.AuditLog{ActorKind: "anonymous", Action: "compliance.gpc_honored", EntityType: "privacy_signal", EntityName: "gpc", Description: "Global Privacy Control opt-out honored", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryCompliance}
					if err := db.Create(&event).Error; err != nil {
						logrus.WithError(err).Warn("Unable to audit Global Privacy Control signal")
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// GlobalPrivacyControlWellKnown serves the public machine-readable GPC signal.
func GlobalPrivacyControlWellKnown(buildDate string) http.HandlerFunc {
	date := strings.TrimSpace(buildDate)
	if len(date) > 10 {
		date = date[:10]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		_ = json.NewEncoder(w).Encode(struct {
			GPC        bool   `json:"gpc"`
			LastUpdate string `json:"lastUpdate"`
		}{GPC: true, LastUpdate: date})
	}
}
