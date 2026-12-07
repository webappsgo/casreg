package handler

import (
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// AdminCountAPI returns only the number of administrator accounts. It never
// exposes names or other account metadata.
func AdminCountAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Administrator count is unavailable", nil)
			return
		}
		var count int64
		if err := db.Model(&model.ServerAdmin{}).Count(&count).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Administrator count is unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, count)
	}
}

// AdminLifecycleAPI enables or disables one known administrator account.
func AdminLifecycleAPI(db *gorm.DB, enable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		method := http.MethodPost
		if r.Method != method {
			w.Header().Set("Allow", method)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		actor := middleware.GetServerAdminFromContext(r.Context())
		if actor == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		var input struct {
			Reason string `json:"reason"`
		}
		if decodeIdentityRequest(w, r, &input) != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid JSON object is required", nil)
			return
		}
		input.Reason = strings.TrimSpace(input.Reason)
		if utf8.RuneCountInString(input.Reason) < 10 || utf8.RuneCountInString(input.Reason) > 500 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Reason must contain 10 to 500 characters", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Administrator account is unavailable", nil)
			return
		}
		username := strings.TrimSpace(chi.URLParam(r, "username"))
		if username == "" {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator does not exist", nil)
			return
		}
		var target model.ServerAdmin
		if err := db.Where("LOWER(username) = ?", strings.ToLower(username)).First(&target).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator does not exist", nil)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Administrator account is unavailable", nil)
			}
			return
		}
		desired := enable
		changed := target.IsActive != desired
		status := "disabled"
		if desired {
			status = "active"
		}
		var revoked int64
		now := time.Now().UTC()
		err := db.Transaction(func(tx *gorm.DB) error {
			if !desired {
				if target.IsPrimary && target.ID == actor.ID {
					return errPrimaryAdminSelfDisable
				}
				var activeCount int64
				if err := tx.Model(&model.ServerAdmin{}).Where("is_active = ?", true).Count(&activeCount).Error; err != nil {
					return err
				}
				if activeCount <= 1 {
					return errFinalActiveAdmin
				}
				var sessions []model.AdminSession
				if err := tx.Where("admin_id = ?", target.ID).Find(&sessions).Error; err != nil {
					return err
				}
				for _, session := range sessions {
					if session.IsValid(now) {
						revoked++
					}
				}
				if err := tx.Where("admin_id = ?", target.ID).Delete(&model.AdminSession{}).Error; err != nil {
					return err
				}
				if err := tx.Where("user_type = ? AND user_id = ?", "server_admin", target.ID).Delete(&model.PartialSession{}).Error; err != nil {
					return err
				}
				if err := tx.Model(&model.ServerAdminAPIToken{}).Where("admin_id = ? AND revoked_at IS NULL", target.ID).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error; err != nil {
					return err
				}
			}
			if !changed {
				return nil
			}
			if err := tx.Model(&target).Update("is_active", desired).Error; err != nil {
				return err
			}
			action := "admin.disabled"
			if desired {
				action = "admin.enabled"
			}
			return tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: actor.ID, Action: action, EntityType: "admin", EntityID: target.ID, EntityName: target.Username, Description: fmt.Sprintf("Administrator %s; reason: %s", status, input.Reason), Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}).Error
		})
		if err != nil {
			switch err {
			case errPrimaryAdminSelfDisable, errFinalActiveAdmin:
				writeError(w, r, http.StatusConflict, "INVALID_TRANSITION", err.Error(), nil)
			default:
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Administrator account could not be changed", nil)
			}
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"username": target.Username, "status": status, "changed": changed, "active_sessions_revoked": revoked})
	}
}

var (
	errPrimaryAdminSelfDisable = fmt.Errorf("the primary administrator cannot disable itself")
	errFinalActiveAdmin        = fmt.Errorf("the final active administrator cannot be disabled or deleted")
)

// AdminDeleteAPI removes a known non-primary administrator and their credentials.
func AdminDeleteAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		actor := middleware.GetServerAdminFromContext(r.Context())
		if actor == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Administrator account is unavailable", nil)
			return
		}
		username := strings.TrimSpace(chi.URLParam(r, "username"))
		var target model.ServerAdmin
		if username == "" || db.Where("LOWER(username) = ?", strings.ToLower(username)).First(&target).Error != nil {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Administrator does not exist", nil)
			return
		}
		if target.IsPrimary {
			writeError(w, r, http.StatusConflict, "PRIMARY_ADMIN_PROTECTED", "The primary administrator cannot be deleted", nil)
			return
		}
		now := time.Now().UTC()
		err := db.Transaction(func(tx *gorm.DB) error {
			if target.IsActive {
				var activeCount int64
				if err := tx.Model(&model.ServerAdmin{}).Where("is_active = ?", true).Count(&activeCount).Error; err != nil {
					return err
				}
				if activeCount <= 1 {
					return errFinalActiveAdmin
				}
			}
			if err := tx.Where("admin_id = ?", target.ID).Delete(&model.AdminSession{}).Error; err != nil {
				return err
			}
			if err := tx.Where("user_type = ? AND user_id = ?", "server_admin", target.ID).Delete(&model.PartialSession{}).Error; err != nil {
				return err
			}
			if err := tx.Model(&model.ServerAdminAPIToken{}).Where("admin_id = ? AND revoked_at IS NULL", target.ID).Updates(map[string]any{"is_active": false, "revoked_at": now}).Error; err != nil {
				return err
			}
			if err := tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: actor.ID, Action: "admin.deleted", EntityType: "admin", EntityID: target.ID, EntityName: target.Username, Description: "Administrator deleted by " + actor.Username, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}).Error; err != nil {
				return err
			}
			return tx.Delete(&target).Error
		})
		if err != nil {
			if err == errFinalActiveAdmin {
				writeError(w, r, http.StatusConflict, "INVALID_TRANSITION", err.Error(), nil)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Administrator account could not be deleted", nil)
			}
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"deleted": true, "username": target.Username})
	}
}
