package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// AuthLogoutAPI revokes the exact authenticated user API token used by this
// request.
func AuthLogoutAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := middleware.GetUserFromContext(r.Context())
		parts := strings.Fields(r.Header.Get("Authorization"))
		if user == nil || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || !strings.HasPrefix(parts[1], "usr_") {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "A user API token is required", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "The session could not be ended", nil)
			return
		}
		now := time.Now().UTC()
		result := db.Model(&model.Token{}).Where("user_id = ? AND token_hash = ? AND is_active = ? AND revoked_at IS NULL", user.ID, model.HashToken(parts[1]), true).Updates(map[string]any{"is_active": false, "revoked_at": now})
		if result.Error != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "The session could not be ended", nil)
			return
		}
		if result.RowsAffected != 1 {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "The user API token is no longer active", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]bool{"logged_out": true})
	}
}
