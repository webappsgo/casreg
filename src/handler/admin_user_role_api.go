package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func AdminAssignUserRoleAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", http.MethodPut)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		id := strings.TrimSpace(chi.URLParam(r, "id"))
		if id == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_USER_ID", "User identifier is invalid", nil)
			return
		}
		var input struct {
			Role string `json:"role"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.Role != strings.TrimSpace(input.Role) || input.Role == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A role name is required", nil)
			return
		}
		var user model.User
		if err := db.Where("id = ?", id).First(&user).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User does not exist", nil)
			} else {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "User role is unavailable", nil)
			}
			return
		}
		var role model.ServerRole
		if err := db.Where("name = ?", input.Role).First(&role).Error; err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_ROLE", "Role does not exist", nil)
			return
		}
		previous := user.Role
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&user).Updates(map[string]any{"role": role.Name, "role_id": role.ID}).Error; err != nil {
				return err
			}
			return tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "user.role_changed", EntityType: "user", EntityID: user.ID, EntityName: user.Username, ChangesBefore: `{"role":"` + previous + `"}`, ChangesAfter: `{"role":"` + role.Name + `"}`, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}).Error
		})
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "User role could not be updated", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"id": user.ID, "role": role.Name})
	}
}
