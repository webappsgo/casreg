package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// AdminServerRolesAPI handles CRUD for persisted regular-user roles.
func AdminServerRolesAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Roles are unavailable", nil)
			return
		}
		idText := chi.URLParam(r, "id")
		if idText == "" {
			adminServerRoleCollection(w, r, db)
			return
		}
		id, err := strconv.ParseUint(idText, 10, 32)
		if err != nil || id == 0 {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_ROLE_ID", "Role ID is invalid", nil)
			return
		}
		adminServerRoleItem(w, r, db, uint(id))
	}
}

func adminServerRoleCollection(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		var roles []model.ServerRole
		if err := db.Order("id ASC").Find(&roles).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Roles could not be loaded", nil)
			return
		}
		if roles == nil {
			roles = []model.ServerRole{}
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"roles": roles})
	case http.MethodPost:
		var input struct {
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		}
		if err := decodeServerRoleRequest(w, r, &input); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid role object is required", nil)
			return
		}
		role, err := model.CreateServerRole(db, input.Name, input.Permissions)
		if err != nil {
			writeServerRoleError(w, r, err)
			return
		}
		writeSuccess(w, r, http.StatusCreated, role)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
	}
}

func adminServerRoleItem(w http.ResponseWriter, r *http.Request, db *gorm.DB, id uint) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		var role model.ServerRole
		if err := db.First(&role, id).Error; err != nil {
			writeServerRoleError(w, r, err)
			return
		}
		writeSuccess(w, r, http.StatusOK, role)
	case http.MethodPatch:
		var input struct {
			Name        *string   `json:"name"`
			Permissions *[]string `json:"permissions"`
		}
		if err := decodeServerRoleRequest(w, r, &input); err != nil || input.Name == nil || input.Permissions == nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Name and permissions are required", nil)
			return
		}
		role, err := model.UpdateServerRole(db, id, *input.Name, *input.Permissions)
		if err != nil {
			writeServerRoleError(w, r, err)
			return
		}
		writeSuccess(w, r, http.StatusOK, role)
	case http.MethodDelete:
		var input struct {
			ReplacementRoleID uint `json:"replacement_role_id"`
		}
		if err := decodeServerRoleRequest(w, r, &input); err != nil || input.ReplacementRoleID == 0 {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_ROLE_ID", "A replacement_role_id is required", nil)
			return
		}
		if err := model.DeleteServerRole(db, id, input.ReplacementRoleID); err != nil {
			writeServerRoleError(w, r, err)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"deleted": id})
	default:
		w.Header().Set("Allow", "GET, HEAD, PATCH, DELETE")
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
	}
}

func decodeServerRoleRequest(w http.ResponseWriter, r *http.Request, target any) error {
	defer func() { _ = r.Body.Close() }()
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request must contain exactly one JSON value")
	}
	return nil
}

func writeServerRoleError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		writeError(w, r, http.StatusUnprocessableEntity, "STALE_ROLE_ID", "Role ID does not exist", nil)
	case errors.Is(err, gorm.ErrInvalidData):
		writeError(w, r, http.StatusForbidden, "BUILTIN_ROLE_IMMUTABLE", "Built-in roles cannot be changed", nil)
	case errors.Is(err, gorm.ErrDuplicatedKey):
		writeError(w, r, http.StatusConflict, "DUPLICATE_ROLE", "Role name already exists", nil)
	case errors.Is(err, model.ErrInvalidServerRole()):
		writeError(w, r, http.StatusUnprocessableEntity, "INVALID_ROLE", "Role name or permissions are invalid", nil)
	default:
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Role could not be changed", nil)
	}
}
