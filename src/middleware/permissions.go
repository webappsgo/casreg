package middleware

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// RequireUserPermission applies the regular-user method permission catalogue.
// Ownership and resource visibility remain the responsibility of each handler.
func RequireUserPermission(db *gorm.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			permission, required := permissionForMethod(r.Method)
			if !required || userPermissionOverride(r.Method, r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			user := GetUserFromContext(r.Context())
			if user == nil {
				next.ServeHTTP(w, r)
				return
			}
			if db == nil {
				denyUserPermission(w, r)
				return
			}
			var role model.ServerRole
			query := db
			if user.RoleID != 0 {
				query = query.Where("id = ?", user.RoleID)
			} else {
				query = query.Where("name = ?", user.Role)
			}
			if err := query.First(&role).Error; err != nil || !serverRoleHasPermission(role, permission) {
				denyUserPermission(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func denyUserPermission(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	language := i18n.LangFromRequest(r)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}{OK: false, Error: "FORBIDDEN", Message: i18n.TranslateHTTPError(language, "FORBIDDEN", http.StatusForbidden)})
}

func permissionForMethod(method string) (string, bool) {
	switch method {
	case http.MethodGet, http.MethodHead:
		return "read", true
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return "write", true
	case http.MethodDelete:
		return "delete", true
	default:
		return "", false
	}
}

func userPermissionOverride(method, path string) bool {
	if strings.HasPrefix(path, "/api/") {
		parts := strings.SplitN(strings.TrimPrefix(path, "/api/"), "/", 2)
		if len(parts) == 2 {
			path = "/" + parts[1]
		}
	}
	path = strings.TrimSuffix(path, "/")
	if method == http.MethodPost && path == "/server/auth/logout" {
		return true
	}
	if method == http.MethodPost && path == "/orgs" {
		return true
	}
	if method == http.MethodGet && path == "/orgs/new" {
		return true
	}
	if strings.HasPrefix(path, "/orgs/") {
		if path == "/orgs/invite/accept" || strings.HasPrefix(path, "/orgs/invite/accept/") {
			return false
		}
		if strings.TrimPrefix(path, "/orgs/") != "" {
			return true
		}
	}
	for _, prefix := range []string{
		"/users/settings", "/users/security", "/users/tokens", "/users/data",
		"/users/consents", "/users/notifications", "/users/avatar",
		"/users/reauthenticate", "/notifications",
	} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return path == "/users" || path == "/users/me/notification-preferences" || path == "/.well-known/change-password"
}

func serverRoleHasPermission(role model.ServerRole, permission string) bool {
	for _, granted := range role.Permissions {
		if granted == permission {
			return true
		}
	}
	return false
}
