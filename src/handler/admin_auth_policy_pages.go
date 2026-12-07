package handler

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

// AdminAuthSettingsWebAction applies the password-policy form through the
// same validation and persistence path as the authentication settings API.
func AdminAuthSettingsWebAction(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		base := pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/security/auth")
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
			return
		}
		allowed := map[string]bool{
			"csrf_token": true, "password.min_length": true, "password.require_uppercase": true,
			"password.require_lowercase": true, "password.require_number": true, "password.require_special": true,
		}
		for key := range r.PostForm {
			if !allowed[key] {
				http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
				return
			}
		}
		minimum, err := strconv.Atoi(r.FormValue("password.min_length"))
		if err != nil {
			http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
			return
		}
		policy := map[string]any{"min_length": minimum}
		for _, field := range []string{"uppercase", "lowercase", "number", "special"} {
			values := r.PostForm["password.require_"+field]
			value := "0"
			if len(values) > 0 {
				value = values[len(values)-1]
			}
			parsed, parseErr := config.ParseBool(value, false)
			if parseErr != nil {
				http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
				return
			}
			policy["require_"+field] = parsed
		}
		body, err := json.Marshal(map[string]any{"password_policy": policy})
		if err != nil {
			http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
			return
		}
		response := invokeBackupAPI(r, http.MethodPatch, "", body, AdminAuthSettingsAPI(cfg))
		if response.Code < 200 || response.Code >= 300 {
			http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, base+"?notice=saved", http.StatusSeeOther)
	}
}

func authSettingsStatusNotice(raw string) string {
	switch strings.TrimSpace(raw) {
	case "saved":
		return "Password policy saved. It applies to administrator and user accounts."
	case "invalid":
		return "Password policy could not be saved. Review the values and compliance requirements."
	default:
		return ""
	}
}
