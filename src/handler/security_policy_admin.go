package handler

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const securityPolicySettingKey = "web/security/policy"
const securityPolicyLimit = 65536

type securityPolicyPageView struct {
	adminPageView
	Policy string
}

type securityPolicyResponse struct {
	Policy    string `json:"policy"`
	IsDefault bool   `json:"is_default"`
}

// SecurityPolicyAdminPage edits the shared coordinated disclosure policy.
func SecurityPolicyAdminPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/security_policy_admin.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil || templateErr != nil {
			http.Error(w, i18n.Translate(requestLanguage(r), "admin.security_policy.error_unavailable"), http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, i18n.Translate(requestLanguage(r), "admin.security_policy.error_invalid_form"), http.StatusBadRequest)
				return
			}
			value := r.FormValue("policy")
			if strings.HasSuffix(r.URL.Path, "/reset") {
				value = ""
			} else if !validSecurityPolicy(value) {
				http.Error(w, i18n.Translate(requestLanguage(r), "admin.security_policy.error_invalid_policy"), http.StatusUnprocessableEntity)
				return
			}
			if err := saveSecurityPolicy(cfg, db, value); err != nil {
				http.Error(w, i18n.Translate(requestLanguage(r), "admin.security_policy.error_save"), http.StatusInternalServerError)
				return
			}
			if err := auditSecurityPolicyChange(db, r, admin.ID, len(value)); err != nil {
				http.Error(w, i18n.Translate(requestLanguage(r), "admin.security_policy.error_audit"), http.StatusInternalServerError)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/security/policy?notice=saved"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r, "GET, HEAD, POST")
			return
		}
		policy := configuredSecurityPolicy(cfg, db)
		if strings.TrimSpace(policy) == "" {
			policy = defaultSecurityPolicy(cfg.Application.Name)
		}
		view := securityPolicyPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(requestLanguage(r), "admin.security_policy.title")), Policy: policy}
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, i18n.Translate(requestLanguage(r), "admin.security_policy.error_preferences"), http.StatusInternalServerError)
			return
		}
		if r.URL.Query().Get("notice") == "saved" {
			view.Notice = i18n.Translate(requestLanguage(r), "admin.security_policy.notice_saved")
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// SecurityPolicyAdminAPI reads and updates the shared coordinated disclosure policy.
func SecurityPolicyAdminAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Security policy is unavailable", nil)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			policy := configuredSecurityPolicy(cfg, db)
			isDefault := strings.TrimSpace(policy) == ""
			if isDefault {
				policy = defaultSecurityPolicy(cfg.Application.Name)
			}
			writeSuccess(w, r, http.StatusOK, securityPolicyResponse{Policy: policy, IsDefault: isDefault})
			return
		}
		if r.Method == http.MethodPut {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, securityPolicyLimit*6+1024))
			if err != nil || !utf8.Valid(body) {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_POLICY", "Policy must be valid UTF-8 and no larger than 65,536 bytes", nil)
				return
			}
			var payload struct {
				Policy string `json:"policy"`
			}
			decoder := json.NewDecoder(strings.NewReader(string(body)))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&payload); err != nil || !validSecurityPolicy(payload.Policy) {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_POLICY", "Policy must be valid UTF-8 and no larger than 65,536 bytes", nil)
				return
			}
			if err := decoder.Decode(&struct{}{}); err != io.EOF {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_POLICY", "Policy request must contain one JSON object", nil)
				return
			}
			if err := saveSecurityPolicy(cfg, db, payload.Policy); err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security policy could not be saved", nil)
				return
			}
			if admin := middleware.GetServerAdminFromContext(r.Context()); admin != nil {
				if err := auditSecurityPolicyChange(db, r, admin.ID, len(payload.Policy)); err != nil {
					writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security policy update could not be audited", nil)
					return
				}
			}
			writeSuccess(w, r, http.StatusOK, securityPolicyResponse{Policy: payload.Policy, IsDefault: strings.TrimSpace(payload.Policy) == ""})
			return
		}
		if r.Method == http.MethodDelete {
			if err := saveSecurityPolicy(cfg, db, ""); err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security policy could not be reset", nil)
				return
			}
			if admin := middleware.GetServerAdminFromContext(r.Context()); admin != nil {
				if err := auditSecurityPolicyChange(db, r, admin.ID, 0); err != nil {
					writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Security policy reset could not be audited", nil)
					return
				}
			}
			writeSuccess(w, r, http.StatusOK, securityPolicyResponse{Policy: defaultSecurityPolicy(cfg.Application.Name), IsDefault: true})
			return
		}
		methodNotAllowed(w, r, "GET, HEAD, PUT, DELETE")
	}
}

func configuredSecurityPolicy(cfg *config.Config, db *gorm.DB) string {
	if cfg != nil && strings.TrimSpace(cfg.Web.Security.Policy) != "" {
		return cfg.Web.Security.Policy
	}
	if db != nil {
		if policy, err := model.ReadWebAdminSetting(db, securityPolicySettingKey, ""); err == nil && strings.TrimSpace(policy) != "" {
			return policy
		}
	}
	return ""
}

func auditSecurityPolicyChange(db *gorm.DB, r *http.Request, adminID uint, length int) error {
	return db.Create(&model.AuditLog{ActorKind: "admin", ActorID: adminID, Action: "config.updated", EntityType: "configuration", EntityName: "web.security.policy", Description: "Security disclosure policy updated (" + formatByteLength(length) + " bytes)", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration}).Error
}

func saveSecurityPolicy(cfg *config.Config, db *gorm.DB, value string) error {
	if !validSecurityPolicy(value) {
		return errors.New("invalid security policy")
	}
	if err := config.WriteSecurityDisclosurePolicy(cfg.ConfigDir, value); err != nil {
		return err
	}
	if err := model.WriteWebAdminSetting(db, securityPolicySettingKey, value); err != nil {
		return err
	}
	cfg.Web.Security.Policy = value
	return nil
}

func validSecurityPolicy(value string) bool {
	return len(value) <= securityPolicyLimit && utf8.ValidString(value)
}

func defaultSecurityPolicy(appName string) string {
	return "## Scope\n\nThe " + appName + " application served at `{fqdn}` (and the other hosts in `DOMAIN`, the Tor address and the I2P address when published), including its API.\n\n" +
		"## Out of scope\n\nDenial of service and volumetric testing, social engineering of operators or users, physical attacks, findings in third-party services or dependencies without an exploitable path here, automated scanner output without a demonstrated impact, and missing best-practice headers on non-sensitive pages.\n\n" +
		"## Coordinated disclosure\n\nPlease report privately through `/server/security` and allow 90 days from the report to publish; the window ends early once a fix is released, and may be extended by agreement.\n\n" +
		"## Safe harbor\n\nGood-faith research that follows this policy, avoids privacy violations and service disruption, accesses only what is needed to show the issue and stops when it has done so is authorized, and no legal action will be taken for it.\n\n" +
		"## Reporting\n\nA link to `/server/security`."
}

func formatByteLength(length int) string { return strconv.Itoa(length) }
