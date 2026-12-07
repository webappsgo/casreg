package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server/metrics"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type adminPreference struct {
	AdminID                uint   `gorm:"primaryKey;uniqueIndex;not null"`
	Theme                  string `gorm:"not null;default:dark"`
	FontSize               string `gorm:"not null;default:medium"`
	ReduceMotion           bool   `gorm:"not null;default:false"`
	DateFormat             string `gorm:"not null;default:auto"`
	TimeFormat             string `gorm:"not null;default:auto"`
	Notifications          string `gorm:"type:text;not null;default:'{}'" json:"-"`
	UpdateDismissedVersion string `gorm:"not null;default:''" json:"-"`
}

func (adminPreference) TableName() string { return "admin_preferences" }

type legacyAdminPreference struct {
	AdminID      uint   `gorm:"primaryKey;uniqueIndex;not null"`
	Theme        string `gorm:"not null;default:dark"`
	FontSize     string `gorm:"not null;default:medium"`
	ReduceMotion bool   `gorm:"not null;default:false"`
	DateFormat   string `gorm:"not null;default:auto"`
	TimeFormat   string `gorm:"not null;default:auto"`
}

func (legacyAdminPreference) TableName() string { return "server_admin_preferences" }

// MigrateAdminPreferences creates unified per-admin preferences and preserves
// appearance values from the former table name during upgrades.
func MigrateAdminPreferences(db *gorm.DB) error {
	if err := db.AutoMigrate(&adminPreference{}); err != nil {
		return err
	}
	if !db.Migrator().HasTable(&legacyAdminPreference{}) {
		return nil
	}
	var legacy []legacyAdminPreference
	if err := db.Find(&legacy).Error; err != nil {
		return err
	}
	for _, old := range legacy {
		current := adminPreference{AdminID: old.AdminID, Theme: old.Theme, FontSize: old.FontSize, ReduceMotion: old.ReduceMotion, DateFormat: old.DateFormat, TimeFormat: old.TimeFormat, Notifications: "{}"}
		if err := db.Where("admin_id = ?", old.AdminID).FirstOrCreate(&current).Error; err != nil {
			return err
		}
		updates := map[string]any{"theme": old.Theme, "font_size": old.FontSize, "reduce_motion": old.ReduceMotion, "date_format": old.DateFormat, "time_format": old.TimeFormat}
		if err := db.Model(&adminPreference{}).Where("admin_id = ?", old.AdminID).Updates(updates).Error; err != nil {
			return err
		}
	}
	return nil
}

type adminPageView struct {
	Admin                   string
	AdminPath               string
	APIVersion              string
	Mode                    string
	Canonical               string
	Robots                  string
	BaseURL                 string
	MaintenancePage         bool
	ApplicationName         string
	Tagline                 string
	CSRF                    string
	Language                string
	LanguageName            string
	Dir                     string
	Theme                   string
	NextTheme               string
	Preferences             adminPreference
	ToastDuration           int
	ToastWarningDuration    int
	RuntimeCSSURL           string
	Title                   string
	Version                 string
	Description             string
	PageDescription         string
	Notice                  string
	FlashMessage            string
	FlashType               string
	Organizations           []model.Organization
	Registries              []model.Registry
	Counts                  map[string]uint64
	Database                string
	Storage                 string
	GoVersion               string
	Goroutines              int
	HeapBytes               uint64
	RequestStats            metrics.Snapshot
	CurrentPage             string
	UsersEnabled            bool
	TorRequest              bool
	Users                   []moderationUserView
	TOTPEnabled             bool
	RecoveryCount           int64
	Passkeys                []model.PasskeyCredentialView
	PasskeysEnabled         bool
	PasskeyOptions          string
	PasskeyChallengeID      string
	PasskeyRecoveryKeys     []string
	PasskeyAcknowledgement  string
	Secret                  string
	QRCode                  string
	RevealedToken           string
	Keys                    []string
	Error                   string
	Tokens                  []adminTokenPageRow
	Info                    adminInfo
	PrivacyRequests         []privacyAdminRequestView
	SMTPHost                string
	SMTPPort                int
	SMTPUsername            string
	SMTPPasswordConfigured  bool
	SMTPTLS                 string
	FromName                string
	FromEmail               string
	TestRecipient           string
	Available               bool
	TorMounted              bool
	NotificationCount       int64
	Notifications           []middleware.NotificationSummaryItem
	NotificationCenterPath  string
	NotificationReadAllPath string
	OnlineAdminCount        int
	OnlineAdmins            []string
}

type adminTorMountedContextKey struct{}

// AdminTorMounted annotates requests with whether the runtime mounted the Tor admin page.
func AdminTorMounted(mounted bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), adminTorMountedContextKey{}, mounted)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func AdminDashboard(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	return AdminDashboardWithStats(cfg, db, templates, nil, branding...)
}

func AdminDashboardWithStats(cfg *config.Config, db *gorm.DB, templates fs.FS, stats *metrics.Stats, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if templateErr != nil {
			http.Error(w, "Administration page unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		view := newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.shell.overview"))
		view.CurrentPage = "overview"
		view.Description = i18n.Translate(view.Language, "admin.dashboard.description")
		view.RequestStats = stats.Snapshot(time.Now().UTC())
		view.Counts = projectStatCounts(view.RequestStats)
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func AdminUsersPage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_users.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if templateErr != nil {
			http.Error(w, "User page unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		view := newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.shell.users"))
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.CurrentPage = "users"
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.Description = i18n.Translate(view.Language, "admin.users.description")
		var users []model.User
		if err := db.Select("id", "username", "email", "first_name", "last_name", "role", "status", "is_active").Order("id DESC").Limit(100).Find(&users).Error; err != nil {
			http.Error(w, "User records are unavailable", http.StatusInternalServerError)
			return
		}
		for _, user := range users {
			view.Users = append(view.Users, toModerationUser(user))
		}
		view.Notice = adminPageNotice(r.URL.Query().Get("notice"), view.Language)
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func AdminOrganizationsPage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	return adminListPage(cfg, db, templates, "organizations", branding...)
}

func AdminRegistriesPage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	return adminListPage(cfg, db, templates, "registries", branding...)
}

func AdminStatsPage(cfg *config.Config, db *gorm.DB, templates fs.FS, database, storage string, stats *metrics.Stats, branding ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		view := newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.stats.title"))
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.Database, view.Storage = database, storage
		view.RequestStats = stats.Snapshot(time.Now().UTC())
		view.GoVersion = runtime.Version()
		view.Goroutines = runtime.NumGoroutine()
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		view.HeapBytes = memory.HeapAlloc
		view.Counts = projectStatCounts(view.RequestStats)
		view.CurrentPage = "stats"
		page, err := parseAdminShellPage(templates, "server/template/page/admin_stats.tmpl")
		if err != nil {
			http.Error(w, "Administration page unavailable", http.StatusInternalServerError)
			return
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func projectStatCounts(snapshot metrics.Snapshot) map[string]uint64 {
	counts := make(map[string]uint64, len(snapshot.ProjectStats))
	for _, stat := range snapshot.ProjectStats {
		if strings.HasSuffix(stat.Key, "_total") {
			counts[strings.TrimSuffix(stat.Key, "_total")] = stat.Value
		}
	}
	return counts
}

func adminListPage(cfg *config.Config, db *gorm.DB, templates fs.FS, section string, branding ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		view := newAdminPageView(cfg, r, admin, "")
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.CurrentPage = section
		page, err := parseAdminShellPage(templates, "server/template/page/admin_list.tmpl")
		if err != nil {
			http.Error(w, "Administration page unavailable", http.StatusInternalServerError)
			return
		}
		const limit = 100
		switch section {
		case "organizations":
			view.Title, view.Description = i18n.Translate(view.Language, "admin.shell.organizations"), i18n.Translate(view.Language, "admin.lists.organizations_description")
			if err := db.Order("id ASC").Limit(limit).Find(&view.Organizations).Error; err != nil {
				http.Error(w, "Organization records are unavailable", http.StatusInternalServerError)
				return
			}
		case "registries":
			view.Title, view.Description = i18n.Translate(view.Language, "admin.shell.registries"), i18n.Translate(view.Language, "admin.lists.registries_description")
			if err := db.Order("id ASC").Limit(limit).Find(&view.Registries).Error; err != nil {
				http.Error(w, "Registry records are unavailable", http.StatusInternalServerError)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		view.Notice = adminPageNotice(r.URL.Query().Get("notice"), view.Language)
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func parseAdminShellPage(templates fs.FS, page string) (*template.Template, error) {
	parsed, err := template.New("page").Funcs(pageTemplateFuncs()).Funcs(template.FuncMap{
		"healthStatLabel": healthStatLabel,
		"formatAdminTime": func(language, dateFormat, timeFormat string, tor bool, serverTimezone string, value any) string {
			return i18n.FormatTimeForRequestWithPreferences(templateTimeValue(value), language, "", tor, dateFormat, timeFormat, serverTimezone)
		},
		"formatAdminDate": func(language, dateFormat string, tor bool, serverTimezone string, value any) string {
			return i18n.FormatDateForRequestWithPreferences(templateTimeValue(value), language, "", tor, dateFormat, serverTimezone)
		},
		"allowlistID": func(cidr string) string {
			return base64.RawURLEncoding.EncodeToString([]byte(cidr))
		},
		"ipPath": func(network string) string {
			return strings.ReplaceAll(network, "/", "_")
		},
	}).ParseFS(templates,
		page,
		"server/template/layout/base.tmpl",
		"server/template/layout/admin.tmpl",
		"server/template/partial/head.tmpl",
		"server/template/partial/skip_links.tmpl",
		"server/template/partial/banner_dock.tmpl",
		"server/template/partial/toast.tmpl",
		"server/template/partial/confirm_dialog.tmpl",
		"server/template/partial/scripts.tmpl",
		"server/template/partial/public/actions.tmpl",
		"server/template/partial/public/actions_guest.tmpl",
		"server/template/partial/public/actions_user.tmpl",
		"server/template/partial/admin/header.tmpl",
		"server/template/partial/admin/sidebar.tmpl",
		"server/template/partial/admin/footer.tmpl",
	)
	if err != nil {
		return nil, err
	}
	entry := parsed.Lookup(page[strings.LastIndex(page, "/")+1:])
	if entry == nil {
		return nil, fmt.Errorf("admin page template %q was not registered", page)
	}
	return entry, nil
}

func AdminPreferencesPage(cfg *config.Config, db *gorm.DB, templates fs.FS, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_preferences.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if chi.URLParam(r, "username") != admin.Username {
			http.NotFound(w, r)
			return
		}
		if templateErr != nil {
			http.Error(w, "Preferences page unavailable", http.StatusInternalServerError)
			return
		}
		preferences := adminPreference{AdminID: admin.ID, Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"}
		if err := db.FirstOrCreate(&preferences, adminPreference{AdminID: admin.ID}).Error; err != nil {
			http.Error(w, "Preferences are unavailable", http.StatusInternalServerError)
			return
		}
		validationNotice := ""
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Preferences could not be saved", http.StatusBadRequest)
				return
			}
			reduceMotion, err := parseFormBool(r, "reduce_motion", false)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			preferences.Theme = r.FormValue("theme")
			preferences.FontSize = r.FormValue("font_size")
			preferences.ReduceMotion = reduceMotion
			preferences.DateFormat = r.FormValue("date_format")
			preferences.TimeFormat = r.FormValue("time_format")
			if !validAdminPreference(preferences) {
				validationNotice = "The submitted preferences are invalid. Review each selection and try again."
				w.WriteHeader(http.StatusUnprocessableEntity)
			} else if err := db.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "admin_id"}},
				DoUpdates: clause.AssignmentColumns([]string{"theme", "font_size", "reduce_motion", "date_format", "time_format"}),
			}).Create(&preferences).Error; err != nil {
				http.Error(w, "Preferences could not be saved", http.StatusInternalServerError)
				return
			} else {
				http.Redirect(w, r, pagePath(r, cfg, r.URL.Path)+"?notice=saved", http.StatusSeeOther)
				return
			}
		}
		view := newAdminPageView(cfg, r, admin, "Appearance preferences")
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		view.CurrentPage = "preferences"
		view.Preferences = preferences
		view.Theme = preferences.Theme
		view.NextTheme = nextAdminTheme(view.Theme)
		view.Notice = adminPageNotice(r.URL.Query().Get("notice"), view.Language)
		if validationNotice != "" {
			view.Notice = validationNotice
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func newAdminPageView(cfg *config.Config, r *http.Request, admin *model.ServerAdmin, title string) adminPageView {
	language := accountLanguage(cfg, r)
	torMounted, _ := r.Context().Value(adminTorMountedContextKey{}).(bool)
	adminPath := cfgPath(r)
	if cfg != nil && cfg.Server.AdminPath != "" {
		adminPath = cfg.Server.AdminPath
	}
	view := adminPageView{AdminPath: adminPath, APIVersion: "v1", BaseURL: resolvedBaseURL(r, cfg), CSRF: middleware.CSRFTokenFromContext(r), Language: language, Dir: languageDirection(language), Title: title, Counts: make(map[string]uint64), TorMounted: torMounted, TorRequest: middleware.IsTorRequest(r)}
	view.NotificationCenterPath = "/server/" + adminPath + "/notifications"
	view.NotificationReadAllPath = view.NotificationCenterPath + "/read-all"
	if locale, ok := i18n.LocaleFor(language); ok {
		view.LanguageName = locale.NativeName
	}
	if cfg != nil {
		view.UsersEnabled = cfg.Users.Enabled
		view.APIVersion = cfg.Server.APIVersion
		view.Version = cfg.Version
		view.ToastDuration = cfg.Server.Notifications.WebUI.Duration
		view.ToastWarningDuration = cfg.Server.Notifications.WebUI.WarningDuration
	}
	view.RuntimeCSSURL = runtimeCSSURL(r, cfg)
	if admin != nil {
		view.Admin = admin.Username
		summary, ok := middleware.GetNotificationSummary(r.Context())
		if ok {
			view.NotificationCount = summary.Count
			view.Notifications = summary.Notifications
			if summary.CenterPath != "" {
				view.NotificationCenterPath = summary.CenterPath
			}
			if summary.ReadAllPath != "" {
				view.NotificationReadAllPath = summary.ReadAllPath
			}
		}
		if online, ok := middleware.GetOnlineAdmins(r.Context()); ok {
			view.OnlineAdminCount = online.Count
			view.OnlineAdmins = online.Usernames
		}
	}
	view.Preferences = adminPreference{Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"}
	view.Theme = view.Preferences.Theme
	view.NextTheme = nextAdminTheme(view.Theme)
	return view
}

func loadAdminPreferences(db *gorm.DB, admin *model.ServerAdmin, view *adminPageView) error {
	if admin == nil {
		return gorm.ErrRecordNotFound
	}
	preferences := adminPreference{AdminID: admin.ID, Theme: "dark", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"}
	if err := db.FirstOrCreate(&preferences, adminPreference{AdminID: admin.ID}).Error; err != nil {
		return err
	}
	view.Preferences = preferences
	view.Theme = preferences.Theme
	view.NextTheme = nextAdminTheme(view.Theme)
	return nil
}

func validAdminPreference(preferences adminPreference) bool {
	valid := func(value string, options ...string) bool {
		for _, option := range options {
			if value == option {
				return true
			}
		}
		return false
	}
	return valid(preferences.Theme, "dark", "light", "auto") &&
		valid(preferences.FontSize, "small", "medium", "large") &&
		valid(preferences.DateFormat, "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY") &&
		valid(preferences.TimeFormat, "auto", "12h", "24h")
}

func adminPageNotice(code string, language string) string {
	key := map[string]string{
		"created": "created", "updated": "updated", "deleted": "deleted",
		"saved": "saved", "conflict": "conflict", "invalid": "invalid",
		"missing": "missing", "failed": "failed", "confirm": "confirm",
	}[code]
	if key == "" {
		return ""
	}
	return i18n.Translate(language, "admin.notice."+key)
}

func renderAdminTemplate(w http.ResponseWriter, page *template.Template, view any, r *http.Request, cfg *config.Config) {
	var rendered bytes.Buffer
	data := pageTemplateData(view, resolvedBaseURL(r, cfg), cfg)
	addRedirectFlash(data, r, fmt.Sprint(data["Language"]))
	if cfg != nil && cfg.Server.Timezone != "" {
		data["ServerTimezone"] = cfg.Server.Timezone
	} else {
		data["ServerTimezone"] = "America/New_York"
	}
	data["TorRequest"] = middleware.IsTorRequest(r)
	if cfg != nil && cfg.Server.Timezone != "" {
		data["ServerTimezone"] = cfg.Server.Timezone
	} else {
		data["ServerTimezone"] = "America/New_York"
	}
	data["TorRequest"] = middleware.IsTorRequest(r)
	adminPath, _ := data["AdminPath"].(string)
	if adminPath == "" {
		adminPath = cfgPath(r)
	}
	centerPath := "/server/" + adminPath + "/notifications"
	if path, ok := data["NotificationCenterPath"].(string); !ok || path == "" {
		data["NotificationCenterPath"] = centerPath
	}
	if path, ok := data["NotificationReadAllPath"].(string); !ok || path == "" {
		data["NotificationReadAllPath"] = centerPath + "/read-all"
	}
	if _, ok := data["NotificationCount"]; !ok {
		data["NotificationCount"] = int64(0)
	}
	if _, ok := data["Notifications"]; !ok {
		data["Notifications"] = []middleware.NotificationSummaryItem{}
	}
	if _, ok := data["OnlineAdminCount"]; !ok {
		data["OnlineAdminCount"] = 0
	}
	if _, ok := data["OnlineAdmins"]; !ok {
		data["OnlineAdmins"] = []string{}
	}
	if err := executePageTemplate(&rendered, page, data); err != nil {
		http.Error(w, "Administration page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(rendered.Bytes())
}

func nextAdminTheme(theme string) string {
	switch theme {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func cfgPath(r *http.Request) string {
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/server/"), "/")
	return strings.SplitN(path, "/", 2)[0]
}

func AdminPageNotFound() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }
}
