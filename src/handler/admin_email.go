package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type adminEmailSMTP struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	TLS      string `json:"tls"`
}

type adminEmailFrom struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

type adminEmailSettings struct {
	SMTP               adminEmailSMTP `json:"smtp"`
	From               adminEmailFrom `json:"from"`
	Available          bool           `json:"available"`
	PasswordConfigured bool           `json:"password_configured"`
}

type adminEmailSMTPPatch struct {
	Host     *string         `json:"host"`
	Port     *int            `json:"port"`
	Username *string         `json:"username"`
	TLS      *string         `json:"tls"`
	Password json.RawMessage `json:"password"`
}

type adminEmailFromPatch struct {
	Name  *string `json:"name"`
	Email *string `json:"email"`
}

type adminEmailPatch struct {
	SMTP *adminEmailSMTPPatch `json:"smtp"`
	From *adminEmailFromPatch `json:"from"`
}

type adminEmailTestRequest struct {
	Recipient string `json:"recipient"`
}

type adminEmailTestJob struct {
	Config  config.Config
	To      string
	AppName string
}

var errAdminEmailInvalidJSON = errors.New("invalid JSON request")

var adminEmailTestQueue = make(chan adminEmailTestJob, 16)
var adminEmailTestWorker sync.Once

// AdminEmailPage renders editable SMTP settings using ordinary form posts.
func AdminEmailPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, parseErr := parseAdminShellPage(assets, "server/template/page/admin_email.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if parseErr != nil {
			http.Error(w, "Email settings page unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view := newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.email.title"))
		view.CurrentPage = "email"
		view.Description = i18n.Translate(language, "admin.email.description")
		fillAdminEmailPage(&view, cfg)
		view.TestRecipient = strings.TrimSpace(admin.NotificationEmail)
		if view.TestRecipient == "" {
			view.TestRecipient = admin.Email
		}
		view.Notice = adminEmailNotice(r.URL.Query().Get("notice"), language)
		view.Error = adminEmailError(r.URL.Query().Get("error"), language)
		if err := loadAdminPreferences(db, admin, &view); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminEmailWebAction handles the CSRF-protected settings and test forms.
func AdminEmailWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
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
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, adminEmailPagePath(r, cfg)+"?error=invalid", http.StatusSeeOther)
			return
		}
		if action == "test" {
			recipient := strings.TrimSpace(r.FormValue("to"))
			if recipient == "" {
				recipient = strings.TrimSpace(admin.NotificationEmail)
				if recipient == "" {
					recipient = strings.TrimSpace(admin.Email)
				}
			}
			if err := queueAdminEmailTest(cfg, recipient); err != nil {
				http.Redirect(w, r, adminEmailPagePath(r, cfg)+"?error=test", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, adminEmailPagePath(r, cfg)+"?notice=test-queued", http.StatusSeeOther)
			return
		}
		if action != "save" {
			http.NotFound(w, r)
			return
		}
		settings, password, err := adminEmailSettingsFromForm(r)
		if err == nil {
			err = persistAdminEmailSettings(cfg, db, admin, settings, password, r)
		}
		if err != nil {
			http.Redirect(w, r, adminEmailPagePath(r, cfg)+"?error=invalid", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, adminEmailPagePath(r, cfg)+"?notice=saved", http.StatusSeeOther)
	}
}

// AdminEmailAPI reads and updates SMTP settings without returning credentials.
func AdminEmailAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			writeSuccess(w, r, http.StatusOK, currentAdminEmailSettings(cfg))
		case http.MethodPatch:
			patch, err := decodeAdminEmailPatch(w, r)
			if err != nil {
				if errors.Is(err, errAdminEmailInvalidJSON) {
					writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Request body must be one valid JSON object", nil)
					return
				}
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Email settings are invalid", nil)
				return
			}
			settings, password, err := applyAdminEmailPatch(cfg, patch)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Email settings are invalid", nil)
				return
			}
			if err := persistAdminEmailSettings(cfg, db, admin, settings, password, r); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Email settings could not be saved", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, currentAdminEmailSettings(cfg))
		default:
			w.Header().Set("Allow", "GET, HEAD, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

// AdminEmailTestAPI queues one test message without exposing SMTP results.
func AdminEmailTestAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		var request adminEmailTestRequest
		if err := decodeStrictRequest(w, r, &request); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Request body must be one valid JSON object", nil)
			return
		}
		request.Recipient = strings.TrimSpace(request.Recipient)
		if request.Recipient == "" {
			request.Recipient = strings.TrimSpace(admin.NotificationEmail)
			if request.Recipient == "" {
				request.Recipient = strings.TrimSpace(admin.Email)
			}
		}
		if !validEmailAddress(request.Recipient) {
			writeError(w, r, http.StatusUnprocessableEntity, "RECIPIENT_REQUIRED", "A valid recipient address is required", nil)
			return
		}
		if err := queueAdminEmailTest(cfg, request.Recipient); err != nil {
			writeError(w, r, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "Email test could not be queued", nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]any{"queued": true, "recipient": "masked"})
	}
}

func currentAdminEmailSettings(cfg *config.Config) adminEmailSettings {
	if cfg == nil {
		return adminEmailSettings{}
	}
	available := cfg.SMTP.Host != "" && cfg.SMTP.Port > 0 && validEmailAddress(cfg.SMTP.From)
	return adminEmailSettings{
		SMTP:      adminEmailSMTP{Host: cfg.SMTP.Host, Port: cfg.SMTP.Port, Username: cfg.SMTP.Username, TLS: normalizeSMTPTLS(cfg.SMTP.TLS)},
		From:      adminEmailFrom{Name: cfg.SMTP.FromName, Email: cfg.SMTP.From},
		Available: available, PasswordConfigured: cfg.SMTP.Password != "",
	}
}

func fillAdminEmailPage(view *adminPageView, cfg *config.Config) {
	settings := currentAdminEmailSettings(cfg)
	view.SMTPHost, view.SMTPPort, view.SMTPUsername, view.SMTPTLS = settings.SMTP.Host, settings.SMTP.Port, settings.SMTP.Username, settings.SMTP.TLS
	view.SMTPPasswordConfigured, view.Available = settings.PasswordConfigured, settings.Available
	view.FromName, view.FromEmail = settings.From.Name, settings.From.Email
}

func decodeAdminEmailPatch(w http.ResponseWriter, r *http.Request) (adminEmailPatch, error) {
	var patch adminEmailPatch
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return adminEmailPatch{}, errors.Join(errAdminEmailInvalidJSON, err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return adminEmailPatch{}, errors.Join(errAdminEmailInvalidJSON, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&patch); err != nil {
		return adminEmailPatch{}, err
	}
	if patch.SMTP == nil && patch.From == nil {
		return adminEmailPatch{}, errors.New("request must include smtp or from")
	}
	return patch, nil
}

func decodeStrictRequest(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func applyAdminEmailPatch(cfg *config.Config, patch adminEmailPatch) (adminEmailSettings, *string, error) {
	settings := currentAdminEmailSettings(cfg)
	var password *string
	if patch.SMTP != nil {
		if patch.SMTP.Host != nil {
			settings.SMTP.Host = strings.TrimSpace(*patch.SMTP.Host)
		}
		if patch.SMTP.Port != nil {
			settings.SMTP.Port = *patch.SMTP.Port
		}
		if patch.SMTP.Username != nil {
			settings.SMTP.Username = strings.TrimSpace(*patch.SMTP.Username)
		}
		if patch.SMTP.TLS != nil {
			settings.SMTP.TLS = strings.TrimSpace(*patch.SMTP.TLS)
		}
		if len(patch.SMTP.Password) > 0 {
			if bytes.Equal(bytes.TrimSpace(patch.SMTP.Password), []byte("null")) {
				empty := ""
				password = &empty
			} else {
				var value string
				if err := json.Unmarshal(patch.SMTP.Password, &value); err != nil {
					return adminEmailSettings{}, nil, errors.New("SMTP password must be a string or null")
				}
				if value != "" {
					password = &value
				}
			}
		}
	}
	if patch.From != nil {
		if patch.From.Name != nil {
			settings.From.Name = strings.TrimSpace(*patch.From.Name)
		}
		if patch.From.Email != nil {
			settings.From.Email = strings.TrimSpace(*patch.From.Email)
		}
	}
	if err := validateAdminEmailSettings(settings); err != nil {
		return adminEmailSettings{}, nil, err
	}
	return settings, password, nil
}

func adminEmailSettingsFromForm(r *http.Request) (adminEmailSettings, *string, error) {
	settings := currentAdminEmailSettings(nil)
	if r.Form.Has("server.notifications.email.smtp.host") {
		settings.SMTP.Host = strings.TrimSpace(r.FormValue("server.notifications.email.smtp.host"))
	}
	if r.Form.Has("server.notifications.email.smtp.port") {
		port, err := strconv.Atoi(r.FormValue("server.notifications.email.smtp.port"))
		if err != nil {
			return adminEmailSettings{}, nil, errors.New("invalid SMTP port")
		}
		settings.SMTP.Port = port
	}
	if r.Form.Has("server.notifications.email.smtp.username") {
		settings.SMTP.Username = strings.TrimSpace(r.FormValue("server.notifications.email.smtp.username"))
	}
	if r.Form.Has("server.notifications.email.smtp.tls") {
		settings.SMTP.TLS = strings.TrimSpace(r.FormValue("server.notifications.email.smtp.tls"))
	}
	if r.Form.Has("server.notifications.email.from.name") {
		settings.From.Name = strings.TrimSpace(r.FormValue("server.notifications.email.from.name"))
	}
	if r.Form.Has("server.notifications.email.from.email") {
		settings.From.Email = strings.TrimSpace(r.FormValue("server.notifications.email.from.email"))
	}
	if err := validateAdminEmailSettings(settings); err != nil {
		return adminEmailSettings{}, nil, err
	}
	var password *string
	if value := r.FormValue("server.notifications.email.smtp.password"); value != "" {
		password = &value
	}
	return settings, password, nil
}

func validateAdminEmailSettings(settings adminEmailSettings) error {
	if len(settings.SMTP.Host) > 253 || strings.ContainsAny(settings.SMTP.Host, " \t\r\n/@\\") || len(settings.SMTP.Username) > 320 {
		return errors.New("invalid SMTP host or username")
	}
	if settings.SMTP.Port < 1 || settings.SMTP.Port > 65535 {
		return errors.New("SMTP port must be between 1 and 65535")
	}
	switch settings.SMTP.TLS {
	case "auto", "starttls", "tls", "none":
	default:
		return errors.New("invalid SMTP TLS mode")
	}
	if len(settings.From.Name) > 200 || strings.ContainsAny(settings.From.Name, "\r\n") || !validEmailAddress(settings.From.Email) {
		return errors.New("invalid sender details")
	}
	return nil
}

func persistAdminEmailSettings(cfg *config.Config, db *gorm.DB, admin *model.ServerAdmin, settings adminEmailSettings, password *string, r *http.Request) error {
	if cfg == nil || admin == nil {
		return errors.New("email settings service unavailable")
	}
	area := map[string]any{
		"smtp": map[string]any{"host": settings.SMTP.Host, "port": settings.SMTP.Port, "username": settings.SMTP.Username, "tls": settings.SMTP.TLS},
		"from": map[string]any{"name": settings.From.Name, "email": settings.From.Email},
	}
	if err := config.WriteEmailSettings(cfg.ConfigDir, area, password); err != nil {
		return err
	}
	cfg.SMTP.Host, cfg.SMTP.Port, cfg.SMTP.Username, cfg.SMTP.TLS = settings.SMTP.Host, settings.SMTP.Port, settings.SMTP.Username, settings.SMTP.TLS
	cfg.SMTP.FromName, cfg.SMTP.From = settings.From.Name, settings.From.Email
	if password != nil {
		cfg.SMTP.Password = *password
	}
	cfg.SMTP.Enabled = cfg.SMTP.Host != ""
	cfg.SMTP.UseTLS = cfg.SMTP.TLS == "tls" || cfg.SMTP.TLS == "auto" && cfg.SMTP.Port == 465
	cfg.SMTP.UseSTARTTLS = cfg.SMTP.TLS == "starttls" || cfg.SMTP.TLS == "auto" && cfg.SMTP.Port != 465
	if db != nil {
		audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "config.smtp_updated", EntityType: "configuration", EntityName: "email", Description: "SMTP settings updated", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
		if err := db.Create(&audit).Error; err != nil {
			return errors.New("email settings audit could not be recorded")
		}
	}
	return nil
}

func queueAdminEmailTest(cfg *config.Config, recipient string) error {
	if cfg == nil || cfg.SMTP.Host == "" || cfg.SMTP.Port < 1 || !validEmailAddress(recipient) || !validEmailAddress(cfg.SMTP.From) {
		return errors.New("email delivery is unavailable")
	}
	adminEmailTestWorker.Do(func() {
		go func() {
			for job := range adminEmailTestQueue {
				if err := sendTransactionalEmail(&job.Config, job.To, "Test Email - "+job.AppName, "This is a test email from "+job.AppName+".", ""); err != nil {
					log.Printf("EMAIL_DELIVERY_FAILED: SMTP test message delivery failed")
				}
			}
		}()
	})
	job := adminEmailTestJob{Config: *cfg, To: recipient, AppName: cfg.Application.Name}
	select {
	case adminEmailTestQueue <- job:
		return nil
	default:
		return errors.New("email test queue is full")
	}
}

func validEmailAddress(value string) bool {
	address, err := mail.ParseAddress(strings.TrimSpace(value))
	return err == nil && address.Address == strings.TrimSpace(value)
}

func normalizeSMTPTLS(value string) string {
	if value == "" {
		return "auto"
	}
	return value
}

func adminEmailPagePath(r *http.Request, cfg *config.Config) string {
	return pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/email")
}

func adminEmailNotice(value string, language string) string {
	key := map[string]string{"saved": "admin.email.notice_saved", "test-queued": "admin.email.notice_test_queued"}[value]
	if key == "" {
		return ""
	}
	return i18n.Translate(language, key)
}

func adminEmailError(value string, language string) string {
	key := map[string]string{"invalid": "admin.email.error_invalid", "test": "admin.email.error_test"}[value]
	if key == "" {
		return ""
	}
	return i18n.Translate(language, key)
}
