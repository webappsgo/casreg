package handler

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

const maxConsentPageBytes = 4 << 20

var consentBannerTemplate = template.Must(template.New("consent-banner").Funcs(pageTemplateFuncs()).ParseFS(server.Assets, "server/template/partial/consent_banner.tmpl")).Lookup("consent_banner.tmpl")

type consentBannerView struct {
	Lang                                     string
	Message, PolicyURL, PolicyText, CSRF     string
	DeclineText, AcceptText, PreferencesText string
	DataSold, ShowPreferences                bool
}

func (view *consentBannerView) applyDefaults(language string) {
	view.Lang = language
	if view.Message == "" {
		key := "cookie_consent.message"
		if view.DataSold {
			key = "cookie_consent.message_sold"
		}
		view.Message = i18n.Translate(language, key)
	}
	if view.PolicyURL == "" {
		view.PolicyURL = "/server/privacy"
	}
	if view.PolicyText == "" {
		view.PolicyText = i18n.Translate(language, "common.privacy")
	}
	if view.DeclineText == "" {
		view.DeclineText = i18n.Translate(language, "cookie_consent.decline")
	}
	if view.AcceptText == "" {
		view.AcceptText = i18n.Translate(language, "cookie_consent.accept")
	}
	if view.PreferencesText == "" {
		view.PreferencesText = i18n.Translate(language, "cookie_consent.manage_preferences")
	}
}

// ConsentBanner adds the no-JavaScript consent form to rendered public HTML pages.
func ConsentBanner(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || !cfg.Privacy.Consent.ShowUntilAcknowledged || isConsentExcludedPath(cfg, r.URL.Path) || validConsentCookie(r) || guestPrivacyOptOut(r) {
				next.ServeHTTP(w, r)
				return
			}
			capture := &consentResponseWriter{target: w, header: w.Header()}
			next.ServeHTTP(capture, r)
			if capture.streaming {
				return
			}
			if capture.status != 0 && capture.status != http.StatusOK || !strings.HasPrefix(strings.ToLower(capture.header.Get("Content-Type")), "text/html") {
				capture.commit()
				return
			}
			var banner bytes.Buffer
			consent := cfg.Privacy.Consent
			message := consent.Message
			if cfg.Privacy.DataSold && consent.MessageIfSold != "" {
				message = consent.MessageIfSold
			}
			view := consentBannerView{
				Message: message, PolicyURL: consent.PolicyURL, PolicyText: consent.PolicyText,
				CSRF: csrfTokenFromContext(r), DeclineText: consent.DeclineText, AcceptText: consent.AcceptText,
				PreferencesText: consent.PreferencesText, DataSold: cfg.Privacy.DataSold,
				ShowPreferences: consent.ShowPreferences,
			}
			view.applyDefaults(accountLanguage(cfg, r))
			if err := executePageTemplate(&banner, consentBannerTemplate, pageTemplateData(view, resolvedBaseURL(r, cfg), cfg)); err != nil {
				capture.commit()
				return
			}
			body := capture.body.Bytes()
			lowerBody := bytes.ToLower(body)
			if dock := bytes.Index(lowerBody, []byte(`<div class="banner-dock"`)); dock >= 0 {
				if open := bytes.IndexByte(body[dock:], '>'); open >= 0 {
					index := dock + open + 1
					updated := make([]byte, 0, len(body)+banner.Len())
					updated = append(updated, body[:index]...)
					updated = append(updated, banner.Bytes()...)
					updated = append(updated, body[index:]...)
					body = updated
				}
			} else if bytes.Contains(lowerBody, []byte("</body>")) {
				index := bytes.LastIndex(lowerBody, []byte("</body>"))
				updated := make([]byte, 0, len(body)+banner.Len())
				updated = append(updated, body[:index]...)
				updated = append(updated, []byte(`<div class="banner-dock" id="banner-dock" aria-live="polite">`)...)
				updated = append(updated, banner.Bytes()...)
				updated = append(updated, []byte(`</div>`)...)
				updated = append(updated, body[index:]...)
				body = updated
			} else {
				body = append(body, banner.Bytes()...)
			}
			capture.header.Del("Content-Length")
			capture.header.Set("Cache-Control", "private, no-store")
			capture.header.Add("Vary", "Cookie")
			capture.commitBody(body)
		})
	}
}

func isConsentExcludedPath(cfg *config.Config, path string) bool {
	return path == "/server/preferences" || path == "/server/preferences/" || path == "/server/consent" ||
		path == "/server/"+cfg.Server.AdminPath || strings.HasPrefix(path, "/server/"+cfg.Server.AdminPath+"/") ||
		strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/v2/") || strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/uploads/")
}

func validConsentCookie(r *http.Request) bool {
	consent := readGuestConsent(r)
	return consent.Essential && consent.Timestamp > 0 && consent.Timestamp <= time.Now().Add(5*time.Minute).Unix()
}

// ConsentHandler saves the visitor's cookie choices and redirects to a safe local page.
func ConsentHandler(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form", http.StatusBadRequest)
			return
		}
		consent := guestConsent{Essential: true, Timestamp: time.Now().Unix()}
		choice := r.FormValue("choice")
		if guestPrivacyOptOut(r) {
			choice = "decline"
		}
		switch choice {
		case "accept":
			consent.Preferences = cfg.Privacy.Cookies.PreferencesEnabled
			consent.Analytics = cfg.Privacy.Cookies.AnalyticsEnabled
		case "decline":
		case "save":
			preferences, err := config.ParseBool(r.FormValue("preferences"), false)
			if err != nil {
				http.Error(w, "Invalid consent preference", http.StatusBadRequest)
				return
			}
			analytics, err := config.ParseBool(r.FormValue("analytics"), false)
			if err != nil {
				http.Error(w, "Invalid consent preference", http.StatusBadRequest)
				return
			}
			consent.Preferences = cfg.Privacy.Cookies.PreferencesEnabled && preferences
			consent.Analytics = cfg.Privacy.Cookies.AnalyticsEnabled && analytics
		default:
			http.Error(w, "Invalid choice", http.StatusBadRequest)
			return
		}
		encoded, err := json.Marshal(consent)
		if err != nil {
			http.Error(w, "Unable to save consent", http.StatusInternalServerError)
			return
		}
		if err := recordConsentUpdate(cfg, db, r, consent); err != nil {
			logrus.WithError(err).Error("Unable to persist consent audit event")
			http.Error(w, "Unable to save consent", http.StatusInternalServerError)
			return
		}
		secure := middleware.CookieSecure(r)
		http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000, Secure: secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, pagePath(r, cfg, safeConsentRedirect(r)), http.StatusSeeOther)
	}
}

func recordConsentUpdate(cfg *config.Config, db *gorm.DB, r *http.Request, consent guestConsent) error {
	if db == nil {
		return gorm.ErrInvalidDB
	}
	user := middleware.GetUserFromContext(r.Context())
	actorKind := "anonymous"
	actorID := uint(0)
	userID := uint(0)
	if user != nil {
		actorKind, actorID, userID = "user", user.ID, user.ID
	}
	policyVersion := cfg.Privacy.Consent.PolicyVersion
	if policyVersion == "" {
		policyVersion = "1"
	}
	metadata, err := json.Marshal(map[string]any{
		"consent_type":   "cookie_consent",
		"new_value":      map[string]bool{"essential": consent.Essential, "preferences": consent.Preferences, "analytics": consent.Analytics},
		"policy_version": policyVersion,
	})
	if err != nil {
		return err
	}
	audit := model.AuditLog{
		UserID: userID, ActorKind: actorKind, ActorID: actorID, Action: "compliance.consent_updated",
		EntityType: "consent", Description: "Visitor cookie consent updated", Method: r.Method,
		Path: r.URL.Path, Source: "web", Severity: model.AuditSeverityInfo,
		Category: model.AuditCategoryCompliance, Metadata: string(metadata),
	}
	if user != nil {
		return model.AppendUserConsentDecision(db, user.ID, map[string]bool{"preferences": consent.Preferences, "analytics": consent.Analytics}, policyVersion, "web_consent", time.Now().UTC())
	}
	return db.Create(&audit).Error
}

func safeConsentRedirect(r *http.Request) string {
	referrer := r.Referer()
	parsed, err := url.Parse(referrer)
	if err != nil || parsed.User != nil || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") || strings.Contains(parsed.Path, "\\") {
		return "/"
	}
	if parsed.Host != "" && !parsed.IsAbs() {
		return "/"
	}
	if parsed.IsAbs() {
		scheme := "http"
		if middleware.IsTrustedHTTPS(r) {
			scheme = "https"
		}
		if !strings.EqualFold(parsed.Host, r.Host) || !strings.EqualFold(parsed.Scheme, scheme) {
			return "/"
		}
	}
	return parsed.RequestURI()
}

type consentResponseWriter struct {
	target    http.ResponseWriter
	header    http.Header
	body      bytes.Buffer
	status    int
	streaming bool
}

func (w *consentResponseWriter) Header() http.Header { return w.header }

func (w *consentResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *consentResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.streaming {
		return w.target.Write(body)
	}
	if w.body.Len()+len(body) > maxConsentPageBytes {
		w.streaming = true
		w.commit()
		return w.target.Write(body)
	}
	return w.body.Write(body)
}

func (w *consentResponseWriter) commit() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.target.WriteHeader(w.status)
	if w.body.Len() > 0 {
		_, _ = w.target.Write(w.body.Bytes())
		w.body.Reset()
	}
}

func (w *consentResponseWriter) commitBody(body []byte) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.target.WriteHeader(w.status)
	_, _ = w.target.Write(body)
}

func (w *consentResponseWriter) Flush() {
	_ = w.FlushError()
}

func (w *consentResponseWriter) FlushError() error {
	if !w.streaming {
		w.streaming = true
		w.commit()
	}
	if flusher, ok := w.target.(interface{ FlushError() error }); ok {
		return flusher.FlushError()
	}
	if flusher, ok := w.target.(http.Flusher); ok {
		flusher.Flush()
		return nil
	}
	return http.ErrNotSupported
}

func (w *consentResponseWriter) Unwrap() http.ResponseWriter {
	return w.target
}
