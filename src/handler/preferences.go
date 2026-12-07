package handler

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
)

type guestConsent struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

type preferenceLanguage struct {
	Code string
	Name string
}

var guestPreferencesPage = template.Must(parsePublicPageTemplate(server.Assets, "server/template/page/guest_preferences.tmpl"))

// Preferences renders and saves browser-local guest preferences.
func (p *PublicPages) Preferences() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			p.savePreferences(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		theme := validThemeCookie(r)
		consent := readGuestConsent(r)
		languages := preferenceLanguages(p.cfg)
		lang := accountLanguage(p.cfg, r)
		languagePreferenceSet := false
		if requested := strings.TrimSpace(r.URL.Query().Get("lang")); requested != "" {
			_, languagePreferenceSet = canonicalLanguage(languages, requested)
		} else if cookie, err := r.Cookie("lang"); err == nil {
			_, languagePreferenceSet = canonicalLanguage(languages, cookie.Value)
		}
		consentRequired, err := config.ParseBool(r.URL.Query().Get("consent_required"), false)
		if err != nil {
			http.Error(w, "Invalid consent preference", http.StatusBadRequest)
			return
		}
		view := map[string]any{
			"Theme": theme, "CSRF": csrfTokenFromContext(r), "PreferenceLang": lang, "Language": lang, "Direction": languageDirection(lang), "LanguagePreferenceSet": languagePreferenceSet,
			"ApplicationName": p.cfg.Application.Name, "Tagline": p.cfg.Application.Tagline,
			"Languages":    languages,
			"ConsentPrefs": consent.Preferences, "ConsentAnalytics": consent.Analytics,
			"GPCOptOut":          guestGPCOptOut(r),
			"DNTOptOut":          guestDNTOptOut(r),
			"PreferencesEnabled": p.cfg.Privacy.Cookies.PreferencesEnabled, "AnalyticsEnabled": p.cfg.Privacy.Cookies.AnalyticsEnabled,
			"CCPAOptOut": guestCCPAOptOut(r), "DataSold": p.cfg.Privacy.DataSold,
			"ConsentRequired": consentRequired, "CancelURL": preferenceRedirect(r),
			"PreferencePages": p.pageRegistry.Pages("preferences"),
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "private, no-store")
		data := publicShellTemplateData(view, p.cfg, r, i18n.Translate(lang, "common.preferences"), i18n.Translate(lang, "preferences.description"))
		data["Mode"] = "preferences"
		if err := executePageTemplate(w, guestPreferencesPage, data); err != nil {
			return
		}
	}
}

func (p *PublicPages) savePreferences(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	secure := middleware.CookieSecure(r)
	consentRequired := false
	if r.FormValue("action") == "reset" {
		for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", config.InternalName + "_build"} {
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), Secure: secure, SameSite: http.SameSiteLaxMode})
		}
		w.Header().Set("Clear-Site-Data", `"storage"`)
	} else if consentForm, _ := config.ParseBool(r.FormValue("consent_form"), false); consentForm {
		preferences, _ := config.ParseBool(r.FormValue("consent_preferences"), false)
		analytics, _ := config.ParseBool(r.FormValue("consent_analytics"), false)
		if guestPrivacyOptOut(r) {
			preferences = false
			analytics = false
		}
		consent := guestConsent{Essential: true, Preferences: p.cfg.Privacy.Cookies.PreferencesEnabled && preferences, Analytics: p.cfg.Privacy.Cookies.AnalyticsEnabled && analytics, Timestamp: time.Now().Unix()}
		if err := recordConsentUpdate(p.cfg, p.db, r, consent); err != nil {
			http.Error(w, "Unable to save consent", http.StatusInternalServerError)
			return
		}
		encoded, err := json.Marshal(consent)
		if err == nil {
			http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
		}
		if consent.Preferences && !guestPrivacyOptOut(r) {
			p.writePreferenceCookies(w, r, secure)
		} else if r.FormValue("theme") != "" || r.FormValue("lang") != "" {
			consentRequired = true
		}
		if p.cfg.Privacy.DataSold {
			optOut, _ := config.ParseBool(r.FormValue("ccpa_opt_out"), false)
			optOut = optOut || guestGPCOptOut(r)
			if optOut {
				http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
			} else {
				http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), Secure: secure, SameSite: http.SameSiteLaxMode})
			}
		}
	} else if readGuestConsent(r).Preferences && !guestPrivacyOptOut(r) {
		p.writePreferenceCookies(w, r, secure)
	} else {
		consentRequired = true
	}
	if consentRequired {
		w.Header().Set("Location", "/server/preferences?consent_required=1")
	} else {
		w.Header().Set("Location", preferenceRedirect(r))
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}

func (p *PublicPages) writePreferenceCookies(w http.ResponseWriter, r *http.Request, secure bool) {
	if theme := r.FormValue("theme"); theme == "dark" || theme == "light" || theme == "auto" {
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: theme, Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
	requestedLanguage := strings.TrimSpace(r.FormValue("lang"))
	if requestedLanguage == "" || requestedLanguage == "auto" {
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), Secure: secure, SameSite: http.SameSiteLaxMode})
	} else if lang, ok := canonicalLanguage(preferenceLanguages(p.cfg), requestedLanguage); ok {
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: lang, Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
	}
}

func readGuestConsent(r *http.Request) guestConsent {
	if guestPrivacyOptOut(r) {
		return guestConsent{Essential: true}
	}
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return guestConsent{}
	}
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return guestConsent{}
	}
	var consent guestConsent
	if json.Unmarshal([]byte(decoded), &consent) != nil || !consent.Essential {
		return guestConsent{}
	}
	return consent
}

func guestCCPAOptOut(r *http.Request) bool {
	if guestGPCOptOut(r) {
		return true
	}
	cookie, err := r.Cookie("ccpa_opt_out")
	if err != nil {
		return false
	}
	value, parseErr := config.ParseBool(cookie.Value, false)
	return parseErr == nil && value
}

func guestPrivacyOptOut(r *http.Request) bool {
	return guestGPCOptOut(r) || guestDNTOptOut(r)
}

func guestDNTOptOut(r *http.Request) bool {
	if r == nil {
		return false
	}
	enabled, _ := r.Context().Value(dntSignalContextKey{}).(bool)
	return enabled
}

func guestGPCOptOut(r *http.Request) bool {
	if r == nil {
		return false
	}
	if enabled, _ := r.Context().Value(privacySignalContextKey{}).(bool); enabled {
		return true
	}
	return strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1"
}

func preferenceLanguages(cfg *config.Config) []preferenceLanguage {
	codes := []string(nil)
	if cfg != nil {
		codes = cfg.I18n.AvailableLanguages
	}
	if len(codes) == 0 {
		codes = i18n.Codes()
	}
	result := make([]preferenceLanguage, 0, len(codes))
	for _, code := range codes {
		locale, ok := i18n.LocaleFor(code)
		if !ok {
			continue
		}
		result = append(result, preferenceLanguage{Code: locale.Code, Name: locale.NativeName})
	}
	return result
}

func canonicalLanguage(languages []preferenceLanguage, requested string) (string, bool) {
	for _, language := range languages {
		if strings.EqualFold(language.Code, requested) {
			return language.Code, true
		}
	}
	base, _, ok := strings.Cut(requested, "-")
	if ok {
		for _, language := range languages {
			if strings.EqualFold(language.Code, base) {
				return language.Code, true
			}
		}
	}
	return "", false
}

func validThemeCookie(r *http.Request) string {
	if guestPrivacyOptOut(r) {
		return "dark"
	}
	if cookie, err := r.Cookie("theme"); err == nil {
		if cookie.Value == "light" || cookie.Value == "auto" {
			return cookie.Value
		}
	}
	return "dark"
}

func preferenceRedirect(r *http.Request) string {
	if target, ok := safePreferenceTarget(r.FormValue("redirect")); ok {
		return target
	}
	referrer, err := url.Parse(r.Referer())
	if err == nil && referrer.IsAbs() && strings.EqualFold(referrer.Host, r.Host) && (referrer.Scheme == "http" || referrer.Scheme == "https") {
		if target, ok := safePreferenceTarget(referrer.RequestURI()); ok {
			return target
		}
	}
	return "/"
}

func safePreferenceTarget(target string) (string, bool) {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") || strings.ContainsAny(target, "\r\n") {
		return "", false
	}
	parsed, err := url.ParseRequestURI(target)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Path == "/server/preferences" || parsed.Path == "/server/preferences/sync" || parsed.Path == "/server/preferences/sync/import" {
		return "", false
	}
	return target, true
}

func csrfTokenFromContext(r *http.Request) string {
	return middleware.CSRFTokenFromContext(r)
}
