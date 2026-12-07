package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
)

const preferenceSyncPath = "/server/preferences/sync"
const preferenceImportPath = "/server/preferences/sync/import"

var preferenceKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var preferenceValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)

type preferenceSyncState struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
}

type preferenceSyncResult struct {
	preferenceSyncState
	Applied         []string `json:"applied"`
	Ignored         []string `json:"ignored"`
	ConsentRequired bool     `json:"consent_required,omitempty"`
	validCount      int
}

func GuestPreferencesSync(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		state := readPreferenceSyncState(r, cfg)
		query := canonicalPreferenceQuery(state, cfg)
		code := base64.RawURLEncoding.EncodeToString([]byte(query))
		path := preferenceImportPath + "?" + query
		absolute := (&PublicPages{cfg: cfg}).buildURL(r, path)
		w.Header().Set("Cache-Control", "private, no-store")
		if acceptsJSON(r) {
			writeSuccess(w, r, http.StatusOK, map[string]any{"theme": state.Theme, "lang": state.Lang, "prefs": state.Prefs, "url": absolute, "code": code})
			return
		}
		if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/plain") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = fmt.Fprintf(w, "URL: %s\nCode: %s\n", absolute, code)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		nextTheme := "light"
		if state.Theme == "light" {
			nextTheme = "dark"
		}
		language := accountLanguage(cfg, r)
		view := map[string]string{"URL": absolute, "Code": code, "CSRF": csrfTokenFromContext(r), "Theme": state.Theme, "NextTheme": nextTheme, "ApplicationName": cfg.Application.Name, "Tagline": cfg.Application.Tagline, "Language": language, "Dir": languageDirection(language)}
		data := publicShellTemplateData(view, cfg, r, "Sync preferences", "Move your guest preferences to another device.")
		data["Mode"] = "preferences"
		data["Theme"] = state.Theme
		data["NextTheme"] = nextTheme
		if preferenceSyncPageErr != nil {
			http.Error(w, "Preferences sync page is unavailable", http.StatusInternalServerError)
			return
		}
		if err := executePageTemplate(w, preferenceSyncPage, data); err != nil {
			http.Error(w, "Preferences sync page is unavailable", http.StatusInternalServerError)
		}
	}
}

var preferenceSyncPage, preferenceSyncPageErr = parsePublicPageTemplate(server.Assets, "server/template/page/preferences_sync.tmpl")

func GuestPreferencesSyncImport(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		values := importValues(r.URL.Query(), nil)
		result := applyPreferenceValues(w, r, cfg, values)
		redirectPreference(w, r, result, false)
	}
}

func GuestPreferencesSyncForm(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		_ = r.ParseForm()
		values := importValues(r.Form, r.PostForm)
		result := applyPreferenceValues(w, r, cfg, values)
		redirectPreference(w, r, result, true)
	}
}

func GuestPreferencesAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, readPreferenceSyncState(r, cfg))
	}
}

func GuestPreferencesSyncAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		state := readPreferenceSyncState(r, cfg)
		query := canonicalPreferenceQuery(state, cfg)
		data := map[string]any{"theme": state.Theme, "lang": state.Lang, "prefs": state.Prefs, "url": (&PublicPages{cfg: cfg}).buildURL(r, preferenceImportPath+"?"+query), "code": base64.RawURLEncoding.EncodeToString([]byte(query))}
		writeSuccess(w, r, http.StatusOK, data)
	}
}

func GuestPreferencesSyncImportAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, applyPreferenceValues(w, r, cfg, importValues(r.URL.Query(), nil)))
	}
}

func GuestPreferencesSaveAPI(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		values, err := apiPreferenceValues(r)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Preference request is invalid", nil)
			return
		}
		result := applyPreferenceValues(w, r, cfg, values)
		if result.validCount == 0 {
			writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "No valid preferences were supplied", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, result)
	}
}

func apiPreferenceValues(r *http.Request) (url.Values, error) {
	values := make(url.Values)
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64*1024)).Decode(&body); err != nil {
			return values, err
		}
		for key, raw := range body {
			var value string
			if err := json.Unmarshal(raw, &value); err == nil {
				values.Set(key, value)
				continue
			}
			var boolean config.Bool
			if err := json.Unmarshal(raw, &boolean); err != nil {
				return values, fmt.Errorf("preference values must be strings or booleans")
			}
			values.Set(key, strconv.FormatBool(bool(boolean)))
		}
		return values, nil
	}
	contentType := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if contentType != "application/x-www-form-urlencoded" {
		return values, fmt.Errorf("unsupported content type")
	}
	if err := r.ParseForm(); err != nil {
		return values, err
	}
	for key, entries := range r.PostForm {
		values[key] = append([]string(nil), entries...)
	}
	return values, nil
}

func importValues(query url.Values, posted url.Values) url.Values {
	combined := make(url.Values)
	code := posted.Get("code")
	if code == "" {
		code = query.Get("code")
	}
	if len(code) <= 2048 {
		decoded := decodePreferenceCode(code)
		for key, vals := range decoded {
			combined[key] = append([]string(nil), vals...)
		}
	}
	for key, vals := range query {
		if key == "code" {
			continue
		}
		combined[key] = append([]string(nil), vals...)
	}
	for key, vals := range posted {
		if key == "code" {
			continue
		}
		combined[key] = append([]string(nil), vals...)
	}
	return limitPreferenceValues(combined)
}

func decodePreferenceCode(code string) url.Values {
	code = strings.TrimSpace(code)
	if code == "" {
		return url.Values{}
	}
	if at := strings.IndexByte(code, '?'); at >= 0 {
		code = code[at+1:]
	}
	if strings.Contains(strings.TrimRight(code, "="), "=") {
		values, err := url.ParseQuery(code)
		if err == nil {
			return values
		}
		return url.Values{}
	}
	decoded, err := base64.URLEncoding.DecodeString(code)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(code, "="))
	}
	if err != nil {
		return url.Values{}
	}
	values, err := url.ParseQuery(string(decoded))
	if err != nil {
		return url.Values{}
	}
	return values
}

func limitPreferenceValues(values url.Values) url.Values {
	out := make(url.Values)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if len(out) >= 32 {
			return out
		}
		if len(values[key]) > 0 {
			out[key] = []string{values[key][0]}
		}
	}
	return out
}

func applyPreferenceValues(w http.ResponseWriter, r *http.Request, cfg *config.Config, submitted url.Values) preferenceSyncResult {
	valid := make(map[string]string)
	ignored := make([]string, 0)
	for key, entries := range submitted {
		if isPreferenceControl(key) {
			continue
		}
		value := ""
		if len(entries) > 0 {
			value = entries[0]
		}
		canonical, ok := validatePreference(cfg, key, value)
		if !ok {
			ignored = append(ignored, key)
			continue
		}
		valid[key] = canonical
	}
	sort.Strings(ignored)
	applied := make([]string, 0, len(valid))
	consentRequired := len(valid) > 0 && !readGuestConsent(r).Preferences
	if guestPrivacyOptOut(r) {
		for key := range valid {
			ignored = append(ignored, key)
		}
		sort.Strings(ignored)
		return preferenceSyncResult{preferenceSyncState: readPreferenceSyncState(r, cfg), Ignored: ignored, validCount: len(valid)}
	}
	secure := middleware.CookieSecure(r)
	if !consentRequired {
		keys := make([]string, 0, len(valid))
		for key := range valid {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			http.SetCookie(w, &http.Cookie{Name: key, Value: valid[key], Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
			applied = append(applied, key)
		}
	} else {
		for key := range valid {
			ignored = append(ignored, key)
		}
		sort.Strings(ignored)
	}
	state := readPreferenceSyncState(r, cfg)
	for key, value := range valid {
		if !consentRequired {
			if key == "theme" {
				state.Theme = value
			}
			if key == "lang" {
				state.Lang = value
			}
			if strings.HasPrefix(key, config.InternalName+"_pref_") {
				state.Prefs[strings.TrimPrefix(key, config.InternalName+"_pref_")] = value
			}
		}
	}
	return preferenceSyncResult{preferenceSyncState: state, Applied: applied, Ignored: ignored, ConsentRequired: consentRequired, validCount: len(valid)}
}

func validatePreference(cfg *config.Config, key, value string) (string, bool) {
	if len(value) > 64 {
		return "", false
	}
	switch key {
	case "theme":
		return value, value == "dark" || value == "light" || value == "auto"
	case "lang":
		languages := cfg.I18n.AvailableLanguages
		if len(languages) == 0 {
			languages = []string{"en"}
		}
		for _, language := range languages {
			if strings.EqualFold(language, value) {
				return language, true
			}
		}
		if base, _, ok := strings.Cut(value, "-"); ok {
			for _, language := range languages {
				if strings.EqualFold(language, base) {
					return language, true
				}
			}
		}
		return "", false
	}
	prefix := config.InternalName + "_pref_"
	if !strings.HasPrefix(key, prefix) {
		return "", false
	}
	name := strings.TrimPrefix(key, prefix)
	if !preferenceKeyPattern.MatchString(name) || !preferenceValuePattern.MatchString(value) {
		return "", false
	}
	return value, true
}

func isPreferenceControl(key string) bool {
	switch key {
	case "csrf_token", "code", "redirect":
		return true
	}
	return false
}

func readPreferenceSyncState(r *http.Request, cfg *config.Config) preferenceSyncState {
	defaultLanguage := cfg.I18n.DefaultLanguage
	if defaultLanguage == "" {
		defaultLanguage = "en"
	}
	if guestPrivacyOptOut(r) {
		return preferenceSyncState{Theme: "auto", Lang: defaultLanguage, Prefs: map[string]string{}}
	}
	state := preferenceSyncState{Theme: validThemeCookie(r), Lang: defaultLanguage, Prefs: map[string]string{}}
	if cookie, err := r.Cookie("lang"); err == nil {
		if value, ok := validatePreference(cfg, "lang", cookie.Value); ok {
			state.Lang = value
		}
	}
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, config.InternalName+"_pref_") {
			if value, ok := validatePreference(cfg, cookie.Name, cookie.Value); ok {
				state.Prefs[strings.TrimPrefix(cookie.Name, config.InternalName+"_pref_")] = value
			}
		}
	}
	return state
}

func canonicalPreferenceQuery(state preferenceSyncState, _ *config.Config) string {
	values := url.Values{"theme": {state.Theme}, "lang": {state.Lang}}
	for key, value := range state.Prefs {
		values.Set(config.InternalName+"_pref_"+key, value)
	}
	return values.Encode()
}

func redirectPreference(w http.ResponseWriter, r *http.Request, result preferenceSyncResult, syncForm bool) {
	target := ""
	if candidate, ok := safePreferenceTarget(r.FormValue("redirect")); ok {
		target = candidate
	}
	if target == "" {
		if ref, err := url.Parse(r.Referer()); err == nil && ref.IsAbs() && strings.EqualFold(ref.Host, r.Host) {
			if candidate, ok := safePreferenceTarget(ref.RequestURI()); ok {
				target = candidate
			}
		}
	}
	if target == "" {
		if syncForm {
			target = preferenceSyncPath
		} else {
			target = "/"
		}
	}
	if result.ConsentRequired {
		parsed, _ := url.Parse(target)
		q := parsed.Query()
		q.Set("consent_required", "1")
		parsed.RawQuery = q.Encode()
		target = parsed.String()
	}
	w.Header().Set("Location", target)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}
