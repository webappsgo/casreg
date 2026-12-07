package handler

import (
	"bytes"
	"image"
	"image/color"
	imagepng "image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/middleware"
	"gopkg.in/yaml.v3"
)

func TestAdminConfigurationPagesRenderOnlyCurrentSafeState(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	cfg.Application.Name = "Registry"
	cfg.Application.Tagline = "Container images"
	cfg.Server.Port = 64580
	cfg.Server.HTTPSPort = 64443
	cfg.Server.SSLEnabled = true
	cfg.Server.Mode = "production"
	cfg.Server.PublicOrigin = (&url.URL{Scheme: "https", Host: "registry.example.com", User: url.UserPassword("operator", "runtime-secret")}).String()
	cfg.Server.Host = "[::]"
	cfg.Server.BaseURL = "/registry"
	cfg.Server.MaxRequestSize = 4096
	cfg.Server.RequestTimeout = 12 * time.Second
	cfg.Server.Timezone = "UTC"
	cfg.PIDFile = "/run/casreg.pid"
	cfg.RateLimit.Enabled = true
	cfg.RateLimit.Requests = 120
	cfg.RateLimit.Window = time.Minute
	cfg.Security.TrustedIPs = []string{"192.0.2.0/24"}
	cfg.Server.WebCORS = "https://registry.example.com"
	cfg.Security.PasskeysEnabled = true
	cfg.Users.Enabled = true
	cfg.Users.RequireEmailVerification = true
	cfg.Auth.EmailVerifyTTL = 48 * time.Hour
	cfg.Auth.PasswordResetTTL = time.Hour
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.Model(&admin).Update("last_login", now).Error; err != nil {
		t.Fatal(err)
	}
	assets := os.DirFS("..")
	for _, test := range []struct {
		name    string
		path    string
		part    string
		section string
	}{
		{name: "settings", path: "/server/administration/settings", part: "64580,64443", section: "settings"},
		{name: "branding", path: "/server/administration/branding", part: "Default theme", section: "branding"},
		{name: "privacy", path: "/server/administration/privacy", part: "Consent message", section: "privacy"},
		{name: "security", path: "/server/administration/security", part: "Trusted IP addresses", section: "security"},
		{name: "firewall", path: "/server/administration/security/firewall", part: "/server/administration/security/blocked-ips", section: "security"},
		{name: "authentication", path: "/server/administration/security/auth", part: "Email verification lifetime", section: "auth"},
	} {
		t.Run(test.name, func(t *testing.T) {
			page := protectedAdminPage(cfg, db, AdminConfigurationPage(cfg, db, assets, test.section))
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
			page.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK || !strings.Contains(body, test.part) || !strings.Contains(body, "theme-dark") || response.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatalf("%s page status=%d headers=%v body=%s", test.name, response.Code, response.Header(), body)
			}
			if test.section == "branding" {
				for _, control := range []string{`name="seo.keywords"`, `name="seo.author"`, `name="seo.meta_tags"`, `name="seo.noindex"`, `name="seo.opengraph.enabled"`, `name="seo.twitter.card"`} {
					if !strings.Contains(body, control) {
						t.Errorf("branding page is missing SEO control %s", control)
					}
				}
			}
			if test.name == "firewall" {
				for _, target := range []string{"/security/blocked-ips", "/security/allowlist", "/security/locked-accounts"} {
					if !strings.Contains(body, target) {
						t.Errorf("firewall page is missing control link %s", target)
					}
				}
			}
			if strings.Contains(body, "runtime-secret") || strings.Contains(body, "operator:") {
				t.Fatal("configuration page exposed URL user information")
			}
		})
	}

	profileRouter := chi.NewRouter()
	profileRouter.Get("/server/administration/{username}/profile", AdminConfigurationPage(cfg, db, assets, "profile"))
	profile := protectedAdminPage(cfg, db, profileRouter)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/operator/profile", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	profile.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Primary administrator") || !strings.Contains(response.Body.String(), i18n.FormatTimeForRequest(now, "en", cfg.Server.Timezone, false)) || !strings.Contains(response.Body.String(), "/operator/profile/security") || !strings.Contains(response.Body.String(), `name="current_password"`) || !strings.Contains(response.Body.String(), `/operator/profile/password`) {
		t.Fatalf("admin profile status=%d body=%s", response.Code, response.Body.String())
	}
	wrongOwner := httptest.NewRecorder()
	wrongOwnerRequest := httptest.NewRequest(http.MethodGet, "/server/administration/another-admin/profile", nil)
	wrongOwnerRequest.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	profile.ServeHTTP(wrongOwner, wrongOwnerRequest)
	if wrongOwner.Code != http.StatusNotFound {
		t.Fatalf("foreign administrator profile status=%d, want 404", wrongOwner.Code)
	}
}

func TestAdminPrivacySettingsAPIPatchRoundTripsNestedPolicy(t *testing.T) {
	_, cfg, _, _ := newAdminPageFlow(t)
	handler := AdminAreaSettingsAPI(cfg, "privacy")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/privacy", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"cookies"`) {
		t.Fatalf("privacy read status=%d body=%s", response.Code, response.Body.String())
	}
	body := `{"data":{"sold":true},"consent":{"show_until_acknowledged":true,"message":"Notice","message_if_sold":"Sold","policy":{"text":"Policy","url":"https://policy.example.com","version":"v2"},"buttons":{"decline":"No","accept":"Yes"},"show_preferences":true,"preferences_text":"Choose"},"cookies":{"preferences":{"enabled":true},"analytics":{"enabled":false}}}`
	request := httptest.NewRequest(http.MethodPatch, "/privacy", strings.NewReader(body))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !cfg.Privacy.DataSold || !cfg.Privacy.Consent.ShowUntilAcknowledged || !cfg.Privacy.Cookies.PreferencesEnabled || cfg.Privacy.Cookies.AnalyticsEnabled {
		t.Fatalf("privacy patch status=%d body=%s config=%+v", response.Code, response.Body.String(), cfg.Privacy)
	}
	for _, want := range []string{"Notice", "Policy", "https://policy.example.com", "Choose", "Yes"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("privacy response omitted %q: %s", want, response.Body.String())
		}
	}
}

func TestAdminLastLoginUsesServerTimezone(t *testing.T) {
	lastLogin := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := adminLastLogin(req, &lastLogin, "en", "Asia/Tokyo", false); got != "01/01/2025 8:30 AM" {
		t.Fatalf("Tokyo admin last-login label = %q", got)
	}
	if got := adminLastLogin(req, &lastLogin, "en", "Asia/Tokyo", true); got != "12/31/2024 11:30 PM" {
		t.Fatalf("Tor admin last-login label = %q", got)
	}
}

func TestAdminBrandingAndPrivacyWebActionsPersistCanonicalSettings(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	branding := url.Values{
		"csrf_token": {csrf}, "title": {"Image Registry"}, "tagline": {"Images for teams"},
		"description": {"A private image registry."}, "theme": {"dark"}, "accent_color": {"#345678"},
		"seo.keywords": {"registry, containers"}, "seo.author": {"Example Org"},
		"seo.twitter_handle": {"@example"}, "seo.title_separator": {" | "},
		"seo.meta_tags": {"theme-color=#345678\ndescription=Registry"},
		"seo.canonical": {"https://registry.example.com"}, "seo.noindex": {"0", "1"},
		"seo.opengraph.enabled": {"0", "1"}, "seo.opengraph.type": {"website"},
		"seo.opengraph.site_name": {"Example Registry"}, "seo.twitter.enabled": {"0"},
		"seo.twitter.card": {"summary"}, "seo.twitter.creator": {"@example"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/branding", strings.NewReader(branding.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminAreaSettingsWebAction(cfg, "branding")).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || cfg.Application.Name != "Image Registry" || cfg.Application.Theme != "dark" {
		t.Fatalf("branding save status=%d location=%q name=%q theme=%q body=%s", response.Code, response.Header().Get("Location"), cfg.Application.Name, cfg.Application.Theme, response.Body.String())
	}
	brandingFile, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := yaml.Unmarshal(brandingFile, &persisted); err != nil {
		t.Fatal(err)
	}
	seo := mapValue(mapValue(persisted["server"])["seo"])
	if seo["author"] != "Example Org" || seo["twitter_handle"] != "@example" || seo["title_separator"] != " | " || seo["noindex"] != true {
		t.Fatalf("branding SEO values were not persisted: %#v", seo)
	}
	if mapValue(seo["opengraph"])["enabled"] != true || mapValue(seo["twitter"])["enabled"] != false || mapValue(seo["twitter"])["card"] != "summary" || mapValue(seo["twitter"])["creator"] != "@example" || mapValue(seo["meta_tags"])["theme-color"] != "#345678" {
		t.Fatalf("nested SEO settings were not persisted: %#v", seo)
	}
	privacy := url.Values{
		"csrf_token":               {csrf},
		"server.privacy.data.sold": {"0"},
		"server.privacy.consent.show_until_acknowledged": {"0", "1"},
		"server.privacy.consent.message":                 {"Privacy message"},
		"server.privacy.consent.message_if_sold":         {"Sharing message"},
		"server.privacy.consent.policy.text":             {"Privacy policy"},
		"server.privacy.consent.policy.url":              {"/server/privacy"},
		"server.privacy.consent.policy.version":          {"v2"},
		"server.privacy.consent.buttons.decline":         {"Decline"},
		"server.privacy.consent.buttons.accept":          {"Accept"},
		"server.privacy.consent.show_preferences":        {"0", "1"},
		"server.privacy.consent.preferences_text":        {"Cookie settings"},
		"server.privacy.cookies.preferences.enabled":     {"0", "1"},
		"server.privacy.cookies.analytics.enabled":       {"0"},
	}
	request = httptest.NewRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader(privacy.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response = httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminAreaSettingsWebAction(cfg, "privacy")).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !cfg.Privacy.Consent.ShowUntilAcknowledged || !cfg.Privacy.Cookies.PreferencesEnabled || cfg.Privacy.Cookies.AnalyticsEnabled {
		t.Fatalf("privacy save status=%d settings=%+v body=%s", response.Code, cfg.Privacy, response.Body.String())
	}
	privacyFile, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(privacyFile), "message: Privacy message") || !strings.Contains(string(privacyFile), "enabled: false") {
		t.Fatalf("privacy config does not contain persisted settings: %s", privacyFile)
	}
}

func TestAdminBrandingAPIValidatesAndReturnsSEOSettings(t *testing.T) {
	_, cfg, _, _ := newAdminPageFlow(t)
	cfg.DataDir = t.TempDir()
	handler := AdminAreaSettingsAPI(cfg, "branding")
	patch := `{"branding":{"title":"Registry"},"seo":{"author":"Example Org","twitter_handle":"@example","noindex":true,"opengraph":{"enabled":false,"type":"website","site_name":"Example"},"twitter":{"enabled":true,"card":"summary","creator":"@example"}}}`
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(patch))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"noindex": true`) || !strings.Contains(response.Body.String(), `"site_name": "Example"`) {
		t.Fatalf("valid branding API patch status=%d body=%s", response.Code, response.Body.String())
	}
	for _, test := range []struct {
		name   string
		body   string
		status int
	}{
		{name: "unknown nested OpenGraph key", body: `{"seo":{"opengraph":{"enabled":true,"script":"x"}}}`, status: http.StatusBadRequest},
		{name: "invalid author type", body: `{"seo":{"author":7}}`, status: http.StatusUnprocessableEntity},
		{name: "invalid noindex type", body: `{"seo":{"noindex":"true"}}`, status: http.StatusUnprocessableEntity},
		{name: "invalid Twitter handle", body: `{"seo":{"twitter_handle":"@not valid"}}`, status: http.StatusUnprocessableEntity},
		{name: "invalid Twitter card", body: `{"seo":{"twitter":{"card":"player"}}}`, status: http.StatusUnprocessableEntity},
		{name: "private image address", body: `{"branding":{"logo":"https://127.0.0.1/logo.png"}}`, status: http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/branding", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("branding API status=%d, want %d: %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestAdminBrandingImageUploadStoresPrivateAssetAndRejectsOversize(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	cfg.DataDir = t.TempDir()
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func(contents []byte) *http.Request {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		_ = writer.WriteField("csrf_token", csrf)
		file, createErr := writer.CreateFormFile("logo", "../brand.png")
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, writeErr := file.Write(contents); writeErr != nil {
			t.Fatal(writeErr)
		}
		if closeErr := writer.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/branding", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
		return request
	}
	png := testBrandingPNG(t)
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminAreaSettingsWebAction(cfg, "branding")).ServeHTTP(response, makeRequest(png))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("branding image upload status=%d body=%s", response.Code, response.Body.String())
	}
	contents, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil || !strings.Contains(string(contents), "logo:") {
		t.Fatalf("branding image was not persisted: contents=%s err=%v", contents, err)
	}
	entries, err := os.ReadDir(filepath.Join(cfg.DataDir, "assets"))
	if err != nil || len(entries) != 1 || strings.Contains(entries[0].Name(), "brand") || filepath.Ext(entries[0].Name()) != ".png" {
		t.Fatalf("unsafe or missing branding asset name: entries=%v err=%v", entries, err)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatalf("branding asset metadata unavailable: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("branding asset mode=%v", info.Mode())
	}

	large := append([]byte(nil), png...)
	large = append(large, bytes.Repeat([]byte{'x'}, maxBrandingImageBytes)...)
	response = httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminAreaSettingsWebAction(cfg, "branding")).ServeHTTP(response, makeRequest(large))
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("oversized branding upload status=%d body=%s", response.Code, response.Body.String())
	}
	entries, err = os.ReadDir(filepath.Join(cfg.DataDir, "assets"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("oversized upload wrote an asset: entries=%v err=%v", entries, err)
	}
}

func testBrandingPNG(t *testing.T) []byte {
	t.Helper()
	canvas := image.NewRGBA(image.Rect(0, 0, 1, 1))
	canvas.Set(0, 0, color.RGBA{R: 0x34, G: 0x56, B: 0x78, A: 0xff})
	var contents bytes.Buffer
	if err := imagepng.Encode(&contents, canvas); err != nil {
		t.Fatal(err)
	}
	return contents.Bytes()
}

func TestAdminConfigurationPageRejectsMutatingMethods(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	page := protectedAdminPage(cfg, db, AdminConfigurationPage(cfg, db, os.DirFS(".."), "settings"))
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader("csrf_token="+url.QueryEscape(csrf)+"&port=9000"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("settings mutation status=%d allow=%q", response.Code, response.Header().Get("Allow"))
	}
}

func TestAdminSettingsWebActionPersistsValidatedSettings(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "port": {"8080,8443"}, "mode": {"production"},
		"fqdn": {"images.example.com"}, "address": {"::"},
		"daemonize": {"0", "1"}, "pidfile": {"0"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminSettingsWebAction(cfg)).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=saved-restart") {
		t.Fatalf("settings save status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if cfg.Server.Port != 8080 || cfg.Server.HTTPSPort != 8443 || cfg.Server.Host != "::" || cfg.Server.FQDN != "images.example.com" || !cfg.Server.Daemonize || cfg.Server.PIDFileEnabled {
		t.Fatalf("runtime settings were not updated: %+v", cfg.Server)
	}
	contents, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"port: 8080,8443", "mode: production", "fqdn: images.example.com", "address: '::'", "daemonize: true", "pidfile: false"} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("server.yml does not contain %q: %s", expected, contents)
		}
	}
}

func TestAdminSettingsWebActionRejectsInvalidPortsWithoutWriting(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "port": {"70000"}, "mode": {"production"},
		"fqdn": {"images.example.com"}, "address": {"127.0.0.1"},
		"daemonize": {"0"}, "pidfile": {"1"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/settings", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminSettingsWebAction(cfg)).ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid settings status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("invalid form wrote server.yml: %v", err)
	}
}
