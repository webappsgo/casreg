package handler

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/route"
	"github.com/webappsgo/casreg/tests/testutil"
	"golang.org/x/net/html"
	"gorm.io/gorm"
)

func TestPublicURLValidationAndConstruction(t *testing.T) {
	t.Setenv("DOMAIN", "")
	for _, host := range []string{"example.test", "localhost:80", "registry.example.com:65535", "[::1]:8080", "127.0.0.1"} {
		if !validPublicHost(host) {
			t.Errorf("validPublicHost(%q) = false", host)
		}
	}
	for _, host := range []string{"", "evil.test@attacker.test", "bad host", "example.test:0", "example.test:65536", "-invalid.test", "example..test", "a/b"} {
		if validPublicHost(host) {
			t.Errorf("validPublicHost(%q) = true", host)
		}
	}

	pages := &PublicPages{cfg: &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com", BaseURL: "/base"}}}
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/", nil)
	request.Host = "bad host"
	if got := pages.buildURL(request, "/images/team/app"); got != "https://registry.example.com/base/images/team/app" {
		t.Fatalf("invalid request host was used to build URL: %q", got)
	}
	request = httptest.NewRequest(http.MethodGet, "https://public.example.com:443/", nil)
	if got := pages.buildURL(request, "/search"); got != "https://public.example.com/base/search" {
		t.Fatalf("URL with default port = %q", got)
	}
	request = httptest.NewRequest(http.MethodGet, "http://[::1]:8080/", nil)
	pages.cfg.Server.PublicOrigin = ""
	got := pages.buildURL(request, "/search")
	fallback := fallbackPublicHost()
	want := ""
	if fallback != "" {
		want = "http://" + fallback + "/base/search"
	}
	if got != want {
		t.Fatalf("machine-host fallback URL = %q, want %q", got, want)
	}
}

func TestValidatedPublicOriginAllowsHTTPOnlyForInternalHosts(t *testing.T) {
	for value, want := range map[string]string{
		"https://registry.example.com":      "https://registry.example.com",
		"https://registry.example.com:443":  "https://registry.example.com",
		"http://127.0.0.1:8080":             "http://127.0.0.1:8080",
		"http://192.168.1.20":               "http://192.168.1.20",
		"http://registry.local":             "http://registry.local",
		"http://registry.home.arpa":         "http://registry.home.arpa",
		"http://service.onion":              "http://service.onion",
		"http://registry.example.com":       "",
		"https://registry.example.com/path": "",
	} {
		if got := validatedPublicOrigin(value); got != want {
			t.Errorf("validatedPublicOrigin(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestPublicPagesBuildOriginExcludesConfiguredBasePath(t *testing.T) {
	pages := NewPublicPages(&config.Config{Server: config.ServerConfig{
		PublicOrigin: "https://registry.example.com:8443",
		BaseURL:      "/registry",
	}}, nil, fstest.MapFS{})
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com:8443/registry/users/passkeys", nil)
	origin, ok := pages.BuildOrigin(request)
	if !ok || origin != "https://registry.example.com:8443" {
		t.Fatalf("WebAuthn origin = %q, %t", origin, ok)
	}
}

func TestBuildStartupURLUsesConfiguredOriginWithoutRequestData(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	cfg := &config.Config{Server: config.ServerConfig{Port: 8080, BaseURL: "/registry"}}
	db, err := gorm.Open(sqlite.Open("file:startup-learned-scheme-"+strings.ReplaceAll(t.Name(), "/", "-")+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.LearnedOrigin{}); err != nil {
		t.Fatal(err)
	}
	if _, err := model.RecordLearnedOrigin(db, "proxy.example.com", time.Now().UTC(), "https"); err != nil {
		t.Fatal(err)
	}
	pages := NewPublicPages(cfg, db, fstest.MapFS{})
	got, ok := pages.BuildStartupURL("/server/setup")
	if !ok || got != "https://registry.example.com:8080/registry/server/setup" {
		t.Fatalf("trusted-proxy scheme startup URL = %q, %t", got, ok)
	}
	cfg.Server.SSLEnabled = true
	cfg.Server.HTTPSPort = 443
	got, ok = pages.BuildStartupURL("/server/setup")
	if !ok || got != "https://registry.example.com/registry/server/setup" {
		t.Fatalf("HTTPS startup URL = %q, %t", got, ok)
	}
	cfg.Server.PublicOrigin = "https://public.example.com:8443"
	got, ok = pages.BuildStartupURL("/server/setup")
	if !ok || got != "https://registry.example.com/registry/server/setup" {
		t.Fatalf("public origin replaced the resolved public host: %q, %t", got, ok)
	}
	t.Setenv("DOMAIN", "")
	cfg.Server.SSLEnabled = false
	cfg.Server.HTTPSPort = 0
	cfg.Server.PublicOrigin = ""
	got, ok = pages.BuildStartupURL("/server/setup")
	if !ok || got != "https://proxy.example.com:8080/registry/server/setup" {
		t.Fatalf("learned proxy startup URL = %q, %t", got, ok)
	}
}

func TestPublicOfflineEligibilityIsLimitedToSharedPagesAndAllowedCookies(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil)
	request.Host = "registry.example.com"
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}
	variant, ok := publicOfflineVariant(request, publicPageData{Mode: "detail", Theme: "dark", Language: "en"}, http.StatusOK, cfg)
	if !ok || variant != "dark.en.e0p0a0" {
		t.Fatalf("public variant = %q, eligible=%t", variant, ok)
	}
	request = httptest.NewRequest(http.MethodGet, "http://registry.example.com/", nil)
	request.Host = "registry.example.com"
	if _, ok := publicOfflineVariant(request, publicPageData{Mode: "detail", Theme: "dark", Language: "en"}, http.StatusOK, cfg); ok {
		t.Fatal("insecure request for an HTTPS public origin was marked eligible for offline caching")
	}
	request = httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil)
	for _, mode := range []string{"home", "search", "privacy", "contact", "security"} {
		if _, ok := publicOfflineVariant(request, publicPageData{Mode: mode, Theme: "dark", Language: "en"}, http.StatusOK, cfg); ok {
			t.Errorf("page mode %q with its own form or private data was cache eligible", mode)
		}
	}
	if _, ok := publicOfflineVariant(request, publicPageData{Mode: "detail", Theme: "dark", Language: "en"}, http.StatusOK, &config.Config{}); ok {
		t.Fatal("page without a configured public origin was marked cacheable")
	}
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	variant, ok = publicOfflineVariant(request, publicPageData{Mode: "detail", Theme: "light", Language: "fr"}, http.StatusOK, cfg)
	if !ok || variant != "light.fr.e0p0a0" {
		t.Fatalf("preference variant = %q, eligible=%t", variant, ok)
	}
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":1}`)})
	variant, ok = publicOfflineVariant(request, publicPageData{Mode: "detail", Theme: "light", Language: "fr"}, http.StatusOK, cfg)
	if !ok || variant != "light.fr.e1p1a1" {
		t.Fatalf("consent variant = %q, eligible=%t", variant, ok)
	}
	request.AddCookie(&http.Cookie{Name: "owner_token", Value: "secret"})
	if _, ok := publicOfflineVariant(request, publicPageData{Mode: "detail", Theme: "light", Language: "fr"}, http.StatusOK, cfg); ok {
		t.Fatal("owner-token request was marked eligible for offline caching")
	}
	request = httptest.NewRequest(http.MethodGet, "https://registry.example.com/server/privacy", nil)
	if _, ok := publicOfflineVariant(request, publicPageData{Mode: "privacy", Theme: "dark", Language: "en"}, http.StatusOK, cfg); ok {
		t.Fatal("page with its own form was marked eligible for offline caching")
	}
}

func TestPublicOfflineEligibilityAllowsSecureLocalHTTPOrigin(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://app.localhost:64580/server/about", nil)
	request.Host = "app.localhost:64580"
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "http://app.localhost:64580"}}
	variant, ok := publicOfflineVariant(request, publicPageData{Mode: "about", Theme: "dark", Language: "en"}, http.StatusOK, cfg)
	if !ok || variant != "dark.en.e0p0a0" {
		t.Fatalf("secure local origin variant = %q, eligible=%t", variant, ok)
	}
}

func TestPublicOfflineEligibilityAllowsConfiguredDomainOnListenerPort(t *testing.T) {
	t.Setenv("DOMAIN", "app.localhost")
	request := httptest.NewRequest(http.MethodGet, "http://app.localhost:64580/server/about", nil)
	cfg := &config.Config{Server: config.ServerConfig{Mode: "development", Port: 64580, PublicOrigin: "http://127.0.0.1:64580"}}
	page := publicPageData{Mode: "about", Theme: "dark", Language: "en"}
	if variant, ok := publicOfflineVariant(request, page, http.StatusOK, cfg); !ok || variant != "dark.en.e0p0a0" {
		t.Fatalf("configured domain variant = %q, eligible=%t", variant, ok)
	}
	request.Host = "attacker.localhost:64580"
	if _, ok := publicOfflineVariant(request, page, http.StatusOK, cfg); ok {
		t.Fatal("unconfigured domain was marked eligible for offline caching")
	}
	request.Host = "app.localhost:64581"
	if _, ok := publicOfflineVariant(request, page, http.StatusOK, cfg); ok {
		t.Fatal("configured domain on a non-listener port was marked eligible for offline caching")
	}
}

func TestPagePathAppliesConfiguredBasePathOnce(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "/edge"}}
	r := httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/auth/login", nil)
	if got := pagePath(r, cfg, "/server/auth/login?next=%2Fusers"); got != "/edge/server/auth/login?next=%2Fusers" {
		t.Fatalf("pagePath() = %q", got)
	}
	if got := pagePath(r, cfg, "/edge/server/auth/login"); got != "/edge/server/auth/login" {
		t.Fatalf("pagePath() double-prefixed an existing path: %q", got)
	}
	if got := pagePath(r, cfg, "https://registry.example.com/server/auth/login"); got != "https://registry.example.com/server/auth/login" {
		t.Fatalf("pagePath() changed an absolute URL: %q", got)
	}
}

func TestPublicURLUsesTrustedProxyHostAndPrefix(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "/configured"}}
	pages := NewPublicPages(cfg, nil, fstest.MapFS{})
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:54321"
	request.Header.Set("X-Forwarded-Host", "images.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Prefix", "/edge")
	var result string
	proxy := middleware.ProxyHeaders(cfg)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		result = pages.buildURL(r, "/search")
	}))
	proxy.ServeHTTP(httptest.NewRecorder(), request)
	if result != "https://images.example.com/edge/search" {
		t.Fatalf("trusted proxy URL = %q", result)
	}
}

func TestPublicURLUsesTorHostBeforeProxyHeaders(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}
	pages := NewPublicPages(cfg, nil, fstest.MapFS{})
	address := strings.Repeat("a", 56) + ".onion"
	pages.SetTorAddressProvider(func() string { return address })
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/path", nil)
	request.Host = address
	request.Header.Set("X-Forwarded-Host", "registry.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.RemoteAddr = "203.0.113.10:5000"
	if got := pages.BuildURL(request, "/server/help"); got != "http://"+address+"/server/help" {
		t.Fatalf("Tor request URL = %q", got)
	}
}

func TestPublicTorAddressDisclosureFollowsExposureSetting(t *testing.T) {
	address := strings.Repeat("a", 56) + ".onion"
	for _, exposed := range []bool{false, true} {
		t.Run(map[bool]string{false: "hidden", true: "exposed"}[exposed], func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerConfig{Tor: config.TorConfig{Expose: exposed}}}
			pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")))
			pages.SetTorAddressProvider(func() string { return address })
			response := httptest.NewRecorder()
			pages.Help().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/help", nil))
			body := response.Body.String()
			if exposed && (!strings.Contains(body, "http://"+address) || !strings.Contains(body, "class=\"footer-onion\"")) {
				t.Fatalf("exposed Tor address missing from Help/footer: %s", body)
			}
			if !exposed && strings.Contains(body, address) {
				t.Fatalf("unexposed Tor address reached public Help/footer: %s", body)
			}
		})
	}
}

func TestTorPublicPagesSuppressClearnetLinksAndContactEmail(t *testing.T) {
	cfg := &config.Config{
		Contact: config.ContactConfig{Security: config.ContactPointConfig{Email: "security@clearnet.example.com"}},
		Server:  config.ServerConfig{Tor: config.TorConfig{ContactEmail: "tor@example.onion"}},
	}
	pages := NewPublicPages(cfg, nil, fstest.MapFS{})
	address := strings.Repeat("a", 56) + ".onion"
	pages.SetTorAddressProvider(func() string { return address })
	request := httptest.NewRequest(http.MethodGet, "http://"+address+"/server/about", nil)
	var contacts []securityContact
	middleware.TorRequest(func() string { return address })(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		contacts = pages.securityContacts(r)
	})).ServeHTTP(httptest.NewRecorder(), request)
	if len(contacts) != 1 || contacts[0].Value != "mailto:tor@example.onion" {
		t.Fatalf("Tor security contacts exposed clearnet data: %#v", contacts)
	}
	sections := torSafeSections([]publicPageSection{{Items: []publicPageItem{{Title: "Docs", URL: "https://docs.example.com/page"}, {Title: "Local", URL: "/server/help"}}}})
	if sections[0].Items[0].URL != "" || !strings.Contains(sections[0].Items[0].Body, "https://docs.example.com/page") || sections[0].Items[1].URL != "/server/help" {
		t.Fatalf("Tor section external link sanitization = %#v", sections)
	}
}

func TestPublicPageThemePrefersAuthenticatedUserSetting(t *testing.T) {
	assets := fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte(`{{define "public"}}theme-{{.Theme}}{{end}}`)}}
	pages := NewPublicPages(&config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}, nil, assets)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
	user := &model.User{Theme: "light"}
	request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, user))
	response := httptest.NewRecorder()
	pages.render(response, request, publicPageData{Title: "Home"})
	if response.Code != http.StatusOK || response.Body.String() != "theme-light" {
		t.Fatalf("authenticated theme = %d %q, want light", response.Code, response.Body.String())
	}
}

func TestPublicNavigationShowsAuthLinksForSignedOutMultiUserPages(t *testing.T) {
	for _, test := range []struct {
		name       string
		mode       string
		wantLogin  bool
		wantSignUp bool
	}{
		{name: "open registration", mode: "open", wantLogin: true, wantSignUp: true},
		{name: "private registration", mode: "private", wantLogin: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, Users: config.UsersConfig{Enabled: true, RegistrationMode: test.mode}, Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}
			pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")))
			response := httptest.NewRecorder()
			pages.render(response, httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil), publicPageData{Mode: "home", Title: "Home"})
			body := response.Body.String()
			if response.Code != http.StatusOK || strings.Contains(body, `href="/server/auth/login"`) != test.wantLogin || strings.Contains(body, `href="/server/auth/register"`) != test.wantSignUp {
				t.Fatalf("public auth navigation = %d, login=%v register=%v", response.Code, strings.Contains(body, `href="/server/auth/login"`), strings.Contains(body, `href="/server/auth/register"`))
			}
		})
	}
	t.Run("authenticated users do not see guest links", func(t *testing.T) {
		cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, Users: config.UsersConfig{Enabled: true, RegistrationMode: "open"}, Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}
		pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")))
		request := httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil)
		request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, &model.User{Username: "test-user", Theme: "dark"}))
		response := httptest.NewRecorder()
		pages.render(response, request, publicPageData{Mode: "home", Title: "Home"})
		if strings.Contains(response.Body.String(), `href="/server/auth/login"`) || strings.Contains(response.Body.String(), `href="/server/auth/register"`) {
			t.Fatal("authenticated visitor received signed-out navigation links")
		}
		for _, expected := range []string{`class="username">test-user</span>`, `href="/users"`, `href="/users/settings"`, `action="/server/auth/logout"`} {
			if !strings.Contains(response.Body.String(), expected) {
				t.Errorf("authenticated public header is missing %q: %s", expected, response.Body.String())
			}
		}
	})
}

func TestPublicShellUsesSelectedLocaleForNavigationAndFooter(t *testing.T) {
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "Registry"}, Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}
	pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")))
	request := httptest.NewRequest(http.MethodGet, "https://registry.example.com/?lang=es", nil)
	response := httptest.NewRecorder()
	pages.render(response, request, publicPageData{Mode: "home", Title: "Home"})
	body := response.Body.String()
	for _, expected := range []string{`lang="es"`, "Navegación principal", ">Inicio</a>", ">Buscar</a>", ">Español</a>"} {
		if !strings.Contains(body, expected) {
			t.Errorf("Spanish public shell is missing %q", expected)
		}
	}
}

func TestPublicFooterAddsConfiguredBrandingBeforeBuiltInFooter(t *testing.T) {
	configDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  branding:\n    content:\n      footer:\n        format: html\n        body: '<p>Operator notice</p><script>alert(1)</script>'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{ConfigDir: configDir, Application: config.ApplicationConfig{Name: "Registry"}, Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}
	pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")), "1.2.3", "2026-12-04")
	response := httptest.NewRecorder()
	pages.render(response, httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil), publicPageData{Mode: "home", Title: "Home"})
	body := response.Body.String()
	custom := strings.Index(body, `<div class="custom-footer-brand"><p>Operator notice</p></div>`)
	builtin := strings.Index(body, `<p class="footer-branding">`)
	if response.Code != http.StatusOK || custom < 0 || builtin < custom || strings.Contains(body, "alert(1)") {
		t.Fatalf("public custom footer not safely placed before built-in footer: status=%d body=%s", response.Code, body)
	}
}

func TestSharedPublicShellReceivesExposedOverlayAddresses(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{Tor: config.TorConfig{Expose: true}, I2P: config.I2PConfig{Enabled: true, Expose: true}}}
	handler := middleware.OverlayRequest(func() string { return "abc.onion" }, func() string { return "def.b32.i2p" })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := publicShellTemplateData(publicPageData{}, cfg, r, "Title", "Description")
		if data["OnionAddress"] != "abc.onion" || data["I2PAddress"] != "def.b32.i2p" || data["TorRunning"] != true || data["I2PRunning"] != true {
			t.Errorf("public shell overlay state = %#v", data)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://registry.example.com/", nil))
	if response.Code != http.StatusNoContent {
		t.Fatalf("public shell status = %d", response.Code)
	}
}

func TestGuestPreferencesRenderAndSaveWithConsent(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}, Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{PreferencesEnabled: true, AnalyticsEnabled: true}}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	pages := NewPublicPages(cfg, consentTestDB(t), fs.FS(os.DirFS("..")))
	handler := middleware.Security(cfg)(pages.Preferences())
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/preferences", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `action="/server/preferences"`) || !strings.Contains(get.Body.String(), `name="csrf_token"`) || !strings.Contains(get.Body.String(), "Preference cookies") || !strings.Contains(get.Body.String(), "More preferences") || !strings.Contains(get.Body.String(), `href="/server/preferences/sync"`) || !strings.Contains(get.Body.String(), `name="consent_form"`) {
		t.Fatalf("preferences page = %d %s", get.Code, get.Body.String())
	}
	if strings.Contains(get.Body.String(), `href="/server/preferences/tokens"`) {
		t.Fatal("server preferences linked an owner-token page that this SERVER project does not define")
	}
	var csrf *http.Cookie
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie
		}
	}
	if csrf == nil {
		t.Fatal("preferences page did not issue a CSRF cookie")
	}
	form := "csrf_token=" + url.QueryEscape(csrf.Value) + "&consent_form=1&consent_preferences=on&theme=light&lang=en"
	post := httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/preferences", strings.NewReader(form))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(csrf)
	postResponse := httptest.NewRecorder()
	handler.ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || postResponse.Header().Get("Location") != "/" || postResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("preference save = %d, location=%q", postResponse.Code, postResponse.Header().Get("Location"))
	}
	seenTheme, seenLanguage, seenConsent := false, false, false
	for _, cookie := range postResponse.Result().Cookies() {
		switch cookie.Name {
		case "theme":
			seenTheme = cookie.Value == "light" && cookie.Path == "/" && cookie.MaxAge == 31536000 && cookie.SameSite == http.SameSiteLaxMode && !cookie.HttpOnly
		case "lang":
			seenLanguage = cookie.Value == "en" && cookie.Path == "/" && cookie.MaxAge == 31536000 && cookie.SameSite == http.SameSiteLaxMode && !cookie.HttpOnly
		case "cookie_consent":
			seenConsent = strings.Contains(cookie.Value, "preferences%22%3Atrue") || strings.Contains(cookie.Value, "preferences%22:true")
		}
	}
	if !seenTheme || !seenLanguage || !seenConsent {
		t.Fatalf("preference cookies missing or malformed: %#v", postResponse.Result().Cookies())
	}
}

func TestHelpPageRegistryDrivesHTMLAndJSONPageLists(t *testing.T) {
	pages := NewPublicPages(&config.Config{Application: config.ApplicationConfig{Name: "Registry"}}, nil, fs.FS(os.DirFS("..")))
	registry := route.NewDefaultPageRegistry()
	child := route.NewPageRegistry()
	if !child.Register(route.Page{Path: "/server/help/engines", TitleKey: "pages.help.engines.title", DescriptionKey: "pages.help.engines.description", Title: "Engines", Description: "Learn about image engines.", Hub: "help", Order: 20}) {
		t.Fatal("could not register help page")
	}
	preferencesChild := route.NewPageRegistry()
	if !preferencesChild.Register(route.Page{Path: "/server/preferences/appearance", TitleKey: "pages.preferences.appearance.title", DescriptionKey: "pages.preferences.appearance.description", Title: "Appearance", Description: "Choose your display appearance.", Hub: "preferences", Order: 20}) {
		t.Fatal("could not register preferences page")
	}
	registry.Compose(child)
	registry.Compose(preferencesChild)
	pages.SetPageRegistry(registry)
	page := pages.Help()
	htmlResponse := httptest.NewRecorder()
	page.ServeHTTP(htmlResponse, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	if htmlResponse.Code != http.StatusOK {
		t.Fatalf("Help HTML status=%d body=%s", htmlResponse.Code, htmlResponse.Body.String())
	}
	assertHubPageLinks(t, htmlResponse.Body.String(), "more-help-title", registry.Pages("help"))
	jsonRequest := httptest.NewRequest(http.MethodGet, "/server/help", nil)
	jsonRequest.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	page.ServeHTTP(jsonResponse, jsonRequest)
	var payload struct {
		Data struct {
			Pages []route.Page `json:"pages"`
		} `json:"data"`
	}
	if err := json.Unmarshal(jsonResponse.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if jsonResponse.Code != http.StatusOK {
		t.Fatalf("Help JSON status=%d body=%s", jsonResponse.Code, jsonResponse.Body.String())
	}
	if len(payload.Data.Pages) != len(registry.Pages("help")) {
		t.Fatalf("Help JSON page count=%d, registry count=%d", len(payload.Data.Pages), len(registry.Pages("help")))
	}
	for index, page := range registry.Pages("help") {
		if payload.Data.Pages[index].Path != page.Path {
			t.Fatalf("Help JSON page %d=%q, want registry path %q", index, payload.Data.Pages[index].Path, page.Path)
		}
	}
	preferencesResponse := httptest.NewRecorder()
	pages.Preferences().ServeHTTP(preferencesResponse, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	if preferencesResponse.Code != http.StatusOK {
		t.Fatalf("Preferences HTML status=%d body=%s", preferencesResponse.Code, preferencesResponse.Body.String())
	}
	assertHubPageLinks(t, preferencesResponse.Body.String(), "more-preferences-title", registry.Pages("preferences"))
}

func assertHubPageLinks(t *testing.T, document, sectionID string, pages []route.Page) {
	t.Helper()
	root, err := html.Parse(strings.NewReader(document))
	if err != nil {
		t.Fatalf("parse hub document: %v", err)
	}
	var section *html.Node
	var find func(*html.Node)
	find = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "section" {
			for _, attribute := range node.Attr {
				if attribute.Key == "aria-labelledby" && attribute.Val == sectionID {
					section = node
					return
				}
			}
		}
		for child := node.FirstChild; child != nil && section == nil; child = child.NextSibling {
			find(child)
		}
	}
	find(root)
	if section == nil {
		t.Fatalf("hub has no registry list section %q", sectionID)
	}
	var links []string
	var collect func(*html.Node)
	collect = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "a" {
			for _, attribute := range node.Attr {
				if attribute.Key == "href" {
					links = append(links, attribute.Val)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collect(child)
		}
	}
	collect(section)
	if len(links) != len(pages) {
		t.Fatalf("hub link count=%d, registry count=%d; links=%v", len(links), len(pages), links)
	}
	for index, page := range pages {
		if links[index] != page.Path {
			t.Fatalf("hub link %d=%q, want registered path %q", index, links[index], page.Path)
		}
	}
}

func TestHelpInstallActionIsStaticAndLocalized(t *testing.T) {
	expected := map[string]struct {
		heading string
		step    string
	}{
		"en": {heading: "Install the app", step: "Chrome and Edge:"},
		"es": {heading: "Instalar la aplicación", step: "Chrome y Edge:"},
		"fr": {heading: "Installer l’application", step: "Chrome et Edge :"},
		"de": {heading: "App installieren", step: "Chrome und Edge:"},
		"it": {heading: "Installa l’app", step: "Chrome ed Edge:"},
		"ar": {heading: "تثبيت التطبيق", step: "Chrome وEdge:"},
	}
	for language, want := range expected {
		t.Run(language, func(t *testing.T) {
			cfg := &config.Config{I18n: config.I18nConfig{DefaultLanguage: language}}
			pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")))
			request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/help", nil)
			request.Header.Set("Accept-Language", language)
			response := httptest.NewRecorder()
			pages.Help().ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK || !strings.Contains(body, `<section class="section-card install-card" id="install">`) || !strings.Contains(body, `<button type="button" class="btn btn-primary" data-install-action hidden>`) || strings.Count(body, `data-install-action`) != 1 {
				t.Fatalf("Help install card missing or malformed: status=%d body=%s", response.Code, body)
			}
			if !strings.Contains(body, want.heading) || !strings.Contains(body, want.step) || !strings.Contains(body, "Firefox") {
				t.Fatalf("Help install card is missing localized static steps: %s", body)
			}
			if strings.Index(body, `id="install"`) > strings.Index(body, `id="api-docs"`) || strings.Contains(body, `pwa-ios-install`) {
				t.Fatalf("Help install card order or modal behavior is invalid: %s", body)
			}
		})
	}
}

func TestGuestPreferencesExposeConfiguredCCPAControl(t *testing.T) {
	cfg := &config.Config{Privacy: config.PrivacyConfig{DataSold: true, Cookies: config.PrivacyCookiesConfig{PreferencesEnabled: true, AnalyticsEnabled: true}}, I18n: config.I18nConfig{DefaultLanguage: "fr", AvailableLanguages: []string{"en", "fr"}}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")))
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/preferences", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	response := httptest.NewRecorder()
	middleware.Security(cfg)(pages.Preferences()).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `name="ccpa_opt_out"`) || !strings.Contains(body, `<option value="fr" lang="fr" selected>`) || !strings.Contains(body, `href="/server/preferences/sync"`) {
		t.Fatalf("configured preferences page = %d %s", response.Code, body)
	}
}

func TestGuestPreferencesHonorsGPCForDisplayAndSave(t *testing.T) {
	cfg := &config.Config{Privacy: config.PrivacyConfig{DataSold: true, Cookies: config.PrivacyCookiesConfig{PreferencesEnabled: true, AnalyticsEnabled: true}}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	db := consentTestDB(t)
	pages := NewPublicPages(cfg, db, fs.FS(os.DirFS("..")))
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := middleware.Security(cfg)(pages.Preferences())
	get := httptest.NewRequest(http.MethodGet, "https://registry.example.com/server/preferences", nil)
	get.Header.Set("Sec-GPC", "1")
	getResponse := httptest.NewRecorder()
	handler.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "Global Privacy Control was received") {
		t.Fatalf("GPC preference notice status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "consent_form": {"1"}, "consent_preferences": {"on"}, "consent_analytics": {"on"}, "ccpa_opt_out": {"0"}, "theme": {"light"}}
	post := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/preferences", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Sec-GPC", "1")
	post.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	var consentCookie, optOutCookie, themeCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		switch cookie.Name {
		case "cookie_consent":
			consentCookie = cookie
		case "ccpa_opt_out":
			optOutCookie = cookie
		case "theme":
			themeCookie = cookie
		}
	}
	if response.Code != http.StatusSeeOther || consentCookie == nil || optOutCookie == nil || optOutCookie.Value != "true" || themeCookie != nil {
		t.Fatalf("GPC save status=%d cookies=%+v", response.Code, response.Result().Cookies())
	}
	decoded, err := url.PathUnescape(consentCookie.Value)
	var consent guestConsent
	if err != nil || json.Unmarshal([]byte(decoded), &consent) != nil || consent.Preferences || consent.Analytics {
		t.Fatalf("GPC saved consent=%+v", consent)
	}
}

func TestGuestLanguagePreferenceDefaultsToAutomaticAndCanBeCleared(t *testing.T) {
	cfg := &config.Config{Privacy: config.PrivacyConfig{Cookies: config.PrivacyCookiesConfig{PreferencesEnabled: true}}, I18n: config.I18nConfig{AvailableLanguages: []string{"en", "es", "fr", "ar", "de", "it"}}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	pages := NewPublicPages(cfg, consentTestDB(t), fs.FS(os.DirFS("..")))
	handler := middleware.Security(cfg)(pages.Preferences())
	get := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/preferences", nil)
	handler.ServeHTTP(get, request)
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `<option value="auto" selected>Automatic</option>`) {
		t.Fatalf("automatic language option not selected: status=%d body=%s", get.Code, get.Body.String())
	}

	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}, "consent_form": {"1"}, "consent_preferences": {"on"}, "lang": {"auto"}}
	post := httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/preferences", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	cleared := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" && cookie.MaxAge < 0 {
			cleared = true
		}
	}
	if response.Code != http.StatusSeeOther || !cleared {
		t.Fatalf("automatic language save status=%d did not clear lang cookie", response.Code)
	}
}

func TestGuestPreferenceThemeToggleRequiresConsentAndResetPreservesCredentials(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}, Security: config.SecurityConfig{CSRFSecret: testutil.Credential(t, "")}}
	pages := NewPublicPages(cfg, nil, fs.FS(os.DirFS("..")))
	handler := middleware.Security(cfg)(pages.Preferences())
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	post := httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/preferences", strings.NewReader("csrf_token="+url.QueryEscape(csrf)+"&theme=light"))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/preferences?consent_required=1" || len(response.Result().Cookies()) != 0 {
		t.Fatalf("theme write without consent = %d, location=%q, cookies=%#v", response.Code, response.Header().Get("Location"), response.Result().Cookies())
	}

	resetForm := "csrf_token=" + url.QueryEscape(csrf) + "&action=reset"
	reset := httptest.NewRequest(http.MethodPost, "http://registry.example.com/server/preferences", strings.NewReader(resetForm))
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reset.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	reset.AddCookie(&http.Cookie{Name: "session", Value: "credential"})
	resetResponse := httptest.NewRecorder()
	handler.ServeHTTP(resetResponse, reset)
	if resetResponse.Code != http.StatusSeeOther || resetResponse.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset response = %d, Clear-Site-Data=%q", resetResponse.Code, resetResponse.Header().Get("Clear-Site-Data"))
	}
	for _, cookie := range resetResponse.Result().Cookies() {
		if cookie.Name == "session" || cookie.Name == "csrf_token" {
			t.Fatalf("reset deleted a credential cookie: %q", cookie.Name)
		}
	}
}

func TestStandardInformationPagesRenderCurrentProductContent(t *testing.T) {
	assets := fs.FS(os.DirFS(".."))
	pages := NewPublicPages(&config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}, nil, assets, "1.2.3", "2026-12-01")
	for _, test := range []struct {
		name    string
		path    string
		handler http.HandlerFunc
		text    []string
	}{
		{name: "about", path: "/server/about", handler: pages.About(), text: []string{"About casreg", "Public image discovery", "OCI Registry API", "1.2.3", "IP Geolocation by DB-IP"}},
		{name: "privacy", path: "/server/privacy", handler: pages.Privacy(), text: []string{"Privacy", "Session cookies", "Data collected", "Storage and sharing"}},
		{name: "terms", path: "/server/terms", handler: pages.Terms(), text: []string{"Terms of service", "Acceptable use", "Governing law"}},
		{name: "help", path: "/server/help", handler: pages.Help(), text: []string{"Help", "Browse public images", "Public images can be pulled without an account", "/server/docs"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, body=%s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			for _, expected := range test.text {
				if !strings.Contains(body, expected) {
					t.Errorf("page is missing %q", expected)
				}
			}
			if strings.Count(body, "<main ") != 1 || strings.Count(body, "<h1 ") != 1 || strings.Contains(body, "<script>") || !strings.Contains(body, `<script src="/static/js/app.js?v=`) || !strings.Contains(body, `defer></script>`) {
				t.Errorf("page does not follow the basic server-rendered page shell: %s", body)
			}
			if !strings.Contains(body, `id="nav-toggle"`) || !strings.Contains(body, `class="nav-panel"`) || !strings.Contains(body, `name="csrf_token"`) || !strings.Contains(body, `name="theme"`) {
				t.Errorf("page is missing the CSS navigation drawer or server theme form: %s", body)
			}
		})
	}
}

func TestStandardInformationPagesProvideJSONAPIContent(t *testing.T) {
	pages := NewPublicPages(&config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}, nil, fs.FS(os.DirFS("..")))
	for _, test := range []struct {
		path    string
		handler http.HandlerFunc
	}{
		{path: "/server/about", handler: pages.About()},
		{path: "/server/privacy", handler: pages.Privacy()},
		{path: "/server/terms", handler: pages.Terms()},
		{path: "/server/help", handler: pages.Help()},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			pages.JSONPage(test.handler).ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("API response = %d %q %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			var envelope struct {
				OK   bool `json:"ok"`
				Data struct {
					Title   string `json:"title"`
					Content string `json:"content"`
					Format  string `json:"format"`
				} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if !envelope.OK || envelope.Data.Title == "" || envelope.Data.Content == "" || envelope.Data.Format != "markdown" {
				t.Fatalf("incomplete public page API document: %+v", envelope)
			}
		})
	}
}

func TestPublicSearchRejectsInvalidFiltersBeforeDatabaseAccess(t *testing.T) {
	pages := newPublicPagesForTest(nil)
	tests := []struct {
		name string
		path string
	}{
		{name: "query too long", path: "/search?q=" + strings.Repeat("x", 101)},
		{name: "unknown image type", path: "/search?type=other"},
		{name: "invalid page", path: "/search?page=0"},
		{name: "non-numeric page", path: "/search?page=abc"},
		{name: "OS filter too long", path: "/search?os=" + strings.Repeat("x", 65)},
		{name: "architecture filter too long", path: "/search?architecture=" + strings.Repeat("x", 65)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			pages.Search().ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestPublicImageQueriesExcludePrivateRepositories(t *testing.T) {
	db := newPublicPagesTestDB(t)
	publicRegistry := model.Registry{Name: "public", Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: 1}
	privateRegistry := model.Registry{Name: "private", Visibility: model.VisibilityPrivate, OwnerType: "user", OwnerID: 1}
	if err := db.Create(&publicRegistry).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&privateRegistry).Error; err != nil {
		t.Fatal(err)
	}
	publicRepo := model.Repository{RegistryID: publicRegistry.ID, Name: "team/public-app", Visibility: "inherit", Description: "public searchable image"}
	privateRepo := model.Repository{RegistryID: privateRegistry.ID, Name: "secret-app", Visibility: model.VisibilityPublic, Description: "must not appear"}
	if err := db.Create(&publicRepo).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&privateRepo).Error; err != nil {
		t.Fatal(err)
	}
	pages := newPublicPagesForTest(db)
	images, total, err := pages.findImages("public", "", "", 1, publicImagePageSize, "recent")
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(images) != 1 || images[0].Name != publicRepo.Name {
		t.Fatalf("public search results = total %d, images %+v", total, images)
	}
	graphqlSearch, err := pages.GraphQLSearchImages(context.Background(), map[string]any{"query": "public", "limit": 10})
	if err != nil {
		t.Fatal(err)
	}
	searchResult := graphqlSearch.(map[string]any)
	if searchResult["total"] != int64(1) || len(searchResult["items"].([]publicImage)) != 1 {
		t.Fatalf("GraphQL public search result = %#v", searchResult)
	}
	publicImageResult, err := pages.GraphQLPublicImage(context.Background(), map[string]any{"registry": "public", "repository": publicRepo.Name})
	if err != nil || publicImageResult == nil {
		t.Fatalf("GraphQL public image result = %#v, err %v", publicImageResult, err)
	}
	privateImageResult, err := pages.GraphQLPublicImage(context.Background(), map[string]any{"registry": "private", "repository": privateRepo.Name})
	if err != nil || privateImageResult != nil {
		t.Fatalf("GraphQL private image result = %#v, err %v", privateImageResult, err)
	}

	router := chi.NewRouter()
	router.Get("/images/{registry}/*", pages.ImageDetail())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/images/private/secret-app", nil))
	if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), "must not appear") {
		t.Fatalf("private repository detail leaked: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestPublicSearchRendersPublishedImages(t *testing.T) {
	db := newPublicPagesTestDB(t)
	registry := model.Registry{Name: "public", Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: 1}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	pushedAt := time.Date(2026, 12, 5, 15, 4, 0, 0, time.UTC)
	repository := model.Repository{RegistryID: registry.ID, Name: "fixture-image", Visibility: model.VisibilityPublic, IsPublic: true, LastPushed: &pushedAt}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{BaseURL: "https://registry.example.com", PublicOrigin: "https://registry.example.com", AdminPath: "administration", Timezone: "UTC"}}
	pages := NewPublicPages(cfg, db, fs.FS(os.DirFS("..")))
	response := httptest.NewRecorder()
	pages.Search().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://registry.example.com/search?q=fixture-image", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "fixture-image") || !strings.Contains(response.Body.String(), "Last pushed") {
		t.Fatalf("search status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPublicSitemapFeedsEscapeAndSupportConditionalResponses(t *testing.T) {
	db := newPublicPagesTestDB(t)
	registry := model.Registry{Name: "library", Visibility: model.VisibilityPublic, IsPublic: true, OwnerType: "user", OwnerID: 1}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{Base: model.Base{CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}, RegistryID: registry.ID, Name: "team/app", Visibility: "inherit", Description: `<script>alert("x")</script> & image`}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	pages := newPublicPagesForTest(db)

	sitemap := httptest.NewRecorder()
	pages.Sitemap().ServeHTTP(sitemap, httptest.NewRequest(http.MethodGet, "http://registry.example.com/sitemap.xml", nil))
	if sitemap.Code != http.StatusOK || !strings.Contains(sitemap.Body.String(), "library/team/app") || strings.Contains(sitemap.Body.String(), "/server/help/mcp") || strings.Contains(sitemap.Body.String(), "/server/preferences/sync") {
		t.Fatalf("sitemap response = %d %s", sitemap.Code, sitemap.Body.String())
	}
	var sitemapXML struct {
		XMLName xml.Name
	}
	if err := xml.Unmarshal(sitemap.Body.Bytes(), &sitemapXML); err != nil {
		t.Fatalf("sitemap is not valid XML: %v", err)
	}

	atom := httptest.NewRecorder()
	pages.FeedAtom().ServeHTTP(atom, httptest.NewRequest(http.MethodGet, "http://registry.example.com/feed.xml", nil))
	if atom.Code != http.StatusOK || !strings.Contains(atom.Header().Get("Content-Type"), "application/atom+xml") || strings.Contains(atom.Body.String(), "<script>") {
		t.Fatalf("unsafe Atom feed response: status=%d body=%s", atom.Code, atom.Body.String())
	}
	conditional := httptest.NewRequest(http.MethodGet, "http://registry.example.com/feed.xml", nil)
	conditional.Header.Set("If-None-Match", atom.Header().Get("ETag"))
	notModified := httptest.NewRecorder()
	pages.FeedAtom().ServeHTTP(notModified, conditional)
	if notModified.Code != http.StatusNotModified || notModified.Body.Len() != 0 {
		t.Fatalf("conditional feed response = %d %q", notModified.Code, notModified.Body.String())
	}

	rss := httptest.NewRecorder()
	pages.FeedRSS().ServeHTTP(rss, httptest.NewRequest(http.MethodGet, "http://registry.example.com/rss.xml", nil))
	if rss.Code != http.StatusOK || !strings.Contains(rss.Header().Get("Content-Type"), "application/rss+xml") || strings.Contains(rss.Body.String(), "<script>") {
		t.Fatalf("unsafe RSS feed response: status=%d body=%s", rss.Code, rss.Body.String())
	}

	head := httptest.NewRecorder()
	HeadOnly(pages.FeedRSS()).ServeHTTP(head, httptest.NewRequest(http.MethodHead, "http://registry.example.com/rss.xml", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("ETag") == "" {
		t.Fatalf("HEAD feed response = %d headers=%v body=%q", head.Code, head.Header(), head.Body.String())
	}
}

func TestPublicPagesHandleMissingAssetsAndHeadOnly(t *testing.T) {
	pages := NewPublicPages(&config.Config{Server: config.ServerConfig{AdminPath: "administration"}}, nil, fstest.MapFS{})
	response := httptest.NewRecorder()
	pages.SecurityPolicy().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/security/policy", nil))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("missing template status = %d", response.Code)
	}

	assets := fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte(`{{define "public"}}<h1>{{.Title}}</h1>{{end}}`)}}
	pages = NewPublicPages(&config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com"}}, nil, assets)
	head := httptest.NewRecorder()
	HeadOnly(pages.SecurityPolicy()).ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/server/security/policy", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("HEAD page response = %d, %v, %q", head.Code, head.Header(), head.Body.String())
	}
}

func TestAboutPageUsesConfiguredApplicationName(t *testing.T) {
	pages := NewPublicPages(&config.Config{Application: config.ApplicationConfig{Name: "Image Harbor"}}, nil, fs.FS(os.DirFS("..")))
	response := httptest.NewRecorder()
	pages.About().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/about", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Image Harbor") || !strings.Contains(response.Body.String(), "<title>About Image Harbor · Image Harbor</title>") {
		t.Fatalf("configured application name was not rendered: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPublicTextHelpersSanitizeAndRespectBoundaries(t *testing.T) {
	if got := xmlText(" <b>alpha</b> &amp; beta\x00 ", 20); got != "alpha & beta" {
		t.Fatalf("xmlText sanitized value = %q", got)
	}
	if got := xmlText("abcdef", 3); got != "abc" {
		t.Fatalf("xmlText truncation = %q", got)
	}
	if got := xmlText("", 0); got != "" {
		t.Fatalf("xmlText empty value = %q", got)
	}
	if !parseHTTPDate("invalid").IsZero() {
		t.Fatal("invalid HTTP date did not return zero time")
	}
	if got := searchPageURL(httptest.NewRequest(http.MethodGet, "/search?q=a%20b&type=oci", nil), 2); got != "/search?page=2&q=a+b&type=oci" {
		t.Fatalf("search pagination URL = %q", got)
	}
}

func newPublicPagesForTest(db *gorm.DB) *PublicPages {
	assets := fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte(`{{define "public"}}<h1>{{.Title}}</h1>{{range .Images}}<a href="{{.URL}}">{{.Title}}</a>{{end}}{{end}}`)}}
	return NewPublicPages(&config.Config{Server: config.ServerConfig{BaseURL: "https://registry.example.com", AdminPath: "administration"}}, db, assets)
}

func newPublicPagesTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:public-pages-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Registry{}, &model.Repository{}, &model.Manifest{}, &model.Tag{}, &model.ScanResult{}, &model.SignatureVerification{}, &model.SecurityThanks{}, &model.IncusImage{}, &model.PullStat{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db
}

func TestHomepageRendersTheConfiguredTitleAndDiscoverySections(t *testing.T) {
	db := newPublicPagesTestDB(t)
	pages := NewPublicPages(&config.Config{
		Application: config.ApplicationConfig{Name: "Casreg Registry", Tagline: "Images for every platform"},
		Server:      config.ServerConfig{PublicOrigin: "https://registry.example.com"},
	}, db, fs.FS(os.DirFS("..")))
	response := httptest.NewRecorder()
	pages.Home().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("homepage status=%d body=%s", response.Code, body)
	}
	for _, want := range []string{
		`class="site-main page-home"`,
		`<h1 class="page-title">Casreg Registry</h1>`,
		"Images for every platform",
		`class="search-form search-form--lead"`,
		`id="homepage-search-q"`,
		`class="input input-lg search-form-input"`,
		`class="btn btn-primary btn-lg"`,
		`class="filter-bar"`,
		`class="filter-bar-field"`,
		`id="homepage-section-spotlight"`,
		`id="homepage-section-newest"`,
		`id="homepage-section-most-pulled"`,
		`name="type"`,
		`name="os"`,
		`name="architecture"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("homepage is missing %q", want)
		}
	}
	if strings.Contains(body, `id="homepage-section-search"`) || strings.Contains(body, `class="section-card"`) {
		t.Fatal("homepage rendered a card or a separate search section")
	}
	formStart := strings.Index(body, `<form class="search-form search-form--lead"`)
	if formStart < 0 {
		t.Fatal("homepage lead search form is missing")
	}
	formEnd := strings.Index(body[formStart:], `</form>`)
	if formEnd < 0 {
		t.Fatal("homepage lead search form is not closed")
	}
	form := body[formStart : formStart+formEnd]
	for _, name := range []string{`name="q"`, `name="type"`, `name="os"`, `name="architecture"`} {
		if !strings.Contains(form, name) {
			t.Errorf("homepage lead search form is missing filter %q", name)
		}
	}
	if strings.Contains(body, `id="public-images-title"`) || strings.Contains(body, `class="stats-strip"`) {
		t.Fatal("homepage rendered content outside the declared search and discovery sections")
	}
}

func TestHomepageSectionsMatchDeclaredDiscoverySections(t *testing.T) {
	db := newPublicPagesTestDB(t)
	pages := NewPublicPages(&config.Config{}, db, fs.FS(os.DirFS("..")))
	sections, err := pages.homepageSections("en")
	if err != nil {
		t.Fatal(err)
	}
	if len(sections) != 3 || sections[0].ID != "spotlight" {
		t.Fatalf("homepage discovery sections do not match the declaration: %#v", sections)
	}
}

func TestHomepageItemsUseStableIDsAndLocalizedDescriptions(t *testing.T) {
	image := publicImage{ResourceType: model.PullResourceOCIRepository, Registry: "library", Name: "alpine", Title: "library/alpine", URL: "/images/library/alpine", Type: "OCI"}
	first := homepageItems([]publicImage{image}, "en")
	second := homepageItems([]publicImage{image}, "en")
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("homepage item counts = %d, %d", len(first), len(second))
	}
	if first[0].ID != second[0].ID || len(first[0].ID) != 16 {
		t.Fatalf("homepage item ID is not stable: %q and %q", first[0].ID, second[0].ID)
	}
	if first[0].Description != "Public container image." {
		t.Fatalf("homepage item fallback description = %q", first[0].Description)
	}
}

func TestSecurityThanksAPIAndPageExposeOnlyVisibleEntries(t *testing.T) {
	db := newPublicPagesTestDB(t)
	disclosed := time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC)
	rows := []model.SecurityThanks{
		{TrackingID: "sec_visible", Credit: "Researcher", Visible: true, Severity: "high", DisclosedOn: disclosed},
		{TrackingID: "sec_hidden", Credit: "Private researcher", Visible: false, Severity: "low", DisclosedOn: disclosed.AddDate(0, 0, 1)},
	}
	if err := db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.SecurityThanks{}).Where("tracking_id = ?", "sec_hidden").UpdateColumn("visible", false).Error; err != nil {
		t.Fatal(err)
	}
	api := httptest.NewRecorder()
	assets := fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte(`{{define "public"}}{{.Title}}{{end}}`)}}
	NewPublicPages(&config.Config{}, db, assets).SecurityThanksAPI().ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/thanks", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), `"credit": "Researcher"`) || !strings.Contains(api.Body.String(), `"date": "2026-01-02"`) || strings.Contains(api.Body.String(), "Private researcher") {
		t.Fatalf("security thanks API response = %d %s", api.Code, api.Body.String())
	}
	pageAssets := fstest.MapFS{"server/template/page/public.tmpl": &fstest.MapFile{Data: []byte(`{{define "public"}}{{range .Thanks}}<p>{{.Credit}} {{.Severity}} {{.Date}}</p>{{end}}{{end}}`)}}
	page := httptest.NewRecorder()
	NewPublicPages(&config.Config{}, db, pageAssets).SecurityThanks().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/security/thanks", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Researcher high 2026-01-02") || strings.Contains(page.Body.String(), "Private researcher") {
		t.Fatalf("security thanks page response = %d %s", page.Code, page.Body.String())
	}
}
