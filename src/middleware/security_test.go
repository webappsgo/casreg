package middleware

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestSecurityRequiresSessionBoundCSRFForBrowserMutations(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "http://registry.example.com"}}
	cfg.Security.CSRFSecret = testutil.Credential(t, "csrf-")
	token, err := GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	handler := Security(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	request := httptest.NewRequest(http.MethodPost, "http://registry.example.com/resource", nil)
	request.Header.Set("Origin", "http://registry.example.com")
	request.Header.Set("X-CSRF-Token", token)
	request.AddCookie(&http.Cookie{Name: "csrf_token", Value: token})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("valid CSRF request returned %d: %s", recorder.Code, recorder.Body.String())
	}

	for _, test := range []struct {
		name   string
		origin string
		token  string
	}{
		{name: "missing token", origin: "http://registry.example.com"},
		{name: "cross origin", origin: "http://attacker.example.com", token: token},
		{name: "host and origin controlled by attacker", origin: "http://attacker.example.com", token: token},
		{name: "forged token", origin: "http://registry.example.com", token: "forged"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://registry.example.com/resource", nil)
			request.Header.Set("Origin", test.origin)
			if test.token != "" {
				request.Header.Set("X-CSRF-Token", test.token)
				request.AddCookie(&http.Cookie{Name: "csrf_token", Value: test.token})
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusForbidden {
				t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestSecuritySkipsBackendAndBearerRequests(t *testing.T) {
	cfg := &config.Config{}
	handler := Security(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/api/v1/resource", nil),
		httptest.NewRequest(http.MethodPost, "/server/action", nil),
	} {
		if request.URL.Path == "/server/action" {
			request.Header.Set("Authorization", "Bearer "+testutil.Credential(t, "usr_"))
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNoContent {
			t.Errorf("%s returned %d", request.URL.Path, recorder.Code)
		}
	}
}

func TestSecurityHeadersAndCSRFMethodScope(t *testing.T) {
	cfg := &config.Config{}
	handler := Security(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("safe request status = %d", recorder.Code)
	}
	if recorder.Header().Get("X-Content-Type-Options") != "nosniff" || recorder.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("security headers missing: %#v", recorder.Header())
	}
}

func TestSecurityHSTSUsesConfiguredWebPolicy(t *testing.T) {
	cfg := &config.Config{Web: config.WebConfig{HSTS: config.WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true}}}
	handler := Security(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	request := httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil)
	request.TLS = &tls.ConnectionState{}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if got, want := recorder.Header().Get("Strict-Transport-Security"), "max-age=63072000; includeSubDomains; preload"; got != want {
		t.Fatalf("HSTS = %q, want %q", got, want)
	}

	cfg.Web.HSTS.Enabled = false
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if got := recorder.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("disabled HSTS header = %q", got)
	}
}

func TestTorRequestUsesHTTPOriginAndSecureCookieWithoutHSTS(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{Tor: config.TorConfig{Expose: true}}}
	cfg.Security.CSRFSecret = testutil.Credential(t, "csrf-")
	var secureCookie bool
	handler := OverlayRequest(func() string { return "abc.onion" }, nil)(TorRequest(func() string { return "abc.onion" })(Security(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secureCookie = CookieSecure(r)
		w.WriteHeader(http.StatusNoContent)
	}))))
	get := httptest.NewRequest(http.MethodGet, "http://abc.onion/", nil)
	get.TLS = &tls.ConnectionState{}
	getRecorder := httptest.NewRecorder()
	handler.ServeHTTP(getRecorder, get)
	if getRecorder.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("Tor response sent HSTS")
	}
	cookies := getRecorder.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("Tor CSRF cookie must be Secure: %#v", cookies)
	}

	token := cookies[0].Value
	post := httptest.NewRequest(http.MethodPost, "http://abc.onion/action", nil)
	post.TLS = &tls.ConnectionState{}
	post.Header.Set("Origin", "http://abc.onion")
	post.Header.Set("X-CSRF-Token", token)
	post.AddCookie(cookies[0])
	postRecorder := httptest.NewRecorder()
	handler.ServeHTTP(postRecorder, post)
	if postRecorder.Code != http.StatusNoContent || !secureCookie {
		t.Fatalf("Tor browser mutation failed: status=%d secure=%v", postRecorder.Code, secureCookie)
	}
}

func TestOverlayRequestSharesActiveAddressesWithServerRenderedPages(t *testing.T) {
	var torCalls, i2pCalls int
	handler := OverlayRequest(func() string { torCalls++; return "abc.onion" }, func() string { i2pCalls++; return "def.b32.i2p" })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tor, i2p := OverlayAddresses(r)
		if tor != "abc.onion" || i2p != "def.b32.i2p" || !IsTorRequest(r) {
			t.Errorf("overlay context = %q, %q, tor=%v", tor, i2p, IsTorRequest(r))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://abc.onion/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || torCalls != 1 || i2pCalls != 1 {
		t.Fatalf("overlay resolution status=%d provider calls=%d/%d", response.Code, torCalls, i2pCalls)
	}
}
