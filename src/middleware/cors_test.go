package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestCORSUsesWildcardDefault(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{WebCORS: "*"}}
	handler := CORS(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Origin", "https://any.example.com")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if recorder.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("wildcard origin received credentials permission")
	}
}

func TestCORSExplicitOriginAllowsCredentials(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{WebCORS: "https://registry.example.com"}}
	handler := CORS(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/resource", nil)
	request.Header.Set("Origin", "https://registry.example.com")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d", recorder.Code)
	}
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "https://registry.example.com" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if recorder.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal("explicit origin did not receive credentials permission")
	}
	if got := recorder.Header().Get("Access-Control-Max-Age"); got != "86400" {
		t.Fatalf("Access-Control-Max-Age = %q", got)
	}
}

func TestCORSUsesDomainWhenConfigIsDefault(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com, app.example.com")
	cfg := &config.Config{Server: config.ServerConfig{WebCORS: "*"}}
	handler := CORS(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Origin", "https://registry.example.com")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "https://registry.example.com" {
		t.Fatalf("Access-Control-Allow-Origin = %q", got)
	}
	if recorder.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("DOMAIN origin received credentials permission")
	}
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Origin", "https://attacker.example.com")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("unlisted origin received CORS access")
	}
}

func TestCORSDisabledPassesThrough(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{WebCORS: ""}}
	called := false
	handler := CORS(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodOptions, "/", nil)
	request.Header.Set("Origin", "https://registry.example.com")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if !called || recorder.Code != http.StatusNoContent {
		t.Fatalf("disabled CORS should pass through: status=%d called=%v", recorder.Code, called)
	}
	if recorder.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("disabled CORS emitted allow-origin")
	}
}

func TestCORSLearnsHostFromTrustedProxy(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{WebCORS: "*"}}
	handler := ProxyHeaders(cfg)(CORS(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "learned.example.com")
	request.Header.Set("Origin", "https://learned.example.com")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "https://learned.example.com" {
		t.Fatalf("trusted proxy origin was not learned: %q", got)
	}

	request = httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "198.51.100.9:12345"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "attacker.example.com")
	request.Header.Set("Origin", "https://attacker.example.com")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("untrusted forwarded host was learned")
	}
}

func TestCORSPersistsAndReloadsTrustedProxyOrigins(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:cors-learned-origin?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.LearnedOrigin{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{WebCORS: "*"}}
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Forwarded-Host", "learned.example.com")
	request.Header.Set("Origin", "http://learned.example.com")
	response := httptest.NewRecorder()
	CORSWithDB(cfg, db)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, request)
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "http://learned.example.com" {
		t.Fatalf("new trusted-proxy origin was not allowed: %q", got)
	}
	var count int64
	if err := db.Model(&model.LearnedOrigin{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("persisted origin count=%d error=%v", count, err)
	}
	restartedConfig := &config.Config{Server: config.ServerConfig{WebCORS: "*"}}
	request = httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "198.51.100.9:12345"
	request.Header.Set("Origin", "http://learned.example.com")
	response = httptest.NewRecorder()
	CORSWithDB(restartedConfig, db)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, request)
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "http://learned.example.com" {
		t.Fatalf("persisted origin was not loaded after restart: %q", got)
	}
}

func TestCORSAutoAllowsOnionAndNeverEchoesClearnetOnTor(t *testing.T) {
	address := "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz2345.onion"
	cfg := &config.Config{Server: config.ServerConfig{WebCORS: "https://registry.example.com", Tor: config.TorConfig{Expose: true}}}
	handler := TorRequest(func() string { return address })(CORS(cfg, func() string { return address })(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for _, test := range []struct {
		origin string
		want   string
	}{
		{origin: "http://" + address, want: "http://" + address},
		{origin: "https://registry.example.com", want: ""},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://"+address+"/api/v1/resource", nil)
		request.Host = address
		request.Header.Set("Origin", test.origin)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if got := response.Header().Get("Access-Control-Allow-Origin"); got != test.want {
			t.Errorf("origin %q got CORS origin %q, want %q", test.origin, got, test.want)
		}
	}
}
