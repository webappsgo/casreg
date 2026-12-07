package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/middleware"
)

func TestAdminNetworkPageAndWebAction(t *testing.T) {
	db, cfg, adminToken, _ := newAdminPageFlow(t)
	page := AdminNetworkPage(cfg, db, os.DirFS(".."))
	router := protectedAdminPage(cfg, db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			AdminNetworkWebAction(cfg)(w, r)
			return
		}
		page(w, r)
	}))

	get := httptest.NewRequest(http.MethodGet, "/server/administration/network", nil)
	get.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	getResponse := httptest.NewRecorder()
	router.ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "Listener status") || !strings.Contains(getResponse.Body.String(), `aria-current="page">Network</a>`) || !strings.Contains(getResponse.Body.String(), `name="trusted_proxies.additional"`) {
		t.Fatalf("network page status=%d body=%s", getResponse.Code, getResponse.Body.String())
	}

	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token":                       {csrf},
		"address":                          {"127.0.0.1"},
		"port":                             {"8081"},
		"trusted_proxies.additional":       {"192.0.2.0/24\n2001:db8::1"},
		"trusted_proxies.client_ip_header": {"X-Client-IP"},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/network", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	post.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	postResponse := httptest.NewRecorder()
	router.ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 8081 || len(cfg.Server.TrustedProxies.Additional) != 2 {
		t.Fatalf("network update status=%d host=%q port=%d trusted=%v body=%s", postResponse.Code, cfg.Server.Host, cfg.Server.Port, cfg.Server.TrustedProxies.Additional, postResponse.Body.String())
	}

	form.Set("trusted_proxies.additional", "not-an-ip")
	invalid := httptest.NewRequest(http.MethodPost, "/server/administration/network", strings.NewReader(form.Encode()))
	invalid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalid.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: adminToken})
	invalid.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	invalidResponse := httptest.NewRecorder()
	router.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusSeeOther || cfg.Server.Host != "127.0.0.1" || cfg.Server.Port != 8081 || len(cfg.Server.TrustedProxies.Additional) != 2 || !strings.Contains(invalidResponse.Header().Get("Location"), "notice=invalid") {
		t.Fatalf("invalid network update status=%d config=%+v location=%q", invalidResponse.Code, cfg.Server, invalidResponse.Header().Get("Location"))
	}
}
