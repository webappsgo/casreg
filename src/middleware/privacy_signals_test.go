package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func TestNonessentialCookieFilterHonorsGPC(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Sec-GPC", " 1 ")
	response := httptest.NewRecorder()
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, cookie := range []*http.Cookie{
			{Name: "theme", Value: "dark"},
			{Name: "lang", Value: "en"},
			{Name: config.InternalName + "_pref_timezone", Value: "UTC"},
			{Name: config.InternalName + "_build", Value: "build-1"},
			{Name: "dismissed_announcements", Value: "1"},
			{Name: "casreg_flash", Value: "notice"},
			{Name: "analytics_id", Value: "visitor"},
			{Name: "unknown_cookie", Value: "unknown"},
			{Name: "csrf_token", Value: "required"},
			{Name: "cookie_consent", Value: "essential"},
			{Name: "ccpa_opt_out", Value: "true"},
			{Name: UserSessionCookie, Value: "session"},
			{Name: AdminSessionCookie, Value: "admin-session"},
			{Name: "partial_session", Value: "2fa-challenge"},
			{Name: "external_pre_auth", Value: "auth-challenge"},
			{Name: "invite_reveal_17", Value: "one-time"},
			{Name: "cluster_token_reveal_21", Value: "one-time"},
		} {
			http.SetCookie(w, cookie)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	NonessentialCookieFilter()(next).ServeHTTP(response, request)

	got := make(map[string]string)
	for _, cookie := range response.Result().Cookies() {
		got[cookie.Name] = cookie.Value
	}
	for _, name := range []string{"theme", "lang", config.InternalName + "_pref_timezone", config.InternalName + "_build", "dismissed_announcements", "casreg_flash", "analytics_id", "unknown_cookie"} {
		if _, exists := got[name]; exists {
			t.Errorf("nonessential or unknown cookie %q was emitted", name)
		}
	}
	for name, value := range map[string]string{
		"csrf_token": "required", "cookie_consent": "essential", "ccpa_opt_out": "true",
		UserSessionCookie: "session", AdminSessionCookie: "admin-session", "partial_session": "2fa-challenge",
		"external_pre_auth": "auth-challenge", "invite_reveal_17": "one-time", "cluster_token_reveal_21": "one-time",
	} {
		if got[name] != value {
			t.Errorf("essential cookie %q = %q, want %q", name, got[name], value)
		}
	}
}

func TestNonessentialCookieFilterHonorsDNTOnlyWhenEnabled(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
	})
	for _, test := range []struct {
		name      string
		enabled   bool
		wantTheme bool
	}{
		{name: "disabled", enabled: false, wantTheme: true},
		{name: "enabled", enabled: true, wantTheme: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("DNT", "1")
			response := httptest.NewRecorder()
			NonessentialCookieFilter(test.enabled)(next).ServeHTTP(response, request)
			hasTheme := false
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == "theme" {
					hasTheme = true
				}
			}
			if hasTheme != test.wantTheme {
				t.Fatalf("theme cookie present=%t, want %t", hasTheme, test.wantTheme)
			}
		})
	}
}

func TestNonessentialCookieFilterPreservesDeletionAndIgnoresRequestsWithoutGPC(t *testing.T) {
	for _, test := range []struct {
		name string
		gpc  string
		want int
	}{
		{name: "without signal", want: 1},
		{name: "with signal and deletion", gpc: "1", want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			if test.gpc != "" {
				request.Header.Set("Sec-GPC", test.gpc)
			}
			response := httptest.NewRecorder()
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				cookie := &http.Cookie{Name: "theme", Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0)}
				http.SetCookie(w, cookie)
				w.WriteHeader(http.StatusNoContent)
			})
			NonessentialCookieFilter()(next).ServeHTTP(response, request)
			if got := len(response.Result().Cookies()); got != test.want {
				t.Fatalf("Set-Cookie count = %d, want %d", got, test.want)
			}
		})
	}
}

func TestNonessentialCookieFilterRechecksCookiesAfterInformationalResponse(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Sec-GPC", "1")
	response := &informationalResponseRecorder{header: make(http.Header)}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "before-hints"})
		w.WriteHeader(http.StatusEarlyHints)
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
		http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: "required"})
		w.WriteHeader(http.StatusOK)
	})

	NonessentialCookieFilter()(next).ServeHTTP(response, request)

	if len(response.informational) != 1 || response.informational[0] != http.StatusEarlyHints {
		t.Fatalf("informational responses = %v, want [103]", response.informational)
	}
	if cookies := (&http.Response{Header: response.informationalHeaders[0]}).Cookies(); len(cookies) != 0 {
		t.Fatalf("informational response cookies = %v, want none", cookies)
	}
	if response.finalStatus != http.StatusOK {
		t.Fatalf("final status = %d, want %d", response.finalStatus, http.StatusOK)
	}
	cookies := (&http.Response{Header: response.finalHeader}).Cookies()
	if len(cookies) != 1 || cookies[0].Name != "csrf_token" {
		t.Fatalf("final cookies = %v, want only required csrf_token", cookies)
	}
}

type informationalResponseRecorder struct {
	header               http.Header
	finalHeader          http.Header
	finalStatus          int
	informational        []int
	informationalHeaders []http.Header
}

func (w *informationalResponseRecorder) Header() http.Header { return w.header }

func (w *informationalResponseRecorder) WriteHeader(status int) {
	if status >= http.StatusContinue && status < http.StatusOK && status != http.StatusSwitchingProtocols {
		w.informational = append(w.informational, status)
		w.informationalHeaders = append(w.informationalHeaders, w.header.Clone())
		return
	}
	if w.finalStatus != 0 {
		return
	}
	w.finalStatus = status
	w.finalHeader = w.header.Clone()
}

func (w *informationalResponseRecorder) Write(body []byte) (int, error) {
	if w.finalStatus == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return len(body), nil
}
