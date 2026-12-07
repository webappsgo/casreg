package handler

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	serverassets "github.com/webappsgo/casreg/src/server"
)

func TestPWAWorkerChecksBrowserStorageBudgetBeforeCaching(t *testing.T) {
	if !strings.Contains(pwaWorkerSource, "navigator.storage.estimate()") {
		t.Fatal("service worker does not check available browser storage before caching")
	}
}

func TestPWAWorkerRetriesFailedNavigationWithinOneTimeoutBudget(t *testing.T) {
	for _, expected := range []string{
		"async function fetchNavigation(request)",
		"const deadline = Date.now() + NAV_TIMEOUT_MS",
		"const remaining = deadline - Date.now()",
		`if (e && e.name === "TimeoutError") throw e`,
		"if (remaining <= 0) throw e",
		"return withTimeout(request, remaining)",
		"const response = await fetchNavigation(request)",
	} {
		if !strings.Contains(pwaWorkerSource, expected) {
			t.Errorf("service worker is missing bounded navigation retry behavior %q", expected)
		}
	}
	if strings.Index(pwaWorkerSource, `if (e && e.name === "TimeoutError") throw e`) > strings.Index(pwaWorkerSource, "const remaining = deadline - Date.now()") {
		t.Fatal("navigation timeout can reach retry handling")
	}
}

func TestPWAWorkerPersistsAndValidatesOfflineVariant(t *testing.T) {
	for _, expected := range []string{
		`const VARIANT_KEY = BASE + "__offline/current-variant"`,
		`function validVariant(variant)`,
		`/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/`,
		`async function currentVariant(cache)`,
		`cache.put(new Request(new URL(VARIANT_KEY, self.location.origin)), new Response(data.variant))`,
		`await currentVariant(cache)`,
		`await cache.match(syntheticKey(variant, url))`,
		`await cache.delete(syntheticKey(variant, url))`,
	} {
		if !strings.Contains(pwaWorkerSource, expected) {
			t.Errorf("service worker is missing persistent variant behavior %q", expected)
		}
	}
	if strings.Contains(pwaWorkerSource, `const variants = new Map()`) || strings.Contains(pwaWorkerSource, `variants.get(event.clientId)`) {
		t.Fatal("service worker still relies on in-memory client variants")
	}
}

func TestPWAWorkerDeletesEveryOfflineVariantWhenPageBecomesPrivate(t *testing.T) {
	for _, expected := range []string{
		`async function deleteOfflinePath(cache, url)`,
		`const entry = key.pathname.slice((BASE + "__offline/").length)`,
		`entry.slice(separator) + key.search === url.pathname + url.search`,
		`await deleteOfflinePath(cache, url)`,
	} {
		if !strings.Contains(pwaWorkerSource, expected) {
			t.Errorf("service worker is missing cross-variant deletion behavior %q", expected)
		}
	}
}

func TestPWAWorkerFetchesRuntimeCSSBeforeUsingCache(t *testing.T) {
	if strings.Contains(pwaWorkerSource, `"runtime.css"`) && strings.Contains(pwaWorkerSource, "const PRECACHE = [\"common.css\", \"components.css\", \"public.css\", \"runtime.css\"]") {
		t.Fatal("runtime CSS must not be precached")
	}
	if !strings.Contains(pwaWorkerSource, `url.pathname === BASE + "static/css/runtime.css"`) {
		t.Fatal("service worker does not special-case runtime CSS for network-first caching")
	}
}

func TestPWAHTMLBuildStampCookieHonorsOverlaySecurity(t *testing.T) {
	for _, test := range []struct {
		host   string
		secure bool
	}{
		{host: "registry.example.com", secure: true},
		{host: "registry.onion", secure: true},
		{host: "registry.b32.i2p", secure: false},
	} {
		t.Run(test.host, func(t *testing.T) {
			handler := PWAHTML(&config.Config{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<!doctype html><html><head></head><body><main><h1>Page</h1></main></body></html>"))
			}))
			request := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/", nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			var cookie *http.Cookie
			for _, candidate := range response.Result().Cookies() {
				if strings.HasSuffix(candidate.Name, "_build") {
					cookie = candidate
					break
				}
			}
			if cookie == nil {
				t.Fatal("build stamp cookie was not set")
			}
			if cookie.Secure != test.secure {
				t.Fatalf("build stamp Secure = %t, want %t", cookie.Secure, test.secure)
			}
		})
	}
}

func TestPWAInstallActionIsLimitedToHelpPage(t *testing.T) {
	handler := PWAHTML(&config.Config{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><head></head><body><main>About</main></body></html>"))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/about", nil))
	body := response.Body.String()
	if strings.Contains(body, "data-install-action") || strings.Contains(body, "Install app") || strings.Contains(body, "pwa-ios-install") {
		t.Fatalf("PWA middleware advertised installation outside Help: %s", body)
	}
	source, err := fs.ReadFile(serverassets.Assets, "server/static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	javascript := string(source)
	for _, forbidden := range []string{"pwa-ios-install", "navigator.userAgent", "showModal()"} {
		if strings.Contains(javascript, forbidden) {
			t.Errorf("PWA install script contains browser-specific install behavior %q", forbidden)
		}
	}
	if !strings.Contains(javascript, `querySelector("[data-install-action]")`) || !strings.Contains(javascript, `window.addEventListener("beforeinstallprompt"`) {
		t.Fatal("PWA install action is not gated on its Help button and beforeinstallprompt")
	}
}

func TestPWAHTMLPassesWebSocketUpgradesThroughUnwrapped(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/server/admin/notifications/ws", nil)
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	handler := PWAHTML(&config.Config{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if w != response {
			t.Fatal("PWA HTML middleware wrapped a WebSocket response writer")
		}
		if r.Header.Get("Upgrade") != "websocket" {
			t.Fatal("PWA HTML middleware changed the WebSocket upgrade request")
		}
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSwitchingProtocols {
		t.Fatalf("WebSocket status = %d, want %d", response.Code, http.StatusSwitchingProtocols)
	}
}

func TestPWAHTMLDetectsServerRenderedHTMLWithoutContentType(t *testing.T) {
	handler := PWAHTML(&config.Config{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<!doctype html><html><head></head><body><main>Page</main></body></html>"))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://registry.example.com/", nil))
	if got := response.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html; charset=utf-8", got)
	}
	if !strings.Contains(response.Body.String(), `<link rel="manifest"`) {
		t.Fatal("HTML without an explicit content type did not receive PWA metadata")
	}
}
