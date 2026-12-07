package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server"
)

type pwaManifest struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	ShortName       string        `json:"short_name"`
	Description     string        `json:"description"`
	StartURL        string        `json:"start_url"`
	Scope           string        `json:"scope"`
	Display         string        `json:"display"`
	BackgroundColor string        `json:"background_color"`
	ThemeColor      string        `json:"theme_color"`
	Icons           []pwaIcon     `json:"icons"`
	Shortcuts       []pwaShortcut `json:"shortcuts"`
}

type pwaIcon struct {
	Src     string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
}

type pwaShortcut struct {
	Name  string    `json:"name"`
	URL   string    `json:"url"`
	Icons []pwaIcon `json:"icons"`
}

// PWAManifest serves application metadata using the configured base path.
func PWAManifest(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := strings.TrimRight(cfg.Server.BaseURL, "/")
		name := strings.TrimSpace(cfg.Application.Name)
		if name == "" {
			name = config.InternalName
		}
		manifest := pwaManifest{
			ID: base + "/", Name: name, ShortName: config.InternalName,
			Description: strings.TrimSpace(cfg.Application.Description), StartURL: base + "/",
			Scope: base + "/", Display: "standalone", BackgroundColor: "#11161b", ThemeColor: "#08c7d9",
		}
		for _, size := range []int{16, 32, 72, 96, 128, 144, 152, 180, 192, 384, 512} {
			manifest.Icons = append(manifest.Icons, pwaIcon{Src: fmt.Sprintf("%s/static/icons/icon-%d.png", base, size), Sizes: fmt.Sprintf("%dx%d", size, size), Type: "image/png"})
		}
		manifest.Icons = append(manifest.Icons,
			pwaIcon{Src: base + "/static/icons/icon-maskable-192.png", Sizes: "192x192", Type: "image/png", Purpose: "maskable"},
			pwaIcon{Src: base + "/static/icons/icon-maskable-512.png", Sizes: "512x512", Type: "image/png", Purpose: "maskable"},
		)
		manifest.Shortcuts = []pwaShortcut{{Name: "Preferences", URL: base + "/server/preferences", Icons: []pwaIcon{{Src: base + "/static/icons/icon-96.png", Sizes: "96x96", Type: "image/png"}}}}
		body, err := json.Marshal(manifest)
		if err != nil {
			http.Error(w, "Unable to render application manifest", http.StatusInternalServerError)
			return
		}
		writePWAAsset(w, r, body, "application/manifest+json; charset=utf-8")
	}
}

// PWAServiceWorker renders a worker whose cache name changes for every build.
func PWAServiceWorker(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.Map(func(character rune) rune {
			if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-' || character == '_' {
				return character
			}
			return -1
		}, strings.ToLower(config.InternalName))
		if name == "" {
			name = "casreg"
		}
		base := strings.TrimRight(cfg.Server.BaseURL, "/")
		if base == "" {
			base = "/"
		}
		if base != "/" {
			base += "/"
		}
		body := strings.NewReplacer("\"__APP_NAME__\"", jsonString(name), "\"__ASSET_STAMP__\"", jsonString(server.AssetStamp()), "\"__BASE_PATH__\"", jsonString(base)).Replace(pwaWorkerSource)
		writePWAAsset(w, r, []byte(body), "application/javascript; charset=utf-8")
	}
}

func jsonString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func writePWAAsset(w http.ResponseWriter, r *http.Request, body []byte, contentType string) {
	hash := sha256.Sum256(append([]byte(server.AssetStamp()+"\x00"), body...))
	etag := `"` + hex.EncodeToString(hash[:]) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

const pwaWorkerSource = `"use strict";
const BUILD = "__ASSET_STAMP__";
const APP = "__APP_NAME__";
const BASE = "__BASE_PATH__";
const CACHE = APP + "-cache-" + BUILD;
const STRINGS = APP + "-offline-strings";
const VARIANT_KEY = BASE + "__offline/current-variant";
const NAV_TIMEOUT_MS = 8000;
const MAX_CACHE_BYTES = 50 * 1024 * 1024;
const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const PRECACHE = ["common.css", "components.css", "public.css"].map(path => BASE + "static/css/" + path + "?v=" + BUILD).concat([
  BASE + "static/js/app.js?v=" + BUILD,
  BASE + "static/icons/icon-192.png?v=" + BUILD,
  BASE + "static/icons/icon-512.png?v=" + BUILD
]);
const DEFAULT_STRINGS = {"title":"You are offline","message":"This page is not available offline.","retry":"Try again","language":"en","direction":"ltr"};

function validVariant(variant) {
  return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(variant || "");
}

function withTimeout(request, ms) {
  const controller = new AbortController();
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => { controller.abort(); reject(Object.assign(new Error("network timeout"), {name:"TimeoutError"})); }, ms);
  });
  return Promise.race([fetch(request, {signal:controller.signal}), timeout]).finally(() => clearTimeout(timer));
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(request, NAV_TIMEOUT_MS);
  } catch (e) {
    if (e && e.name === "TimeoutError") throw e;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw e;
    return withTimeout(request, remaining);
  }
}

function offlineResponse(strings, status) {
  const text = value => String(value || "").replace(/[&<>\"]/g, character => ({"&":"&amp;","<":"&lt;",">":"&gt;", "\"":"&quot;"}[character]));
  const language = (strings.language || "en").replace(/[^a-z0-9-]/gi, "") || "en";
  const direction = strings.direction === "rtl" ? "rtl" : "ltr";
  const body = "<!doctype html><html lang=\"" + language + "\" dir=\"" + direction + "\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"theme-color\" content=\"#08c7d9\"><title>" + text(strings.title) + "</title><link rel=\"stylesheet\" href=\"" + BASE + "static/css/common.css?v=" + BUILD + "\"><link rel=\"stylesheet\" href=\"" + BASE + "static/css/components.css?v=" + BUILD + "\"></head><body><main><h1>" + text(strings.title) + "</h1><p>" + text(strings.message) + "</p><button type=\"button\" data-offline-retry>" + text(strings.retry) + "</button></main><script defer src=\"" + BASE + "static/js/app.js?v=" + BUILD + "\"></script></body></html>";
  return new Response(body, {status: status || 503, headers: {"Content-Type":"text/html; charset=utf-8", "Cache-Control":"no-store", "Retry-After":"30"}});
}

function syntheticKey(variant, url) {
  const key = new URL(BASE + "__offline/" + encodeURIComponent(variant) + url.pathname + url.search, self.location.origin);
  return new Request(key.href, {method:"GET"});
}

async function currentVariant(cache) {
  const stored = await cache.match(new Request(new URL(VARIANT_KEY, self.location.origin)));
  return stored ? stored.text() : "";
}

async function trimCache(cache) {
  const requests = await cache.keys();
  const now = Date.now();
  let total = 0;
  const entries = [];
  for (const request of requests) {
    if (request.url === new URL(VARIANT_KEY, self.location.origin).href) continue;
    const response = await cache.match(request);
    if (!response) continue;
    const size = Number(response.headers.get("Content-Length") || 0);
    const stored = Number(response.headers.get("X-Offline-Stored") || 0);
    if (stored && now - stored > MAX_AGE_MS) {
      await cache.delete(request);
      continue;
    }
    total += size;
    entries.push({request, size, stored});
  }
  entries.sort((left, right) => left.stored - right.stored);
  while (total > MAX_CACHE_BYTES && entries.length) {
    const oldest = entries.shift();
    await cache.delete(oldest.request);
    total -= oldest.size;
  }
}

async function hasStorageBudget(bytes) {
  if (!self.navigator.storage || typeof self.navigator.storage.estimate !== "function") return true;
  try {
    const estimate = await self.navigator.storage.estimate();
    return !estimate.quota || Number(estimate.usage || 0) + bytes <= estimate.quota;
  } catch (_) {
    return false;
  }
}

async function deleteOfflinePath(cache, url) {
  for (const request of await cache.keys()) {
    const key = new URL(request.url);
    if (!key.pathname.startsWith(BASE + "__offline/")) continue;
    const entry = key.pathname.slice((BASE + "__offline/").length);
    const separator = entry.indexOf("/");
    if (separator < 1) continue;
    if (entry.slice(separator) + key.search === url.pathname + url.search) await cache.delete(request);
  }
}

self.addEventListener("install", event => {
  event.waitUntil(caches.open(CACHE).then(async cache => {
    await cache.addAll(PRECACHE);
    for (const request of await cache.keys()) {
      const response = await cache.match(request);
      if (!response) continue;
      const headers = new Headers(response.headers);
      headers.delete("Content-Encoding");
      headers.delete("Transfer-Encoding");
      headers.set("X-Offline-Stored", String(Date.now()));
      const responseBody = await response.arrayBuffer();
      headers.set("Content-Length", String(responseBody.byteLength));
      await cache.put(request, new Response(responseBody, {status:response.status, statusText:response.statusText, headers}));
    }
  }));
});

self.addEventListener("activate", event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith(APP + "-cache-") && key !== CACHE).map(key => caches.delete(key)))).then(() => self.clients.claim()));
});

self.addEventListener("message", event => {
  const data = event.data || {};
  if (data.type === "OFFLINE_VARIANT" && validVariant(data.variant || "")) {
    event.waitUntil(caches.open(CACHE).then(cache => cache.put(new Request(new URL(VARIANT_KEY, self.location.origin)), new Response(data.variant))));
  }
  if (data.type === "OFFLINE_STRINGS" && data.strings && typeof data.language === "string") {
    event.waitUntil(caches.open(STRINGS).then(cache => cache.put(new Request(self.location.origin + BASE + "__offline/strings/" + encodeURIComponent(data.language)), new Response(JSON.stringify({...data.strings, language:data.language}), {headers:{"Content-Type":"application/json"}}))));
  }
  if (data.type === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("fetch", event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith(BASE + "api/") || url.pathname.startsWith(BASE + "v2/") || url.pathname.startsWith(BASE + "__offline/")) return;
  if (request.mode === "navigate") {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE);
      try {
        const response = await fetchNavigation(request);
        if (response.ok && !response.redirected && response.headers.get("X-Offline-Cache") === "public") {
          const responseVariant = response.headers.get("X-Offline-Variant");
          if (validVariant(responseVariant || "")) {
            const headers = new Headers(response.headers);
            headers.delete("Content-Encoding");
            headers.delete("Transfer-Encoding");
            headers.set("X-Offline-Stored", String(Date.now()));
            headers.set("X-Offline-URL", url.pathname + url.search);
            const responseBody = await response.clone().arrayBuffer();
            await trimCache(cache);
            if (responseBody.byteLength <= MAX_CACHE_BYTES && await hasStorageBudget(responseBody.byteLength)) {
              headers.set("Content-Length", String(responseBody.byteLength));
              await cache.put(syntheticKey(responseVariant, url), new Response(responseBody, {status:response.status, statusText:response.statusText, headers}));
              await trimCache(cache);
            } else {
              await deleteOfflinePath(cache, url);
            }
          } else {
            await deleteOfflinePath(cache, url);
          }
        } else {
          await deleteOfflinePath(cache, url);
        }
        return response;
      } catch (_) {
        const variant = await currentVariant(cache);
        const cached = validVariant(variant) ? await cache.match(syntheticKey(variant, url)) : undefined;
        if (cached && !cached.redirected) {
          const stored = Number(cached.headers.get("X-Offline-Stored") || 0);
          if (stored && Date.now() - stored <= MAX_AGE_MS) return cached;
          await cache.delete(syntheticKey(variant, url));
        }
        try {
          const stringsCache = await caches.open(STRINGS);
          const language = validVariant(variant) ? variant.split(".")[1] : "en";
          const stored = await stringsCache.match(new Request(self.location.origin + BASE + "__offline/strings/" + encodeURIComponent(language))) || await stringsCache.match(new Request(self.location.origin + BASE + "__offline/strings/en"));
          return offlineResponse(stored ? await stored.json() : DEFAULT_STRINGS, 503);
        } catch (_) {
          return offlineResponse(DEFAULT_STRINGS, 503);
        }
      }
    })().catch(() => offlineResponse(DEFAULT_STRINGS, 503)));
    return;
  }
  if (url.pathname.startsWith(BASE + "static/")) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE);
      if (url.pathname === BASE + "static/css/runtime.css") {
        try {
          const response = await withTimeout(request, 30000);
          if (response.ok && !response.redirected) {
            const headers = new Headers(response.headers);
            headers.delete("Content-Encoding");
            headers.delete("Transfer-Encoding");
            headers.set("X-Offline-Stored", String(Date.now()));
            const responseBody = await response.clone().arrayBuffer();
            headers.set("Content-Length", String(responseBody.byteLength));
            await cache.put(request, new Response(responseBody, {status:response.status, statusText:response.statusText, headers}));
            await trimCache(cache);
          }
          return response;
        } catch (_) {
          return await cache.match(request) || new Response("Offline", {status:504, headers:{"Content-Type":"text/plain; charset=utf-8", "Cache-Control":"no-store"}});
        }
      }
      const cached = await cache.match(request);
      if (cached) {
        const stored = Number(cached.headers.get("X-Offline-Stored") || 0);
        if (!stored || Date.now() - stored <= MAX_AGE_MS) return cached;
        await cache.delete(request);
      }
      try {
        const response = await withTimeout(request, 30000);
        if (response.ok && !response.redirected) {
          const headers = new Headers(response.headers);
          headers.delete("Content-Encoding");
          headers.delete("Transfer-Encoding");
          headers.set("X-Offline-Stored", String(Date.now()));
          const responseBody = await response.clone().arrayBuffer();
          headers.set("Content-Length", String(responseBody.byteLength));
          await cache.put(request, new Response(responseBody, {status:response.status, statusText:response.statusText, headers}));
        }
        await trimCache(cache);
        return response;
      } catch (_) {
        const fallback = await cache.match(request);
        return fallback || new Response("Offline", {status:504, headers:{"Content-Type":"text/plain; charset=utf-8", "Cache-Control":"no-store"}});
      }
    })().catch(() => new Response("Offline", {status:504, headers:{"Content-Type":"text/plain; charset=utf-8", "Cache-Control":"no-store"}})));
  }
});
`

// PWAHTML adds install metadata to server-rendered pages and marks only shared
// public pages as eligible for the service worker's offline cache.
func PWAHTML(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
				next.ServeHTTP(w, r)
				return
			}
			requestPath := r.URL.Path
			basePrefix := strings.TrimRight(cfg.Server.BaseURL, "/")
			if basePrefix != "" && strings.HasPrefix(requestPath, basePrefix+"/") {
				requestPath = strings.TrimPrefix(requestPath, basePrefix)
			}
			if r.Method != http.MethodGet || strings.HasPrefix(requestPath, "/api/") || strings.HasPrefix(requestPath, "/v2/") || strings.HasPrefix(requestPath, "/static/") || strings.HasPrefix(requestPath, "/uploads/") || strings.HasPrefix(requestPath, "/metrics") || strings.HasPrefix(requestPath, "/server/graphql") {
				next.ServeHTTP(w, r)
				return
			}
			capture := &pwaCapture{target: w, header: w.Header()}
			next.ServeHTTP(capture, r)
			contentType := strings.ToLower(capture.header.Get("Content-Type"))
			if contentType == "" {
				bodyPrefix := strings.ToLower(strings.TrimSpace(capture.body.String()))
				if strings.HasPrefix(bodyPrefix, "<!doctype html") || strings.HasPrefix(bodyPrefix, "<html") {
					capture.header.Set("Content-Type", "text/html; charset=utf-8")
					contentType = "text/html; charset=utf-8"
				}
			}
			pageStatus := capture.status == 0 || capture.status >= 200 && capture.status < 300 || capture.status >= 400
			if !pageStatus || !strings.HasPrefix(contentType, "text/html") {
				capture.commit()
				return
			}
			if capture.status >= http.StatusOK && capture.status < http.StatusMultipleChoices && isTopLevelNavigation(r) {
				stamp := server.AssetStamp()
				cookieName := config.InternalName + "_build"
				if previous, err := r.Cookie(cookieName); err == nil && previous.Value != stamp {
					capture.header.Set("Clear-Site-Data", `"cache", "storage"`)
				}
				host := strings.ToLower(strings.TrimSpace(r.Host))
				i2p := strings.HasSuffix(host, ".i2p")
				http.SetCookie(capture, &http.Cookie{Name: cookieName, Value: stamp, Path: "/", MaxAge: 31536000, Secure: !i2p, SameSite: http.SameSiteLaxMode})
			}
			base := strings.TrimRight(cfg.Server.BaseURL, "/")
			prefix := base
			applicationName := strings.TrimSpace(cfg.Application.Name)
			if applicationName == "" {
				applicationName = config.InternalName
			}
			body := capture.body.String()
			tags := `<meta name="build-stamp" content="` + html.EscapeString(server.AssetStamp()) + `"><link rel="manifest" href="` + html.EscapeString(prefix+"/manifest.json") + `"><meta name="theme-color" content="#08c7d9"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent"><meta name="apple-mobile-web-app-title" content="` + html.EscapeString(applicationName) + `"><link rel="apple-touch-icon" href="` + html.EscapeString(prefix+"/static/icons/icon-180.png") + `"><link rel="apple-touch-startup-image" href="` + html.EscapeString(prefix+"/static/splash/iphone-1179x2556.png") + `" media="(device-width: 393px) and (device-height: 852px) and (-webkit-device-pixel-ratio: 3)"><link rel="apple-touch-startup-image" href="` + html.EscapeString(prefix+"/static/splash/iphone-1284x2778.png") + `" media="(device-width: 428px) and (device-height: 926px) and (-webkit-device-pixel-ratio: 3)"><link rel="icon" type="image/png" sizes="32x32" href="` + html.EscapeString(prefix+"/static/icons/favicon-32.png") + `"><link rel="icon" type="image/png" sizes="16x16" href="` + html.EscapeString(prefix+"/static/icons/favicon-16.png") + `">`
			if !strings.Contains(body, "/static/js/app.js") {
				tags += `<script defer src="` + html.EscapeString(prefix+"/static/js/app.js?v="+server.AssetStamp()) + `"></script>`
			}
			if index := strings.Index(strings.ToLower(body), "</head>"); index >= 0 && !strings.Contains(body, `rel="manifest"`) {
				body = body[:index] + tags + body[index:]
			}
			controls := `<section id="pwa-controls" class="pwa-controls" aria-label="Application availability"><span id="offline-indicator" role="status" aria-atomic="true" hidden></span><button id="pwa-update" type="button" hidden>Update now</button></section>`
			if index := strings.LastIndex(strings.ToLower(body), "</body>"); index >= 0 && !strings.Contains(body, `id="pwa-controls"`) {
				body = body[:index] + controls + body[index:]
			}
			if variant := capture.header.Get("X-Offline-Variant"); variant != "" {
				capture.header.Set("Vary", "Cookie, Accept-Language")
				if index := strings.Index(strings.ToLower(body), "</head>"); index >= 0 {
					meta := `<meta name="offline-variant" content="` + html.EscapeString(variant) + `">`
					body = body[:index] + meta + body[index:]
				}
			}
			stamp := server.AssetStamp()
			hash := sha256.Sum256([]byte(stamp + "\x00" + body))
			etag := `"` + hex.EncodeToString(hash[:]) + `"`
			capture.header.Set("ETag", etag)
			cacheControl := capture.header.Get("Cache-Control")
			if strings.HasPrefix(cacheControl, "private") {
				capture.header.Set("Cache-Control", "private, no-store")
			} else {
				capture.header.Set("Cache-Control", "no-store")
			}
			capture.header.Del("Content-Length")
			if r.Header.Get("If-None-Match") == etag {
				capture.status = http.StatusNotModified
				capture.commitBody(nil)
				return
			}
			capture.commitBody([]byte(body))
		})
	}
}

func isTopLevelNavigation(r *http.Request) bool {
	destination := r.Header.Get("Sec-Fetch-Dest")
	mode := r.Header.Get("Sec-Fetch-Mode")
	return destination == "" && mode == "" || destination == "document" && mode == "navigate"
}

type pwaCapture struct {
	target http.ResponseWriter
	header http.Header
	body   strings.Builder
	status int
}

func (w *pwaCapture) Header() http.Header { return w.header }

func (w *pwaCapture) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *pwaCapture) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (w *pwaCapture) commit() {
	w.commitBody([]byte(w.body.String()))
}

func (w *pwaCapture) commitBody(body []byte) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.target.WriteHeader(w.status)
	_, _ = w.target.Write(body)
}
