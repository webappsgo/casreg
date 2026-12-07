//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/css"
	"github.com/chromedp/cdproto/dom"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
	htmlparser "golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

var adminPassword string

var e2eClientAddressMu sync.Mutex
var e2eClientAddressCounter uint8

var (
	emojiPattern       = regexp.MustCompile(`[\x{1F000}-\x{1FAFF}\x{2600}-\x{27BF}]`)
	titlePattern       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	csrfInputPattern   = regexp.MustCompile(`(?is)<input\b[^>]*\bname=["']csrf_token["'][^>]*>`)
	linkPattern        = regexp.MustCompile(`(?is)<a\b[^>]*\bhref=["']([^"']+)["']`)
	stylePattern       = regexp.MustCompile(`(?is)<link\b[^>]*\brel=["']stylesheet["'][^>]*\bhref=["']([^"']+)["']`)
	scriptPattern      = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc=["']([^"']+)["']`)
	inputPattern       = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	inputNamePattern   = regexp.MustCompile(`(?is)\bname=["']([^"']+)["']`)
	inputValuePattern  = regexp.MustCompile(`(?is)\bvalue=["'][^"']*["']`)
	valueExtract       = regexp.MustCompile(`(?is)\bvalue=["']([^"']+)["']`)
	generatedPassword  = regexp.MustCompile(`(?is)<output[^>]*id="generated-password"[^>]*>([^<]+)</output>`)
	artifactNameFilter = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)
)

func TestE2ESuite(t *testing.T) {
	adminPassword = randomE2ECredential(t)
	baseURL := requiredEnv(t, "E2E_BASE_URL")
	pwaBaseURL := strings.TrimRight(os.Getenv("E2E_BROWSER_BASE_URL"), "/")
	if pwaBaseURL == "" {
		pwaBaseURL = baseURL
	}
	if err := waitForServer(baseURL+"/server/healthz", 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	assertStartupConsole(t)

	t.Run("tier1 SSR public pages and administrator flow", func(t *testing.T) {
		client := newHTTPClient(t)
		for _, page := range []struct {
			path    string
			content string
		}{
			{path: "/", content: "casreg"},
			{path: "/", content: "homepage-search-q"},
			{path: "/search?q=fixture-image", content: "fixture-image"},
			{path: "/images/public/fixture-image", content: "docker pull"},
			{path: "/server/security", content: "Security reporting"},
			{path: "/server/security/policy", content: "Security disclosure policy"},
			{path: "/server/docs", content: "Available documents"},
		} {
			body := getPage(t, client, baseURL+page.path, http.StatusOK)
			assertSSRDocument(t, body, page.content)
			assertAssetsLoad(t, client, baseURL, body)
		}

		setupToken := readSetupToken(t)
		csrfClient := newHTTPClient(t)
		csrfless := postForm(t, csrfClient, baseURL+"/server/administration/setup", url.Values{"username": {"e2e-admin"}, "password": {adminPassword}, "setup_token": {setupToken}})
		if csrfless.StatusCode != http.StatusForbidden {
			_ = csrfless.Body.Close()
			t.Fatalf("setup form without CSRF token returned %d, want 403", csrfless.StatusCode)
		}
		_ = csrfless.Body.Close()
		jar, _ := cookiejar.New(nil)
		adminClient := &http.Client{Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
		setupHTML := getPage(t, adminClient, baseURL+"/server/administration/setup", http.StatusOK)
		csrf := csrfFromHTML(t, setupHTML)
		form := url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}}
		response := postForm(t, adminClient, baseURL+"/server/administration/setup", form)
		if response.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(response.Body)
			_ = response.Body.Close()
			t.Fatalf("setup token response = %d, body %s", response.StatusCode, body)
		}
		setupHTML = readResponseBody(t, response)
		passwordMatch := generatedPassword.FindStringSubmatch(setupHTML)
		if len(passwordMatch) != 2 {
			t.Fatal("setup did not disclose the generated administrator password")
		}
		adminPassword = html.UnescapeString(passwordMatch[1])
		csrf = csrfFromHTML(t, setupHTML)
		response = postForm(t, adminClient, baseURL+"/server/administration/setup/account", url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}, "username": {"e2e-admin"}, "email": {"e2e-admin@example.test"}})
		setupHTML = readResponseBody(t, response)
		if response.StatusCode != http.StatusOK || !strings.Contains(setupHTML, "Step 2 of 6") {
			t.Fatalf("create admin response = %d, body %s", response.StatusCode, setupHTML)
		}
		csrf = csrfFromHTML(t, setupHTML)
		response = postForm(t, adminClient, baseURL+"/server/administration/setup/token", url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}})
		setupHTML = readResponseBody(t, response)
		if response.StatusCode != http.StatusOK || !strings.Contains(setupHTML, "One-time API token") {
			t.Fatalf("create API token response = %d, body %s", response.StatusCode, setupHTML)
		}
		csrf = csrfFromHTML(t, setupHTML)
		response = postForm(t, adminClient, baseURL+"/server/administration/setup/token", url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}, "acknowledge_token": {"on"}})
		setupHTML = readResponseBody(t, response)
		if response.StatusCode != http.StatusOK || !strings.Contains(setupHTML, "Step 3 of 6") {
			t.Fatalf("acknowledge API token response = %d, body %s", response.StatusCode, setupHTML)
		}
		csrf = csrfFromHTML(t, setupHTML)
		response = postForm(t, adminClient, baseURL+"/server/administration/setup/config", url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}, "application_name": {"casreg"}, "domain": {"https://app.localhost:64580"}, "mode": {"development"}, "timezone": {"UTC"}})
		setupHTML = readResponseBody(t, response)
		if response.StatusCode != http.StatusOK || !strings.Contains(setupHTML, "Step 4 of 6") {
			t.Fatalf("save configuration response = %d, body %s", response.StatusCode, setupHTML)
		}
		csrf = csrfFromHTML(t, setupHTML)
		response = postForm(t, adminClient, baseURL+"/server/administration/setup/security", url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}})
		setupHTML = readResponseBody(t, response)
		if response.StatusCode != http.StatusOK || !strings.Contains(setupHTML, "Step 5 of 6") {
			t.Fatalf("save security response = %d, body %s", response.StatusCode, setupHTML)
		}
		csrf = csrfFromHTML(t, setupHTML)
		response = postForm(t, adminClient, baseURL+"/server/administration/setup/services", url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}})
		setupHTML = readResponseBody(t, response)
		if response.StatusCode != http.StatusOK || !strings.Contains(setupHTML, "Step 6 of 6") {
			t.Fatalf("save services response = %d, body %s", response.StatusCode, setupHTML)
		}
		csrf = csrfFromHTML(t, setupHTML)
		response = postForm(t, adminClient, baseURL+"/server/administration/setup/complete", url.Values{"csrf_token": {csrf}, "setup_token": {setupToken}})
		if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/administration" {
			body, _ := io.ReadAll(response.Body)
			_ = response.Body.Close()
			t.Fatalf("setup completion = %d, Location %q, body %s", response.StatusCode, response.Header.Get("Location"), body)
		}
		_ = response.Body.Close()
		if err := os.Remove(requiredEnv(t, "E2E_SETUP_TOKEN_FILE")); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remove one-time test setup token: %v", err)
		}

		loginHTML := getPage(t, adminClient, baseURL+"/server/auth/login", http.StatusOK)
		csrf = csrfFromHTML(t, loginHTML)
		invalidPassword := randomE2ECredential(t)
		wrong := url.Values{"csrf_token": {csrf}, "username": {"e2e-admin"}, "password": {invalidPassword}}
		wrongResponse := postForm(t, adminClient, baseURL+"/server/auth/login", wrong)
		wrongBody, _ := io.ReadAll(wrongResponse.Body)
		_ = wrongResponse.Body.Close()
		if wrongResponse.StatusCode != http.StatusUnauthorized {
			t.Fatalf("wrong-password login status = %d, want 401", wrongResponse.StatusCode)
		}
		unknownHTML := getPage(t, adminClient, baseURL+"/server/auth/login", http.StatusOK)
		unknown := url.Values{"csrf_token": {csrfFromHTML(t, unknownHTML)}, "username": {"no-such-admin"}, "password": {invalidPassword}}
		unknownResponse := postForm(t, adminClient, baseURL+"/server/auth/login", unknown)
		unknownBody, _ := io.ReadAll(unknownResponse.Body)
		_ = unknownResponse.Body.Close()
		if unknownResponse.StatusCode != http.StatusUnauthorized || !bytes.Equal(wrongBody, unknownBody) || bytes.Contains(wrongBody, []byte("e2e-admin")) {
			t.Fatalf("invalid admin credentials disclose account state: existing=%d unknown=%d", wrongResponse.StatusCode, unknownResponse.StatusCode)
		}

		loginHTML = getPage(t, adminClient, baseURL+"/server/auth/login", http.StatusOK)
		valid := url.Values{"csrf_token": {csrfFromHTML(t, loginHTML)}, "username": {"e2e-admin"}, "password": {adminPassword}}
		loginResponse := postForm(t, adminClient, baseURL+"/server/auth/login", valid)
		if loginResponse.StatusCode != http.StatusSeeOther || loginResponse.Header.Get("Location") != "/server/administration" {
			t.Fatalf("valid administrator login = %d, Location %q", loginResponse.StatusCode, loginResponse.Header.Get("Location"))
		}
		_ = loginResponse.Body.Close()
		dashboard := getPage(t, adminClient, baseURL+"/server/administration", http.StatusOK)
		assertSSRDocument(t, dashboard, "Overview")
		if !strings.Contains(dashboard, "Signed in as e2e-admin") {
			t.Fatal("authenticated administrator name is missing from the dashboard")
		}
		csrf = csrfFromHTML(t, dashboard)
		logoutResponse := postForm(t, adminClient, baseURL+"/server/auth/logout", url.Values{"csrf_token": {csrf}})
		if logoutResponse.StatusCode != http.StatusSeeOther {
			t.Fatalf("logout status = %d, want 303", logoutResponse.StatusCode)
		}
		_ = logoutResponse.Body.Close()
		unauthorized := getRedirect(t, adminClient, baseURL+"/server/administration")
		if unauthorized != "/server/auth/login" {
			t.Fatalf("admin route after logout redirected to %q", unauthorized)
		}
	})

	t.Run("tier2 no-JavaScript public search and administrator login", func(t *testing.T) {
		ctx, cancel := newBrowser(t)
		t.Cleanup(cancel)
		installFailureArtifactCapture(t, ctx, false)
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true})
			return err
		})); err != nil {
			t.Fatalf("disable page JavaScript: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/search"), chromedp.SendKeys(chromedp.CSS(`#query`), "fixture-image"), chromedp.Click(chromedp.CSS(`form[action="/search"] button[type="submit"]`)), chromedp.WaitVisible(chromedp.CSS(`a[href="/images/public/fixture-image"]`)), chromedp.WaitReady("html")); err != nil {
			t.Fatalf("no-JavaScript search form failed: %v", err)
		}
		searchHTML, err := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(searchHTML, "fixture-image") {
			t.Fatal("no-JavaScript search result is missing the seeded image")
		}
		if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS(`a[href="/images/public/fixture-image"]`)), chromedp.WaitVisible(chromedp.CSS("main")), chromedp.WaitReady("html")); err != nil {
			t.Fatalf("no-JavaScript image detail navigation failed: %v", err)
		}
		detailHTML, err := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(detailHTML, "docker pull") || !strings.Contains(detailHTML, "fixture-image") {
			t.Fatal("no-JavaScript image detail does not show the pull reference")
		}

		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/server/auth/login"), chromedp.SendKeys(chromedp.CSS(`input[name="username"]`), "e2e-admin"), chromedp.SendKeys(chromedp.CSS(`input[name="password"]`), adminPassword), chromedp.Click(chromedp.CSS(`.section-card form button[type="submit"]`)), chromedp.WaitVisible(chromedp.CSS(`nav.admin-navigation`))); err != nil {
			t.Fatalf("no-JavaScript administrator login failed: %v", err)
		}
		adminHTML, err := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(adminHTML, "Overview") || !strings.Contains(adminHTML, "Signed in as e2e-admin") {
			t.Fatal("no-JavaScript administrator login did not reach the dashboard")
		}
		if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS(`details.profile-menu > summary`)), chromedp.WaitVisible(chromedp.CSS(`form[action="/server/auth/logout"] button[type="submit"]`)), chromedp.Click(chromedp.CSS(`form[action="/server/auth/logout"] button[type="submit"]`)), chromedp.WaitVisible(chromedp.CSS(`form[action="/server/auth/login"] input[name="username"]`))); err != nil {
			t.Fatalf("no-JavaScript administrator logout failed: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/server/administration"), chromedp.WaitVisible(chromedp.CSS(`form[action="/server/auth/login"] input[name="username"]`))); err != nil {
			t.Fatal(err)
		}
		currentURL, err := chromedp.Run(ctx, chromedp.Location())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(currentURL, "/server/auth/login") {
			t.Fatalf("no-JavaScript protected route after logout ended at %q", currentURL)
		}
	})

	t.Run("toast controls and no-JavaScript flash feedback", func(t *testing.T) {
		ctx, cancel := newBrowser(t)
		t.Cleanup(cancel)
		installFailureArtifactCapture(t, ctx, false)
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL)); err != nil {
			t.Fatalf("navigate to the homepage: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.WaitReady("html")); err != nil {
			t.Fatalf("wait for the homepage: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`typeof window.showToast === "function"`)); err != nil {
			t.Fatalf("load toast implementation: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](`window.showToast("keyboard dismissal", "error")`)); err != nil {
			t.Fatalf("show error toast: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.dispatchEvent(new KeyboardEvent("keydown", {key: "Escape"}))`)); err != nil {
			t.Fatalf("dispatch Escape key: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelector("#toast-container .toast-error") === null`)); err != nil {
			t.Fatalf("Escape did not dismiss the top toast: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const container = document.getElementById("toast-container"); container.dataset.toastDuration = "1"; container.style.setProperty("--toast-duration", "1s"); return true; })()`)); err != nil {
			t.Fatalf("set the toast test duration: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](`window.showToast("timer dismissal", "info")`)); err != nil {
			t.Fatalf("show timed toast: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelector("#toast-container .toast-info") === null`)); err != nil {
			t.Fatalf("configured toast timer did not dismiss the toast: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const container = document.getElementById("toast-container"); container.dataset.toastDuration = "30"; container.style.setProperty("--toast-duration", "30s"); window.dismissAllToasts(); window.__toastIDs = Array.from({length: 6}, (_, index) => window.showToast("queued-" + (index + 1), "info")); return true; })()`)); err != nil {
			t.Fatalf("seed queued toasts: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelectorAll("#toast-container .toast-info").length === 5 && !document.querySelector("#toast-container").textContent.includes("queued-6")`)); err != nil {
			t.Fatalf("toast queue did not cap visible items at five: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { window.dismissToast(window.__toastIDs[0]); return true; })()`)); err != nil {
			t.Fatalf("dismiss the oldest queued toast: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelectorAll("#toast-container .toast-info").length === 5 && document.querySelector("#toast-container").textContent.includes("queued-6")`)); err != nil {
			t.Fatalf("queued toast did not appear when space became available: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS("#toast-container .toast-close"))); err != nil {
			t.Fatalf("close a toast using its dismiss button: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`!document.querySelector("#toast-container").textContent.includes("queued-6")`)); err != nil {
			t.Fatalf("close button did not dismiss the toast: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { window.dismissAllToasts(); return true; })()`)); err != nil {
			t.Fatalf("clear toast queue before the no-JavaScript check: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](`window.showToast("persistent error", "error")`)); err != nil {
			t.Fatalf("show a persistent error toast: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Sleep(1200*time.Millisecond)); err != nil {
			t.Fatalf("wait past the configured success toast duration: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelector("#toast-container .toast-error") !== null`)); err != nil {
			t.Fatalf("error toast auto-dismissed: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { window.dismissAllToasts(); const container = document.getElementById("toast-container"); container.dataset.toastDuration = "1"; container.style.setProperty("--toast-duration", "1s"); return true; })()`)); err != nil {
			t.Fatalf("start the hover-pause toast: %v", err)
		}
		if err := moveMouseTo(ctx, 0, 0); err != nil {
			t.Fatalf("move the pointer away before showing a toast: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { window.showToast("paused timer", "info"); document.querySelector("#toast-container .toast-info").dispatchEvent(new MouseEvent("mouseenter")); return true; })()`)); err != nil {
			t.Fatalf("show the hover-pause toast: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Sleep(1200*time.Millisecond)); err != nil {
			t.Fatalf("wait while the toast timer is paused: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelector("#toast-container .toast-info") !== null`)); err != nil {
			t.Fatalf("hover did not pause the toast timer: %v", err)
		}
		if err := moveMouseToNode(ctx, "#toast-container .toast-info"); err != nil {
			t.Fatalf("move the pointer over the paused toast: %v", err)
		}
		if err := moveMouseTo(ctx, 0, 0); err != nil {
			t.Fatalf("resume the toast timer after hover: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelector("#toast-container .toast-info") === null`)); err != nil {
			t.Fatalf("toast timer did not resume after hover: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[string](`window.showToast("click dismiss", "info")`)); err != nil {
			t.Fatalf("show a click-to-dismiss toast: %v", err)
		}
		clicked, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => { const toast = document.querySelector("#toast-container .toast-info"); if (!toast) return false; toast.click(); return true; })()`))
		if err != nil || !clicked {
			t.Fatalf("dispatch a toast body click: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.querySelector("#toast-container .toast-info") === null`)); err != nil {
			t.Fatalf("clicking the toast body did not dismiss it: %v", err)
		}

		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-reduced-motion", Value: "no-preference"}}})
			return err
		})); err != nil {
			t.Fatalf("set deterministic toast animation preference: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true})
			return err
		})); err != nil {
			t.Fatalf("disable JavaScript for flash fallback: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.SetCookie, network.SetCookieParams{Name: "casreg_flash", Value: "success", URL: baseURL + "/"})
			return err
		})); err != nil {
			t.Fatalf("seed a one-use flash cookie: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL)); err != nil {
			t.Fatalf("navigate to render the flash fallback: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.WaitVisible(chromedp.CSS(".flash-message"))); err != nil {
			t.Fatalf("no-JavaScript flash was not rendered: %v", err)
		}
		if err := waitForComputedStyle(ctx, ".flash-message", "visibility", "hidden", 10*time.Second); err != nil {
			t.Fatalf("no-JavaScript flash did not render and fade: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL)); err != nil {
			t.Fatalf("navigate after consuming the flash: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.WaitReady("html")); err != nil {
			t.Fatalf("wait for the page after consuming the flash: %v", err)
		}
		if err := waitForNodePresence(ctx, ".flash-message", false); err != nil {
			t.Fatalf("flash cookie was not consumed exactly once: %v", err)
		}
	})

	t.Run("tier3 full-browser crawl, themes, responsive layout, and assets", func(t *testing.T) {
		ctx, cancel := newMonitoredBrowser(t)
		t.Cleanup(cancel)
		installFailureArtifactCapture(t, ctx, true)
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true})
			return err
		})); err != nil {
			t.Fatalf("disable JavaScript for the server-rendered page conformance crawl: %v", err)
		}
		if err := crawlInternalPages(t, ctx, baseURL); err != nil {
			t.Fatal(err)
		}
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: false})
			return err
		})); err != nil {
			t.Fatalf("enable JavaScript after the server-rendered conformance crawl: %v", err)
		}

		dark := renderedThemeColor(t, ctx, baseURL, "dark")
		light := renderedThemeColor(t, ctx, baseURL, "light")
		if dark == light {
			t.Fatalf("dark and light themes resolve to the same computed background: %q", dark)
		}
		auto := renderedThemeColor(t, ctx, baseURL, "auto")
		if auto != light {
			t.Fatalf("auto theme background = %q under a light system preference, want %q", auto, light)
		}
		graphiqlThemes := make(map[string]struct {
			Background string `json:"background"`
			Primary    string `json:"primary"`
			Editor     string `json:"editor"`
		})
		for _, theme := range []string{"dark", "light", "auto"} {
			_ = renderedThemeColor(t, ctx, baseURL, theme)
			if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/server/docs/graphql"), chromedp.WaitVisible(chromedp.CSS("#graphiql .graphiql-container")), chromedp.WaitVisible(chromedp.CSS("#graphiql .CodeMirror"))); err != nil {
				t.Fatalf("render GraphiQL in %s theme: %v", theme, err)
			}
			styles, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Background string `json:"background"`
				Primary    string `json:"primary"`
				Editor     string `json:"editor"`
			}](`(() => {
				const root = document.querySelector('#graphiql .graphiql-container');
				const editor = document.querySelector('#graphiql .CodeMirror');
				return {
					background: getComputedStyle(root).backgroundColor,
					primary: getComputedStyle(root).getPropertyValue('--color-primary').trim(),
					editor: getComputedStyle(editor).backgroundColor,
				};
			})()`))
			if err != nil {
				t.Fatalf("read GraphiQL %s theme colors: %v", theme, err)
			}
			graphiqlThemes[theme] = styles
		}
		if graphiqlThemes["dark"].Primary == graphiqlThemes["light"].Primary || graphiqlThemes["dark"].Editor == graphiqlThemes["light"].Editor {
			t.Fatalf("GraphiQL palettes do not change with the site theme: dark=%+v light=%+v", graphiqlThemes["dark"], graphiqlThemes["light"])
		}
		if graphiqlThemes["auto"] != graphiqlThemes["light"] {
			t.Fatalf("automatic GraphiQL colors = %+v under a light system preference, want %+v", graphiqlThemes["auto"], graphiqlThemes["light"])
		}
		swaggerThemes := make(map[string]struct {
			Background string `json:"background"`
			Primary    string `json:"primary"`
			Operations int    `json:"operations"`
		})
		for _, theme := range []string{"dark", "light", "auto"} {
			_ = renderedThemeColor(t, ctx, baseURL, theme)
			if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/server/docs/swagger")); err != nil {
				t.Fatalf("render Swagger UI in %s theme: %v", theme, err)
			}
			if _, err := chromedp.Run(ctx, chromedp.Poll[int]("document.querySelectorAll('#swagger-ui .opblock').length")); err != nil {
				text, _ := chromedp.Run(ctx, chromedp.Text(chromedp.CSS("#swagger-ui")))
				t.Fatalf("Swagger UI did not render API operations in %s theme: %v (%q); browser failures: %s", theme, err, text, strings.Join(browserFailures(ctx), "; "))
			}
			styles, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
				Background string `json:"background"`
				Primary    string `json:"primary"`
				Operations int    `json:"operations"`
			}](`(() => {
				const root = document.querySelector('#swagger-ui .swagger-ui');
				return {
					background: getComputedStyle(root).backgroundColor,
					primary: getComputedStyle(root).getPropertyValue('--color-primary').trim(),
					operations: document.querySelectorAll('#swagger-ui .opblock').length,
				};
			})()`))
			if err != nil {
				t.Fatalf("read Swagger %s theme colors: %v", theme, err)
			}
			swaggerThemes[theme] = styles
		}
		if swaggerThemes["dark"].Primary == swaggerThemes["light"].Primary || swaggerThemes["dark"].Operations == 0 {
			t.Fatalf("Swagger palette or operations are missing: dark=%+v light=%+v", swaggerThemes["dark"], swaggerThemes["light"])
		}
		if swaggerThemes["auto"] != swaggerThemes["light"] {
			t.Fatalf("automatic Swagger colors = %+v under a light system preference, want %+v", swaggerThemes["auto"], swaggerThemes["light"])
		}
		if err := chromedp.Do(ctx, chromedp.EmulateViewport(375, 812), chromedp.Navigate(baseURL+"/")); err != nil {
			t.Fatalf("render public page at mobile viewport: %v", err)
		}
		var mobile struct {
			Overflow    bool     `json:"overflow"`
			NavLinks    int      `json:"navLinks"`
			Overflowing []string `json:"overflowing"`
		}
		mobile, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Overflow    bool     `json:"overflow"`
			NavLinks    int      `json:"navLinks"`
			Overflowing []string `json:"overflowing"`
		}](`(() => ({
			overflow: document.documentElement.scrollWidth > window.innerWidth,
			navLinks: document.querySelectorAll('header nav a').length,
			overflowing: Array.from(document.body.querySelectorAll('*')).filter(element => {
				const rect = element.getBoundingClientRect();
				return rect.right > window.innerWidth + 1 && !['fixed', 'absolute'].includes(getComputedStyle(element).position);
			}).slice(0, 10).map(element => element.tagName.toLowerCase() + '.' + String(element.className).replaceAll(' ', '.') + ' ' + Math.round(element.getBoundingClientRect().left) + '..' + Math.round(element.getBoundingClientRect().right)),
		}))()`))
		if err != nil {
			t.Fatal(err)
		}
		if mobile.Overflow || mobile.NavLinks < 2 {
			t.Fatalf("mobile page layout invalid: horizontal overflow=%t navigation links=%d overflowing elements=%v", mobile.Overflow, mobile.NavLinks, mobile.Overflowing)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/server/auth/login"), chromedp.SendKeys(chromedp.CSS(`input[name="username"]`), "e2e-admin"), chromedp.SendKeys(chromedp.CSS(`input[name="password"]`), adminPassword), chromedp.Click(chromedp.CSS(`.section-card form button[type="submit"]`)), chromedp.WaitVisible(chromedp.CSS(`nav.admin-navigation`))); err != nil {
			t.Fatalf("full-browser administrator login failed: %v", err)
		}
		dashboardHTML, err := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(dashboardHTML, "Overview") {
			t.Fatal("full-browser administrator login did not render the dashboard")
		}
		notificationCenterURL := baseURL + "/server/administration/e2e-admin/notifications"
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.SetBypassServiceWorker, network.SetBypassServiceWorkerParams{Bypass: true})
			return err
		})); err != nil {
			t.Fatalf("bypass the service worker while testing the administrator notification page: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(notificationCenterURL)); err != nil {
			t.Fatalf("render administrator notification center: %v", err)
		}
		waitCtx, cancelWait := context.WithTimeout(ctx, 5*time.Second)
		waitErr := chromedp.Do(waitCtx, chromedp.WaitVisible(chromedp.CSS("details.notification-bell[data-notification-ws]")))
		cancelWait()
		if waitErr != nil {
			pageHTML, pageErr := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
			if pageErr != nil {
				t.Fatalf("render administrator notification center: wait for bell: %v; inspect page: %v", waitErr, pageErr)
			}
			t.Fatalf("render administrator notification center: wait for bell: %v; current URL=%s page=%s", waitErr, notificationCenterURL, pageHTML)
		}
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.SetBypassServiceWorker, network.SetBypassServiceWorkerParams{Bypass: false})
			return err
		})); err != nil {
			t.Fatalf("restore the service worker after notification page testing: %v", err)
		}
		var notificationUI struct {
			OnlineUsernames string `json:"onlineUsernames"`
			HasSessionData  bool   `json:"hasSessionData"`
			WebSocketPath   string `json:"webSocketPath"`
		}
		notificationUI, err = chromedp.Run(ctx, chromedp.Evaluate[struct {
			OnlineUsernames string `json:"onlineUsernames"`
			HasSessionData  bool   `json:"hasSessionData"`
			WebSocketPath   string `json:"webSocketPath"`
		}](`(() => ({
			onlineUsernames: document.querySelector('.online-admins-list')?.textContent.trim() || '',
			hasSessionData: /(?:session|device|last activity|\bIP\b)/i.test(document.querySelector('.online-admins')?.textContent || ''),
			webSocketPath: document.querySelector('details.notification-bell').dataset.notificationWs,
		}))()`))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(notificationUI.OnlineUsernames, "e2e-admin") || notificationUI.HasSessionData || notificationUI.WebSocketPath != "/server/administration/e2e-admin/notifications/ws" {
			t.Fatalf("administrator notification header contract mismatch: %+v", notificationUI)
		}
		if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS("details.notification-bell > summary")), chromedp.KeyEvent("\u001b")); err != nil {
			t.Fatalf("open and close administrator notification disclosure: %v", err)
		}
		closed, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`!document.querySelector('details.notification-bell').open && document.activeElement.matches('details.notification-bell > summary')`))
		if err != nil || !closed {
			t.Fatalf("Escape did not close the notification disclosure and restore focus: closed=%t err=%v", closed, err)
		}
		for _, viewport := range [][2]int{{320, 720}, {375, 812}, {768, 1024}, {1024, 768}, {1440, 900}} {
			if err := chromedp.Do(ctx, chromedp.EmulateViewport(int64(viewport[0]), int64(viewport[1]))); err != nil {
				t.Fatalf("set notification viewport %dx%d: %v", viewport[0], viewport[1], err)
			}
			overflow, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.documentElement.scrollWidth > window.innerWidth`))
			if err != nil || overflow {
				overflowing, detailErr := chromedp.Run(ctx, chromedp.Evaluate[[]string](`Array.from(document.body.querySelectorAll('*')).filter(element => { const rect = element.getBoundingClientRect(); return rect.right > window.innerWidth + 1; }).slice(0, 10).map(element => { const rect = element.getBoundingClientRect(); return element.tagName.toLowerCase() + '.' + String(element.className).replaceAll(' ', '.') + ' ' + Math.round(rect.left) + '..' + Math.round(rect.right) + ' ' + getComputedStyle(element).position; })`))
				t.Fatalf("administrator notification page overflows at %dx%d: overflow=%t err=%v elements=%v details_err=%v", viewport[0], viewport[1], overflow, err, overflowing, detailErr)
			}
		}
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: true})
			return err
		})); err != nil {
			t.Fatalf("disable JavaScript for the authenticated page conformance crawl: %v", err)
		}
		if err := crawlInternalPages(t, ctx, baseURL); err != nil {
			t.Fatal(err)
		}
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetScriptExecutionDisabled, emulation.SetScriptExecutionDisabledParams{Value: false})
			return err
		})); err != nil {
			t.Fatalf("enable JavaScript after the authenticated page conformance crawl: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/server/administration")); err != nil {
			t.Fatalf("return to admin dashboard before logout: %v", err)
		}
		logoutSelector := `form[action="/server/auth/logout"] button[type="submit"]`
		if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS("details.profile-menu > summary"))); err != nil {
			t.Fatalf("open administrator profile menu before logout: %v", err)
		}
		logoutWaitCtx, cancelLogoutWait := context.WithTimeout(ctx, 5*time.Second)
		logoutWaitErr := chromedp.Do(logoutWaitCtx, chromedp.WaitVisible(chromedp.CSS(logoutSelector)))
		cancelLogoutWait()
		if logoutWaitErr != nil {
			currentURL, urlErr := chromedp.Run(ctx, chromedp.Location())
			pageHTML, pageErr := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
			t.Fatalf("logout control unavailable: wait=%v url=%s url_err=%v page_err=%v page=%s", logoutWaitErr, currentURL, urlErr, pageErr, pageHTML)
		}
		if err := chromedp.Do(ctx, chromedp.Click(`form[action="/server/auth/logout"] button[type="submit"]`)); err != nil {
			t.Fatalf("full-browser administrator logout failed: %v", err)
		}

		if failures := browserFailures(ctx); len(failures) != 0 {
			t.Fatalf("browser console or asset/XHR failures: %s", strings.Join(failures, "; "))
		}
	})

	t.Run("contact form axe accessibility includes the honeypot", func(t *testing.T) {
		axeSource, err := os.ReadFile("vendor/axe.min.js")
		if err != nil {
			t.Fatalf("read pinned axe-core source: %v", err)
		}
		ctx, cancel := newMonitoredBrowser(t)
		defer cancel()
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/server/contact?type=privacy"), chromedp.WaitVisible(chromedp.CSS("#contact-website"))); err != nil {
			t.Fatalf("open contact form for accessibility scan: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[chromedp.Void](string(axeSource))); err != nil {
			t.Fatalf("inject pinned axe-core without excluding the honeypot: %v", err)
		}
		type axeViolation struct {
			ID          string   `json:"id"`
			Impact      string   `json:"impact"`
			Description string   `json:"description"`
			Targets     []string `json:"targets"`
		}
		var violations []axeViolation
		scan := `(async () => {
			const result = await axe.run(document);
			return result.violations.map(({id, impact, description, nodes}) => ({
				id,
				impact,
				description,
				targets: nodes.flatMap(node => node.target)
			}));
		})()`
		violations, err = chromedp.Run(ctx, chromedp.Evaluate[[]axeViolation](scan, chromedp.EvalAwaitPromise))
		if err != nil {
			t.Fatalf("run axe-core on the contact page: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("contact page has axe-core violations including the honeypot: %+v", violations)
		}
	})

	t.Run("themed error pages", func(t *testing.T) {
		client := newHTTPClient(t)
		body := getPage(t, client, baseURL+"/e2e-unknown-route", http.StatusNotFound)
		assertThemedError(t, body, "404")
		assertPageConformance(t, baseURL+"/e2e-unknown-route", body)

		operatorToken := readOperatorToken(t)
		ctx, cancel := newMonitoredBrowser(t)
		defer cancel()
		installFailureArtifactCapture(t, ctx, false)
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.SetCookie, network.SetCookieParams{Name: "theme", Value: "dark", URL: baseURL})
			return err
		})); err != nil {
			t.Fatalf("set deterministic error-page theme: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Authorization": "Bearer " + operatorToken}})
			return err
		}), chromedp.Navigate(baseURL+"/debug/error500")); err != nil {
			t.Fatalf("open debug 500 route: %v", err)
		}
		errorHTML, err := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err != nil {
			t.Fatal(err)
		}
		assertThemedError(t, errorHTML, "500")
		assertPageConformance(t, baseURL+"/debug/error500", errorHTML)
		if strings.Contains(strings.ToLower(errorHTML), "goroutine") || strings.Contains(strings.ToLower(errorHTML), "panic:") {
			t.Fatal("500 page exposed a stack trace")
		}
	})

	t.Run("submit controls lock, restore, and preserve action state", func(t *testing.T) {
		ctx, cancel := newBrowser(t)
		defer cancel()
		if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/search")); err != nil {
			t.Fatalf("load shared submit behavior: %v", err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Poll[bool]("typeof window.setSubmitBusy === 'function'")); err != nil {
			t.Fatalf("wait for shared submit behavior: %v", err)
		}
		state, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(() => {
  const form = document.createElement("form");
  form.method = "post";
  const button = document.createElement("button");
  button.type = "submit";
  button.textContent = "Save";
  button.dataset.loadingText = "Saving...";
  form.append(button);
  const input = document.createElement("input");
  input.type = "submit";
  input.name = "intent";
  input.value = "publish";
  input.dataset.loadingText = "Publishing...";
  form.append(input);
  document.body.append(form);
  const inputWidth = input.getBoundingClientRect().width;
  let submits = 0;
  form.addEventListener("submit", event => { submits++; event.preventDefault(); });
  button.click();
  const busy = button.getAttribute("aria-busy") === "true" && button.textContent === "Saving..." && form.dataset.submitting === "true";
  const inputWrapper = input.parentElement;
  const inputKeepsValue = input.value === "publish";
  const inputLabel = input.getAttribute("aria-label") === "Publishing...";
  const inputWrapperBusy = inputWrapper.classList.contains("submit-input-wrap") && inputWrapper.getAttribute("aria-busy") === "true";
  const inputLoadingText = getComputedStyle(inputWrapper, "::after").content === '"Publishing..."';
  const inputSubmittedValue = new FormData(form, input).get("intent") === "publish";
  const inputWidthStable = input.getBoundingClientRect().width === inputWidth;
  const inputBusy = inputKeepsValue && inputLabel && inputWrapperBusy && inputLoadingText && inputSubmittedValue;
  button.click();
  const duplicateBlocked = submits === 1;
  window.setSubmitBusy(form, false);
  const restored = button.textContent === "Save" && !button.hasAttribute("aria-busy") && !form.dataset.submitting;
  const inputRestoredValue = input.value === "publish";
  const inputRestoredLabel = !input.hasAttribute("aria-label");
  const inputWrapperReady = !inputWrapper.hasAttribute("aria-busy");
  const inputRestored = inputRestoredValue && inputRestoredLabel && inputWrapperReady;
  window.setSubmitBusy(form, true);
  window.dispatchEvent(new PageTransitionEvent("pageshow", {persisted: true}));
  const bfcacheReady = button.textContent === "Save" && !button.hasAttribute("aria-busy") && !form.dataset.submitting;
  const dialog = document.createElement("form");
  dialog.method = "dialog";
  document.body.append(dialog);
  dialog.dispatchEvent(new Event("submit", {bubbles: true, cancelable: true}));
  const dialogExempt = !dialog.dataset.submitting;
  return JSON.stringify({busy, inputBusy, inputKeepsValue, inputLabel, inputWrapperBusy, inputLoadingText, inputSubmittedValue, inputWidthStable, duplicateBlocked, restored, inputRestored, inputRestoredValue, inputRestoredLabel, inputWrapperReady, bfcacheReady, dialogExempt});
})()`))
		if err != nil {
			t.Fatalf("evaluate shared submit behavior: %v", err)
		}
		var result struct {
			Busy                bool `json:"busy"`
			InputBusy           bool `json:"inputBusy"`
			InputKeepsValue     bool `json:"inputKeepsValue"`
			InputLabel          bool `json:"inputLabel"`
			InputWrapperBusy    bool `json:"inputWrapperBusy"`
			InputLoadingText    bool `json:"inputLoadingText"`
			InputSubmittedValue bool `json:"inputSubmittedValue"`
			InputWidthStable    bool `json:"inputWidthStable"`
			DuplicateBlocked    bool `json:"duplicateBlocked"`
			Restored            bool `json:"restored"`
			InputRestored       bool `json:"inputRestored"`
			InputRestoredValue  bool `json:"inputRestoredValue"`
			InputRestoredLabel  bool `json:"inputRestoredLabel"`
			InputWrapperReady   bool `json:"inputWrapperReady"`
			BFCacheReady        bool `json:"bfcacheReady"`
			DialogExempt        bool `json:"dialogExempt"`
		}
		if err := json.Unmarshal([]byte(state), &result); err != nil {
			t.Fatalf("decode submit behavior result %q: %v", state, err)
		}
		if !result.Busy || !result.InputBusy || !result.InputWidthStable || !result.DuplicateBlocked || !result.Restored || !result.InputRestored || !result.BFCacheReady || !result.DialogExempt {
			t.Fatalf("submit behavior = %+v", result)
		}
	})

	t.Run("PWA registration and guaranteed offline navigation", func(t *testing.T) {
		ctx, cancel := newBrowser(t)
		t.Cleanup(cancel)
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.ClearBrowserCookies, cdp.Empty{})
			return err
		})); err != nil {
			t.Fatalf("start the public PWA check without cookies from earlier browser cases: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(pwaBaseURL+"/server/about")); err != nil {
			t.Fatalf("open PWA page: %v", err)
		}
		pageVariant, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector('meta[name="offline-variant"]')?.content || ""`))
		if err != nil || !regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`).MatchString(pageVariant) {
			t.Fatalf("eligible public page has no offline variant metadata: variant=%q err=%v", pageVariant, err)
		}
		secure, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`window.isSecureContext && ("serviceWorker" in navigator)`))
		if err != nil || !secure {
			t.Fatalf("check PWA secure context: secure=%t err=%v", secure, err)
		}
		controlled, err := chromedp.Run(ctx, chromedp.Poll[bool](`navigator.serviceWorker.controller !== null`))
		if err != nil || !controlled {
			t.Fatalf("service worker did not control the page: controlled=%t err=%v", controlled, err)
		}
		cacheName, err := chromedp.Run(ctx, chromedp.Evaluate[string](`caches.keys().then(keys => keys.find(key => key.includes("-cache-")) || "")`, chromedp.EvalAwaitPromise))
		if err != nil || cacheName == "" {
			t.Fatalf("find the active versioned service-worker cache: name=%q err=%v", cacheName, err)
		}
		variantSent, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
  const variant = document.querySelector('meta[name="offline-variant"]')?.content || "";
  const worker = navigator.serviceWorker.controller;
  if (!worker || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(variant)) return false;
  worker.postMessage({type:"OFFLINE_VARIANT", variant});
  return true;
})()`))
		if err != nil || !variantSent {
			t.Fatalf("post the active page variant to the service worker: sent=%t err=%v", variantSent, err)
		}
		variantReady, err := chromedp.Run(ctx, chromedp.Poll[bool](`(async () => {
  const cache = await caches.open(`+fmt.Sprintf("%q", cacheName)+`);
  const response = await cache.match(new Request(location.origin + "/__offline/current-variant"));
  return response !== undefined && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(await response.text());
})()`))
		if err != nil || !variantReady {
			t.Fatalf("service worker did not persist the active page variant: ready=%t err=%v", variantReady, err)
		}
		manifestOK, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`fetch("/manifest.json").then(response => response.json()).then(manifest => manifest.display === "standalone" && manifest.icons.some(icon => icon.purpose === "maskable"))`, chromedp.EvalAwaitPromise))
		if err != nil || !manifestOK {
			t.Fatalf("PWA manifest is invalid: valid=%t err=%v", manifestOK, err)
		}
		handoverStarted, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(() => {
	const registration = window.pwaRegistration;
	const dock = document.getElementById("banner-dock");
	if (!registration || !dock || !navigator.serviceWorker.controller) return false;
	const originalMatchMedia = window.matchMedia.bind(window);
	const messages = [];
	try {
	  Object.defineProperty(registration, "waiting", {configurable: true, value: {postMessage: message => messages.push(message.type)}});
	  const completeInstall = () => {
	    const installing = new EventTarget();
	    installing.state = "installed";
	    Object.defineProperty(registration, "installing", {configurable: true, value: installing});
	    registration.dispatchEvent(new Event("updatefound"));
	    installing.dispatchEvent(new Event("statechange"));
	  };
	  window.matchMedia = query => query === "(display-mode: standalone)" ? {matches: false} : originalMatchMedia(query);
	  completeInstall();
	  if (messages.at(-1) !== "SKIP_WAITING" || dock.querySelector("[data-update-banner]")) return false;
	  window.matchMedia = query => query === "(display-mode: standalone)" ? {matches: true} : originalMatchMedia(query);
	  completeInstall();
	  let banner = dock.querySelector("[data-update-banner]");
	  if (!banner || banner.querySelector(".site-banner-text")?.textContent !== dock.dataset.updateAvailable || banner.querySelector("button.btn-primary")?.textContent !== dock.dataset.updateNow || banner.querySelector("button.btn-secondary")?.textContent !== dock.dataset.updateLater) return false;
	  banner.querySelector("button.btn-secondary").click();
	  if (dock.querySelector("[data-update-banner]")) return false;
	  completeInstall();
	  banner = dock.querySelector("[data-update-banner]");
	  if (!banner) return false;
	  sessionStorage.setItem("e2e-pwa-update-reload", "accepted");
	  banner.querySelector("button.btn-primary").click();
	  if (messages.at(-1) !== "SKIP_WAITING") return false;
	  setTimeout(() => navigator.serviceWorker.dispatchEvent(new Event("controllerchange")), 0);
	  return true;
	} catch {
	  return false;
	}
})()`))
		if err != nil {
			t.Fatalf("accept service-worker update: %v", err)
		}
		if !handoverStarted {
			t.Fatal("service-worker update controls were unavailable")
		}
		_, _ = chromedp.Run(ctx, chromedp.Poll[bool](`performance.getEntriesByType("navigation")[0]?.type === "reload"`))
		handedOver, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`sessionStorage.getItem("e2e-pwa-update-reload") === "accepted" && performance.getEntriesByType("navigation")[0]?.type === "reload"`))
		if err != nil || !handedOver {
			t.Fatalf("accepted service-worker update did not reload the page: reloaded=%t err=%v", handedOver, err)
		}
		setNetworkOffline := func(offline bool) {
			t.Helper()
			if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
				_, err := cdp.Call(ctx, target, network.OverrideNetworkState, network.OverrideNetworkStateParams{Offline: offline, Latency: 0, DownloadThroughput: -1, UploadThroughput: -1})
				return err
			})); err != nil {
				t.Fatalf("set browser offline state to %t: %v", offline, err)
			}
		}
		setNetworkOffline(true)
		offlineIndicator, err := chromedp.Run(ctx, chromedp.Poll[bool](`(() => { const indicator = document.getElementById("offline-indicator"); return !navigator.onLine && !indicator.hidden && indicator.textContent === "Offline"; })()`))
		if err != nil || !offlineIndicator {
			t.Fatalf("offline indicator did not follow browser connectivity: visible=%t err=%v", offlineIndicator, err)
		}
		setNetworkOffline(false)
		reconnected, err := chromedp.Run(ctx, chromedp.Poll[bool](`(() => navigator.onLine && document.getElementById("offline-indicator").hidden)()`))
		if err != nil || !reconnected {
			t.Fatalf("offline indicator did not clear after reconnect: hidden=%t err=%v", reconnected, err)
		}
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
  const cache = await caches.open(`+fmt.Sprintf("%q", cacheName)+`);
  const body = new Uint8Array(1024 * 1024);
  for (let index = 0; index < 51; index += 1) {
    await cache.put(new Request(location.origin + "/__offline/quota/" + index), new Response(body, {headers:{"Content-Length":String(body.byteLength), "X-Offline-Stored":String(Date.now())}}));
  }
  return true;
})()`, chromedp.EvalAwaitPromise)); err != nil {
			t.Fatalf("seed service-worker cache quota test: %v", err)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(pwaBaseURL+"/server/about?quota-test=trim")); err != nil {
			t.Fatalf("trigger service-worker cache quota trimming: %v", err)
		}
		quota, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Bytes        int `json:"bytes"`
			QuotaEntries int `json:"quotaEntries"`
		}](`(async () => {
  const name = (await caches.keys()).find(key => key.includes("-cache-"));
  const cache = await caches.open(name);
  const keys = await cache.keys();
  let bytes = 0;
  let quotaEntries = 0;
  for (const key of keys) {
    const response = await cache.match(key);
    bytes += Number(response.headers.get("Content-Length") || 0);
    if (new URL(key.url).pathname.startsWith("/__offline/quota/")) quotaEntries += 1;
  }
  return {bytes, quotaEntries};
})()`))
		if err != nil || quota.Bytes > 50*1024*1024 || quota.QuotaEntries >= 51 {
			t.Fatalf("service-worker cache quota was not trimmed: bytes=%d test entries=%d err=%v", quota.Bytes, quota.QuotaEntries, err)
		}
		cacheCleared, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
  const name = (await caches.keys()).find(key => key.includes("-cache-"));
  if (!name) return false;
  const cache = await caches.open(name);
  for (const key of await cache.keys()) {
    if (new URL(key.url).pathname.endsWith("/__offline/current-variant")) continue;
    await cache.delete(key);
  }
  return true;
})()`, chromedp.EvalAwaitPromise))
		if err != nil || !cacheCleared {
			t.Fatalf("clear page and asset caches before offline test: cleared=%t err=%v", cacheCleared, err)
		}
		staleKey, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(async () => {
  const name = `+fmt.Sprintf("%q", cacheName)+`;
  const cache = await caches.open(name);
  const storedVariant = await cache.match(new Request(location.origin + "/__offline/current-variant"));
  const variant = storedVariant ? await storedVariant.text() : "";
  if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(variant)) throw new Error("active offline variant is unavailable");
  const url = new URL("/server/about?offline-expiry=stale", location.origin);
  const key = new URL("/__offline/" + encodeURIComponent(variant) + url.pathname + url.search, location.origin);
  await cache.put(new Request(key.href), new Response("stale", {headers:{"Content-Length":"5", "X-Offline-Stored":"1", "X-Offline-URL":url.pathname + url.search}}));
  return key.href;
})()`, chromedp.EvalAwaitPromise))
		if err != nil || staleKey == "" {
			t.Fatalf("seed expired offline page cache entry: key=%q err=%v", staleKey, err)
		}
		signalFile := requiredEnv(t, "E2E_OFFLINE_SIGNAL_FILE")
		if err := os.WriteFile(signalFile, []byte("offline\n"), 0o600); err != nil {
			t.Fatalf("request application shutdown for offline browser check: %v", err)
		}
		stoppedFile := requiredEnv(t, "E2E_OFFLINE_STOPPED_FILE")
		deadline := time.Now().Add(20 * time.Second)
		for {
			if _, err := os.Stat(stoppedFile); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("application did not stop before offline browser navigation")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(pwaBaseURL+"/server/about?offline-expiry=stale"), chromedp.WaitVisible(chromedp.CSS("main h1"))); err != nil {
			t.Fatalf("offline navigation did not receive an HTML response: %v", err)
		}
		offlineTitle, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.querySelector("main h1").textContent`))
		if err != nil || offlineTitle != "You are offline" {
			t.Fatalf("offline navigation fallback = %q, err=%v", offlineTitle, err)
		}
		staleRemoved, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`(async () => {
  const name = `+fmt.Sprintf("%q", cacheName)+`;
  const cache = await caches.open(name);
  return (await cache.match(`+fmt.Sprintf("%q", staleKey)+`)) === undefined;
})()`, chromedp.EvalAwaitPromise))
		if err != nil || !staleRemoved {
			t.Fatalf("expired offline page was not evicted: removed=%t err=%v", staleRemoved, err)
		}
	})
}

func waitForComputedStyle(ctx context.Context, selector, property, expected string, timeout time.Duration) error {
	if _, err := chromedp.Call(ctx, css.Enable, cdp.Empty{}); err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		document, err := chromedp.Call(ctx, dom.GetDocument, dom.GetDocumentParams{})
		if err != nil {
			return err
		}
		node, err := chromedp.Call(ctx, dom.QuerySelector, dom.QuerySelectorParams{NodeID: document.Root.NodeID, Selector: selector})
		if err != nil {
			return err
		}
		if node.NodeID != 0 {
			computed, err := chromedp.Call(ctx, css.GetComputedStyleForNode, css.GetComputedStyleForNodeParams{NodeID: node.NodeID})
			if err != nil {
				return err
			}
			for _, item := range computed.ComputedStyle {
				if item.Name == property && item.Value == expected {
					return nil
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s did not reach %s=%s", selector, property, expected)
}

func waitForNodePresence(ctx context.Context, selector string, expected bool) error {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		document, err := chromedp.Call(ctx, dom.GetDocument, dom.GetDocumentParams{})
		if err != nil {
			return err
		}
		node, err := chromedp.Call(ctx, dom.QuerySelector, dom.QuerySelectorParams{NodeID: document.Root.NodeID, Selector: selector})
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if (node.NodeID != 0) == expected {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s did not reach presence=%t", selector, expected)
}

func moveMouseTo(ctx context.Context, x, y float64) error {
	_, err := chromedp.Call(ctx, input.DispatchMouseEvent, input.DispatchMouseEventParams{Type: input.DispatchMouseEventTypeMouseMoved, X: x, Y: y})
	return err
}

func moveMouseToNode(ctx context.Context, selector string) error {
	document, err := chromedp.Call(ctx, dom.GetDocument, dom.GetDocumentParams{})
	if err != nil {
		return err
	}
	node, err := chromedp.Call(ctx, dom.QuerySelector, dom.QuerySelectorParams{NodeID: document.Root.NodeID, Selector: selector})
	if err != nil {
		return err
	}
	box, err := chromedp.Call(ctx, dom.GetBoxModel, dom.GetBoxModelParams{NodeID: node.NodeID})
	if err != nil {
		return err
	}
	quad := box.Model.Content
	if len(quad) < 8 {
		return fmt.Errorf("%s has no visible content box", selector)
	}
	var x, y float64
	for index := 0; index < 8; index += 2 {
		x += quad[index]
		y += quad[index+1]
	}
	return moveMouseTo(ctx, x/4, y/4)
}

func assertStartupConsole(t *testing.T) {
	t.Helper()
	logPath := filepath.Join(requiredEnv(t, "TMPDIR"), "state", "server.log")
	deadline := time.Now().Add(10 * time.Second)
	var contents []byte
	var err error
	for time.Now().Before(deadline) {
		contents, err = os.ReadFile(logPath)
		if err == nil && strings.Contains(string(contents), "Server started on ") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("read startup console capture: %v", err)
	}
	if !strings.Contains(string(contents), "Server started on ") {
		t.Fatalf("startup console did not finish writing its banner: %s", contents)
	}
	logText := string(contents)
	if strings.Contains(logText, "\x1b[") {
		t.Fatal("startup console capture contains ANSI color sequences outside the banner")
	}
	if emojiPattern.MatchString(logText) {
		t.Fatal("startup console capture contains emoji outside its plain banner")
	}
	for _, message := range []string{
		`"msg":"casreg starting"`,
		`"msg":"Listening on [::]:64580"`,
		`"msg":"Mode: development [debugging]"`,
		`"msg":"no I2P provider"`,
	} {
		if count := strings.Count(logText, message); count != 1 {
			t.Errorf("startup message %q appeared %d times, want once", message, count)
		}
	}
	if !strings.Contains(logText, `"level":"warning","msg":"no I2P provider"`) {
		t.Error("an enabled I2P eepsite without a provider was not logged as a warning")
	}
	lines := strings.Split(strings.ReplaceAll(logText, "\r\n", "\n"), "\n")
	banner := -1
	for index, line := range lines {
		if line == "casreg · devel" {
			banner = index
			break
		}
	}
	if banner < 0 {
		t.Fatal("plain startup banner header is missing")
	}
	if banner+3 >= len(lines) || !strings.HasPrefix(lines[banner+1], "Running in mode: development [debugging]") ||
		!strings.HasPrefix(lines[banner+2], "Listening on http://registry.example.com:64580") ||
		!strings.HasPrefix(lines[banner+3], "Server started on ") {
		t.Fatalf("startup banner lines are missing, reordered, or interleaved: %q", lines[banner:min(banner+5, len(lines))])
	}
	if count := strings.Count(logText, "Server started on "); count != 1 {
		t.Errorf("server started banner line appeared %d times, want once", count)
	}
}

func randomE2ECredential(t *testing.T) string {
	t.Helper()
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		t.Fatalf("generate runtime E2E credential: %v", err)
	}
	return "e2e-" + hex.EncodeToString(value)
}

func newHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Jar:       jar,
		Timeout:   10 * time.Second,
		Transport: e2eClientAddressTransport{clientIP: nextE2EClientAddress(t), transport: http.DefaultTransport},
	}
}

type e2eClientAddressTransport struct {
	clientIP  string
	transport http.RoundTripper
}

func (transport e2eClientAddressTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	cloned := request.Clone(request.Context())
	cloned.Header = request.Header.Clone()
	cloned.Header.Set("X-Forwarded-For", transport.clientIP)
	return transport.transport.RoundTrip(cloned)
}

func nextE2EClientAddress(t *testing.T) string {
	t.Helper()
	e2eClientAddressMu.Lock()
	defer e2eClientAddressMu.Unlock()
	e2eClientAddressCounter++
	if e2eClientAddressCounter == 0 {
		t.Fatal("E2E client address range was exhausted")
	}
	return fmt.Sprintf("198.51.100.%d", e2eClientAddressCounter)
}

func getPage(t *testing.T, client *http.Client, pageURL string, wantStatus int) string {
	t.Helper()
	response, err := client.Get(pageURL)
	if err != nil {
		t.Fatalf("GET %s: %v", pageURL, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read %s: %v", pageURL, err)
	}
	if response.StatusCode != wantStatus {
		t.Fatalf("GET %s status = %d, want %d; body=%s", pageURL, response.StatusCode, wantStatus, body)
	}
	return string(body)
}

func assertSSRDocument(t *testing.T, body, content string) {
	t.Helper()
	title := titlePattern.FindStringSubmatch(body)
	if len(title) != 2 || strings.TrimSpace(title[1]) == "" {
		t.Fatal("server response has no populated title element")
	}
	for _, required := range []string{`<html lang="en"`, `charset="utf-8"`, `name="viewport"`, content} {
		if !strings.Contains(strings.ToLower(body), strings.ToLower(required)) {
			t.Errorf("server-rendered HTML is missing %q", required)
		}
	}
	if strings.Contains(body, `<div id="app"></div>`) || strings.Contains(strings.ToLower(body), "loading spinner") {
		t.Fatal("page content is an empty client-side shell")
	}
}

func assertAssetsLoad(t *testing.T, client *http.Client, baseURL, body string) {
	t.Helper()
	assets := append(stylePattern.FindAllStringSubmatch(body, -1), scriptPattern.FindAllStringSubmatch(body, -1)...)
	for _, asset := range assets {
		assetURL, err := url.Parse(asset[1])
		if err != nil {
			t.Errorf("invalid asset URL %q: %v", asset[1], err)
			continue
		}
		if assetURL.IsAbs() && assetURL.Host != mustParseURL(t, baseURL).Host {
			continue
		}
		if !assetURL.IsAbs() {
			assetURL = mustParseURL(t, baseURL).ResolveReference(assetURL)
		}
		response, err := client.Get(assetURL.String())
		if err != nil {
			t.Errorf("GET asset %s: %v", assetURL, err)
			continue
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("asset %s status = %d, want 200", assetURL, response.StatusCode)
		}
	}
}

func csrfFromHTML(t *testing.T, body string) string {
	t.Helper()
	input := csrfInputPattern.FindString(body)
	match := valueExtract.FindStringSubmatch(input)
	if len(match) != 2 || match[1] == "" {
		t.Fatal("server-rendered form has no CSRF token")
	}
	return match[1]
}

func postForm(t *testing.T, client *http.Client, target string, values url.Values) *http.Response {
	t.Helper()
	response, err := client.PostForm(target, values)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	return response
}

func readResponseBody(t *testing.T, response *http.Response) string {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read HTTP response body: %v", err)
	}
	return string(body)
}

func getRedirect(t *testing.T, client *http.Client, target string) string {
	t.Helper()
	response, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET protected page: %v", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("protected page status = %d, want 303", response.StatusCode)
	}
	return response.Header.Get("Location")
}

func newBrowser(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	cdpURL := requiredEnv(t, "E2E_CDP_URL")
	if err := waitForServer(strings.TrimRight(cdpURL, "/")+"/json/version", time.Minute); err != nil {
		t.Fatalf("Chromium did not become ready: %v", err)
	}
	allocator, cancelAllocator := remote.NewAllocator(context.Background(), cdpURL)
	ctx, cancelBrowser := chromedp.NewContext(allocator)
	ctx, cancelTimeout := context.WithTimeout(ctx, 4*time.Minute)
	if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		_, err := cdp.Call(ctx, target, network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"X-Forwarded-For": nextE2EClientAddress(t)}})
		return err
	})); err != nil {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
		t.Fatalf("set isolated E2E browser client address: %v", err)
	}
	cancel := func() {
		cancelTimeout()
		cancelBrowser()
		cancelAllocator()
	}
	return ctx, cancel
}

func newMonitoredBrowser(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := newBrowser(t)
	monitor := &browserMonitor{requests: make(map[network.RequestID]string), documents: make(map[string]int64), mimeTypes: make(map[string]string)}
	if err := chromedp.Listen(ctx, monitor.listen); err != nil {
		cancel()
		t.Fatalf("listen for browser events: %v", err)
	}
	if err := chromedp.Do(ctx,
		chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, network.Enable, network.EnableParams{})
			return err
		}),
		chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, runtime.Enable, cdp.Empty{})
			return err
		}),
	); err != nil {
		cancel()
		t.Fatalf("enable browser network and runtime events: %v", err)
	}
	monitors.Store(ctx, monitor)
	t.Cleanup(func() { monitors.Delete(ctx) })
	return ctx, cancel
}

type browserMonitor struct {
	mu        sync.Mutex
	requests  map[network.RequestID]string
	documents map[string]int64
	mimeTypes map[string]string
	failed    []string
}

func (m *browserMonitor) listen(event any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch value := event.(type) {
	case *network.EventRequestWillBeSent:
		m.requests[value.RequestID] = value.Request.URL
	case *network.EventLoadingFailed:
		if url := m.requests[value.RequestID]; url != "" {
			m.failed = append(m.failed, fmt.Sprintf("request %s failed: %s", url, value.ErrorText))
		}
	case *network.EventResponseReceived:
		resource := string(value.Type)
		if resource == "Document" {
			m.documents[value.Response.URL] = value.Response.Status
			m.mimeTypes[value.Response.URL] = value.Response.MimeType
		}
		if value.Response.Status >= 400 && (resource == "Stylesheet" || resource == "Script" || resource == "Image" || resource == "XHR" || resource == "Fetch") {
			m.failed = append(m.failed, fmt.Sprintf("%s %s returned %d", resource, value.Response.URL, value.Response.Status))
		}
	case *runtime.EventConsoleAPICalled:
		if string(value.Type) == "error" {
			m.failed = append(m.failed, "console error")
		}
	case *runtime.EventExceptionThrown:
		m.failed = append(m.failed, "uncaught JavaScript exception")
	}
}

var monitors sync.Map

func browserFailures(ctx context.Context) []string {
	value, ok := monitors.Load(ctx)
	if !ok {
		return nil
	}
	monitor := value.(*browserMonitor)
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	return append([]string(nil), monitor.failed...)
}

func crawlInternalPages(t *testing.T, ctx context.Context, base string) error {
	t.Helper()
	if err := chromedp.Do(ctx, chromedp.EmulateViewport(320, 800)); err != nil {
		return fmt.Errorf("set 320 px page conformance viewport: %w", err)
	}
	origin := mustParseURL(nil, base)
	queue := []string{base + "/", base + "/server/contact?type=privacy"}
	visited := make(map[string]bool)
	lastNavigation := time.Time{}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		parsed, err := url.Parse(current)
		if err != nil || parsed.Host != origin.Host || visited[parsed.String()] {
			continue
		}
		visited[parsed.String()] = true
		if !lastNavigation.IsZero() {
			pause := time.NewTimer(time.Until(lastNavigation.Add(2 * time.Second)))
			select {
			case <-ctx.Done():
				pause.Stop()
				return ctx.Err()
			case <-pause.C:
			}
		}
		if err := chromedp.Do(ctx, chromedp.Navigate(parsed.String())); err != nil {
			return fmt.Errorf("navigate internal link %s: %w", current, err)
		}
		lastNavigation = time.Now()
		currentURL, err := chromedp.Run(ctx, chromedp.Location())
		if err != nil {
			return fmt.Errorf("read internal link location %s: %w", current, err)
		}
		html, err := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err != nil {
			return fmt.Errorf("read internal page %s: %w", current, err)
		}
		status, mimeType := browserDocumentInfo(ctx, currentURL)
		if status == 0 || status >= 400 {
			return fmt.Errorf("internal link %s returned document status %d", currentURL, status)
		}
		if !strings.HasPrefix(mimeType, "text/html") {
			continue
		}
		layout, err := chromedp.Run(ctx, chromedp.Evaluate[struct {
			Overflow    bool     `json:"overflow"`
			Overflowing []string `json:"overflowing"`
		}](`(() => ({
			overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
			overflowing: Array.from(document.body.querySelectorAll('*')).filter(element => {
				const rect = element.getBoundingClientRect();
				return rect.right > window.innerWidth + 1;
			}).slice(0, 10).map(element => {
				const rect = element.getBoundingClientRect();
				return element.tagName.toLowerCase() + '.' + String(element.className).replaceAll(' ', '.') + ' right=' + Math.round(rect.right) + ' scroll=' + element.scrollWidth + '/' + element.clientWidth;
			}),
		}))()`))
		if err != nil || layout.Overflow {
			return fmt.Errorf("internal page %s exceeds the 320 px viewport: overflow=%t elements=%v err=%v", currentURL, layout.Overflow, layout.Overflowing, err)
		}
		if currentURL == "" || !strings.Contains(strings.ToLower(html), "<title") {
			return fmt.Errorf("internal page %s did not render a document title", current)
		}
		assertNoInstallOutsideHelp(t, currentURL, html)
		assertPageConformance(t, currentURL, html)
		for _, match := range linkPattern.FindAllStringSubmatch(html, -1) {
			link, err := url.Parse(strings.TrimSpace(match[1]))
			if err != nil || link.Scheme == "mailto" || link.Scheme == "javascript" {
				continue
			}
			resolved := mustParseURL(nil, currentURL).ResolveReference(link)
			resolved.Fragment = ""
			if resolved.Host == origin.Host && (resolved.Path == "/" || strings.HasPrefix(resolved.Path, "/")) {
				queue = append(queue, resolved.String())
			}
		}
		if len(visited) > 200 {
			return fmt.Errorf("internal link crawl exceeded 200 pages")
		}
	}
	return nil
}

var installWordingPattern = regexp.MustCompile(`(?i)\binstall(?:ation|ing|ed)?\b`)

func assertNoInstallOutsideHelp(t *testing.T, pageURL, document string) {
	t.Helper()
	parsedURL, err := url.Parse(pageURL)
	if err != nil {
		t.Errorf("parse page URL for install content check: %v", err)
		return
	}
	root, err := htmlparser.Parse(strings.NewReader(document))
	if err != nil {
		t.Errorf("parse page for install content check: %v", err)
		return
	}
	allowInstall := strings.HasSuffix(strings.TrimRight(parsedURL.Path, "/"), "/server/help")
	insideInstallSection := func(node *htmlparser.Node) bool {
		if !allowInstall {
			return false
		}
		for ancestor := node; ancestor != nil; ancestor = ancestor.Parent {
			if ancestor.Type != htmlparser.ElementNode || ancestor.Data != "section" {
				continue
			}
			for _, attribute := range ancestor.Attr {
				if attribute.Key == "id" && attribute.Val == "install" {
					return true
				}
			}
		}
		return false
	}
	var walk func(*htmlparser.Node)
	walk = func(node *htmlparser.Node) {
		if node.Type == htmlparser.TextNode && node.Parent != nil && node.Parent.Data != "script" && node.Parent.Data != "style" && installWordingPattern.MatchString(node.Data) && !insideInstallSection(node) {
			t.Errorf("%s: install wording appears outside the help page's #install section", pageURL)
		}
		if node.Type == htmlparser.ElementNode {
			for _, attribute := range node.Attr {
				switch strings.ToLower(attribute.Key) {
				case "alt", "aria-label", "title", "value":
					if installWordingPattern.MatchString(attribute.Val) && !insideInstallSection(node) {
						t.Errorf("%s: install control wording appears outside the help page's #install section", pageURL)
					}
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
}

func browserDocumentInfo(ctx context.Context, pageURL string) (int64, string) {
	value, ok := monitors.Load(ctx)
	if !ok {
		return 0, ""
	}
	monitor := value.(*browserMonitor)
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	return monitor.documents[pageURL], monitor.mimeTypes[pageURL]
}

func renderedThemeColor(t *testing.T, ctx context.Context, baseURL, theme string) string {
	t.Helper()
	if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		_, err := cdp.Call(ctx, target, network.SetCookie, network.SetCookieParams{Name: "theme", Value: theme, URL: baseURL})
		return err
	})); err != nil {
		t.Fatalf("set %s theme cookie: %v", theme, err)
	}
	if theme == "auto" {
		if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			_, err := cdp.Call(ctx, target, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "light"}}})
			return err
		})); err != nil {
			t.Fatalf("emulate automatic light color scheme: %v", err)
		}
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(baseURL+"/")); err != nil {
		t.Fatalf("render %s theme: %v", theme, err)
	}
	className, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.documentElement.className`))
	if err != nil {
		t.Fatalf("read %s theme class: %v", theme, err)
	}
	color, err := chromedp.Run(ctx, chromedp.Evaluate[string](`getComputedStyle(document.documentElement).getPropertyValue('--color-bg').trim()`))
	if err != nil {
		t.Fatalf("read %s theme background: %v", theme, err)
	}
	if !strings.Contains(className, "theme-"+theme) || color == "" {
		t.Fatalf("theme %q did not render: class=%q computed background=%q", theme, className, color)
	}
	return color
}

func assertThemedError(t *testing.T, body, status string) {
	t.Helper()
	if !strings.Contains(body, "theme-dark") || !strings.Contains(body, status) {
		t.Fatalf("%s error response is not a themed server-rendered page: %s", status, body)
	}
	if strings.Contains(strings.ToLower(body), "goroutine") || strings.Contains(strings.ToLower(body), "panic:") {
		t.Fatalf("%s error response exposes internal stack details", status)
	}
}

func readSetupToken(t *testing.T) string {
	t.Helper()
	path := requiredEnv(t, "E2E_SETUP_TOKEN_FILE")
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read test setup token: %v", err)
	}
	token := strings.TrimSpace(string(value))
	if len(token) != 32 {
		t.Fatalf("test setup token has length %d, want 32", len(token))
	}
	return token
}

func readOperatorToken(t *testing.T) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(requiredEnv(t, "E2E_CONFIG_DIR"), "secrets.yml"))
	if err != nil {
		t.Fatalf("read test secrets: %v", err)
	}
	var secrets struct {
		Server struct {
			Token string `yaml:"token"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(contents, &secrets); err != nil {
		t.Fatalf("parse test secrets: %v", err)
	}
	if secrets.Server.Token == "" {
		t.Fatal("server.token is missing from the E2E secrets file")
	}
	return secrets.Server.Token
}

func installFailureArtifactCapture(t *testing.T, ctx context.Context, screenshot bool) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		directory := requiredEnv(t, "E2E_ARTIFACT_DIR")
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Errorf("create failure artifact directory: %v", err)
			return
		}
		name := artifactNameFilter.ReplaceAllString(t.Name(), "_")
		html, err := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err == nil {
			if err := os.WriteFile(filepath.Join(directory, name+".html"), []byte(redactInputs(html)), 0o600); err != nil {
				t.Errorf("write failure page artifact: %v", err)
			}
		}
		if screenshot {
			png, err := chromedp.Run(ctx, chromedp.FullScreenshot(90))
			if err == nil {
				if err := os.WriteFile(filepath.Join(directory, name+".png"), png, 0o600); err != nil {
					t.Errorf("write failure screenshot: %v", err)
				}
			}
		}
	})
}

func redactInputs(body string) string {
	return inputPattern.ReplaceAllStringFunc(body, func(input string) string {
		name := inputNamePattern.FindStringSubmatch(input)
		if len(name) != 2 || (name[1] != "csrf_token" && name[1] != "token" && name[1] != "password") {
			return input
		}
		return inputValuePattern.ReplaceAllString(input, `value="[redacted]"`)
	})
}

func requiredEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required", name)
	}
	return value
}

func waitForServer(url string, timeout time.Duration) error {
	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		request, requestErr := http.NewRequest(http.MethodGet, url, nil)
		if requestErr != nil {
			return requestErr
		}
		request.Header.Set("Accept", "application/json")
		response, err := client.Do(request)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if response.StatusCode < 500 {
				return nil
			}
			return fmt.Errorf("health check returned %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
		} else {
			lastErr = err
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("server did not become ready within %s: %w", timeout, lastErr)
}

func mustParseURL(t *testing.T, value string) *url.URL {
	parsed, err := url.Parse(value)
	if err != nil {
		if t != nil {
			t.Fatalf("parse URL %q: %v", value, err)
		}
		panic(err)
	}
	return parsed
}
