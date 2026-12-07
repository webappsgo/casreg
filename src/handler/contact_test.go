package handler

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/net/html"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func contactTestServer(t *testing.T) (*config.Config, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.CaptchaChallenge{}, &model.AppSecret{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Application: config.ApplicationConfig{Name: "casreg"},
		Server:      config.ServerConfig{BaseURL: "/", APIVersion: "v1"},
		Security:    config.SecurityConfig{OperatorToken: testutil.Credential(t, "adm_")},
		Pages: config.PagesConfig{Contact: config.ContactPageConfig{
			Enabled: true, Captcha: "simple", SuccessMessage: "Report received",
			Antispam: config.ContactAntispamConfig{MaxAgeSeconds: 43200, ReviewMaxSeconds: 900, DuplicateWindowHours: 24},
		}},
	}
	return cfg, db
}

func TestContactHoneypotUsesAccessibleOffscreenPattern(t *testing.T) {
	cfg, db := contactTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "https://registry.example.com/server/contact?type=privacy", nil)
	response := httptest.NewRecorder()
	ContactPage(cfg, db, server.Assets, false)(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET contact page returned %d", response.Code)
	}
	document, err := html.Parse(strings.NewReader(response.Body.String()))
	if err != nil {
		t.Fatalf("parse contact page: %v", err)
	}
	input := findHTMLNodeByID(document, "contact-website")
	if input == nil || input.Data != "input" || htmlAttribute(input, "name") != "website" {
		t.Fatal("contact form has no website honeypot input")
	}
	if htmlAttribute(input, "type") != "text" || htmlAttribute(input, "tabindex") != "-1" || htmlAttribute(input, "autocomplete") != "off" || hasHTMLAttribute(input, "disabled") {
		t.Fatalf("honeypot input does not follow the required pattern: %#v", input.Attr)
	}
	container := input.Parent
	if container == nil || container.Data != "div" || !strings.Contains(" "+htmlAttribute(container, "class")+" ", " contact-honeypot ") || htmlAttribute(container, "aria-hidden") != "true" {
		t.Fatal("honeypot is not inside its aria-hidden contact-honeypot container")
	}
	label := findHTMLLabelFor(container, "contact-website")
	if label == nil || strings.TrimSpace(htmlText(label)) != "Leave this field empty" {
		t.Fatal("honeypot label is missing or has different text")
	}
	focusable := make([]*html.Node, 0, 1)
	collectFocusableHTML(container, &focusable)
	if len(focusable) != 1 || focusable[0] != input {
		t.Fatalf("aria-hidden honeypot container has unexpected focusable descendants: %d", len(focusable))
	}
}

func findHTMLNodeByID(root *html.Node, id string) *html.Node {
	if root.Type == html.ElementNode && htmlAttribute(root, "id") == id {
		return root
	}
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if found := findHTMLNodeByID(child, id); found != nil {
			return found
		}
	}
	return nil
}

func findHTMLLabelFor(root *html.Node, id string) *html.Node {
	if root.Type == html.ElementNode && root.Data == "label" && htmlAttribute(root, "for") == id {
		return root
	}
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if found := findHTMLLabelFor(child, id); found != nil {
			return found
		}
	}
	return nil
}

func collectFocusableHTML(root *html.Node, found *[]*html.Node) {
	if root.Type == html.ElementNode && isFocusableHTML(root) {
		*found = append(*found, root)
	}
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		collectFocusableHTML(child, found)
	}
}

func isFocusableHTML(node *html.Node) bool {
	if hasHTMLAttribute(node, "disabled") || hasHTMLAttribute(node, "hidden") {
		return false
	}
	switch node.Data {
	case "a", "area", "button", "input", "select", "textarea", "summary", "iframe":
		return true
	default:
		return htmlAttribute(node, "tabindex") != ""
	}
}

func htmlAttribute(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return attribute.Val
		}
	}
	return ""
}

func hasHTMLAttribute(node *html.Node, name string) bool {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return true
		}
	}
	return false
}

func htmlText(node *html.Node) string {
	if node.Type == html.TextNode {
		return node.Data
	}
	var text strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		text.WriteString(htmlText(child))
	}
	return text.String()
}

func TestContactHoneypotUsesReviewAndSuccessFlowWithoutDelivery(t *testing.T) {
	cfg, db := contactTestServer(t)
	now := time.Now().UTC().Add(-time.Minute)
	formToken, err := newContactFormToken(db, cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := issueContactCaptcha(db)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(challenge.ID)
	if err != nil {
		t.Fatal(err)
	}
	a, b := int(raw[0]%20)+1, int(raw[1]%20)+1
	answer := a + b
	if raw[2]%2 == 1 {
		if a < b {
			a, b = b, a
		}
		answer = a - b
	}
	values := map[string]string{
		"type": "privacy", "name": "Reporter", "email": "reporter@example.test",
		"request_kind": "access", "subject": "Privacy request", "message": "Please provide my data.",
		"captcha_id": challenge.ID, "captcha_answer": fmt.Sprint(answer),
	}
	first := map[string]any{"step": "submit", "form_token": formToken, "website": "https://bot.example.com"}
	for key, value := range values {
		first[key] = value
	}
	body, _ := json.Marshal(first)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	contactSubmit(response, request, cfg, db, nil, true)
	if response.Code != http.StatusOK {
		t.Fatalf("honeypot review status = %d, body = %s", response.Code, response.Body.String())
	}
	var firstResult struct {
		Data struct {
			ReviewToken string `json:"review_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &firstResult); err != nil || firstResult.Data.ReviewToken == "" {
		t.Fatalf("review token missing: %s", response.Body.String())
	}
	second := map[string]any{"step": "confirm", "review_token": firstResult.Data.ReviewToken, "confirmed": true}
	for key, value := range values {
		if !strings.HasPrefix(key, "captcha_") {
			second[key] = value
		}
	}
	body, _ = json.Marshal(second)
	confirm := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(body)))
	confirm.Header.Set("Content-Type", "application/json")
	confirmed := httptest.NewRecorder()
	contactSubmit(confirmed, confirm, cfg, db, nil, true)
	if confirmed.Code != http.StatusOK || !strings.Contains(confirmed.Body.String(), "Report received") {
		t.Fatalf("honeypot confirmation status = %d, body = %s", confirmed.Code, confirmed.Body.String())
	}
}

func TestContactSubmissionRejectsInvalidBooleanFormValues(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/contact", strings.NewReader("confirmed=maybe"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := parseContactSubmission(request, false); err == nil {
		t.Fatal("invalid confirmed value was accepted")
	}
}

func TestSecurityIDAcceptsCurrentAndPreviousWindowOnly(t *testing.T) {
	cfg, db := contactTestServer(t)
	_ = cfg
	base := time.Unix(100*securityIDWindowSeconds, 0).UTC()
	current, err := currentSecurityID(db, base)
	if err != nil {
		t.Fatal(err)
	}
	if !validSecurityID(db, current, base) || !validSecurityID(db, current, base.Add(48*time.Hour)) {
		t.Fatal("security identifier was not accepted in its current and previous window")
	}
	if validSecurityID(db, current, base.Add(96*time.Hour)) {
		t.Fatal("expired security identifier was accepted")
	}
}

func TestContactTypePagesRenderOnlyTheirRequiredFields(t *testing.T) {
	cases := []struct {
		typeName  string
		required  []string
		forbidden []string
	}{
		{typeName: "abuse", required: []string{"name", "email", "reported_url", "reason", "subject", "message", "captcha_answer"}, forbidden: []string{"copyrighted_work", "request_kind", "vulnerability_summary"}},
		{typeName: "dmca", required: []string{"name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha_answer"}, forbidden: []string{"request_kind", "vulnerability_summary"}},
		{typeName: "privacy", required: []string{"name", "email", "request_kind", "subject", "message", "captcha_answer"}, forbidden: []string{"reported_url", "copyrighted_work", "vulnerability_summary"}},
	}
	namePattern := regexp.MustCompile(`\bname="([a-z_]+)"`)
	for _, testCase := range cases {
		t.Run(testCase.typeName, func(t *testing.T) {
			cfg, db := contactTestServer(t)
			request := httptest.NewRequest(http.MethodGet, "/server/contact?type="+testCase.typeName, nil)
			request.Host = "registry.example.com"
			response := httptest.NewRecorder()
			ContactPage(cfg, db, server.Assets, false)(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("GET status = %d; body = %s", response.Code, response.Body.String())
			}
			body := response.Body.String()
			mainStart := strings.Index(body, `<main id="main-content"`)
			mainEnd := strings.Index(body, `</main>`)
			if mainStart < 0 || mainEnd < mainStart {
				t.Fatal("rendered page has no main element")
			}
			main := body[mainStart:mainEnd]
			names := namePattern.FindAllStringSubmatch(main, -1)
			seen := map[string]bool{}
			for _, match := range names {
				seen[match[1]] = true
			}
			for _, field := range testCase.required {
				if !seen[field] {
					t.Errorf("required field %q missing from page", field)
				}
				fieldPattern := regexp.MustCompile(`name="` + regexp.QuoteMeta(field) + `"[^>]*required|name="` + regexp.QuoteMeta(field) + `"[^>]*>[[:space:]]*<[^>]*required`)
				if !fieldPattern.MatchString(main) && field != "captcha_answer" {
					t.Errorf("required field %q has no required attribute", field)
				}
			}
			for _, field := range testCase.forbidden {
				if seen[field] {
					t.Errorf("field %q from another type rendered", field)
				}
			}
		})
	}
}

func TestContactChooserHasNoMainInputs(t *testing.T) {
	cfg, db := contactTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/server/contact", nil)
	request.Host = "registry.example.com"
	response := httptest.NewRecorder()
	ContactPage(cfg, db, server.Assets, false)(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d; body = %s", response.Code, response.Body.String())
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	mainStart := strings.Index(string(body), `<main id="main-content"`)
	mainEnd := strings.Index(string(body), `</main>`)
	if mainStart < 0 || mainEnd < mainStart {
		t.Fatal("rendered page has no main element")
	}
	if strings.Contains(string(body[mainStart:mainEnd]), "<input") {
		t.Fatal("chooser renders an input inside main")
	}
	for _, section := range []string{"Security issues", "Abuse reports"} {
		if !strings.Contains(string(body[mainStart:mainEnd]), section) {
			t.Errorf("chooser is missing %q section", section)
		}
	}
}

func TestSecurityContactPageUsesSecurityReportFields(t *testing.T) {
	cfg, db := contactTestServer(t)
	securityID, err := currentSecurityID(db, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/contact?security_id="+securityID, nil)
	request.Host = "registry.example.com"
	response := httptest.NewRecorder()
	ContactPage(cfg, db, server.Assets, false)(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d; body = %s", response.Code, response.Body.String())
	}
	mainStart := strings.Index(response.Body.String(), `<main id="main-content"`)
	mainEnd := strings.Index(response.Body.String(), `</main>`)
	if mainStart < 0 || mainEnd < mainStart {
		t.Fatal("rendered page has no main element")
	}
	main := response.Body.String()[mainStart:mainEnd]
	for _, field := range []string{"name", "email", "researcher_gpg", "affected_component", "affected_endpoint", "severity", "vulnerability_summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "coordinated_disclosure", "security_id", "captcha_answer"} {
		if !strings.Contains(main, `name="`+field+`"`) {
			t.Errorf("security field %q missing", field)
		}
	}
	for _, forbidden := range []string{`name="type"`, `name="subject"`, `name="message"`} {
		if strings.Contains(main, forbidden) {
			t.Errorf("security form contains %s", forbidden)
		}
	}
}

func TestContactContentRulesAcceptSameSiteLinksAndRejectExternalLinks(t *testing.T) {
	cfg, _ := contactTestServer(t)
	cfg.Pages.Contact.Antispam.RejectMarkup = true
	cfg.Pages.Contact.Antispam.MaxLinks = 1
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.Host = "registry.example.com"
	values := map[string]string{
		"name": "Reporter", "email": "reporter@example.test", "subject": "Report",
		"message": "Line one\nLine two at https://registry.example.com/item",
		"type":    "abuse", "reported_url": "https://registry.example.com/item",
		"reason": "terms_violation",
	}
	if err := validateContactFields(cfg, request, "abuse", values); err == nil {
		t.Fatal("two same-site links should exceed the configured maximum")
	}
	values["reported_url"] = "https://registry.example.com/item"
	values["message"] = "Line one\nLine two"
	if err := validateContactFields(cfg, request, "abuse", values); err != nil {
		t.Fatalf("multiline text and a same-site reported URL were rejected: %v", err)
	}
	values["message"] = "External reference https://outside.example.com/item"
	if err := validateContactFields(cfg, request, "abuse", values); err == nil || err.Error() != "content" {
		t.Fatalf("external link error = %v, want content rejection", err)
	}
	values["message"] = "Plain text"
	values["subject"] = "https://registry.example.com/item"
	if err := validateContactFields(cfg, request, "abuse", values); err == nil || err.Error() != "content" {
		t.Fatalf("subject link error = %v, want content rejection", err)
	}
}

func TestContactStrikesBanWithinConfiguredWindow(t *testing.T) {
	state := &contactRuntime{strikes: map[string][]time.Time{}, banned: map[string]time.Time{}, formNonces: map[string]time.Time{}, reviewUsed: map[string]time.Time{}, limits: map[string][]time.Time{}, duplicates: map[string]time.Time{}}
	now := time.Now().UTC()
	limits := config.ContactAntispamConfig{Strikes: 2, BanHours: 1, Window: 10 * time.Minute}
	state.recordStrike(now, "192.0.2.1", limits)
	if state.banned["192.0.2.1"].After(now) {
		t.Fatal("one strike unexpectedly banned the client")
	}
	state.recordStrike(now.Add(time.Minute), "192.0.2.1", limits)
	if !state.banned["192.0.2.1"].After(now.Add(time.Minute)) {
		t.Fatal("configured strike threshold did not ban the client")
	}
}

func TestSecurityTxtUsesOrderedDynamicContacts(t *testing.T) {
	cfg, db := contactTestServer(t)
	cfg.Pages.Contact.Enabled = true
	cfg.Contact.Security.Email = "security@example.com"
	pages := NewPublicPages(cfg, db, server.Assets)
	response := httptest.NewRecorder()
	pages.SecurityTxt().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://registry.example.com/.well-known/security.txt", nil))
	body := response.Body.String()
	github := strings.Index(body, "Contact: https://github.com/webappsgo/casreg/security/advisories/new")
	form := strings.Index(body, "Contact: https://registry.example.com/server/contact?security_id=")
	email := strings.Index(body, "Contact: mailto:security@example.com")
	if response.Code != http.StatusOK || github < 0 || form <= github || email <= form || !strings.Contains(body, "Policy: https://registry.example.com/server/security/policy") {
		t.Fatalf("security.txt contact order or links are incorrect: %d %s", response.Code, body)
	}
}

func TestPreferredSecurityLanguagesUsesDefaultFirstAndOmitsSingleLanguage(t *testing.T) {
	cfg, _ := contactTestServer(t)
	cfg.I18n.DefaultLanguage = "de"
	cfg.I18n.AvailableLanguages = []string{"en", "de", "fr"}
	if got := preferredSecurityLanguages(cfg); got != "de, en, fr" {
		t.Fatalf("preferred languages = %q, want default language first", got)
	}
	cfg.I18n.AvailableLanguages = []string{"de"}
	if got := preferredSecurityLanguages(cfg); got != "" {
		t.Fatalf("single available language should be omitted, got %q", got)
	}
}

func TestContactChooserAndTypeFormRender(t *testing.T) {
	cfg, db := contactTestServer(t)
	handler := ContactPage(cfg, db, server.Assets, false)
	chooser := httptest.NewRecorder()
	handler.ServeHTTP(chooser, httptest.NewRequest("GET", "https://registry.example.com/server/contact", nil))
	if chooser.Code != 200 || !strings.Contains(chooser.Header().Get("X-Robots-Tag"), "noindex") || !strings.Contains(chooser.Body.String(), "Report abuse") || strings.Contains(chooser.Body.String(), `name="name"`) {
		t.Fatalf("unexpected chooser response: %d %s", chooser.Code, chooser.Body.String())
	}
	form := httptest.NewRecorder()
	handler.ServeHTTP(form, httptest.NewRequest("GET", "https://registry.example.com/server/contact?type=abuse", nil))
	body := form.Body.String()
	if form.Code != 200 || !strings.Contains(body, `name="reported_url"`) || !strings.Contains(body, `name="reason"`) || strings.Contains(body, `name="copyrighted_work"`) || !strings.Contains(body, `name="captcha_id"`) || !strings.Contains(body, "registry.example.com") {
		t.Fatalf("unexpected abuse form response: %d %s", form.Code, body)
	}
}

func TestContactAPIGetReturnsFormContract(t *testing.T) {
	cfg, db := contactTestServer(t)
	handler := ContactPage(cfg, db, server.Assets, true)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/v1/server/contact", nil))
	body := response.Body.String()
	if response.Code != 200 || !strings.Contains(body, `"form_token"`) || !strings.Contains(body, `"required_when"`) || !strings.Contains(body, `"captcha_id"`) || !strings.Contains(body, `"security_url"`) {
		t.Fatalf("unexpected contact API response: %d %s", response.Code, body)
	}
}
