package handler

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server"
)

func TestContactSubmitRejectsUnavailableAndInvalidRequests(t *testing.T) {
	cfg, db := contactTestServer(t)
	cases := []struct {
		name   string
		api    bool
		db     bool
		origin string
		body   string
		want   int
	}{
		{name: "database unavailable", api: true, want: http.StatusServiceUnavailable},
		{name: "cross site form", origin: "https://attacker.example.com", db: true, want: http.StatusBadRequest},
		{name: "malformed API JSON", api: true, db: true, body: "not-json", want: http.StatusBadRequest},
		{name: "unsupported contact type", api: true, db: true, body: `{"type":"unknown"}`, want: http.StatusBadRequest},
		{name: "unknown workflow step", api: true, db: true, body: `{"type":"privacy","step":"cancel"}`, want: http.StatusBadRequest},
		{name: "invalid security report identifier", api: true, db: true, body: `{"type":"security","security_id":"invalid"}`, want: http.StatusBadRequest},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/contact", strings.NewReader(testCase.body))
			request.Host = "registry.example.com"
			if testCase.api {
				request.Header.Set("Content-Type", "application/json")
			}
			if testCase.origin != "" {
				request.Header.Set("Origin", testCase.origin)
			}
			response := httptest.NewRecorder()
			var requestDB = db
			if !testCase.db {
				requestDB = nil
			}
			contactSubmit(response, request, cfg, requestDB, server.Assets, testCase.api)
			if response.Code != testCase.want {
				t.Fatalf("contactSubmit() status = %d, want %d; body=%s", response.Code, testCase.want, response.Body.String())
			}
		})
	}
}

func TestParseContactSubmissionAcceptsJSONAndRejectsAmbiguousFields(t *testing.T) {
	tests := []struct {
		name      string
		api       bool
		content   string
		body      string
		wantError bool
		check     func(t *testing.T, submission contactSubmission)
	}{
		{
			name: "API JSON control and arbitrary values",
			api:  true, content: "application/json; charset=utf-8",
			body: `{"type":"privacy","request_kind":"access","form_token":"form","review_token":"review","step":"edit","website":"","confirmed":true}`,
			check: func(t *testing.T, got contactSubmission) {
				t.Helper()
				if got.step != "edit" || got.formToken != "form" || got.reviewToken != "review" || !got.confirmed || got.values["type"] != "privacy" || got.values["request_kind"] != "access" {
					t.Fatalf("parsed submission = %#v", got)
				}
			},
		},
		{name: "malformed JSON field type", api: true, content: "application/json", body: `{"type":7}`, wantError: true},
		{name: "malformed JSON confirmation", api: true, content: "application/json", body: `{"confirmed":"perhaps"}`, wantError: true},
		{
			name: "form confirmation uses configured boolean values",
			body: "type=privacy&confirmed=on&step=confirm&review_token=review",
			check: func(t *testing.T, got contactSubmission) {
				t.Helper()
				if !got.confirmed || got.step != "confirm" || got.reviewToken != "review" {
					t.Fatalf("parsed submission = %#v", got)
				}
			},
		},
		{name: "duplicate form field", body: "type=privacy&type=abuse", wantError: true},
		{name: "invalid form boolean", body: "confirmed=maybe", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(test.body))
			if test.api {
				request.Header.Set("Content-Type", test.content)
			}
			if !test.api {
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			got, err := parseContactSubmission(request, test.api)
			if (err != nil) != test.wantError {
				t.Fatalf("parseContactSubmission() error = %v, wantError %t", err, test.wantError)
			}
			if err == nil && test.check != nil {
				test.check(t, got)
			}
		})
	}
}

func TestSameSiteContactRequestRequiresMatchingTrustedOrigin(t *testing.T) {
	tests := []struct {
		name    string
		origin  string
		referer string
		fetch   string
		want    bool
	}{
		{name: "same origin", origin: "https://registry.example.com", want: true},
		{name: "same site referer fallback", referer: "https://registry.example.com/contact", want: true},
		{name: "cross site fetch metadata", origin: "https://registry.example.com", fetch: "cross-site", want: false},
		{name: "other origin", origin: "https://attacker.example.com", want: false},
		{name: "http origin on https request", origin: "http://registry.example.com", want: false},
		{name: "missing origin and referer", want: false},
		{name: "malformed origin", origin: "://invalid", want: false},
		{name: "origin with user info", origin: "https://user@registry.example.com", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/contact", nil)
			request.Host = "registry.example.com"
			cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://registry.example.com"}}
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.referer != "" {
				request.Header.Set("Referer", test.referer)
			}
			if test.fetch != "" {
				request.Header.Set("Sec-Fetch-Site", test.fetch)
			}
			if got := sameSiteContactRequest(cfg, nil, request); got != test.want {
				t.Errorf("sameSiteContactRequest() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestValidateSecurityContactFieldsBoundariesAndNormalization(t *testing.T) {
	valid := map[string]string{
		"name": "Researcher", "email": "researcher@example.test", "affected_component": "registry API",
		"severity": "high", "vulnerability_summary": "Input validation issue", "steps_to_reproduce": "Submit a malformed value",
		"impact": "A user may read an unintended record", "credit_preference": "handle", "credit_handle": "researcher",
		"coordinated_disclosure": "yes", "cve_requested": "off", "disclosure_days": "365",
	}
	tests := []struct {
		name      string
		mutate    func(map[string]string)
		wantError string
	}{
		{name: "valid upper disclosure boundary"},
		{name: "missing required component", mutate: func(values map[string]string) { values["affected_component"] = " " }, wantError: "affected_component"},
		{name: "unsupported severity", mutate: func(values map[string]string) { values["severity"] = "urgent" }, wantError: "severity"},
		{name: "handle requires a value", mutate: func(values map[string]string) { values["credit_handle"] = " " }, wantError: "credit_handle"},
		{name: "coordinated disclosure is mandatory", mutate: func(values map[string]string) { values["coordinated_disclosure"] = "false" }, wantError: "coordinated_disclosure"},
		{name: "invalid CVE boolean", mutate: func(values map[string]string) { values["cve_requested"] = "maybe" }, wantError: "cve_requested"},
		{name: "zero disclosure days", mutate: func(values map[string]string) { values["disclosure_days"] = "0" }, wantError: "disclosure_days"},
		{name: "over disclosure boundary", mutate: func(values map[string]string) { values["disclosure_days"] = "366" }, wantError: "disclosure_days"},
		{name: "non numeric disclosure days", mutate: func(values map[string]string) { values["disclosure_days"] = "later" }, wantError: "disclosure_days"},
		{name: "insecure GPG URL", mutate: func(values map[string]string) { values["researcher_gpg"] = "http://keys.example.com/key" }, wantError: "researcher_gpg"},
		{name: "unknown field", mutate: func(values map[string]string) { values["subject"] = "not allowed" }, wantError: "subject"},
		{name: "newline in address", mutate: func(values map[string]string) { values["email"] = "researcher@example.test\nBcc: other@example.test" }, wantError: "email"},
		{name: "invisible direction override", mutate: func(values map[string]string) { values["impact"] += "\u202e" }, wantError: "impact"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := make(map[string]string, len(valid)+1)
			for key, value := range valid {
				values[key] = value
			}
			if test.mutate != nil {
				test.mutate(values)
			}
			err := validateSecurityContactFields(values)
			if test.wantError == "" {
				if err != nil {
					t.Fatalf("validateSecurityContactFields() error = %v", err)
				}
				if values["coordinated_disclosure"] != "true" || values["cve_requested"] != "false" {
					t.Fatalf("boolean fields were not canonicalized: %#v", values)
				}
				return
			}
			if err == nil || err.Error() != test.wantError {
				t.Fatalf("validateSecurityContactFields() error = %v, want %q", err, test.wantError)
			}
		})
	}
}

func TestContactFormTokenValidationAndReplayProtection(t *testing.T) {
	cfg, db := contactTestServer(t)
	cfg.Pages.Contact.Antispam.MinFillSeconds = 1
	cfg.Pages.Contact.Antispam.MaxAgeSeconds = 30
	issued := time.Now().UTC().Add(-2 * time.Second)
	token, err := newContactFormToken(db, cfg, issued)
	if err != nil {
		t.Fatal(err)
	}
	resetContactRuntime(t)
	if !consumeContactFormToken(db, cfg, token, time.Now().UTC()) {
		t.Fatal("valid contact form token was rejected")
	}
	if consumeContactFormToken(db, cfg, token, time.Now().UTC()) {
		t.Fatal("replayed contact form token was accepted")
	}
	if consumeContactFormToken(db, cfg, token+"x", time.Now().UTC()) {
		t.Fatal("tampered contact form token was accepted")
	}
	if consumeContactFormToken(nil, cfg, token, time.Now().UTC()) {
		t.Fatal("form token was accepted without a database")
	}
	if consumeContactFormToken(db, cfg, "malformed", time.Now().UTC()) {
		t.Fatal("malformed form token was accepted")
	}
	tooOld := time.Now().UTC().Add(-time.Minute)
	oldToken, err := newContactFormToken(db, cfg, tooOld)
	if err != nil {
		t.Fatal(err)
	}
	if consumeContactFormToken(db, cfg, oldToken, time.Now().UTC()) {
		t.Fatal("expired contact form token was accepted")
	}
}

func TestContactReviewTokensBindValuesAndAreSingleUse(t *testing.T) {
	_, db := contactTestServer(t)
	resetContactRuntime(t)
	now := time.Now().UTC()
	values := map[string]string{"type": "privacy", "email": "reporter@example.test", "message": "request"}
	token, err := newContactReviewToken(db, values, now, false)
	if err != nil {
		t.Fatal(err)
	}
	valid, dropped := validateContactReviewToken(db, token, values, now.Add(2*time.Second), time.Second, time.Minute, true)
	if !valid || dropped {
		t.Fatalf("valid review token result = (%t, %t), want (true, false)", valid, dropped)
	}
	if valid, _ := validateContactReviewToken(db, token, values, now.Add(2*time.Second), time.Second, time.Minute, true); valid {
		t.Fatal("review token was accepted a second time")
	}
	changed := map[string]string{"type": "privacy", "email": "reporter@example.test", "message": "changed"}
	if valid, _ := validateContactReviewToken(db, token, changed, now.Add(2*time.Second), time.Second, time.Minute, false); valid {
		t.Fatal("review token was accepted for changed report values")
	}
	if valid, _ := validateContactReviewToken(db, token, values, now, time.Second, time.Minute, false); valid {
		t.Fatal("review token before the minimum review delay was accepted")
	}
	if valid, _ := validateContactReviewToken(db, token, values, now.Add(2*time.Minute), time.Second, time.Minute, false); valid {
		t.Fatal("expired review token was accepted")
	}
	droppedToken, err := newContactReviewToken(db, values, now, true)
	if err != nil {
		t.Fatal(err)
	}
	if valid, dropped := validateContactReviewToken(db, droppedToken, values, now.Add(2*time.Second), time.Second, time.Minute, false); !valid || !dropped {
		t.Fatalf("honeypot review token result = (%t, %t), want (true, true)", valid, dropped)
	}
	parts := strings.Split(token, ".")
	parts[3] = "not-hex"
	if valid, _ := validateContactReviewToken(db, strings.Join(parts, "."), values, now.Add(2*time.Second), time.Second, time.Minute, false); valid {
		t.Fatal("review token with a malformed MAC was accepted")
	}
}

func TestContactLimiterAppliesPerIPEmailGlobalAndOverlayRules(t *testing.T) {
	resetContactRuntime(t)
	now := time.Now().UTC()
	limits := config.ContactAntispamConfig{PerIP: 1, PerEmail: 1, Global: 2, Window: time.Minute}
	if !contactState.canAccept(now, "192.0.2.20", "one@example.test", limits, false) {
		t.Fatal("first submission was rejected")
	}
	if !contactState.countAccepted(now, "192.0.2.20", "one@example.test", limits, false) {
		t.Fatal("first accepted submission was not counted")
	}
	if contactState.canAccept(now, "192.0.2.20", "two@example.test", limits, false) {
		t.Fatal("per-IP limit was not enforced")
	}
	if contactState.canAccept(now, "192.0.2.21", "one@example.test", limits, false) {
		t.Fatal("per-email limit was not enforced")
	}
	if !contactState.countAccepted(now, "192.0.2.21", "two@example.test", limits, false) {
		t.Fatal("second distinct submission should be accepted under the global limit")
	}
	if contactState.canAccept(now, "192.0.2.22", "three@example.test", limits, false) {
		t.Fatal("global limit was not enforced")
	}
	if !contactState.canAccept(now.Add(2*time.Minute), "192.0.2.20", "one@example.test", limits, false) {
		t.Fatal("expired rate-limit entries were not cleaned up")
	}
	contactState.banned["192.0.2.30"] = now.Add(time.Hour)
	if contactState.canAccept(now, "192.0.2.30", "overlay@example.test", limits, false) {
		t.Fatal("active IP ban was not enforced")
	}
	if !contactState.canAccept(now, "192.0.2.30", "overlay@example.test", limits, true) {
		t.Fatal("overlay request was blocked by a clearnet IP ban")
	}
}

func TestContactCaptchaConsumesAnswersAndForcesSimpleOnOverlayHosts(t *testing.T) {
	cfg, db := contactTestServer(t)
	challenge, err := issueContactCaptcha(db)
	if err != nil {
		t.Fatal(err)
	}
	answer := contactCaptchaAnswer(t, challenge.ID)
	values := map[string]string{"captcha_id": challenge.ID, "captcha_answer": answer}
	request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/contact", nil)
	if err := validateContactCaptcha(db, cfg, request, values); err != nil {
		t.Fatalf("valid simple CAPTCHA answer rejected: %v", err)
	}
	if err := validateContactCaptcha(db, cfg, request, values); err == nil {
		t.Fatal("CAPTCHA answer was accepted more than once")
	}

	cfg.Pages.Contact.Captcha = "recaptcha"
	challenge, err = issueContactCaptcha(db)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "registry.example.com.onion"
	values = map[string]string{"captcha_id": challenge.ID, "captcha_answer": contactCaptchaAnswer(t, challenge.ID)}
	if err := validateContactCaptcha(db, cfg, request, values); err != nil {
		t.Fatalf("overlay host did not use its simple CAPTCHA fallback: %v", err)
	}
}

func TestContactDuplicateDetectionNormalizesWhitespaceAndExpires(t *testing.T) {
	resetContactRuntime(t)
	now := time.Now().UTC()
	values := map[string]string{"email": " REPORTER@example.test ", "subject": " Data request ", "message": "line one\n  line two"}
	if contactState.isDuplicate(now, values, time.Minute) {
		t.Fatal("first submission was marked duplicate")
	}
	duplicate := map[string]string{"email": "reporter@example.test", "subject": "data request", "message": "LINE ONE line two"}
	if !contactState.isDuplicate(now.Add(time.Second), duplicate, time.Minute) {
		t.Fatal("case and whitespace normalized duplicate was not detected")
	}
	if contactState.isDuplicate(now.Add(2*time.Minute), duplicate, time.Minute) {
		t.Fatal("expired duplicate entry remained active")
	}
	if contactState.isDuplicate(now, duplicate, 0) {
		t.Fatal("duplicate detection should be disabled for a non-positive window")
	}
}

func TestVerifyContactProviderHandlesResponsesWithoutExternalNetwork(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	tests := []struct {
		name      string
		status    int
		body      string
		provider  string
		secret    string
		proof     string
		wantError bool
	}{
		{name: "successful recaptcha", status: http.StatusOK, body: `{"success":true}`, provider: "recaptcha", secret: "secret", proof: "proof"},
		{name: "provider rejects proof", status: http.StatusOK, body: `{"success":false}`, provider: "hcaptcha", secret: "secret", proof: "proof", wantError: true},
		{name: "invalid response JSON", status: http.StatusOK, body: "not-json", provider: "recaptcha", secret: "secret", proof: "proof", wantError: true},
		{name: "provider failure status", status: http.StatusServiceUnavailable, body: `{}`, provider: "recaptcha", secret: "secret", proof: "proof", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requestProblem := ""
			http.DefaultTransport = contactRoundTripper(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPost || request.URL.Host != "www.google.com" && request.URL.Host != "api.hcaptcha.com" {
					requestProblem = "unexpected provider request " + request.Method + " " + request.URL.String()
				}
				body, readErr := io.ReadAll(request.Body)
				if readErr != nil {
					requestProblem = "unable to read provider request body: " + readErr.Error()
				}
				form, err := url.ParseQuery(string(body))
				if err != nil || form.Get("secret") != test.secret || form.Get("response") != test.proof {
					requestProblem = "provider request did not contain the expected credentials"
				}
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body)), Header: make(http.Header), Request: request}, nil
			})
			request := httptest.NewRequest(http.MethodPost, "https://registry.example.com/server/contact", nil)
			err := verifyContactProvider(test.provider, test.secret, test.proof, request)
			if (err != nil) != test.wantError {
				t.Fatalf("verifyContactProvider() error = %v, wantError %t", err, test.wantError)
			}
			if requestProblem != "" {
				t.Fatal(requestProblem)
			}
		})
	}
	for _, test := range []struct {
		provider string
		secret   string
		proof    string
	}{
		{provider: "unsupported", secret: "secret", proof: "proof"},
		{provider: "recaptcha", proof: "proof"},
		{provider: "hcaptcha", secret: "secret"},
	} {
		request := httptest.NewRequest(http.MethodPost, "/contact", nil)
		if err := verifyContactProvider(test.provider, test.secret, test.proof, request); err == nil {
			t.Errorf("verifyContactProvider(%q, %q, %q) unexpectedly succeeded", test.provider, test.secret, test.proof)
		}
	}
}

type contactRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip contactRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func contactCaptchaAnswer(t *testing.T, challengeID string) string {
	t.Helper()
	raw, err := hex.DecodeString(challengeID)
	if err != nil || len(raw) < 3 {
		t.Fatalf("decode CAPTCHA challenge ID: %v", err)
	}
	a, b := int(raw[0]%20)+1, int(raw[1]%20)+1
	answer := a + b
	if raw[2]%2 == 1 {
		if a < b {
			a, b = b, a
		}
		answer = a - b
	}
	return strconv.Itoa(answer)
}

func TestContactReviewAndConfirmAPIRejectsMissingConfirmationAndDelivery(t *testing.T) {
	cfg, db := contactTestServer(t)
	resetContactRuntime(t)
	now := time.Now().UTC()
	values := map[string]string{"type": "privacy", "name": "Reporter", "email": "reporter@example.test", "request_kind": "access", "subject": "Data request", "message": "Please send my data"}
	token, err := newContactReviewToken(db, values, now.Add(-time.Minute), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		confirmed bool
		want      int
	}{
		{name: "confirmation required", want: http.StatusBadRequest},
		{name: "delivery disabled", confirmed: true, want: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := map[string]any{"step": "confirm", "review_token": token, "confirmed": test.confirmed}
			for key, value := range values {
				payload[key] = value
			}
			body, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(body)))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			contactSubmit(response, request, cfg, db, server.Assets, true)
			if response.Code != test.want {
				t.Fatalf("contact confirmation status=%d body=%s, want %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
}

func TestContactEditAPIRefreshesTokensAndCAPTCHA(t *testing.T) {
	cfg, db := contactTestServer(t)
	resetContactRuntime(t)
	now := time.Now().UTC()
	values := map[string]string{"type": "privacy", "name": "Reporter", "email": "reporter@example.test", "request_kind": "access", "subject": "Data request", "message": "Please send my data"}
	token, err := newContactReviewToken(db, values, now.Add(-time.Minute), false)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"step": "edit", "review_token": token}
	for key, value := range values {
		payload[key] = value
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	contactSubmit(response, request, cfg, db, server.Assets, true)
	if response.Code != http.StatusOK {
		t.Fatalf("contact edit status=%d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			FormToken string         `json:"form_token"`
			Captcha   map[string]any `json:"captcha"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Data.FormToken == "" || result.Data.Captcha["provider"] != "simple" || result.Data.Captcha["captcha_id"] == "" {
		t.Fatalf("edit response did not issue a fresh form token and challenge: %#v", result.Data)
	}
}

func resetContactRuntime(t *testing.T) {
	t.Helper()
	contactState.mu.Lock()
	previous := struct {
		formNonces map[string]time.Time
		reviewUsed map[string]time.Time
		limits     map[string][]time.Time
		banned     map[string]time.Time
		strikes    map[string][]time.Time
		duplicates map[string]time.Time
	}{
		formNonces: contactState.formNonces,
		reviewUsed: contactState.reviewUsed,
		limits:     contactState.limits,
		banned:     contactState.banned,
		strikes:    contactState.strikes,
		duplicates: contactState.duplicates,
	}
	contactState.formNonces = map[string]time.Time{}
	contactState.reviewUsed = map[string]time.Time{}
	contactState.limits = map[string][]time.Time{}
	contactState.banned = map[string]time.Time{}
	contactState.strikes = map[string][]time.Time{}
	contactState.duplicates = map[string]time.Time{}
	contactState.mu.Unlock()
	t.Cleanup(func() {
		contactState.mu.Lock()
		contactState.formNonces = previous.formNonces
		contactState.reviewUsed = previous.reviewUsed
		contactState.limits = previous.limits
		contactState.banned = previous.banned
		contactState.strikes = previous.strikes
		contactState.duplicates = previous.duplicates
		contactState.mu.Unlock()
	})
}
