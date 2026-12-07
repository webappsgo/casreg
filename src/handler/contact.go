package handler

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type contactChoice struct {
	Value       string
	Label       string
	Description string
}

type contactFieldDescriptor struct {
	Name          string           `json:"name"`
	Type          string           `json:"type"`
	Required      bool             `json:"required"`
	MaxLength     *int             `json:"max_length"`
	RequiredWhen  map[string]any   `json:"required_when"`
	MaxLengthWhen []map[string]any `json:"max_length_when"`
}

type contactCaptchaView struct {
	Provider string
	SiteKey  string
	ID       string
	Question string
	Fallback contactCaptchaFallback
}

type contactCaptchaFallback struct {
	ID       string
	Question string
}

type contactPageView struct {
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	CSRF            string
	ApplicationName string
	Canonical       string
	Mode            string
	Type            string
	TypeTitle       string
	FQDN            string
	FormToken       string
	SecurityID      string
	Error           string
	Notice          string
	TrackingID      string
	Types           []contactChoice
	AbuseEmail      string
	ValuesByName    map[string]string
	Values          []contactFormValue
	ReviewFields    []contactReviewField
	ReviewToken     string
	Components      []contactChoice
	Captcha         contactCaptchaView
}

type contactFormValue struct {
	Name  string
	Value string
}

type contactReviewField struct {
	Label string
	Value string
}

type contactAPIView struct {
	Fields      []contactFieldDescriptor `json:"fields"`
	Captcha     map[string]any           `json:"captcha"`
	FormToken   string                   `json:"form_token"`
	Types       []contactChoice          `json:"types"`
	SecurityID  string                   `json:"security_id,omitempty"`
	SecurityURL string                   `json:"security_url"`
	AbuseEmail  string                   `json:"abuse_email,omitempty"`
}

// ContactPage serves the public contact form contract and its server-rendered chooser.
func ContactPage(cfg *config.Config, db *gorm.DB, assets fs.FS, api bool) http.HandlerFunc {
	page, templateErr := parsePublicShellPage(assets, "contact.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil || !cfg.Pages.Contact.Enabled {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			contactSubmit(w, r, cfg, db, assets, api)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		if api || acceptsJSON(r) {
			challenge, challengeErr := issueContactCaptcha(db)
			if challengeErr != nil {
				http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
				return
			}
			view, tokenErr := contactAPIViewFor(db, cfg, r, challenge)
			if tokenErr != nil {
				http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
				return
			}
			writeSuccess(w, r, http.StatusOK, view)
			return
		}
		if templateErr != nil || page == nil || db == nil {
			http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
			return
		}
		view := contactPageView{
			Language: accountLanguage(cfg, r), Theme: "dark", NextTheme: "light", CSRF: csrfTokenForContact(r),
			ApplicationName: cfg.Application.Name, Canonical: NewPublicPages(cfg, db, assets).BuildURL(r, "/server/contact"),
			Mode: "chooser", Types: contactTypes(), ValuesByName: map[string]string{},
			AbuseEmail: publicAbuseEmailFor(cfg, r),
		}
		if parsed, err := url.Parse(view.Canonical); err == nil {
			view.FQDN = parsed.Hostname()
		}
		if cookie, err := r.Cookie("theme"); err == nil {
			if cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto" {
				view.Theme = cookie.Value
			}
		}
		view.NextTheme = nextPublicTheme(view.Theme)
		view.Dir = languageDirection(view.Language)
		selected := r.URL.Query().Get("type")
		securityID := strings.TrimSpace(r.URL.Query().Get("security_id"))
		if securityID != "" && validSecurityID(db, securityID, time.Now().UTC()) {
			view.Mode, view.Type, view.TypeTitle, view.SecurityID = "security", "security", "Report a security vulnerability", securityID
			view.ValuesByName["security_id"] = securityID
			view.Captcha.Provider = cfg.Pages.Contact.Captcha
			if strings.HasSuffix(strings.ToLower(view.FQDN), ".onion") || strings.HasSuffix(strings.ToLower(view.FQDN), ".i2p") {
				view.Captcha.Provider = "simple"
			}
			challenge, err := issueContactCaptcha(db)
			if err != nil {
				http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
				return
			}
			view.Captcha.SiteKey = cfg.Pages.Contact.CaptchaSiteKey
			if view.Captcha.Provider == "simple" {
				view.Captcha.ID, view.Captcha.Question = challenge.ID, challengeQuestion(challenge)
			} else {
				view.Captcha.Fallback = contactCaptchaFallback{ID: challenge.ID, Question: challengeQuestion(challenge)}
			}
			view.FormToken, err = newContactFormToken(db, cfg, time.Now())
			if err != nil {
				http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
				return
			}
		} else if title, ok := contactTypeTitle(selected); ok {
			view.Mode, view.Type, view.TypeTitle = "form", selected, title
			if strings.HasSuffix(strings.ToLower(view.FQDN), ".onion") || strings.HasSuffix(strings.ToLower(view.FQDN), ".i2p") {
				view.Captcha.Provider = "simple"
			} else {
				view.Captcha.Provider = cfg.Pages.Contact.Captcha
			}
			challenge, err := issueContactCaptcha(db)
			if err != nil {
				http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
				return
			}
			view.Captcha.SiteKey = cfg.Pages.Contact.CaptchaSiteKey
			if view.Captcha.Provider == "simple" {
				view.Captcha.ID, view.Captcha.Question = challenge.ID, challengeQuestion(challenge)
			} else {
				view.Captcha.Fallback = contactCaptchaFallback{ID: challenge.ID, Question: challengeQuestion(challenge)}
			}
			view.FormToken, err = newContactFormToken(db, cfg, time.Now())
			if err != nil {
				http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		if err := executePageTemplate(w, page, contactTemplateData(view, cfg, r)); err != nil {
			return
		}
	}
}

func contactTemplateData(view contactPageView, cfg *config.Config, r *http.Request) map[string]any {
	const description = "Submit an abuse, DMCA, privacy, or security report."
	data := publicShellTemplateData(view, cfg, r, "Report a concern", description)
	data["Mode"] = view.Mode
	data["Canonical"] = view.Canonical
	data["Robots"] = "noindex,nofollow"
	return data
}

func contactTypes() []contactChoice {
	return []contactChoice{
		{Value: "abuse", Label: "Report abuse", Description: "Report abusive content or a terms violation at a URL on this site."},
		{Value: "dmca", Label: "Send a DMCA notice", Description: "Submit a copyright takedown notice for a URL on this site."},
		{Value: "privacy", Label: "Make a privacy request", Description: "Request access, export, deletion, correction, or opt-out of personal data processing."},
	}
}

func contactTypeTitle(value string) (string, bool) {
	for _, choice := range contactTypes() {
		if choice.Value == value {
			return choice.Label, true
		}
	}
	return "", false
}

func publicAbuseEmail(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if value := strings.TrimSpace(cfg.Contact.Abuse.Email); value != "" {
		return value
	}
	return strings.TrimSpace(cfg.Contact.General.Email)
}

func publicAbuseEmailFor(cfg *config.Config, r *http.Request) string {
	if middleware.IsTorRequest(r) {
		return strings.TrimSpace(cfg.Server.Tor.ContactEmail)
	}
	return publicAbuseEmail(cfg)
}

func contactAPIViewFor(db *gorm.DB, cfg *config.Config, r *http.Request, challenge model.CaptchaChallenge) (contactAPIView, error) {
	token, err := newContactFormToken(db, cfg, time.Now())
	if err != nil {
		return contactAPIView{}, err
	}
	provider := cfg.Pages.Contact.Captcha
	host := r.Host
	if splitHost, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = splitHost
	}
	if strings.HasSuffix(strings.ToLower(host), ".onion") || strings.HasSuffix(strings.ToLower(host), ".i2p") {
		provider = "simple"
	}
	apiCaptcha := map[string]any{"provider": "simple", "captcha_id": challenge.ID, "question": challengeQuestion(challenge)}
	if provider != "simple" {
		apiCaptcha = map[string]any{"provider": provider, "site_key": cfg.Pages.Contact.CaptchaSiteKey, "fallback": map[string]string{"provider": "simple", "captcha_id": challenge.ID, "question": challengeQuestion(challenge)}}
	}
	fields := contactFields()
	types := contactTypes()
	securityID := strings.TrimSpace(r.URL.Query().Get("security_id"))
	if securityID != "" && validSecurityID(db, securityID, time.Now().UTC()) {
		fields = securityContactFields()
		types = []contactChoice{{Value: "security", Label: "Report a security vulnerability"}}
	}
	return contactAPIView{Fields: fields, Captcha: apiCaptcha, FormToken: token, Types: types, SecurityID: securityIDIfValid(db, securityID), SecurityURL: "/server/security", AbuseEmail: publicAbuseEmailFor(cfg, r)}, nil
}

func contactFields() []contactFieldDescriptor {
	max := func(value int) *int { return &value }
	return []contactFieldDescriptor{
		{Name: "type", Type: "enum", Required: true},
		{Name: "name", Type: "text", Required: true, MaxLength: max(100)},
		{Name: "email", Type: "email", Required: true, MaxLength: max(254)},
		{Name: "subject", Type: "text", Required: true, MaxLength: max(200)},
		{Name: "message", Type: "textarea", Required: true, MaxLength: max(5000)},
		{Name: "reported_url", Type: "url", RequiredWhen: map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}, MaxLength: max(2048)},
		{Name: "reason", Type: "enum", RequiredWhen: map[string]any{"field": "type", "equals": "abuse"}},
		{Name: "copyrighted_work", Type: "textarea", RequiredWhen: map[string]any{"field": "type", "equals": "dmca"}, MaxLength: max(2000)},
		{Name: "good_faith", Type: "checkbox", RequiredWhen: map[string]any{"field": "type", "equals": "dmca"}},
		{Name: "accuracy", Type: "checkbox", RequiredWhen: map[string]any{"field": "type", "equals": "dmca"}},
		{Name: "signature", Type: "text", RequiredWhen: map[string]any{"field": "type", "equals": "dmca"}, MaxLength: max(100)},
		{Name: "request_kind", Type: "enum", RequiredWhen: map[string]any{"field": "type", "equals": "privacy"}},
		{Name: "captcha", Type: "captcha", Required: true},
		{Name: "form_token", Type: "hidden", Required: true, MaxLength: max(128)},
		{Name: "step", Type: "hidden", MaxLength: max(10)},
		{Name: "review_token", Type: "hidden", MaxLength: max(300)},
		{Name: "confirmed", Type: "checkbox"},
	}
}

func securityContactFields() []contactFieldDescriptor {
	max := func(value int) *int { return &value }
	return []contactFieldDescriptor{
		{Name: "type", Type: "hidden", Required: true},
		{Name: "name", Type: "text", Required: true, MaxLength: max(100)},
		{Name: "email", Type: "email", Required: true, MaxLength: max(254)},
		{Name: "researcher_gpg", Type: "text", MaxLength: max(16384), MaxLengthWhen: []map[string]any{{"prefix": "https://", "max_length": 2048}}},
		{Name: "affected_component", Type: "text", Required: true, MaxLength: max(255)},
		{Name: "affected_endpoint", Type: "text", MaxLength: max(2048)},
		{Name: "severity", Type: "enum", Required: true},
		{Name: "vulnerability_summary", Type: "text", Required: true, MaxLength: max(200)},
		{Name: "steps_to_reproduce", Type: "textarea", Required: true, MaxLength: max(10000)},
		{Name: "impact", Type: "textarea", Required: true, MaxLength: max(5000)},
		{Name: "suggested_fix", Type: "textarea", MaxLength: max(5000)},
		{Name: "cve_requested", Type: "checkbox"},
		{Name: "disclosure_days", Type: "number"},
		{Name: "credit_preference", Type: "enum", Required: true},
		{Name: "credit_handle", Type: "text", RequiredWhen: map[string]any{"field": "credit_preference", "equals": "handle"}, MaxLength: max(100)},
		{Name: "coordinated_disclosure", Type: "checkbox", Required: true},
		{Name: "captcha", Type: "captcha", Required: true},
		{Name: "security_id", Type: "hidden", Required: true, MaxLength: max(16)},
		{Name: "form_token", Type: "hidden", Required: true, MaxLength: max(128)},
		{Name: "step", Type: "hidden", MaxLength: max(10)},
		{Name: "review_token", Type: "hidden", MaxLength: max(300)},
		{Name: "confirmed", Type: "checkbox"},
	}
}

func securityIDIfValid(db *gorm.DB, id string) string {
	if validSecurityID(db, id, time.Now().UTC()) {
		return id
	}
	return ""
}

func issueContactCaptcha(db *gorm.DB) (model.CaptchaChallenge, error) {
	if db == nil {
		return model.CaptchaChallenge{}, fmt.Errorf("captcha storage is unavailable")
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return model.CaptchaChallenge{}, err
	}
	a, b := int(random[0]%20)+1, int(random[1]%20)+1
	operator := "+"
	answer := a + b
	if random[2]%2 == 1 {
		operator, answer = "-", a-b
		if answer < 0 {
			a, b = b, a
			answer = a - b
		}
	}
	id := hex.EncodeToString(random[:])
	answerHash := sha256.Sum256([]byte(id + ":" + fmt.Sprint(answer)))
	challenge := model.CaptchaChallenge{ID: id, AnswerHash: hex.EncodeToString(answerHash[:]), ExpiresAt: time.Now().UTC().Add(10 * time.Minute)}
	if err := db.Create(&challenge).Error; err != nil {
		return model.CaptchaChallenge{}, err
	}
	_ = operator
	return challenge, nil
}

func challengeQuestion(challenge model.CaptchaChallenge) string {
	raw, err := hex.DecodeString(challenge.ID)
	if err != nil || len(raw) < 3 {
		return ""
	}
	a, b := int(raw[0]%20)+1, int(raw[1]%20)+1
	if raw[2]%2 == 1 {
		if a < b {
			a, b = b, a
		}
		return fmt.Sprintf("%d - %d = ?", a, b)
	}
	return fmt.Sprintf("%d + %d = ?", a, b)
}

func csrfTokenForContact(r *http.Request) string {
	return middleware.CSRFTokenFromContext(r)
}

func newContactFormToken(db *gorm.DB, cfg *config.Config, issued time.Time) (string, error) {
	if cfg == nil || db == nil {
		return "", fmt.Errorf("contact form signing key is unavailable")
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return "", err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	issuedText := fmt.Sprint(issued.Unix())
	nonceText := hex.EncodeToString(nonce[:])
	payload := "contact-form|" + issuedText + "|" + nonceText
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	return issuedText + "." + nonceText + "." + hex.EncodeToString(mac.Sum(nil)), nil
}
