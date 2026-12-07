package handler

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type contactRuntime struct {
	mu         sync.Mutex
	formNonces map[string]time.Time
	reviewUsed map[string]time.Time
	limits     map[string][]time.Time
	banned     map[string]time.Time
	strikes    map[string][]time.Time
	duplicates map[string]time.Time
}

var contactState = contactRuntime{
	formNonces: map[string]time.Time{},
	reviewUsed: map[string]time.Time{},
	limits:     map[string][]time.Time{},
	banned:     map[string]time.Time{},
	strikes:    map[string][]time.Time{},
	duplicates: map[string]time.Time{},
}

type contactSubmission struct {
	values      map[string]string
	formToken   string
	reviewToken string
	step        string
	website     string
	confirmed   bool
}

func contactSubmit(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, assets fs.FS, api bool) {
	if db == nil {
		contactFailure(w, r, api, 503, "SERVICE_UNAVAILABLE", "Contact form is unavailable", "")
		return
	}
	if !api && !sameSiteContactRequest(cfg, db, r) {
		contactState.recordStrike(time.Now().UTC(), middleware.OriginalPeerIP(r), cfg.Pages.Contact.Antispam)
		contactFailure(w, r, false, 400, "VALIDATION_FAILED", "Please submit the form from this site", "origin")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	submission, err := parseContactSubmission(r, api)
	if err != nil {
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Your report could not be submitted", "body")
		return
	}
	submission.values["type"] = strings.TrimSpace(submission.values["type"])
	if submission.values["type"] == "" && validSecurityID(db, submission.values["security_id"], time.Now().UTC()) {
		submission.values["type"] = "security"
	}
	typeName := submission.values["type"]
	securityMode := typeName == "security"
	if securityMode {
		if !validSecurityID(db, submission.values["security_id"], time.Now().UTC()) {
			contactFailure(w, r, api, http.StatusBadRequest, "VALIDATION_FAILED", "Your report could not be submitted", "security_id")
			return
		}
	} else if _, ok := contactTypeTitle(typeName); !ok {
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Your report could not be submitted", "type")
		return
	}
	if submission.step == "confirm" {
		contactConfirm(w, r, cfg, db, assets, api, submission)
		return
	}
	if submission.step == "edit" {
		contactEdit(w, r, cfg, db, assets, api, submission)
		return
	}
	if submission.step != "" && submission.step != "submit" {
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Your report could not be submitted", "step")
		return
	}
	now := time.Now().UTC()
	if err := validateContactFields(cfg, r, typeName, submission.values); err != nil {
		if err.Error() == "content" {
			contactState.recordStrike(now, middleware.OriginalPeerIP(r), cfg.Pages.Contact.Antispam)
		}
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Your report could not be submitted", err.Error())
		return
	}
	if submission.website != "" {
		contactState.recordStrike(now, middleware.OriginalPeerIP(r), cfg.Pages.Contact.Antispam)
		respondContactReview(w, r, cfg, db, assets, api, submission, now, true)
		return
	}
	if !consumeContactFormToken(db, cfg, submission.formToken, now) {
		contactState.recordStrike(now, middleware.OriginalPeerIP(r), cfg.Pages.Contact.Antispam)
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Please wait a moment and submit again", "form_token")
		return
	}
	if err := validateContactCaptcha(db, cfg, r, submission.values); err != nil {
		contactState.recordStrike(now, middleware.OriginalPeerIP(r), cfg.Pages.Contact.Antispam)
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Your report could not be submitted", "captcha")
		return
	}
	clientIP := middleware.OriginalPeerIP(r)
	if !contactState.canAccept(now, clientIP, strings.ToLower(submission.values["email"]), cfg.Pages.Contact.Antispam, contactOnionOrI2P(r)) {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(cfg.Pages.Contact.Antispam.Window.Seconds()))))
		contactFailure(w, r, api, 429, "RATE_LIMITED", "Please wait before submitting another report", "")
		return
	}
	respondContactReview(w, r, cfg, db, assets, api, submission, now, false)
}

func respondContactReview(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, assets fs.FS, api bool, submission contactSubmission, now time.Time, dropped bool) {
	typeName := submission.values["type"]
	securityMode := typeName == "security"
	reviewToken, err := newContactReviewToken(db, submission.values, now, dropped)
	if err != nil {
		contactFailure(w, r, api, 503, "SERVICE_UNAVAILABLE", "Contact form is unavailable", "")
		return
	}
	newFormToken, err := newContactFormToken(db, cfg, now)
	if err != nil {
		contactFailure(w, r, api, 503, "SERVICE_UNAVAILABLE", "Contact form is unavailable", "")
		return
	}
	if api {
		subject := submission.values["subject"]
		if securityMode {
			subject = submission.values["vulnerability_summary"]
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{
			"review":                map[string]string{"type": typeName, "email": submission.values["email"], "subject": subject},
			"review_token":          reviewToken,
			"confirm_after_seconds": cfg.Pages.Contact.Antispam.ReviewMinSeconds,
		})
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, templateErr := contactReviewPage(w, cfg, db, assets, r, submission, reviewToken, newFormToken)
	if templateErr != nil {
		http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
		return
	}
}

func parseContactSubmission(r *http.Request, api bool) (contactSubmission, error) {
	submission := contactSubmission{values: map[string]string{}, step: "submit"}
	if api && strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var values map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&values); err != nil {
			return submission, err
		}
		for key, raw := range values {
			if key == "confirmed" {
				var value config.Bool
				if err := json.Unmarshal(raw, &value); err != nil {
					return submission, fmt.Errorf("invalid contact field")
				}
				submission.confirmed = bool(value)
				continue
			}
			var value string
			if err := json.Unmarshal(raw, &value); err != nil {
				return submission, fmt.Errorf("invalid contact field")
			}
			switch key {
			case "form_token":
				submission.formToken = value
			case "review_token":
				submission.reviewToken = value
			case "step":
				submission.step = value
			case "website":
				submission.website = value
			default:
				submission.values[key] = value
			}
		}
		return submission, nil
	}
	if err := r.ParseForm(); err != nil {
		return submission, err
	}
	for key, values := range r.PostForm {
		if len(values) > 1 {
			return submission, fmt.Errorf("duplicate contact field")
		}
		value := ""
		if len(values) > 0 {
			value = values[0]
		}
		switch key {
		case "form_token":
			submission.formToken = value
		case "review_token":
			submission.reviewToken = value
		case "step":
			submission.step = value
		case "website":
			submission.website = value
		case "confirmed":
			parsed, err := config.ParseBool(value, false)
			if err != nil {
				return submission, err
			}
			submission.confirmed = parsed
		default:
			submission.values[key] = value
		}
	}
	return submission, nil
}

func sameSiteContactRequest(cfg *config.Config, db *gorm.DB, r *http.Request) bool {
	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site != "" && site != "same-origin" {
		return false
	}
	value := strings.TrimSpace(r.Header.Get("Origin"))
	if value == "" {
		value = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if value == "" {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	return middleware.IsOwnOrigin(r, cfg, db, parsed.Scheme+"://"+parsed.Host)
}

func validateContactFields(cfg *config.Config, r *http.Request, typeName string, values map[string]string) error {
	if typeName == "security" {
		return validateSecurityContactFields(values)
	}
	allowed := map[string]bool{"name": true, "email": true, "subject": true, "message": true, "type": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true}
	switch typeName {
	case "abuse":
		allowed["reported_url"], allowed["reason"] = true, true
	case "dmca":
		allowed["reported_url"], allowed["copyrighted_work"], allowed["good_faith"], allowed["accuracy"], allowed["signature"] = true, true, true, true, true
	case "privacy":
		allowed["request_kind"] = true
	}
	for key := range values {
		if !allowed[key] {
			return fmt.Errorf("unknown field")
		}
	}
	required := []string{"name", "email", "subject", "message"}
	switch typeName {
	case "abuse":
		required = append(required, "reported_url", "reason")
	case "dmca":
		required = append(required, "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature")
	case "privacy":
		required = append(required, "request_kind")
	}
	for _, key := range required {
		if strings.TrimSpace(values[key]) == "" {
			return fmt.Errorf("%s", key)
		}
	}
	limits := map[string]int{"name": 100, "email": 254, "subject": 200, "message": 5000, "reported_url": 2048, "copyrighted_work": 2000, "signature": 100}
	for key, value := range values {
		if !utf8.ValidString(value) || hasInvisibleOverride(value) {
			return fmt.Errorf("%s", key)
		}
		if oneOf(key, "name", "email", "subject") && containsContactControl(value) || containsForbiddenContactControl(value) {
			return fmt.Errorf("%s", key)
		}
		if limit, ok := limits[key]; ok && len([]rune(strings.TrimSpace(value))) > limit {
			return fmt.Errorf("%s", key)
		}
	}
	if strings.ContainsAny(values["email"], ",;<>") {
		return fmt.Errorf("email")
	}
	address, err := mail.ParseAddress(strings.TrimSpace(values["email"]))
	if err != nil || address.Address != strings.TrimSpace(values["email"]) {
		return fmt.Errorf("email")
	}
	if typeName == "abuse" || typeName == "dmca" {
		if !validContactReportedURL(cfg, r, values["reported_url"]) {
			return fmt.Errorf("reported_url")
		}
	}
	if typeName == "abuse" && !oneOf(values["reason"], "illegal_content", "terms_violation", "harassment", "malware_phishing", "other") {
		return fmt.Errorf("reason")
	}
	if typeName == "privacy" && !oneOf(values["request_kind"], "access", "export", "deletion", "correction", "opt_out", "other") {
		return fmt.Errorf("request_kind")
	}
	if typeName == "dmca" {
		for _, field := range []string{"good_faith", "accuracy"} {
			accepted, err := config.ParseBool(values[field], false)
			if err != nil || !accepted {
				return fmt.Errorf("%s", field)
			}
			values[field] = "true"
		}
	}
	if err := validateContactContent(cfg, r, typeName, values); err != nil {
		return err
	}
	if blockedEmailDomain(values["email"], cfg.Pages.Contact.Antispam.BlockedEmailDomains) {
		return fmt.Errorf("email")
	}
	return nil
}

func validateSecurityContactFields(values map[string]string) error {
	allowed := map[string]bool{
		"type": true, "security_id": true, "name": true, "email": true,
		"researcher_gpg": true, "affected_component": true, "affected_endpoint": true,
		"severity": true, "vulnerability_summary": true, "steps_to_reproduce": true,
		"impact": true, "suggested_fix": true, "cve_requested": true,
		"disclosure_days": true, "credit_preference": true, "credit_handle": true,
		"coordinated_disclosure": true, "captcha_id": true, "captcha_answer": true,
		"captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true,
	}
	for key, value := range values {
		if !allowed[key] || !utf8.ValidString(value) || hasInvisibleOverride(value) {
			return fmt.Errorf("%s", key)
		}
		for _, character := range value {
			if character == 0 || character < 0x20 && character != '\n' && character != '\r' && character != '\t' || character == 0x7f {
				return fmt.Errorf("%s", key)
			}
		}
	}
	for _, key := range []string{"name", "email", "affected_component", "severity", "vulnerability_summary", "steps_to_reproduce", "impact", "credit_preference", "coordinated_disclosure"} {
		if strings.TrimSpace(values[key]) == "" {
			return fmt.Errorf("%s", key)
		}
	}
	limits := map[string]int{"name": 100, "email": 254, "researcher_gpg": 16384, "affected_component": 255, "affected_endpoint": 2048, "vulnerability_summary": 200, "steps_to_reproduce": 10000, "impact": 5000, "suggested_fix": 5000, "credit_handle": 100}
	for key, limit := range limits {
		if utf8.RuneCountInString(strings.TrimSpace(values[key])) > limit {
			return fmt.Errorf("%s", key)
		}
	}
	if strings.HasPrefix(values["researcher_gpg"], "https://") && utf8.RuneCountInString(strings.TrimSpace(values["researcher_gpg"])) > 2048 {
		return fmt.Errorf("researcher_gpg")
	}
	if strings.HasPrefix(values["researcher_gpg"], "http://") {
		return fmt.Errorf("researcher_gpg")
	}
	if strings.ContainsAny(values["email"], ",;<>\r\n") {
		return fmt.Errorf("email")
	}
	address, err := mail.ParseAddress(strings.TrimSpace(values["email"]))
	if err != nil || address.Address != strings.TrimSpace(values["email"]) {
		return fmt.Errorf("email")
	}
	if !oneOf(values["severity"], "critical", "high", "medium", "low", "informational") {
		return fmt.Errorf("severity")
	}
	if !oneOf(values["credit_preference"], "real_name", "handle", "no", "anonymous") {
		return fmt.Errorf("credit_preference")
	}
	if values["credit_preference"] == "handle" && strings.TrimSpace(values["credit_handle"]) == "" {
		return fmt.Errorf("credit_handle")
	}
	coordinatedDisclosure, err := config.ParseBool(values["coordinated_disclosure"], false)
	if err != nil || !coordinatedDisclosure {
		return fmt.Errorf("coordinated_disclosure")
	}
	values["coordinated_disclosure"] = "true"
	cveRequested, err := config.ParseBool(values["cve_requested"], false)
	if err != nil {
		return fmt.Errorf("cve_requested")
	}
	values["cve_requested"] = strconv.FormatBool(cveRequested)
	if values["disclosure_days"] != "" {
		days, err := strconv.Atoi(values["disclosure_days"])
		if err != nil || days < 1 || days > 365 {
			return fmt.Errorf("disclosure_days")
		}
	}
	return nil
}

func containsContactControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func containsForbiddenContactControl(value string) bool {
	for _, character := range value {
		if character == 0 || character == 0x7f || character < 0x20 && character != '\n' && character != '\r' && character != '\t' {
			return true
		}
	}
	return false
}

func hasInvisibleOverride(value string) bool {
	for _, character := range value {
		if character == '\u200b' || character == '\u200c' || character == '\u200d' || character >= '\u202a' && character <= '\u202e' || character >= '\u2066' && character <= '\u2069' {
			return true
		}
	}
	return false
}

func containsMarkup(value string) bool {
	lower := strings.ToLower(value)
	return strings.ContainsAny(value, "<>") || strings.Contains(lower, "&lt;") || strings.Contains(lower, "&gt;") || strings.Contains(lower, "[url") || strings.Contains(lower, "[img") || strings.Contains(lower, "[b]") || strings.Contains(lower, "[/")
}

var bareContactDomain = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}(?::[0-9]{1,5})?(?:/[^\s]*)?$`)

func validateContactContent(cfg *config.Config, r *http.Request, typeName string, values map[string]string) error {
	if typeName == "security" {
		return nil
	}
	contentFields := []string{"name", "subject", "message", "reported_url", "copyrighted_work", "signature"}
	if cfg.Pages.Contact.Antispam.RejectMarkup {
		for _, key := range contentFields {
			if containsMarkup(values[key]) {
				return fmt.Errorf("content")
			}
		}
	}
	for _, word := range cfg.Pages.Contact.Antispam.BlockedWords {
		if word == "" {
			continue
		}
		for _, key := range []string{"name", "subject", "message"} {
			if strings.Contains(strings.ToLower(values[key]), strings.ToLower(word)) {
				return fmt.Errorf("content")
			}
		}
	}
	maxLinks := cfg.Pages.Contact.Antispam.MaxLinks
	if maxLinks <= 0 {
		maxLinks = 10
	}
	links := 0
	for _, key := range contentFields {
		for _, token := range strings.Fields(values[key]) {
			link, found := contactLinkToken(token)
			if !found {
				continue
			}
			if key == "name" || key == "subject" || !validContactLinkHost(cfg, r, link) {
				return fmt.Errorf("content")
			}
			links++
			if links > maxLinks {
				return fmt.Errorf("content")
			}
		}
	}
	return nil
}

func contactLinkToken(token string) (string, bool) {
	clean := strings.Trim(token, "()[]{}<>,;\"'")
	clean = strings.TrimRight(clean, ".!?:")
	lower := strings.ToLower(clean)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return clean, true
	}
	if strings.HasPrefix(lower, "www.") {
		return "https://" + clean, true
	}
	if strings.Contains(clean, "@") || !bareContactDomain.MatchString(clean) {
		return "", false
	}
	return "https://" + clean, true
}

func validContactLinkHost(cfg *config.Config, r *http.Request, value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	allowed := map[string]bool{}
	requestHost := r.Host
	if parsedHost, _, splitErr := net.SplitHostPort(requestHost); splitErr == nil {
		requestHost = parsedHost
	}
	if requestHost = strings.ToLower(strings.TrimSuffix(requestHost, ".")); requestHost != "" {
		allowed[requestHost] = true
	}
	for _, domain := range config.ValidDomainEntries(os.Getenv("DOMAIN"), config.IsDevelopmentMode(cfg.Server.Mode)) {
		allowed[domain] = true
	}
	if cfg.Server.PublicOrigin != "" {
		if origin, parseErr := url.Parse(cfg.Server.PublicOrigin); parseErr == nil && origin.Hostname() != "" {
			allowed[strings.ToLower(origin.Hostname())] = true
		}
	}
	return allowed[host]
}

func blockedEmailDomain(email string, blocked []string) bool {
	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		return false
	}
	for _, domain := range blocked {
		if strings.EqualFold(parts[1], strings.TrimSpace(domain)) {
			return true
		}
	}
	return false
}

func validContactReportedURL(cfg *config.Config, r *http.Request, value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	allowed := map[string]bool{}
	if host := strings.TrimSuffix(strings.ToLower(r.Host), "."); host != "" {
		if parsedHost, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = parsedHost
		}
		allowed[host] = true
	}
	for _, domain := range config.ValidDomainEntries(os.Getenv("DOMAIN"), config.IsDevelopmentMode(cfg.Server.Mode)) {
		allowed[domain] = true
	}
	if cfg.Server.PublicOrigin != "" {
		if origin, parseErr := url.Parse(cfg.Server.PublicOrigin); parseErr == nil && origin.Hostname() != "" {
			allowed[strings.ToLower(origin.Hostname())] = true
		}
	}
	if !allowed[strings.ToLower(parsed.Hostname())] || parsed.Path == "" || parsed.Path == "/" || parsed.Path == "/server/contact" || strings.HasPrefix(parsed.Path, "/api/") || strings.HasPrefix(parsed.Path, "/server/"+cfg.Server.AdminPath) {
		return false
	}
	return true
}

func oneOf(value string, candidates ...string) bool {
	for _, candidate := range candidates {
		if value == candidate {
			return true
		}
	}
	return false
}

func validateContactCaptcha(db *gorm.DB, cfg *config.Config, r *http.Request, values map[string]string) error {
	provider := cfg.Pages.Contact.Captcha
	if contactOnionOrI2P(r) {
		provider = "simple"
	}
	proof := values["captcha_response"]
	if provider == "recaptcha" && values["g-recaptcha-response"] != "" {
		proof = values["g-recaptcha-response"]
	}
	if provider == "hcaptcha" && values["h-captcha-response"] != "" {
		proof = values["h-captcha-response"]
	}
	if provider != "simple" && proof != "" {
		return verifyContactProvider(provider, cfg.Pages.Contact.CaptchaSecretKey, proof, r)
	}
	id, answer := values["captcha_id"], strings.TrimSpace(values["captcha_answer"])
	if id == "" || answer == "" {
		return fmt.Errorf("captcha")
	}
	var challenge model.CaptchaChallenge
	if err := db.Where("id = ? AND expires_at > ?", id, time.Now().UTC()).First(&challenge).Error; err != nil {
		return fmt.Errorf("captcha")
	}
	answerHash := sha256.Sum256([]byte(id + ":" + answer))
	valid := hmac.Equal([]byte(challenge.AnswerHash), []byte(hex.EncodeToString(answerHash[:])))
	if err := db.Delete(&challenge).Error; err != nil || !valid {
		return fmt.Errorf("captcha")
	}
	return nil
}

func verifyContactProvider(provider, secret, proof string, r *http.Request) error {
	endpoint := ""
	switch provider {
	case "recaptcha":
		endpoint = "https://www.google.com/recaptcha/api/siteverify"
	case "hcaptcha":
		endpoint = "https://api.hcaptcha.com/siteverify"
	default:
		return fmt.Errorf("captcha")
	}
	if secret == "" || proof == "" {
		return fmt.Errorf("captcha")
	}
	form := url.Values{"secret": {secret}, "response": {proof}}
	if ip := middleware.OriginalPeerIP(r); ip != "" {
		form.Set("remoteip", ip)
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("captcha")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("captcha")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("captcha")
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&result); err != nil || !result.Success {
		return fmt.Errorf("captcha")
	}
	return nil
}

func consumeContactFormToken(db *gorm.DB, cfg *config.Config, token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || db == nil {
		return false
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || len(parts[1]) != 32 {
		return false
	}
	issuedAt := time.Unix(issued, 0).UTC()
	age := now.Sub(issuedAt)
	if age < time.Duration(cfg.Pages.Contact.Antispam.MinFillSeconds)*time.Second || age > time.Duration(cfg.Pages.Contact.Antispam.MaxAgeSeconds)*time.Second {
		return false
	}
	payload := "contact-form|" + parts[0] + "|" + parts[1]
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	provided, err := hex.DecodeString(parts[2])
	if err != nil || !hmac.Equal(provided, mac.Sum(nil)) {
		return false
	}
	contactState.mu.Lock()
	defer contactState.mu.Unlock()
	cleanupContactState(now)
	if _, used := contactState.formNonces[parts[1]]; used {
		return false
	}
	if len(contactState.formNonces) >= 50000 {
		return false
	}
	contactState.formNonces[parts[1]] = issuedAt.Add(time.Duration(cfg.Pages.Contact.Antispam.MaxAgeSeconds) * time.Second)
	return true
}

func newContactReviewToken(db *gorm.DB, values map[string]string, now time.Time, dropped bool) (string, error) {
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return "", err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	issued := strconv.FormatInt(now.Unix(), 10)
	nonceText := hex.EncodeToString(nonce[:])
	digest := contactValuesDigest(values)
	flag := "n"
	if dropped {
		flag = "d"
	}
	payload := strings.Join([]string{"contact-review", issued, nonceText, flag, digest}, "|")
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	return strings.Join([]string{issued, nonceText, flag, hex.EncodeToString(mac.Sum(nil))}, "."), nil
}

func contactValuesDigest(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		if key != "captcha_id" && key != "captcha_answer" && key != "captcha_response" && key != "g-recaptcha-response" && key != "h-captcha-response" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		_, _ = fmt.Fprintf(hash, "%s\x00%s\x00", key, values[key])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func validateContactReviewToken(db *gorm.DB, token string, values map[string]string, now time.Time, reviewMin, reviewMax time.Duration, consume bool) (bool, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || db == nil || (parts[2] != "n" && parts[2] != "d") {
		return false, false
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return false, false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false, false
	}
	age := now.Sub(time.Unix(issued, 0).UTC())
	if age < reviewMin || age > reviewMax {
		return false, false
	}
	payload := strings.Join([]string{"contact-review", parts[0], parts[1], parts[2], contactValuesDigest(values)}, "|")
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(payload))
	provided, err := hex.DecodeString(parts[3])
	if err != nil || !hmac.Equal(provided, mac.Sum(nil)) {
		return false, false
	}
	if consume {
		contactState.mu.Lock()
		defer contactState.mu.Unlock()
		cleanupContactState(now)
		if _, used := contactState.reviewUsed[parts[1]]; used || len(contactState.reviewUsed) >= 50000 {
			return false, false
		}
		contactState.reviewUsed[parts[1]] = time.Unix(issued, 0).Add(reviewMax)
	}
	return true, parts[2] == "d"
}

func (state *contactRuntime) canAccept(now time.Time, ip, email string, limits config.ContactAntispamConfig, onion bool) bool {
	state.mu.Lock()
	defer state.mu.Unlock()
	cleanupContactState(now)
	if !onion && state.banned[ip].After(now) {
		return false
	}
	for _, key := range contactRateKeys(ip, email, limits, onion) {
		if key.limit > 0 && len(state.limits[key.name]) >= key.limit {
			return false
		}
	}
	return true
}

func (state *contactRuntime) countAccepted(now time.Time, ip, email string, limits config.ContactAntispamConfig, onion bool) bool {
	state.mu.Lock()
	defer state.mu.Unlock()
	cleanupContactState(now)
	if !onion && state.banned[ip].After(now) {
		return false
	}
	keys := contactRateKeys(ip, email, limits, onion)
	for _, key := range keys {
		if key.limit > 0 && len(state.limits[key.name]) >= key.limit {
			return false
		}
	}
	window := limits.Window
	if window <= 0 {
		window = time.Hour
	}
	for _, key := range keys {
		state.limits[key.name] = append(state.limits[key.name], now.Add(window))
	}
	return true
}

func (state *contactRuntime) recordStrike(now time.Time, ip string, limits config.ContactAntispamConfig) {
	if ip == "" || limits.Strikes <= 0 {
		return
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	cleanupContactState(now)
	window := limits.Window
	if window <= 0 {
		window = time.Hour
	}
	state.strikes[ip] = append(state.strikes[ip], now.Add(window))
	if len(state.strikes[ip]) >= limits.Strikes && limits.BanHours > 0 {
		state.banned[ip] = now.Add(time.Duration(limits.BanHours) * time.Hour)
	}
}

type contactRateEntry struct {
	name  string
	limit int
}

func contactRateKeys(ip, email string, limits config.ContactAntispamConfig, onion bool) []contactRateEntry {
	keys := make([]contactRateEntry, 0, 3)
	if !onion && ip != "" {
		keys = append(keys, contactRateEntry{name: "ip:" + ip, limit: limits.PerIP})
	}
	if email != "" {
		keys = append(keys, contactRateEntry{name: "email:" + email, limit: limits.PerEmail})
	}
	keys = append(keys, contactRateEntry{name: "global", limit: limits.Global})
	return keys
}

func contactOnionOrI2P(r *http.Request) bool {
	host := strings.ToLower(r.Host)
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
}

func (state *contactRuntime) isDuplicate(now time.Time, values map[string]string, window time.Duration) bool {
	if window <= 0 {
		return false
	}
	normalize := func(value string) string {
		return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(value))), " ")
	}
	canonical := normalize(values["email"]) + "\x00" + normalize(values["subject"]) + "\x00" + normalize(values["message"])
	digest := sha256.Sum256([]byte(canonical))
	key := hex.EncodeToString(digest[:])
	state.mu.Lock()
	defer state.mu.Unlock()
	cleanupContactState(now)
	if state.duplicates[key].After(now) {
		return true
	}
	if len(state.duplicates) >= 10000 {
		return true
	}
	state.duplicates[key] = now.Add(window)
	return false
}

func cleanupContactState(now time.Time) {
	for key, expires := range contactState.formNonces {
		if !expires.After(now) {
			delete(contactState.formNonces, key)
		}
	}
	for key, expires := range contactState.reviewUsed {
		if !expires.After(now) {
			delete(contactState.reviewUsed, key)
		}
	}
	for key, expires := range contactState.banned {
		if !expires.After(now) {
			delete(contactState.banned, key)
		}
	}
	for key, expires := range contactState.strikes {
		valid := expires[:0]
		for _, expiry := range expires {
			if expiry.After(now) {
				valid = append(valid, expiry)
			}
		}
		if len(valid) == 0 {
			delete(contactState.strikes, key)
		} else {
			contactState.strikes[key] = valid
		}
	}
	for key, expires := range contactState.strikes {
		valid := expires[:0]
		for _, expiry := range expires {
			if expiry.After(now) {
				valid = append(valid, expiry)
			}
		}
		if len(valid) == 0 {
			delete(contactState.strikes, key)
		} else {
			contactState.strikes[key] = valid
		}
	}
	for key, expires := range contactState.duplicates {
		if !expires.After(now) {
			delete(contactState.duplicates, key)
		}
	}
	for key, expires := range contactState.limits {
		valid := expires[:0]
		for _, expiry := range expires {
			if expiry.After(now) {
				valid = append(valid, expiry)
			}
		}
		if len(valid) == 0 {
			delete(contactState.limits, key)
		} else {
			contactState.limits[key] = valid
		}
	}
}

func contactConfirm(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, assets fs.FS, api bool, submission contactSubmission) {
	if !submission.confirmed {
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Please confirm that the report is accurate", "confirmed")
		return
	}
	valid, dropped := validateContactReviewToken(db, submission.reviewToken, submission.values, time.Now().UTC(), time.Duration(cfg.Pages.Contact.Antispam.ReviewMinSeconds)*time.Second, time.Duration(cfg.Pages.Contact.Antispam.ReviewMaxSeconds)*time.Second, true)
	if !valid {
		contactFailure(w, r, api, 400, "VALIDATION_FAILED", "Your report could not be confirmed", "review_token")
		return
	}
	clientIP := middleware.OriginalPeerIP(r)
	if !dropped && !contactState.countAccepted(time.Now().UTC(), clientIP, strings.ToLower(submission.values["email"]), cfg.Pages.Contact.Antispam, contactOnionOrI2P(r)) {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(cfg.Pages.Contact.Antispam.Window.Seconds()))))
		contactFailure(w, r, api, http.StatusTooManyRequests, "RATE_LIMITED", "Please wait before submitting another report", "")
		return
	}
	if submission.values["type"] == "security" {
		if !validSecurityID(db, submission.values["security_id"], time.Now().UTC()) {
			contactFailure(w, r, api, http.StatusBadRequest, "VALIDATION_FAILED", "Your report could not be confirmed", "security_id")
			return
		}
		if dropped {
			contactSuccessResponse(w, r, cfg, db, assets, api, "security")
			return
		}
		trackingID, _, acknowledged, err := createSecurityReport(cfg, db, submission.values, r)
		if err != nil {
			contactFailure(w, r, api, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Your report could not be stored securely", "")
			return
		}
		if api {
			writeSuccess(w, r, http.StatusOK, map[string]string{"tracking_id": trackingID})
			return
		}
		message := "We received your report. Your tracking ID is " + trackingID + "."
		if acknowledged {
			message += " A confirmation email is on its way."
		}
		contactSuccessPage(w, r, cfg, db, assets, "security", message, trackingID)
		return
	}
	duplicate := contactState.isDuplicate(time.Now().UTC(), submission.values, time.Duration(cfg.Pages.Contact.Antispam.DuplicateWindowHours)*time.Hour)
	if !dropped && !duplicate {
		recipient := contactRecipient(cfg, submission.values["type"])
		if recipient == "" || !cfg.SMTP.Enabled {
			contactFailure(w, r, api, 503, "DELIVERY_UNAVAILABLE", "The report could not be delivered. Please try again later.", "")
			return
		}
		if err := sendContactEmail(cfg, recipient, submission.values); err != nil {
			contactFailure(w, r, api, 503, "DELIVERY_UNAVAILABLE", "The report could not be delivered. Please try again later.", "")
			return
		}
	}
	contactSuccessResponse(w, r, cfg, db, assets, api, submission.values["type"])
}

func contactSuccessResponse(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, assets fs.FS, api bool, typeName string) {
	message := cfg.Pages.Contact.SuccessMessage
	if message == "" {
		message = "We received your report."
	}
	if api {
		writeSuccess(w, r, http.StatusOK, map[string]string{"message": message})
		return
	}
	contactSuccessPage(w, r, cfg, db, assets, typeName, message, "")
}

func contactEdit(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, assets fs.FS, api bool, submission contactSubmission) {
	valid, _ := validateContactReviewToken(db, submission.reviewToken, submission.values, time.Now().UTC(), time.Duration(cfg.Pages.Contact.Antispam.ReviewMinSeconds)*time.Second, time.Duration(cfg.Pages.Contact.Antispam.ReviewMaxSeconds)*time.Second, false)
	if !valid {
		contactFailure(w, r, api, http.StatusBadRequest, "VALIDATION_FAILED", "Please review your report again", "review_token")
		return
	}
	formToken, err := newContactFormToken(db, cfg, time.Now().UTC())
	if err != nil {
		contactFailure(w, r, api, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Contact form is unavailable", "")
		return
	}
	challenge, err := issueContactCaptcha(db)
	if err != nil {
		contactFailure(w, r, api, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Contact form is unavailable", "")
		return
	}
	provider := cfg.Pages.Contact.Captcha
	if contactOnionOrI2P(r) {
		provider = "simple"
	}
	if api {
		captcha := map[string]any{"provider": "simple", "captcha_id": challenge.ID, "question": challengeQuestion(challenge)}
		if provider != "simple" {
			captcha = map[string]any{"provider": provider, "site_key": cfg.Pages.Contact.CaptchaSiteKey, "fallback": map[string]string{"provider": "simple", "captcha_id": challenge.ID, "question": challengeQuestion(challenge)}}
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"form_token": formToken, "captcha": captcha})
		return
	}
	page, err := parsePublicShellPage(assets, "contact.tmpl")
	if err != nil {
		http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
		return
	}
	canonical := NewPublicPages(cfg, db, assets).BuildURL(r, "/server/contact")
	fqdn := ""
	if parsed, parseErr := url.Parse(canonical); parseErr == nil {
		fqdn = parsed.Hostname()
	}
	typeName := submission.values["type"]
	mode := "form"
	if typeName == "security" {
		mode = "security"
	}
	language := accountLanguage(cfg, r)
	view := contactPageView{Language: language, Dir: languageDirection(language), Theme: "dark", NextTheme: "light", CSRF: middleware.CSRFTokenFromContext(r), ApplicationName: cfg.Application.Name, Canonical: canonical, Mode: mode, Type: typeName, TypeTitle: titleForContactType(typeName), SecurityID: submission.values["security_id"], FQDN: fqdn, FormToken: formToken, ValuesByName: submission.values, Types: contactTypes(), AbuseEmail: publicAbuseEmailFor(cfg, r)}
	view.Captcha = contactCaptchaView{Provider: provider, SiteKey: cfg.Pages.Contact.CaptchaSiteKey, ID: challenge.ID, Question: challengeQuestion(challenge), Fallback: contactCaptchaFallback{ID: challenge.ID, Question: challengeQuestion(challenge)}}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := executePageTemplate(w, page, contactTemplateData(view, cfg, r)); err != nil {
		return
	}
}

func contactRecipient(cfg *config.Config, typeName string) string {
	if typeName == "abuse" || typeName == "dmca" {
		return firstNonEmpty(cfg.Contact.Abuse.Email, cfg.Contact.General.Email, cfg.Contact.Admin.Email)
	}
	return firstNonEmpty(cfg.Contact.DPO.Email, cfg.Contact.General.Email, cfg.Contact.Admin.Email)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func sendContactEmail(cfg *config.Config, recipient string, values map[string]string) error {
	from, err := mail.ParseAddress(cfg.SMTP.From)
	if err != nil {
		return err
	}
	to, err := mail.ParseAddress(recipient)
	if err != nil {
		return err
	}
	replyToLine := ""
	if strings.TrimSpace(values["email"]) != "" {
		replyTo, err := mail.ParseAddress(values["email"])
		if err != nil {
			return err
		}
		replyToLine = "Reply-To: " + replyTo.String() + "\r\n"
	}
	address := net.JoinHostPort(cfg.SMTP.Host, strconv.Itoa(cfg.SMTP.Port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var connection net.Conn
	if cfg.SMTP.UseTLS {
		connection, err = tls.DialWithDialer(dialer, "tcp", address, &tls.Config{ServerName: cfg.SMTP.Host, MinVersion: tls.VersionTLS12})
	} else {
		connection, err = dialer.Dial("tcp", address)
	}
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(15 * time.Second))
	client, err := smtp.NewClient(connection, cfg.SMTP.Host)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	if cfg.SMTP.UseSTARTTLS && !cfg.SMTP.UseTLS {
		if err := client.StartTLS(&tls.Config{ServerName: cfg.SMTP.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if cfg.SMTP.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", cfg.SMTP.Username, cfg.SMTP.Password, cfg.SMTP.Host)); err != nil {
			return err
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return err
	}
	if err := client.Rcpt(to.Address); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	body := make([]string, 0, len(values))
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key == "subject" || key == "captcha_id" || key == "captcha_answer" || key == "captcha_response" || key == "g-recaptcha-response" || key == "h-captcha-response" || key == "security_id" || key == "website" || key == "form_token" || key == "review_token" || key == "step" || key == "confirmed" {
			continue
		}
		body = append(body, fmt.Sprintf("%s: %s", key, values[key]))
	}
	appName := strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(cfg.Application.Name))
	subject := mime.QEncoding.Encode("utf-8", fmt.Sprintf("[%s contact] %s", appName, strings.TrimSpace(values["subject"])))
	from.Name = strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(cfg.SMTP.FromName))
	_, err = fmt.Fprintf(writer, "From: %s\r\nTo: %s\r\n%sSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", from.String(), to.String(), replyToLine, subject, strings.Join(body, "\n"))
	closeErr := writer.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return client.Quit()
}

func contactReviewPage(w http.ResponseWriter, cfg *config.Config, db *gorm.DB, assets fs.FS, r *http.Request, submission contactSubmission, reviewToken, formToken string) (contactPageView, error) {
	page, err := parsePublicShellPage(assets, "contact.tmpl")
	if err != nil {
		return contactPageView{}, err
	}
	language := accountLanguage(cfg, r)
	view := contactPageView{Language: language, Dir: languageDirection(language), Theme: "dark", NextTheme: "light", CSRF: middleware.CSRFTokenFromContext(r), ApplicationName: cfg.Application.Name, Canonical: NewPublicPages(cfg, db, assets).BuildURL(r, "/server/contact"), Mode: "review", Type: submission.values["type"], TypeTitle: titleForContactType(submission.values["type"]), SecurityID: submission.values["security_id"], FormToken: formToken, ReviewToken: reviewToken, ValuesByName: submission.values, Values: contactFormValues(submission.values), ReviewFields: contactReviewFields(submission.values), Types: contactTypes()}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := executePageTemplate(w, page, contactTemplateData(view, cfg, r)); err != nil {
		return contactPageView{}, err
	}
	return view, nil
}

func contactSuccessPage(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, assets fs.FS, typeName, message, trackingID string) {
	page, err := parsePublicShellPage(assets, "contact.tmpl")
	if err != nil {
		http.Error(w, "Contact form is unavailable", http.StatusServiceUnavailable)
		return
	}
	language := accountLanguage(cfg, r)
	view := contactPageView{Language: language, Dir: languageDirection(language), Theme: "dark", NextTheme: "light", CSRF: middleware.CSRFTokenFromContext(r), ApplicationName: cfg.Application.Name, Canonical: NewPublicPages(cfg, db, assets).BuildURL(r, "/server/contact"), Mode: "success", Type: typeName, TypeTitle: titleForContactType(typeName), Notice: message, TrackingID: trackingID}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := executePageTemplate(w, page, contactTemplateData(view, cfg, r)); err != nil {
		return
	}
}

func contactFormValues(values map[string]string) []contactFormValue {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]contactFormValue, 0, len(keys))
	for _, key := range keys {
		if key == "type" || key == "security_id" || key == "captcha_id" || key == "captcha_answer" || key == "captcha_response" || key == "g-recaptcha-response" || key == "h-captcha-response" {
			continue
		}
		result = append(result, contactFormValue{Name: key, Value: values[key]})
	}
	return result
}

func contactReviewFields(values map[string]string) []contactReviewField {
	labels := map[string]string{"name": "Name", "email": "Email", "type": "Type", "reported_url": "Reported URL", "reason": "Reason", "copyrighted_work": "Copyrighted work", "good_faith": "Good-faith statement", "accuracy": "Accuracy statement", "signature": "Signature", "request_kind": "Request kind", "subject": "Subject", "message": "Message", "researcher_gpg": "Researcher GPG", "affected_component": "Affected component", "affected_endpoint": "Affected endpoint", "severity": "Severity", "vulnerability_summary": "Vulnerability summary", "steps_to_reproduce": "Steps to reproduce", "impact": "Impact", "suggested_fix": "Suggested fix", "cve_requested": "CVE requested", "disclosure_days": "Disclosure timeline", "credit_preference": "Credit preference", "credit_handle": "Credit handle", "coordinated_disclosure": "Coordinated disclosure"}
	keys := []string{"name", "email", "reported_url", "reason", "copyrighted_work", "good_faith", "accuracy", "signature", "request_kind", "affected_component", "affected_endpoint", "severity", "vulnerability_summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure", "subject", "message"}
	result := make([]contactReviewField, 0, len(keys))
	if values["type"] == "security" {
		keys = []string{"name", "email", "researcher_gpg", "affected_component", "affected_endpoint", "severity", "vulnerability_summary", "steps_to_reproduce", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure"}
	}
	for _, key := range keys {
		value, exists := values[key]
		if !exists {
			continue
		}
		result = append(result, contactReviewField{Label: labels[key], Value: value})
	}
	return result
}

func titleForContactType(value string) string {
	if value == "security" {
		return "Report a security vulnerability"
	}
	title, _ := contactTypeTitle(value)
	return title
}

func contactFailure(w http.ResponseWriter, r *http.Request, api bool, status int, code, message, field string) {
	if api {
		var details any
		if field != "" {
			details = map[string]string{"field": field}
		}
		writeError(w, r, status, code, message, details)
		return
	}
	http.Error(w, message, status)
}
