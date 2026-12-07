package handler

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/securitykey"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

func createSecurityReport(cfg *config.Config, db *gorm.DB, values map[string]string, request *http.Request) (string, string, bool, error) {
	key, err := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	if err != nil || len(key) != 32 {
		return "", "", false, fmt.Errorf("security encryption key is unavailable")
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return "", "", false, err
	}
	window, ok := securityIDWindow(secret, values["security_id"], time.Now().UTC())
	if !ok {
		return "", "", false, fmt.Errorf("security identifier expired")
	}
	var tracking [8]byte
	if _, err := rand.Read(tracking[:]); err != nil {
		return "", "", false, err
	}
	trackingID := "sec_" + hex.EncodeToString(tracking[:])
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return "", "", false, err
	}
	statusToken := base64.RawURLEncoding.EncodeToString(tokenBytes[:])
	body := map[string]any{}
	for key, value := range values {
		if key != "type" && key != "security_id" && key != "name" && key != "email" && key != "researcher_gpg" && !strings.HasPrefix(key, "captcha") && key != "g-recaptcha-response" && key != "h-captcha-response" {
			body[key] = value
		}
	}
	body["app_version"] = cfg.Version
	body["commit_hash"] = cfg.CommitID
	body["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	body["request_user_agent"] = request.UserAgent()
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return "", "", false, err
	}
	contactBytes, err := json.Marshal(map[string]string{"name": values["name"], "email": values["email"], "researcher_gpg": values["researcher_gpg"]})
	if err != nil {
		return "", "", false, err
	}
	bodyAlg := "aes-256-gcm"
	keyManager, err := securitykey.NewManager(cfg, db)
	if err != nil {
		return "", "", false, err
	}
	var bodyEnc []byte
	_, publicErr := keyManager.Public()
	if publicErr == nil {
		bodyEnc, err = keyManager.Encrypt(bodyBytes)
		bodyAlg = "pgp"
	} else if errors.Is(publicErr, os.ErrNotExist) {
		bodyEnc, err = encryptSecurityBlob(key, bodyBytes)
	} else {
		return "", "", false, publicErr
	}
	if err != nil {
		return "", "", false, err
	}
	contactEnc, err := encryptSecurityBlob(key, contactBytes)
	if err != nil {
		return "", "", false, err
	}
	creditPref, creditName := securityCredit(values)
	tokenHash := sha256.Sum256([]byte(statusToken))
	report := model.SecurityReport{
		TrackingID: trackingID, IDWindow: window, Severity: values["severity"], Component: values["affected_component"],
		Status: "received", BodyEnc: bodyEnc, BodyAlg: bodyAlg, ContactEnc: contactEnc,
		ResearcherLanguage: "en", CreditPref: creditPref, CreditName: creditName,
		CVERequested: config.IsTruthy(values["cve_requested"]), TokenHash: hex.EncodeToString(tokenHash[:]),
	}
	if err := db.Transaction(func(tx *gorm.DB) error { return tx.Create(&report).Error }); err != nil {
		return "", "", false, err
	}
	statusURL := ""
	pages := NewPublicPages(cfg, db, server.Assets)
	if base := pages.BuildURL(request, "/server/security/report/"+trackingID); base != "" {
		parsed, parseErr := url.Parse(base)
		if parseErr == nil {
			query := parsed.Query()
			query.Set("token", statusToken)
			parsed.RawQuery = query.Encode()
			statusURL = parsed.String()
		}
	}
	notified := false
	maintainer := firstNonEmpty(cfg.Contact.Security.Email, cfg.Contact.Admin.Email)
	if cfg.SMTP.Enabled && maintainer != "" {
		notice := map[string]string{"subject": "Encrypted security report", "tracking_id": trackingID, "encrypted_report": base64.StdEncoding.EncodeToString(bodyEnc), "encrypted_contact": base64.StdEncoding.EncodeToString(contactEnc), "encryption": "No project PGP key is available. Report body and contact details are separate AES-256-GCM ciphertexts under the instance encryption key."}
		if bodyAlg == "pgp" {
			maintainerPayload, marshalErr := json.Marshal(map[string]string{"report": string(bodyBytes), "contact": string(contactBytes)})
			if marshalErr != nil {
				return "", "", false, marshalErr
			}
			encryptedPayload, encryptErr := keyManager.Encrypt(maintainerPayload)
			if encryptErr != nil {
				return "", "", false, encryptErr
			}
			notice["encrypted_report"] = base64.StdEncoding.EncodeToString(encryptedPayload)
			notice["encrypted_contact"] = ""
			notice["encryption"] = "OpenPGP encrypted with the project's security public key."
		}
		notified = sendContactEmail(cfg, maintainer, notice) == nil
	}
	acknowledged := false
	if cfg.SMTP.Enabled && statusURL != "" && values["researcher_gpg"] == "" {
		ack := map[string]string{"subject": "Security report received", "tracking_id": trackingID, "status_url": statusURL}
		acknowledged = sendContactEmail(cfg, values["email"], ack) == nil
	}
	logrus.WithFields(logrus.Fields{"event": "security.report_received", "tracking_id": trackingID, "notified": notified, "severity": report.Severity, "affected_component": report.Component}).Info("Security report received")
	return trackingID, statusURL, acknowledged, nil
}

func securityIDWindow(secret []byte, id string, now time.Time) (int64, bool) {
	if len(id) != 16 {
		return 0, false
	}
	current := now.UTC().Unix() / securityIDWindowSeconds
	for _, window := range []int64{current, current - 1} {
		if hmac.Equal([]byte(securityIDForWindow(secret, window)), []byte(id)) {
			return window, true
		}
	}
	return 0, false
}

func encryptSecurityBlob(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, gcm.Seal(nil, nonce, plaintext, nil)...), nil
}

func securityCredit(values map[string]string) (string, *string) {
	switch values["credit_preference"] {
	case "real_name":
		name := values["name"]
		return "name", &name
	case "handle":
		name := values["credit_handle"]
		return "handle", &name
	case "anonymous":
		return "anon", nil
	default:
		return "no", nil
	}
}

func SecurityReportStatusPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		if acceptsJSON(r) {
			writeError(w, r, http.StatusNotAcceptable, "NOT_ACCEPTABLE", "This one-time status link is available only as an HTML page", nil)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		trackingID := chi.URLParam(r, "tracking_id")
		token := r.URL.Query().Get("token")
		var report model.SecurityReport
		if db == nil || db.First(&report, "tracking_id = ?", trackingID).Error != nil {
			NewPublicPages(cfg, db, assets).ErrorPage(http.StatusNotFound).ServeHTTP(w, r)
			return
		}
		provided := sha256.Sum256([]byte(token))
		stored, err := hex.DecodeString(report.TokenHash)
		if token == "" || err != nil || !hmac.Equal(provided[:], stored) {
			NewPublicPages(cfg, db, assets).ErrorPage(http.StatusNotFound).ServeHTTP(w, r)
			return
		}
		now := time.Now().UTC()
		if report.ClosedAt != nil && now.Sub(*report.ClosedAt) > 30*24*time.Hour {
			NewPublicPages(cfg, db, assets).ErrorPage(http.StatusNotFound).ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodHead {
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			return
		}
		today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		if report.TokenLastUsed != nil && !report.TokenLastUsed.Before(today) {
			http.Error(w, "This status link has already been used today", http.StatusTooManyRequests)
			return
		}
		updated := db.Model(&model.SecurityReport{}).Where("tracking_id = ? AND (token_last_used IS NULL OR token_last_used < ?)", trackingID, today).Update("token_last_used", today)
		if updated.Error != nil || updated.RowsAffected != 1 {
			http.Error(w, "This status link has already been used today", http.StatusTooManyRequests)
			return
		}
		pages := NewPublicPages(cfg, db, assets)
		view := publicPageData{Mode: "security-report", Title: "Security report status", Description: "Status for your security report.", Canonical: pages.BuildURL(r, r.URL.Path), Robots: "noindex,nofollow", SecurityStatus: securityStatusLabel(report.Status), SecurityComment: report.ResearcherComment}
		if report.DisclosureDate != nil {
			view.SecurityDisclosureDate = formatDateForRequest(r, *report.DisclosureDate, accountLanguage(cfg, r), "", middleware.IsTorRequest(r), cfg.Server.Timezone)
			view.SecurityDisclosureDateTime = report.DisclosureDate.UTC().Format(time.RFC3339)
		}
		pages.render(w, r, view)
	}
}

func securityStatusLabel(status string) string {
	return map[string]string{
		"received": "Received", "triaged": "Triaged", "confirmed": "Confirmed",
		"patching": "Patching", "disclosed": "Disclosed", "wont_fix": "Won't Fix",
	}[status]
}
