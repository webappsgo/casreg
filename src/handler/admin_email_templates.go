package handler

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

type emailTemplateResponse struct {
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Description string   `json:"description"`
	Subject     string   `json:"subject"`
	Body        string   `json:"body,omitempty"`
	Variables   []string `json:"variables"`
	Account     bool     `json:"account_email"`
}

type emailTemplateRequest struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

type emailTemplateTestRequest struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

// AdminEmailTemplatesAPI serves the email-template management API actions.
func AdminEmailTemplatesAPI(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		name := chi.URLParam(r, "name")
		if action != "list" && !model.IsEmailTemplateName(name) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Email template not found", nil)
			return
		}
		switch action {
		case "list":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, r, "GET, HEAD")
				return
			}
			writeSuccess(w, r, http.StatusOK, listAdminEmailTemplates(cfg))
		case "get":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, r, "GET, HEAD")
				return
			}
			content, state, err := loadAdminEmailTemplate(cfg, name)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "TEMPLATE_UNAVAILABLE", "Email template could not be loaded", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, emailTemplateData(name, state, content, true))
		case "update":
			if r.Method != http.MethodPut {
				methodNotAllowed(w, r, http.MethodPut)
				return
			}
			request, ok := decodeEmailTemplateRequest(w, r)
			if !ok {
				return
			}
			if err := model.ValidateEmailTemplate(name, model.EmailTemplateContent{Subject: request.Subject, Body: request.Body}); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			if err := saveAdminEmailTemplate(cfg, name, request); err != nil {
				writeError(w, r, http.StatusInternalServerError, "TEMPLATE_SAVE_FAILED", "Email template could not be saved", nil)
				return
			}
			if err := auditEmailTemplate(db, admin, r, "email.template_updated", name); err != nil {
				writeError(w, r, http.StatusInternalServerError, "AUDIT_FAILED", "Email template update could not be audited", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, emailTemplateData(name, "custom", model.EmailTemplateContent{Subject: request.Subject, Body: request.Body}, true))
		case "reset":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, http.MethodPost)
				return
			}
			if err := resetAdminEmailTemplate(cfg, name); err != nil {
				writeError(w, r, http.StatusInternalServerError, "TEMPLATE_RESET_FAILED", "Email template could not be reset", nil)
				return
			}
			content, _, err := loadAdminEmailTemplate(cfg, name)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "TEMPLATE_UNAVAILABLE", "Default email template could not be loaded", nil)
				return
			}
			if err := auditEmailTemplate(db, admin, r, "email.template_reset", name); err != nil {
				writeError(w, r, http.StatusInternalServerError, "AUDIT_FAILED", "Email template reset could not be audited", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, emailTemplateData(name, "default", content, true))
		case "preview":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, http.MethodPost)
				return
			}
			request, ok := decodeEmailTemplateRequest(w, r)
			if !ok {
				return
			}
			content := model.EmailTemplateContent{Subject: request.Subject, Body: request.Body}
			if err := model.ValidateEmailTemplate(name, content); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			values := sampleEmailTemplateValues(cfg, r)
			rendered := model.RenderEmailTemplate(content, values)
			writeSuccess(w, r, http.StatusOK, map[string]any{"template": name, "subject": rendered.Subject, "body": rendered.Body})
		case "test":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, http.MethodPost)
				return
			}
			request, ok := decodeEmailTemplateTestRequest(w, r)
			if !ok {
				return
			}
			if !validEmailAddress(request.To) {
				writeError(w, r, http.StatusUnprocessableEntity, "RECIPIENT_REQUIRED", "A valid recipient address is required", nil)
				return
			}
			if cfg == nil || !cfg.SMTP.Enabled {
				writeError(w, r, http.StatusServiceUnavailable, "SMTP_UNAVAILABLE", "Email testing requires a working SMTP server", nil)
				return
			}
			content, _, err := loadAdminEmailTemplate(cfg, name)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "TEMPLATE_UNAVAILABLE", "Email template could not be loaded", nil)
				return
			}
			if request.Subject != "" || request.Body != "" {
				if request.Subject == "" || request.Body == "" {
					writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Subject and body must be supplied together", nil)
					return
				}
				content = model.EmailTemplateContent{Subject: request.Subject, Body: request.Body}
			}
			if err := model.ValidateEmailTemplate(name, content); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			rendered := model.RenderEmailTemplate(content, sampleEmailTemplateValues(cfg, r))
			subject := "[TEST] " + rendered.Subject
			if err := sendAdminEmailTemplateTest(cfg, request.To, subject, rendered.Body); err != nil {
				writeError(w, r, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "Test email could not be sent", nil)
				return
			}
			if err := auditEmailTemplate(db, admin, r, "email.template_test", name); err != nil {
				writeError(w, r, http.StatusInternalServerError, "AUDIT_FAILED", "Email template test could not be audited", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"sent_to": request.To, "template": name, "subject": subject})
		default:
			http.NotFound(w, r)
		}
	}
}

func listAdminEmailTemplates(cfg *config.Config) []emailTemplateResponse {
	names := model.EmailTemplateNames()
	result := make([]emailTemplateResponse, 0, len(names))
	for _, name := range names {
		content, state, err := loadAdminEmailTemplate(cfg, name)
		if err != nil {
			state = "default"
		}
		result = append(result, emailTemplateData(name, state, content, false))
	}
	return result
}

func emailTemplateData(name, state string, content model.EmailTemplateContent, includeBody bool) emailTemplateResponse {
	definition, _ := model.EmailTemplateDefinitionFor(name)
	response := emailTemplateResponse{Name: name, Status: state, Description: definition.Description, Subject: content.Subject, Variables: definition.Variables, Account: definition.Account}
	if includeBody {
		response.Body = content.Body
	}
	return response
}

func defaultAdminEmailTemplate(name string) (model.EmailTemplateContent, error) {
	if !model.IsEmailTemplateName(name) {
		return model.EmailTemplateContent{}, errors.New("unknown email template")
	}
	data, err := fs.ReadFile(server.Assets, "server/template/email/"+name+".txt")
	if err != nil {
		return model.EmailTemplateContent{}, err
	}
	return parseEmailTemplateFile(data)
}

func loadAdminEmailTemplate(cfg *config.Config, name string) (model.EmailTemplateContent, string, error) {
	if !model.IsEmailTemplateName(name) {
		return model.EmailTemplateContent{}, "", errors.New("unknown email template")
	}
	if cfg != nil && strings.TrimSpace(cfg.ConfigDir) != "" {
		path := adminEmailTemplatePath(cfg, name)
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return model.EmailTemplateContent{}, "", errors.New("custom template path is unsafe")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return model.EmailTemplateContent{}, "", err
			}
			content, err := parseEmailTemplateFile(data)
			if err != nil {
				return model.EmailTemplateContent{}, "", err
			}
			return content, "custom", nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return model.EmailTemplateContent{}, "", err
		}
	}
	content, err := defaultAdminEmailTemplate(name)
	return content, "default", err
}

func parseEmailTemplateFile(data []byte) (model.EmailTemplateContent, error) {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	if !strings.HasPrefix(text, "Subject: ") {
		return model.EmailTemplateContent{}, errors.New("template has no subject line")
	}
	_, rest, ok := strings.Cut(text, "\n")
	if !ok {
		return model.EmailTemplateContent{}, errors.New("template has no separator")
	}
	if !strings.HasPrefix(rest, "---\n") {
		return model.EmailTemplateContent{}, errors.New("template has no separator")
	}
	content := model.EmailTemplateContent{Subject: strings.TrimPrefix(text[:strings.IndexByte(text, '\n')], "Subject: "), Body: strings.TrimSpace(rest[4:]) + "\n"}
	return content, nil
}

func saveAdminEmailTemplate(cfg *config.Config, name string, request emailTemplateRequest) error {
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" {
		return errors.New("configuration directory is unavailable")
	}
	directory := filepath.Join(cfg.ConfigDir, "template", "email")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return err
	}
	data := []byte("Subject: " + request.Subject + "\n---\n" + request.Body + "\n")
	file, err := os.CreateTemp(directory, ".email-template-*.tmp")
	if err != nil {
		return err
	}
	path := file.Name()
	defer func() { _ = os.Remove(path) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(path, adminEmailTemplatePath(cfg, name))
}

func resetAdminEmailTemplate(cfg *config.Config, name string) error {
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" {
		return nil
	}
	err := os.Remove(adminEmailTemplatePath(cfg, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func adminEmailTemplatePath(cfg *config.Config, name string) string {
	return filepath.Join(cfg.ConfigDir, "template", "email", name+".txt")
}

func decodeEmailTemplateRequest(w http.ResponseWriter, r *http.Request) (emailTemplateRequest, bool) {
	var request emailTemplateRequest
	if err := decodeStrictRequest(w, r, &request); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Request body must be one valid JSON object", nil)
		return emailTemplateRequest{}, false
	}
	return request, true
}

func decodeEmailTemplateTestRequest(w http.ResponseWriter, r *http.Request) (emailTemplateTestRequest, bool) {
	var request emailTemplateTestRequest
	if err := decodeStrictRequest(w, r, &request); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Request body must be one valid JSON object", nil)
		return emailTemplateTestRequest{}, false
	}
	request.To = strings.TrimSpace(request.To)
	return request, true
}

func sampleEmailTemplateValues(cfg *config.Config, request *http.Request) map[string]string {
	name, fqdn, adminEmail := "casreg", "", "admin@example.test"
	appURL := ""
	pages := &PublicPages{cfg: cfg}
	loginURL := pages.BuildURL(request, "/server/auth/login")
	profileURL := pages.BuildURL(request, "/users")
	adminURL := pages.BuildURL(request, "/server/administration")
	resetURL := pages.BuildURL(request, "/server/auth/password/reset/sample-token")
	verifyURL := pages.BuildURL(request, "/server/auth/verify/sample-token")
	setupURL := loginURL
	if cfg != nil {
		if cfg.Application.Name != "" {
			name = cfg.Application.Name
		}
		if cfg.Server.FQDN != "" {
			fqdn = cfg.Server.FQDN
		}
		appURL = pages.BuildURL(request, "")
		if cfg.Contact.Admin.Email != "" {
			adminEmail = cfg.Contact.Admin.Email
		}
	}
	return map[string]string{
		"app_name": name, "app_url": appURL, "fqdn": fqdn, "onion_url": "", "onion_address": "",
		"i2p_url": "", "i2p_address": "", "admin_email": adminEmail, "recipient_email": "user@example.test",
		"recipient_username": "sampleuser", "timestamp": time.Now().UTC().Format(time.RFC3339), "year": fmt.Sprint(time.Now().UTC().Year()),
		"project_name": "casreg", "project_version": "devel", "admin_username": "operator", "login_url": loginURL,
		"profile_url": profileURL, "admin_url": adminURL, "reset_link": resetURL,
		"verify_link": verifyURL, "expires": "1 hour", "ip": "192.0.2.1",
		"location": "Example City", "device": "Example browser", "setup_link": setupURL,
		"remaining_count": "2", "filename": "backup.tar.gz", "size": "1.2 GB", "domain": fqdn,
		"error": "Example error", "days_until_expiry": "7", "next_retry": "1 hour", "task_name": "example task",
		"path": "/var/lib/casreg", "used_percent": "85", "free_space": "15 GB", "threshold": "80%",
		"version": "1.0.0", "mode": "production", "reason": "operator restart", "uptime": "2 days",
		"current_version": "1.0.0", "new_version": "1.1.0", "channel": "stable", "previous_version": "1.0.0",
		"staged_version": "1.1.0", "severity": "warning", "detection_details": "Example detection",
		"breach_details": "Example incident details", "recommended_actions": "Review your account",
		"recovery_cause": "operator_restart", "recovery_time": time.Now().UTC().Format(time.RFC3339),
		"status": "healthy", "subject": "Example notification", "message": "Example message", "tracking_id": "SR-EXAMPLE",
		"component": "server",
	}
}

func auditEmailTemplate(db *gorm.DB, admin *model.ServerAdmin, r *http.Request, action, name string) error {
	if db == nil {
		return errors.New("audit database is unavailable")
	}
	return db.Create(&model.AuditLog{
		ActorKind: "admin", ActorID: admin.ID, Action: action, EntityType: "email_template", EntityName: name,
		Description: "Email template " + strings.TrimPrefix(action, "email.template_"), IPAddress: middleware.OriginalPeerIP(r),
		Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity,
	}).Error
}

func sendAdminEmailTemplateTest(cfg *config.Config, recipient, subject, body string) error {
	if cfg == nil || !cfg.SMTP.Enabled {
		return errors.New("SMTP is unavailable")
	}
	from, err := mail.ParseAddress(cfg.SMTP.From)
	if err != nil || strings.ContainsAny(from.Address, "\r\n") {
		return errors.New("configured sender address is invalid")
	}
	to, err := mail.ParseAddress(recipient)
	if err != nil || strings.ContainsAny(to.Address, "\r\n") {
		return errors.New("recipient address is invalid")
	}
	if strings.ContainsAny(subject+cfg.SMTP.FromName, "\r\n") {
		return errors.New("email header contains an invalid line break")
	}
	if cfg.SMTP.Host == "" || cfg.SMTP.Port < 1 || cfg.SMTP.Port > 65535 {
		return errors.New("configured SMTP endpoint is invalid")
	}
	from.Name = cfg.SMTP.FromName
	boundaryBytes := make([]byte, 18)
	if _, err := rand.Read(boundaryBytes); err != nil {
		return err
	}
	boundary := "casreg-" + hex.EncodeToString(boundaryBytes)
	messageIDBytes := make([]byte, 16)
	if _, err := rand.Read(messageIDBytes); err != nil {
		return err
	}
	fqdn := cfg.Server.FQDN
	if fqdn == "" {
		return errors.New("server FQDN is required for email Message-ID")
	}
	var message bytes.Buffer
	encodedSubject := mime.QEncoding.Encode("utf-8", subject)
	date := time.Now().Format(time.RFC1123Z)
	_, _ = fmt.Fprintf(&message, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nAuto-Submitted: auto-generated\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n", from.String(), to.String(), encodedSubject, date, hex.EncodeToString(messageIDBytes), fqdn, boundary)
	_, _ = fmt.Fprintf(&message, "--%s\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	plain := quotedprintable.NewWriter(&message)
	if _, err := io.WriteString(plain, body); err != nil {
		return err
	}
	if err := plain.Close(); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(&message, "\r\n--%s\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	markup := quotedprintable.NewWriter(&message)
	if _, err := io.WriteString(markup, "<!doctype html><html><body><pre>"+html.EscapeString(body)+"</pre></body></html>"); err != nil {
		return err
	}
	if err := markup.Close(); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(&message, "\r\n--%s--\r\n", boundary)

	address := net.JoinHostPort(cfg.SMTP.Host, fmt.Sprint(cfg.SMTP.Port))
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
	if _, err := io.Copy(writer, &message); err != nil {
		_ = writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}
