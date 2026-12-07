package handler

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/securitykey"
	"gorm.io/gorm"
)

type securityReportAdminView struct {
	adminPageView
	Reports    []securityReportAdminRow
	Report     *model.SecurityReport
	Body       map[string]any
	Contact    map[string]string
	Filter     string
	Detail     bool
	Statuses   []string
	Severities []string
}

type securityReportAdminRow struct {
	TrackingID string
	Summary    string
	Severity   string
	Status     string
	CreatedAt  string
}

type securityReportAPIMetadata struct {
	TrackingID string     `json:"tracking_id"`
	Status     string     `json:"status"`
	Severity   string     `json:"severity"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
	ClosedAt   *time.Time `json:"closed_at,omitempty"`
}

// SecurityReportAdminPage lists, reviews, and updates security reports.
func SecurityReportAdminPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(assets, "server/template/page/security_reports.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if db == nil || templateErr != nil || page == nil {
			http.Error(w, "Security report administration is unavailable", http.StatusServiceUnavailable)
			return
		}
		trackingID := chi.URLParam(r, "tracking_id")
		if r.Method == http.MethodPost {
			if err := updateSecurityReport(cfg, db, r, admin); err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, gorm.ErrRecordNotFound) {
					status = http.StatusNotFound
				} else if !errors.Is(err, errInvalidSecurityReportUpdate) {
					status = http.StatusInternalServerError
				}
				http.Error(w, "Security report update could not be saved", status)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/security/reports/"+trackingID+"?notice=saved"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		view := securityReportAdminView{adminPageView: newAdminPageView(cfg, r, admin, "Security reports"), Filter: r.URL.Query().Get("status"), Statuses: []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"}, Severities: []string{"critical", "high", "medium", "low", "informational"}}
		view.Language = accountLanguage(cfg, r)
		view.Dir = languageDirection(view.Language)
		applyPageBranding(&view.ApplicationName, &view.Tagline, []string{cfg.Application.Name, cfg.Application.Tagline})
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.Notice = ""
		if r.URL.Query().Get("notice") == "saved" {
			view.Notice = "Security report updated."
		}
		view.Detail = trackingID != ""
		if view.Detail {
			var report model.SecurityReport
			if err := db.First(&report, "tracking_id = ?", trackingID).Error; err != nil {
				http.NotFound(w, r)
				return
			}
			body, contact, err := decryptSecurityReport(cfg, db, report)
			if err != nil {
				http.Error(w, "Security report could not be decrypted", http.StatusInternalServerError)
				return
			}
			audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "security.report_viewed", EntityType: "security_report", EntityName: report.TrackingID, Description: "Security report decrypted for review", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
			if err := db.Create(&audit).Error; err != nil {
				http.Error(w, "Security report access could not be audited", http.StatusInternalServerError)
				return
			}
			view.Report, view.Body, view.Contact = &report, body, contact
		} else {
			query := db.Model(&model.SecurityReport{}).Order("created_at DESC")
			if view.Filter != "" {
				if !oneOf(view.Filter, "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix") {
					http.Error(w, "Unknown report status", http.StatusBadRequest)
					return
				}
				query = query.Where("status = ?", view.Filter)
			}
			var reports []model.SecurityReport
			if err := query.Limit(200).Find(&reports).Error; err != nil {
				http.Error(w, "Security reports are unavailable", http.StatusInternalServerError)
				return
			}
			for _, report := range reports {
				row := securityReportAdminRow{TrackingID: report.TrackingID, Severity: report.Severity, Status: report.Status, CreatedAt: formatTimeForRequest(r, report.CreatedAt, view.Language, displayTimezone(cfg, ""), middleware.IsTorRequest(r), cfg.Server.Timezone)}
				body, _, err := decryptSecurityReport(cfg, db, report)
				if err == nil {
					row.Summary, _ = body["vulnerability_summary"].(string)
					audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "security.report_viewed", EntityType: "security_report", EntityName: report.TrackingID, Description: "Security report summary decrypted for triage list", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
					if err := db.Create(&audit).Error; err != nil {
						http.Error(w, "Security report access could not be audited", http.StatusInternalServerError)
						return
					}
				}
				view.Reports = append(view.Reports, row)
			}
		}
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

var errInvalidSecurityReportUpdate = errors.New("invalid security report update")

func updateSecurityReport(cfg *config.Config, db *gorm.DB, r *http.Request, admin *model.ServerAdmin) error {
	if err := r.ParseForm(); err != nil {
		return errInvalidSecurityReportUpdate
	}
	return saveSecurityReportUpdate(cfg, db, r, admin, r.FormValue("status"), r.FormValue("severity"), r.FormValue("researcher_comment"), r.FormValue("disclosure_date"))
}

func saveSecurityReportUpdate(cfg *config.Config, db *gorm.DB, r *http.Request, admin *model.ServerAdmin, rawStatus, rawSeverity, rawComment, rawDisclosureDate string) error {
	trackingID := chi.URLParam(r, "tracking_id")
	var report model.SecurityReport
	if err := db.First(&report, "tracking_id = ?", trackingID).Error; err != nil {
		return err
	}
	status, severity := strings.TrimSpace(rawStatus), strings.TrimSpace(rawSeverity)
	comment := strings.TrimSpace(rawComment)
	if !oneOf(severity, "critical", "high", "medium", "low", "informational") || !validSecurityReportTransition(report.Status, status) || len([]rune(comment)) > 2000 {
		return errInvalidSecurityReportUpdate
	}
	var disclosureDate *time.Time
	if raw := strings.TrimSpace(rawDisclosureDate); raw != "" {
		parsed, err := time.Parse("2006-01-02", raw)
		if err != nil {
			return errInvalidSecurityReportUpdate
		}
		utc := parsed.UTC()
		disclosureDate = &utc
	}
	oldStatus := report.Status
	err := db.Transaction(func(tx *gorm.DB) error {
		updates := map[string]any{"status": status, "severity": severity, "researcher_comment": comment, "disclosure_date": disclosureDate, "updated_at": time.Now().UTC()}
		if status == "disclosed" || status == "wont_fix" {
			updates["closed_at"] = time.Now().UTC()
		}
		if err := tx.Model(&model.SecurityReport{}).Where("tracking_id = ?", report.TrackingID).Updates(updates).Error; err != nil {
			return err
		}
		if status == "disclosed" && report.CreditPref != "no" {
			var existing model.SecurityThanks
			if err := tx.First(&existing, "tracking_id = ?", report.TrackingID).Error; errors.Is(err, gorm.ErrRecordNotFound) {
				credit := ""
				var handle *string
				if report.CreditPref == "anon" {
					var count int64
					if err := tx.Model(&model.SecurityThanks{}).Where("credit LIKE ?", "Anonymous Researcher #%").Count(&count).Error; err != nil {
						return err
					}
					credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
				} else if report.CreditName != nil {
					credit = *report.CreditName
					if report.CreditPref == "handle" {
						handle = report.CreditName
					}
				}
				if credit != "" {
					thanks := model.SecurityThanks{TrackingID: report.TrackingID, Credit: credit, Handle: handle, Visible: true, Severity: severity, DisclosedOn: time.Now().UTC()}
					if err := tx.Create(&thanks).Error; err != nil {
						return err
					}
				}
			} else if err != nil {
				return err
			}
		}
		audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "security.report_updated", EntityType: "security_report", EntityName: report.TrackingID, Description: "Security report status changed from " + oldStatus + " to " + status, IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
		return tx.Create(&audit).Error
	})
	if err != nil {
		return err
	}
	if cfg.SMTP.Enabled && report.ContactEnc != nil && oldStatus != status {
		_, contact, err := decryptSecurityReport(cfg, db, report)
		if err == nil && contact["email"] != "" {
			_ = sendContactEmail(cfg, contact["email"], map[string]string{"subject": "Security report status updated", "tracking_id": report.TrackingID, "status": status})
		}
	}
	return nil
}

// SecurityReportAdminAPI lists report metadata, audits decrypted detail reads,
// and updates reports through the explicit Bearer API contract.
func SecurityReportAdminAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if db == nil || cfg == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SECURITY_REPORTS_UNAVAILABLE", "Security reports are unavailable", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required", nil)
			return
		}
		trackingID := chi.URLParam(r, "tracking_id")
		switch r.Method {
		case http.MethodGet:
			if trackingID == "" {
				securityReportAdminList(w, r, db)
				return
			}
			securityReportAdminDetail(cfg, db, w, r, admin, trackingID)
		case http.MethodPatch:
			if trackingID == "" {
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
				return
			}
			var input struct {
				Status            string `json:"status"`
				Severity          string `json:"severity"`
				ResearcherComment string `json:"researcher_comment"`
				DisclosureDate    string `json:"disclosure_date"`
			}
			if err := decodeSchedulerInput(w, r, &input); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Request body must contain valid report update fields", nil)
				return
			}
			if err := saveSecurityReportUpdate(cfg, db, r, admin, input.Status, input.Severity, input.ResearcherComment, input.DisclosureDate); err != nil {
				status, code, message := http.StatusInternalServerError, "UPDATE_FAILED", "Security report update could not be saved"
				if errors.Is(err, gorm.ErrRecordNotFound) {
					status, code, message = http.StatusNotFound, "NOT_FOUND", "Security report was not found"
				} else if errors.Is(err, errInvalidSecurityReportUpdate) {
					status, code, message = http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Security report update is invalid"
				}
				writeError(w, r, status, code, message, nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]string{"tracking_id": trackingID, "status": input.Status, "severity": input.Severity})
		default:
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

func securityReportAdminList(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !oneOf(status, "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix") {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Unknown report status", nil)
		return
	}
	page, perPage := 1, 50
	var err error
	if raw := r.URL.Query().Get("page"); raw != "" {
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Page must be a positive integer", nil)
			return
		}
	}
	if raw := r.URL.Query().Get("per_page"); raw != "" {
		perPage, err = strconv.Atoi(raw)
		if err != nil || perPage < 1 || perPage > 100 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "per_page must be between 1 and 100", nil)
			return
		}
	}
	query := db.Model(&model.SecurityReport{})
	if status != "" {
		query = query.Where("status = ?", status)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "SECURITY_REPORTS_UNAVAILABLE", "Security reports are unavailable", nil)
		return
	}
	var reports []model.SecurityReport
	if err := query.Select("tracking_id", "status", "severity", "created_at", "updated_at", "closed_at").Order("created_at DESC").Limit(perPage).Offset((page - 1) * perPage).Find(&reports).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "SECURITY_REPORTS_UNAVAILABLE", "Security reports are unavailable", nil)
		return
	}
	items := make([]securityReportAPIMetadata, 0, len(reports))
	for _, report := range reports {
		items = append(items, securityReportAPIMetadata{TrackingID: report.TrackingID, Status: report.Status, Severity: report.Severity, CreatedAt: report.CreatedAt, UpdatedAt: report.UpdatedAt, ClosedAt: report.ClosedAt})
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{"items": items, "page": page, "per_page": perPage, "total": total})
}

func securityReportAdminDetail(cfg *config.Config, db *gorm.DB, w http.ResponseWriter, r *http.Request, admin *model.ServerAdmin, trackingID string) {
	var report model.SecurityReport
	if err := db.First(&report, "tracking_id = ?", trackingID).Error; err != nil {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Security report was not found", nil)
		return
	}
	body, _, err := decryptSecurityReport(cfg, db, report)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DECRYPTION_FAILED", "Security report could not be decrypted", nil)
		return
	}
	audit := model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "security.report_viewed", EntityType: "security_report", EntityName: report.TrackingID, Description: "Security report decrypted for review", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}
	if err := db.Create(&audit).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "AUDIT_FAILED", "Security report access could not be audited", nil)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{
		"tracking_id": report.TrackingID, "status": report.Status, "severity": report.Severity,
		"researcher_comment": report.ResearcherComment, "disclosure_date": report.DisclosureDate,
		"created_at": report.CreatedAt, "updated_at": report.UpdatedAt, "body": body,
	})
}

func validSecurityReportTransition(current, next string) bool {
	order := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4, "wont_fix": 4}
	currentOrder, currentOK := order[current]
	if _, nextOK := order[next]; !currentOK || !nextOK || current == "disclosed" || current == "wont_fix" {
		return false
	}
	return next == "wont_fix" || order[next] >= currentOrder
}

func decryptSecurityReport(cfg *config.Config, db *gorm.DB, report model.SecurityReport) (map[string]any, map[string]string, error) {
	key, err := base64.StdEncoding.DecodeString(cfg.Security.EncryptionKey)
	if err != nil || len(key) != 32 {
		return nil, nil, errors.New("security encryption key unavailable")
	}
	var bodyBytes []byte
	if report.BodyAlg == "pgp" {
		manager, managerErr := securitykey.NewManager(cfg, db)
		if managerErr != nil {
			return nil, nil, managerErr
		}
		bodyBytes, err = manager.Decrypt(report.BodyEnc)
	} else {
		bodyBytes, err = decryptSecurityBlob(key, report.BodyEnc)
	}
	if err != nil {
		return nil, nil, err
	}
	contactBytes, err := decryptSecurityBlob(key, report.ContactEnc)
	if err != nil {
		return nil, nil, err
	}
	var body map[string]any
	var contact map[string]string
	if json.Unmarshal(bodyBytes, &body) != nil || json.Unmarshal(contactBytes, &contact) != nil {
		return nil, nil, errors.New("security report payload is invalid")
	}
	return body, contact, nil
}

func decryptSecurityBlob(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("security report ciphertext is invalid")
	}
	nonce := ciphertext[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, ciphertext[gcm.NonceSize():], nil)
}
