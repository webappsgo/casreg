package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

var supportedComplianceStandards = []string{"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"}

func AdminComplianceStatusAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		writeSuccess(w, r, http.StatusOK, AssessCompliance(cfg, db, time.Now().UTC()))
	}
}

func AdminComplianceStandardsAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		if r.Method == http.MethodGet {
			writeSuccess(w, r, http.StatusOK, map[string]any{"standards": complianceStandards(cfg)})
			return
		}
		var request struct {
			Standard string `json:"standard"`
			Enabled  *bool  `json:"enabled"`
		}
		if !decodeComplianceBody(w, r, &request) {
			return
		}
		request.Standard = strings.ToLower(strings.TrimSpace(request.Standard))
		if !containsComplianceStandard(request.Standard) || request.Enabled == nil {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_STANDARD", "A supported standard and boolean enabled value are required.", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		previous := enabledCompliance(cfg, request.Standard)
		if previous == *request.Enabled {
			writeSuccess(w, r, http.StatusOK, map[string]any{"standard": request.Standard, "enabled": previous})
			return
		}
		if err := config.WriteComplianceStandard(cfg.ConfigDir, request.Standard, *request.Enabled); err != nil {
			writeError(w, r, 500, "CONFIGURATION_WRITE_FAILED", "Unable to persist compliance settings.", nil)
			return
		}
		setComplianceValue(&cfg.Compliance, request.Standard, *request.Enabled)
		action := "compliance.standard_disabled"
		if *request.Enabled {
			action = "compliance.standard_enabled"
		}
		if err := db.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: action, EntityType: "configuration", EntityName: request.Standard, Description: fmt.Sprintf("standard=%s previous=%t enabled=%t actor=%d", request.Standard, previous, *request.Enabled, admin.ID), Severity: model.AuditSeverityInfo, Category: model.AuditCategoryCompliance}).Error; err != nil {
			writeError(w, r, 500, "AUDIT_WRITE_FAILED", "Compliance setting changed but its audit event could not be recorded.", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"standard": request.Standard, "enabled": *request.Enabled})
	}
}

func AdminComplianceReportAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		var request struct {
			Standard string `json:"standard"`
		}
		if r.ContentLength > 0 && !decodeComplianceBody(w, r, &request) {
			return
		}
		request.Standard = strings.ToLower(strings.TrimSpace(request.Standard))
		if request.Standard != "" && (!containsComplianceStandard(request.Standard) || !enabledCompliance(cfg, request.Standard)) {
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_STANDARD", "Report standard must be enabled", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		generatedAt := time.Now().UTC()
		assessment := AssessCompliance(cfg, db, generatedAt)
		if request.Standard != "" {
			result, exists := assessment.Standards[request.Standard]
			if !exists {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_STANDARD", "Report standard must be enabled", nil)
				return
			}
			assessment.Standards = map[string]ComplianceStandardResult{request.Standard: result}
			assessment.Scores = map[string]*int{request.Standard: result.Score}
			assessment.Findings = result.Findings
		}
		reportID := uuid.NewString()
		snapshot := map[string]any{"id": reportID, "generated_at": generatedAt, "standards": assessment.Standards, "scores": assessment.Scores, "findings": assessment.Findings}
		encoded, err := json.Marshal(snapshot)
		if err != nil {
			writeError(w, r, 500, "INTERNAL_ERROR", "Unable to generate report.", nil)
			return
		}
		standard := request.Standard
		if standard == "" {
			standard = "all"
		}
		report := model.ComplianceReport{ReportID: reportID, Standard: standard, Status: "completed", Snapshot: string(encoded), CreatedBy: admin.ID, GeneratedAt: generatedAt}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&report).Error; err != nil {
				return err
			}
			return complianceAudit(tx, admin.ID, "compliance.report_generated", report.ReportID, map[string]any{"standard": "all"})
		}); err != nil {
			writeError(w, r, 500, "INTERNAL_ERROR", "Unable to persist report.", nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]any{"report_id": report.ReportID})
	}
}

func AdminComplianceReportByIDAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeError(w, r, 405, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		id := chi.URLParam(r, "report_id")
		var report model.ComplianceReport
		if err := db.Where("report_id = ?", id).First(&report).Error; err != nil {
			writeError(w, r, 404, "REPORT_NOT_FOUND", "Compliance report not found.", nil)
			return
		}
		var snapshot json.RawMessage
		if err := json.Unmarshal([]byte(report.Snapshot), &snapshot); err != nil {
			writeError(w, r, 500, "REPORT_CORRUPT", "Compliance report snapshot is unavailable.", nil)
			return
		}
		writeSuccess(w, r, 200, map[string]any{"report_id": report.ReportID, "status": report.Status, "generated_at": report.GeneratedAt, "snapshot": snapshot})
	}
}

func AdminComplianceAuditAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 500 {
				writeError(w, r, 400, "INVALID_LIMIT", "Limit must be between 1 and 500.", nil)
				return
			}
			limit = parsed
		}
		var entries []model.AuditLog
		if err := db.Where("category = ?", model.AuditCategoryCompliance).Order("created_at DESC, id DESC").Limit(limit).Find(&entries).Error; err != nil {
			writeError(w, r, 500, "INTERNAL_ERROR", "Unable to load compliance audit events.", nil)
			return
		}
		writeSuccess(w, r, 200, map[string]any{"events": entries})
	}
}

func complianceStandards(cfg *config.Config) []map[string]any {
	values := map[string]bool{"gdpr": cfg.Compliance.GDPR, "ccpa": cfg.Compliance.CCPA, "hipaa": cfg.Compliance.HIPAA, "soc2": cfg.Compliance.SOC2, "pci_dss": cfg.Compliance.PCIDSS, "iso27001": cfg.Compliance.ISO27001, "fedramp": cfg.Compliance.FedRAMP, "lgpd": cfg.Compliance.LGPD, "pipeda": cfg.Compliance.PIPEDA, "appi": cfg.Compliance.APPI, "pdpa": cfg.Compliance.PDPA}
	out := make([]map[string]any, 0, len(supportedComplianceStandards))
	for _, name := range supportedComplianceStandards {
		out = append(out, map[string]any{"standard": name, "enabled": values[name]})
	}
	return out
}

func containsComplianceStandard(name string) bool {
	for _, value := range supportedComplianceStandards {
		if name == value {
			return true
		}
	}
	return false
}

func AdminComplianceBreachesAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		switch r.Method {
		case http.MethodGet:
			var breaches []model.Breach
			if err := db.Order("discovered_at DESC").Limit(500).Find(&breaches).Error; err != nil {
				writeError(w, r, 500, "INTERNAL_ERROR", "Unable to load breaches.", nil)
				return
			}
			writeSuccess(w, r, 200, map[string]any{"breaches": breaches})
		case http.MethodPost:
			var input struct {
				Severity        string    `json:"severity"`
				Type            string    `json:"type"`
				Summary         string    `json:"summary"`
				Description     string    `json:"description"`
				OccurredAt      time.Time `json:"occurred_at"`
				DiscoveredAt    time.Time `json:"discovered_at"`
				DetectionMethod string    `json:"detection_method"`
				AffectedData    []string  `json:"affected_data"`
				AffectedCount   int       `json:"affected_count"`
				Containment     string    `json:"containment"`
			}
			if !decodeComplianceBody(w, r, &input) {
				return
			}
			admin := middleware.GetServerAdminFromContext(r.Context())
			if err := validateBreachInput(input.Severity, input.Type, input.Summary, input.Description, input.OccurredAt, input.DiscoveredAt, input.DetectionMethod, input.AffectedData, input.AffectedCount, input.Containment); err != nil {
				writeError(w, r, 422, "INVALID_BREACH", err.Error(), nil)
				return
			}
			standards := enabledStandardsFromConfig(cfg)
			breach := model.Breach{BreachID: uuid.NewString(), Status: model.BreachDetected, Severity: input.Severity, Type: strings.TrimSpace(input.Type), Summary: strings.TrimSpace(input.Summary), Description: strings.TrimSpace(input.Description), OccurredAt: input.OccurredAt.UTC(), DiscoveredAt: input.DiscoveredAt.UTC(), DetectedBy: fmt.Sprint(admin.ID), DetectionMethod: input.DetectionMethod, AffectedData: input.AffectedData, AffectedCount: input.AffectedCount, Containment: input.Containment, Compliance: standards, NotifyDeadline: breachDeadline(input.Severity, input.DiscoveredAt, standards)}
			breach.Timeline = []model.BreachEvent{{At: time.Now().UTC(), Action: "detected", Actor: fmt.Sprint(admin.ID)}}
			if err := db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Create(&breach).Error; err != nil {
					return err
				}
				return complianceAudit(tx, admin.ID, "compliance.breach_reported", breach.BreachID, map[string]any{"severity": breach.Severity, "detection_method": breach.DetectionMethod})
			}); err != nil {
				writeError(w, r, 500, "INTERNAL_ERROR", "Unable to record breach.", nil)
				return
			}
			writeSuccess(w, r, 201, breach)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeError(w, r, 405, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		}
	}
}

func AdminComplianceBreachAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		id := strings.TrimSpace(chi.URLParam(r, "breach_id"))
		if id == "" {
			id = lastPathPart(r.URL.Path)
		}
		var breach model.Breach
		if err := db.Where("breach_id = ?", id).First(&breach).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, 404, "BREACH_NOT_FOUND", "Breach not found.", nil)
			return
		} else if err != nil {
			writeError(w, r, 500, "INTERNAL_ERROR", "Unable to load breach.", nil)
			return
		}
		if r.Method == http.MethodGet {
			writeSuccess(w, r, 200, breach)
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			writeError(w, r, 405, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		var input struct {
			Status      *model.BreachStatus `json:"status"`
			Containment *string             `json:"containment"`
			RootCause   *string             `json:"root_cause"`
			Remediation *string             `json:"remediation"`
		}
		if !decodeComplianceBody(w, r, &input) {
			return
		}
		if breach.Status == model.BreachResolved && (input.Containment != nil || input.RootCause != nil || input.Remediation != nil) {
			writeError(w, r, 422, "BREACH_RESOLVED", "Resolved breach details are immutable.", nil)
			return
		}
		if input.Status != nil && (!validBreachStatus(*input.Status) || breachStatusRank(*input.Status) < breachStatusRank(breach.Status)) {
			writeError(w, r, 422, "INVALID_TRANSITION", "Breach status can only move forward.", nil)
			return
		}
		for _, value := range []*string{input.Containment, input.RootCause, input.Remediation} {
			if value != nil && len(*value) > 4000 {
				writeError(w, r, 422, "FIELD_TOO_LONG", "Breach notes may not exceed 4000 characters.", nil)
				return
			}
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		changes := map[string]any{}
		if input.Status != nil {
			breach.Status = *input.Status
			changes["status"] = *input.Status
		}
		if input.Containment != nil {
			breach.Containment = *input.Containment
			changes["containment"] = *input.Containment
		}
		if input.RootCause != nil {
			breach.RootCause = *input.RootCause
			changes["root_cause"] = *input.RootCause
		}
		if input.Remediation != nil {
			breach.Remediation = *input.Remediation
			changes["remediation"] = *input.Remediation
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Save(&breach).Error; err != nil {
				return err
			}
			return complianceAudit(tx, admin.ID, "compliance.breach_updated", breach.BreachID, changes)
		}); err != nil {
			writeError(w, r, 500, "INTERNAL_ERROR", "Unable to update breach.", nil)
			return
		}
		writeSuccess(w, r, 200, breach)
	}
}

func AdminComplianceBreachActionAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		id := strings.TrimSpace(chi.URLParam(r, "breach_id"))
		action := strings.TrimSpace(chi.URLParam(r, "action"))
		if id == "" || action == "" {
			writeError(w, r, 400, "INVALID_ACTION", "Breach ID and action are required.", nil)
			return
		}
		targets := map[string]model.BreachStatus{"investigate": model.BreachInvestigating, "contain": model.BreachContained, "notify": model.BreachNotifying, "resolve": model.BreachResolved}
		target, ok := targets[action]
		if !ok {
			writeError(w, r, 404, "ACTION_NOT_FOUND", "Breach action not found.", nil)
			return
		}
		var breach model.Breach
		if err := db.Where("breach_id = ?", id).First(&breach).Error; err != nil {
			writeError(w, r, 404, "BREACH_NOT_FOUND", "Breach not found.", nil)
			return
		}
		if breachStatusRank(target) < breachStatusRank(breach.Status) || breach.Status == model.BreachResolved {
			writeError(w, r, 422, "INVALID_TRANSITION", "Breach status can only move forward.", nil)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		now := time.Now().UTC()
		breach.Status = target
		if action == "contain" {
			breach.ContainedAt = &now
		}
		if action == "notify" {
			breach.NotifiedAt = &now
		}
		if action == "resolve" {
			breach.ResolvedAt = &now
		}
		if action == "resolve" {
			var input struct {
				RootCause   string `json:"root_cause"`
				Remediation string `json:"remediation"`
			}
			if r.ContentLength > 0 {
				if !decodeComplianceBody(w, r, &input) {
					return
				}
				if len(input.RootCause) > 4000 || len(input.Remediation) > 4000 {
					writeError(w, r, 422, "FIELD_TOO_LONG", "Breach notes may not exceed 4000 characters.", nil)
					return
				}
				breach.RootCause = input.RootCause
				breach.Remediation = input.Remediation
			}
		}
		breach.Timeline = append(breach.Timeline, model.BreachEvent{At: now, Action: action, Actor: fmt.Sprint(admin.ID)})
		if err := db.Transaction(func(tx *gorm.DB) error {
			if action == "notify" {
				if err := queueBreachRecipients(tx, breach.BreachID, now); err != nil {
					return err
				}
			}
			if err := tx.Save(&breach).Error; err != nil {
				return err
			}
			return complianceAudit(tx, admin.ID, "compliance.breach_"+action, breach.BreachID, map[string]any{"late": action == "notify" && now.After(breach.NotifyDeadline)})
		}); err != nil {
			writeError(w, r, 500, "INTERNAL_ERROR", "Unable to apply breach action.", nil)
			return
		}
		writeSuccess(w, r, 200, breach)
	}
}

func AdminComplianceBreachAffectedAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		id := chi.URLParam(r, "breach_id")
		var breach model.Breach
		if err := db.Where("breach_id = ?", id).First(&breach).Error; err != nil {
			writeError(w, r, 404, "BREACH_NOT_FOUND", "Breach not found.", nil)
			return
		}
		counts := map[string]int64{"queued": 0, "sent": 0, "failed": 0}
		type row struct {
			Status string
			Count  int64
		}
		var rows []row
		_ = db.Model(&model.BreachNotification{}).Select("status, count(*) as count").Where("breach_id = ?", id).Group("status").Scan(&rows).Error
		for _, row := range rows {
			if _, ok := counts[row.Status]; ok {
				counts[row.Status] = row.Count
			}
		}
		writeSuccess(w, r, 200, map[string]any{"affected_count": breach.AffectedCount, "affected_data": breach.AffectedData, "notifications": counts})
	}
}

func AdminComplianceBreachTimelineAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireComplianceAdmin(w, r) {
			return
		}
		var breach model.Breach
		if err := db.Where("breach_id = ?", chi.URLParam(r, "breach_id")).First(&breach).Error; err != nil {
			writeError(w, r, 404, "BREACH_NOT_FOUND", "Breach not found.", nil)
			return
		}
		writeSuccess(w, r, 200, map[string]any{"timeline": breach.Timeline})
	}
}

func AdminComplianceBreachReportAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, 401, "UNAUTHORIZED", "Server admin authentication required.", nil)
			return
		}
		standard := strings.ToLower(r.URL.Query().Get("authority"))
		if !containsComplianceStandard(standard) || !enabledCompliance(cfg, standard) {
			writeError(w, r, 422, "AUTHORITY_NOT_ENABLED", "Authority standard is not enabled.", nil)
			return
		}
		format := r.URL.Query().Get("format")
		if format == "" {
			format = "json"
		}
		if format != "json" && format != "md" {
			writeError(w, r, 422, "INVALID_FORMAT", "Format must be json or md.", nil)
			return
		}
		var breach model.Breach
		if err := db.Where("breach_id = ?", chi.URLParam(r, "breach_id")).First(&breach).Error; err != nil {
			writeError(w, r, 404, "BREACH_NOT_FOUND", "Breach not found.", nil)
			return
		}
		counts := map[string]int64{"queued": 0, "sent": 0, "failed": 0}
		type notificationCount struct {
			Status string
			Count  int64
		}
		var rows []notificationCount
		if err := db.Model(&model.BreachNotification{}).Select("status, count(*) as count").Where("breach_id = ?", breach.BreachID).Group("status").Scan(&rows).Error; err != nil {
			writeError(w, r, 500, "INTERNAL_ERROR", "Unable to load notification totals.", nil)
			return
		}
		for _, row := range rows {
			if _, ok := counts[row.Status]; ok {
				counts[row.Status] = row.Count
			}
		}
		generated := time.Now().UTC()
		report := map[string]any{"breach_id": breach.BreachID, "standard": standard, "generated_at": generated, "severity": breach.Severity, "type": breach.Type, "summary": breach.Summary, "description": breach.Description, "occurred_at": breach.OccurredAt, "discovered_at": breach.DiscoveredAt, "notify_deadline": breach.NotifyDeadline, "affected_count": breach.AffectedCount, "affected_data": breach.AffectedData, "containment": breach.Containment, "root_cause": breach.RootCause, "remediation": breach.Remediation, "notifications": counts, "timeline": breach.Timeline}
		if err := db.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "compliance.breach_report_generated", EntityType: "breach", EntityName: breach.BreachID, Description: fmt.Sprintf("standard=%s format=%s actor=%d", standard, format, admin.ID), Severity: model.AuditSeverityInfo, Category: model.AuditCategoryCompliance}).Error; err != nil {
			writeError(w, r, 500, "AUDIT_WRITE_FAILED", "Unable to record report generation.", nil)
			return
		}
		if format == "md" {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="breach-`+breach.BreachID+`.md"`)
			w.WriteHeader(200)
			_, _ = fmt.Fprintf(w, "# Breach report\n\n- Breach: %s\n- Standard: %s\n- Generated: %s\n- Severity: %s\n- Type: %s\n- Summary: %s\n- Description: %s\n- Occurred: %s\n- Discovered: %s\n- Notification deadline: %s\n- Estimated affected users: %d\n- Affected data: %s\n- Containment: %s\n- Root cause: %s\n- Remediation: %s\n- Notifications: queued %d, sent %d, failed %d\n", breach.BreachID, standard, generated.Format(time.RFC3339), breach.Severity, breach.Type, breach.Summary, breach.Description, breach.OccurredAt.Format(time.RFC3339), breach.DiscoveredAt.Format(time.RFC3339), breach.NotifyDeadline.Format(time.RFC3339), breach.AffectedCount, strings.Join(breach.AffectedData, ", "), breach.Containment, breach.RootCause, breach.Remediation, counts["queued"], counts["sent"], counts["failed"])
			return
		}
		writeSuccess(w, r, 200, report)
	}
}

func requireComplianceAdmin(w http.ResponseWriter, r *http.Request) bool {
	if middleware.GetServerAdminFromContext(r.Context()) == nil {
		writeError(w, r, 401, "UNAUTHORIZED", "Server admin authentication required.", nil)
		return false
	}
	return true
}
func decodeComplianceBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, r, 400, "INVALID_BODY", "Request body is invalid.", nil)
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, r, 400, "INVALID_BODY", "Request body must contain one JSON value.", nil)
		return false
	}
	return true
}
func validateBreachInput(severity, kind, summary, description string, occurred, discovered time.Time, method string, categories []string, count int, containment string) error {
	if severity != "critical" && severity != "high" && severity != "medium" && severity != "low" {
		return errors.New("severity must be critical, high, medium, or low")
	}
	if strings.TrimSpace(kind) == "" || len(kind) > 200 || strings.TrimSpace(summary) == "" || len(summary) > 500 || strings.TrimSpace(description) == "" || len(description) > 4000 {
		return errors.New("type, summary, and description are required and must fit their limits")
	}
	if occurred.IsZero() || discovered.IsZero() || occurred.After(discovered) {
		return errors.New("occurred_at and discovered_at are required and ordered")
	}
	if method != "automated" && method != "manual" && method != "external" {
		return errors.New("detection_method must be automated, manual, or external")
	}
	if len(categories) == 0 || len(categories) > 32 || count < 0 || len(containment) > 4000 {
		return errors.New("affected_data, affected_count, or containment is invalid")
	}
	for _, category := range categories {
		if strings.TrimSpace(category) == "" || len(category) > 64 {
			return errors.New("affected_data contains an invalid category")
		}
	}
	return nil
}
func validBreachStatus(s model.BreachStatus) bool { return breachStatusRank(s) > 0 }
func breachStatusRank(s model.BreachStatus) int {
	switch s {
	case model.BreachDetected:
		return 1
	case model.BreachInvestigating:
		return 2
	case model.BreachContained:
		return 3
	case model.BreachNotifying:
		return 4
	case model.BreachRemediated:
		return 5
	case model.BreachResolved:
		return 6
	}
	return 0
}
func breachDeadline(severity string, discovered time.Time, standards []string) time.Time {
	if severity == "critical" {
		return discovered
	}
	window := map[string]time.Duration{"high": 24 * time.Hour, "medium": 72 * time.Hour, "low": 7 * 24 * time.Hour}[severity]
	for _, standard := range standards {
		limit := time.Duration(0)
		switch standard {
		case "gdpr", "pdpa":
			limit = 72 * time.Hour
		case "hipaa":
			limit = 60 * 24 * time.Hour
		}
		if limit > 0 && limit < window {
			window = limit
		}
	}
	return discovered.Add(window)
}
func enabledStandardsFromConfig(cfg *config.Config) []string {
	var values []string
	for _, name := range supportedComplianceStandards {
		if enabledCompliance(cfg, name) {
			values = append(values, name)
		}
	}
	return values
}
func enabledCompliance(cfg *config.Config, s string) bool {
	return map[string]bool{"gdpr": cfg.Compliance.GDPR, "ccpa": cfg.Compliance.CCPA, "hipaa": cfg.Compliance.HIPAA, "soc2": cfg.Compliance.SOC2, "pci_dss": cfg.Compliance.PCIDSS, "iso27001": cfg.Compliance.ISO27001, "fedramp": cfg.Compliance.FedRAMP, "lgpd": cfg.Compliance.LGPD, "pipeda": cfg.Compliance.PIPEDA, "appi": cfg.Compliance.APPI, "pdpa": cfg.Compliance.PDPA}[s]
}
func setComplianceValue(c *config.ComplianceConfig, s string, value bool) {
	switch s {
	case "gdpr":
		c.GDPR = value
	case "ccpa":
		c.CCPA = value
	case "hipaa":
		c.HIPAA = value
	case "soc2":
		c.SOC2 = value
	case "pci_dss":
		c.PCIDSS = value
	case "iso27001":
		c.ISO27001 = value
	case "fedramp":
		c.FedRAMP = value
	case "lgpd":
		c.LGPD = value
	case "pipeda":
		c.PIPEDA = value
	case "appi":
		c.APPI = value
	case "pdpa":
		c.PDPA = value
	}
}
func queueBreachRecipients(tx *gorm.DB, id string, now time.Time) error {
	var users []model.User
	if err := tx.Where("is_active = ? AND status = ? AND deleted_at IS NULL AND ((notification_email_verified = ? AND notification_email <> '') OR (email_verified = ? AND email <> ''))", true, "active", true, true).Select("id").Find(&users).Error; err != nil {
		return err
	}
	for _, user := range users {
		record := model.BreachNotification{BreachID: id, UserID: user.ID, Status: "queued", QueuedAt: now}
		if err := tx.Where("breach_id = ? AND user_id = ?", id, user.ID).FirstOrCreate(&record).Error; err != nil {
			return err
		}
	}
	return nil
}
func complianceAudit(tx *gorm.DB, adminID uint, action, id string, metadata map[string]any) error {
	data, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: adminID, Action: action, EntityType: "breach", EntityName: id, Description: string(data), Severity: model.AuditSeverityInfo, Category: model.AuditCategoryCompliance}).Error
}
func lastPathPart(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}
