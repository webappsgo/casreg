package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type organizationAuditPageView struct {
	ApplicationName   string
	CSRF              string
	Language          string
	Dir               string
	Slug              string
	Organization      string
	Page              int
	PerPage           int
	Total             int64
	TotalPages        int
	RetentionDays     int
	Events            []organizationAuditPageEvent
	Filters           map[string]string
	PreviousURL       string
	NextURL           string
	ExportFormat      string
	ExportFrom        string
	ExportTo          string
	ExportNotice      string
	ExportStatus      string
	ExportID          string
	ExportDownloadURL string
	ExportError       string
	CanDownloadExport bool
}

type organizationAuditPageEvent struct {
	Time     string
	Event    string
	Actor    string
	IP       string
	Target   string
	Details  string
	Severity string
}

type organizationAuditListFilter struct {
	Page    int
	PerPage int
	From    *time.Time
	To      *time.Time
	Event   string
	Actor   string
	Target  string
	Search  string
}

type organizationAuditExportRequest struct {
	Format string     `json:"format"`
	From   *time.Time `json:"from"`
	To     *time.Time `json:"to"`
}

// ListOrganizationAudit returns a paginated, organization-scoped audit log.
func ListOrganizationAudit(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, user, _, ok := authorizeOrganizationAudit(db, w, r, false)
		if !ok {
			return
		}
		filter, valid := organizationAuditFilter(r)
		if !valid {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Audit filters or pagination values are invalid", nil)
			return
		}
		if err := model.BackfillOrganizationAuditEvents(db, org.ID); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization audit events", nil)
			return
		}
		data, total, err := queryOrganizationAudit(db, org.ID, filter)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization audit events", nil)
			return
		}
		_ = user
		totalPages := int((total + int64(filter.PerPage) - 1) / int64(filter.PerPage))
		writeJSON(w, r, http.StatusOK, apiResponse{OK: true, Data: data, Pagination: map[string]int64{"page": int64(filter.Page), "per_page": int64(filter.PerPage), "total": total, "total_pages": int64(totalPages)}})
	}
}

// GetOrganizationAuditRetention returns the current retention policy or its
// default without creating a persistence row.
func GetOrganizationAuditRetention(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, _, _, ok := authorizeOrganizationAudit(db, w, r, false)
		if !ok {
			return
		}
		days, err := model.OrganizationAuditRetentionDays(db, org.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to read organization audit retention", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]int{"retention_days": days, "minimum_retention_days": model.MinimumOrganizationAuditRetentionDays})
	}
}

// UpdateOrganizationAuditRetention is restricted to the organization owner.
func UpdateOrganizationAuditRetention(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, user, member, ok := authorizeOrganizationAudit(db, w, r, true)
		if !ok {
			return
		}
		if member.Role != model.OrgRoleOwner {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only the organization owner may change audit retention", nil)
			return
		}
		var input struct {
			RetentionDays *int `json:"retention_days"`
		}
		if decodeIdentityRequest(w, r, &input) != nil || input.RetentionDays == nil || *input.RetentionDays < model.MinimumOrganizationAuditRetentionDays {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "retention_days must be at least 90", map[string]int{"minimum_retention_days": model.MinimumOrganizationAuditRetentionDays})
			return
		}
		now := time.Now().UTC()
		err := db.Transaction(func(tx *gorm.DB) error {
			var current model.OrganizationAuditRetention
			err := tx.Where("organization_id = ?", org.ID).First(&current).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				current = model.OrganizationAuditRetention{OrganizationID: org.ID, RetentionDays: *input.RetentionDays}
				if err := tx.Create(&current).Error; err != nil {
					return err
				}
			} else if err != nil {
				return err
			} else if err := tx.Model(&current).Update("retention_days", *input.RetentionDays).Error; err != nil {
				return err
			}
			metadata, _ := json.Marshal(map[string]int{"retention_days": *input.RetentionDays})
			return tx.Create(&model.AuditLog{
				UserID: user.ID, ActorKind: "user", ActorID: user.ID,
				Action: "org.settings_updated", EntityType: model.AuditEntityOrganization, EntityID: org.ID,
				EntityName: org.Name, Description: "Organization audit retention updated", IPAddress: middleware.ClientIP(r),
				Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo,
				Category: model.AuditCategoryConfiguration, Metadata: string(metadata), CreatedAt: now,
			}).Error
		})
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to update organization audit retention", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]int{"retention_days": *input.RetentionDays, "minimum_retention_days": model.MinimumOrganizationAuditRetentionDays})
	}
}

// RequestOrganizationAuditExport queues a single active compliance export per
// organization. The worker writes the artifact asynchronously.
func RequestOrganizationAuditExport(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, user, _, ok := authorizeOrganizationAudit(db, w, r, false)
		if !ok {
			return
		}
		var input organizationAuditExportRequest
		if decodeIdentityRequest(w, r, &input) != nil || (input.Format != "json" && input.Format != "csv" && input.Format != "pdf") {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "format must be json, csv, or pdf", nil)
			return
		}
		if input.From != nil {
			from := input.From.UTC()
			input.From = &from
		}
		if input.To != nil {
			to := input.To.UTC()
			input.To = &to
		}
		job, status, err := queueOrganizationAuditExport(cfg, db, r, org, user, input)
		if errors.Is(err, errOrganizationAuditExportInProgress) {
			writeError(w, r, http.StatusConflict, "EXPORT_IN_PROGRESS", "An organization audit export is already in progress", nil)
			return
		}
		if err != nil {
			writeError(w, r, status, "SERVER_ERROR", "Unable to queue organization audit export", nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]string{"id": job.ID, "status": job.Status})
	}
}

func queueOrganizationAuditExport(cfg *config.Config, db *gorm.DB, r *http.Request, org *model.Organization, user *model.User, input organizationAuditExportRequest) (model.OrganizationAuditExport, int, error) {
	if input.Format != "json" && input.Format != "csv" && input.Format != "pdf" || input.From != nil && input.To != nil && input.From.After(*input.To) {
		return model.OrganizationAuditExport{}, http.StatusBadRequest, errors.New("invalid organization audit export request")
	}
	if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" {
		return model.OrganizationAuditExport{}, http.StatusServiceUnavailable, errors.New("audit export storage is unavailable")
	}
	now := time.Now().UTC()
	id, err := model.NewOrganizationAuditExportID(now)
	if err != nil {
		return model.OrganizationAuditExport{}, http.StatusInternalServerError, err
	}
	job := model.OrganizationAuditExport{ID: id, OrganizationID: org.ID, RequestedByID: user.ID, Format: input.Format, From: input.From, To: input.To, Status: "queued", CreatedAt: now, ExpiresAt: now.Add(model.OrganizationAuditExportRetention)}
	err = db.Transaction(func(tx *gorm.DB) error {
		var locked model.Organization
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&locked, org.ID).Error; err != nil {
			return err
		}
		var active int64
		if err := tx.Model(&model.OrganizationAuditExport{}).Where("organization_id = ? AND status IN ?", org.ID, []string{"queued", "processing"}).Count(&active).Error; err != nil {
			return err
		}
		if active > 0 {
			return errOrganizationAuditExportInProgress
		}
		if err := tx.Create(&job).Error; err != nil {
			return err
		}
		metadata, _ := json.Marshal(map[string]string{"format": input.Format, "from": timeValue(input.From), "to": timeValue(input.To), "requested_by": strconv.FormatUint(uint64(user.ID), 10)})
		return tx.Create(&model.AuditLog{
			UserID: user.ID, ActorKind: "user", ActorID: user.ID, Action: "org.audit_exported",
			EntityType: model.AuditEntityOrganization, EntityID: org.ID, EntityName: org.Name,
			Description: "Organization audit export requested", IPAddress: middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path,
			Severity: model.AuditSeverityInfo, Category: model.AuditCategoryCompliance, Metadata: string(metadata), CreatedAt: now,
		}).Error
	})
	return job, http.StatusInternalServerError, err
}

// OrganizationAuditExportWebAction queues an export from the no-JavaScript form.
func OrganizationAuditExportWebAction(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		org, user, _, ok := authorizeOrganizationAudit(db, w, r, false)
		if !ok {
			return
		}
		if r.ParseForm() != nil {
			http.Redirect(w, r, organizationAuditExportPagePath(cfg, r, org.Name)+"?error=invalid", http.StatusSeeOther)
			return
		}
		input := organizationAuditExportRequest{Format: r.FormValue("format")}
		for _, field := range []struct {
			name string
			dst  **time.Time
			end  bool
		}{{"from", &input.From, false}, {"to", &input.To, true}} {
			raw := strings.TrimSpace(r.FormValue(field.name))
			if raw == "" {
				continue
			}
			value, err := time.Parse("2006-01-02", raw)
			if err != nil {
				http.Redirect(w, r, organizationAuditExportPagePath(cfg, r, org.Name)+"?error=invalid", http.StatusSeeOther)
				return
			}
			value = value.UTC()
			if field.end {
				value = value.Add(24*time.Hour - time.Nanosecond)
			}
			*field.dst = &value
		}
		_, _, err := queueOrganizationAuditExport(cfg, db, r, org, user, input)
		if errors.Is(err, errOrganizationAuditExportInProgress) {
			http.Redirect(w, r, organizationAuditExportPagePath(cfg, r, org.Name)+"?error=in_progress", http.StatusSeeOther)
			return
		}
		if err != nil {
			http.Redirect(w, r, organizationAuditExportPagePath(cfg, r, org.Name)+"?error=unavailable", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, organizationAuditExportPagePath(cfg, r, org.Name)+"?notice=exported", http.StatusSeeOther)
	}
}

func organizationAuditExportPagePath(cfg *config.Config, r *http.Request, slug string) string {
	return pagePath(r, cfg, "/orgs/"+url.PathEscape(slug)+"/security/audit/export")
}

var errOrganizationAuditExportInProgress = errors.New("organization audit export already in progress")

// DownloadOrganizationAuditExport serves only ready, unexpired exports to the
// requester or an organization owner.
func DownloadOrganizationAuditExport(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, _, member, ok := authorizeOrganizationAudit(db, w, r, false)
		if !ok {
			return
		}
		id := chi.URLParam(r, "export_id")
		if !model.ValidOrganizationAuditExportID(id) {
			writeError(w, r, http.StatusNotFound, "EXPORT_NOT_FOUND", "Audit export does not exist", nil)
			return
		}
		var job model.OrganizationAuditExport
		if db.Where("id = ? AND organization_id = ? AND status = ? AND expires_at > ?", id, org.ID, "ready", time.Now().UTC()).First(&job).Error != nil {
			writeError(w, r, http.StatusNotFound, "EXPORT_NOT_FOUND", "Audit export does not exist", nil)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if job.RequestedByID != user.ID && member.Role != model.OrgRoleOwner {
			writeError(w, r, http.StatusNotFound, "EXPORT_NOT_FOUND", "Audit export does not exist", nil)
			return
		}
		if cfg == nil || strings.TrimSpace(cfg.DataDir) == "" {
			writeError(w, r, http.StatusNotFound, "EXPORT_NOT_FOUND", "Audit export does not exist", nil)
			return
		}
		path := filepath.Join(cfg.DataDir, "exports", "orgs", job.ID+"."+job.Format)
		file, err := os.Open(path)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "EXPORT_NOT_FOUND", "Audit export does not exist", nil)
			return
		}
		defer func() { _ = file.Close() }()
		stat, err := file.Stat()
		if err != nil || !stat.Mode().IsRegular() {
			writeError(w, r, http.StatusNotFound, "EXPORT_NOT_FOUND", "Audit export does not exist", nil)
			return
		}
		contentType := map[string]string{"json": "application/json; charset=utf-8", "csv": "text/csv; charset=utf-8", "pdf": "application/pdf"}[job.Format]
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"organization-audit-%s.%s\"", job.ID, job.Format))
		w.Header().Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "organization-audit."+job.Format, stat.ModTime(), file)
	}
}

// OrganizationAuditPage renders the no-JavaScript audit log and current
// retention setting for organization owners and admins.
func OrganizationAuditPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, user, member, ok := authorizeOrganizationAudit(db, w, r, false)
		if !ok {
			return
		}
		filter, valid := organizationAuditFilter(r)
		if !valid {
			http.Error(w, "Audit filters or pagination values are invalid", http.StatusBadRequest)
			return
		}
		if err := model.BackfillOrganizationAuditEvents(db, org.ID); err != nil {
			http.Error(w, "Unable to load organization audit events", http.StatusInternalServerError)
			return
		}
		events, total, err := queryOrganizationAudit(db, org.ID, filter)
		if err != nil {
			http.Error(w, "Unable to load organization audit events", http.StatusInternalServerError)
			return
		}
		retention, err := model.OrganizationAuditRetentionDays(db, org.ID)
		if err != nil {
			http.Error(w, "Unable to load organization audit retention", http.StatusInternalServerError)
			return
		}
		applicationName := config.InternalName
		if cfg != nil && strings.TrimSpace(cfg.Application.Name) != "" {
			applicationName = strings.TrimSpace(cfg.Application.Name)
		}
		language := accountLanguage(cfg, r)
		view := organizationAuditPageView{ApplicationName: applicationName, CSRF: middleware.CSRFTokenFromContext(r), Language: language, Dir: languageDirection(language), Slug: org.Name, Organization: org.DisplayName, Page: filter.Page, PerPage: filter.PerPage, Total: total, RetentionDays: retention, ExportFormat: "json", Filters: map[string]string{"from": r.URL.Query().Get("from"), "to": r.URL.Query().Get("to"), "event": filter.Event, "actor": filter.Actor, "target": filter.Target, "search": filter.Search}}
		if view.Organization == "" {
			view.Organization = org.Name
		}
		view.ExportFrom, view.ExportTo = r.URL.Query().Get("export_from"), r.URL.Query().Get("export_to")
		if r.URL.Query().Get("export") == "requested" {
			view.ExportNotice = "requested"
		}
		switch r.URL.Query().Get("export_error") {
		case "in_progress":
			view.ExportError = "in_progress"
		case "invalid":
			view.ExportError = "invalid"
		case "unavailable":
			view.ExportError = "unavailable"
		}
		var export model.OrganizationAuditExport
		if err := db.Where("organization_id = ?", org.ID).Order("created_at DESC").First(&export).Error; err == nil {
			view.ExportStatus, view.ExportID = export.Status, export.ID
			view.CanDownloadExport = export.Status == "ready" && (export.RequestedByID == user.ID || member.Role == model.OrgRoleOwner)
			if view.CanDownloadExport {
				view.ExportDownloadURL = pagePath(r, cfg, "/orgs/"+url.PathEscape(org.Name)+"/security/audit/export/"+url.PathEscape(export.ID))
			}
		}
		view.TotalPages = int((total + int64(filter.PerPage) - 1) / int64(filter.PerPage))
		if view.TotalPages == 0 {
			view.TotalPages = 1
		}
		for _, item := range events {
			actor := item.ActorType
			if item.ActorName != "" {
				actor += ": " + item.ActorName
			} else if item.ActorID > 0 {
				actor += " #" + strconv.FormatUint(uint64(item.ActorID), 10)
			}
			details := item.Details
			if len(details) > 1000 {
				details = details[:1000]
			}
			view.Events = append(view.Events, organizationAuditPageEvent{Time: item.CreatedAt.UTC().Format(time.RFC3339), Event: item.Event, Actor: actor, IP: item.IPAddress, Target: item.TargetType + " " + item.TargetName, Details: details, Severity: item.Severity})
		}
		if filter.Page > 1 {
			view.PreviousURL = organizationAuditPageURL(r, filter.Page-1)
		}
		if view.TotalPages > filter.Page {
			view.NextURL = organizationAuditPageURL(r, filter.Page+1)
		}
		page, parseErr := parsePublicPageTemplate(assets, "server/template/page/organization_audit.tmpl")
		if parseErr != nil {
			http.Error(w, "Organization audit page is unavailable", http.StatusInternalServerError)
			return
		}
		data := publicShellTemplateData(view, cfg, r, "Organization audit log", "Review security relevant events for this organization.")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := executePageTemplate(w, page, data); err != nil {
			http.Error(w, "Unable to render organization audit log", http.StatusInternalServerError)
		}
	}
}

func authorizeOrganizationAudit(db *gorm.DB, w http.ResponseWriter, r *http.Request, ownerOnly bool) (*model.Organization, *model.User, *model.OrganizationMember, bool) {
	org, exists := findOrganizationSlug(db, chi.URLParam(r, "slug"))
	if !exists {
		writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
		return nil, nil, nil, false
	}
	user := middleware.GetUserFromContext(r.Context())
	if user == nil {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
		return nil, nil, nil, false
	}
	var member model.OrganizationMember
	if err := db.Where("organization_id = ? AND user_id = ?", org.ID, user.ID).First(&member).Error; err != nil || (member.Role != model.OrgRoleOwner && member.Role != model.OrgRoleAdmin) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organization audit access is restricted to owners and admins", nil)
		return nil, nil, nil, false
	}
	if ownerOnly && member.Role != model.OrgRoleOwner {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only the organization owner may change audit retention", nil)
		return nil, nil, nil, false
	}
	return &org, user, &member, true
}

func organizationAuditFilter(r *http.Request) (organizationAuditListFilter, bool) {
	filter := organizationAuditListFilter{Page: 1, PerPage: 25, Event: strings.TrimSpace(r.URL.Query().Get("event")), Actor: strings.TrimSpace(r.URL.Query().Get("actor")), Target: strings.TrimSpace(r.URL.Query().Get("target")), Search: strings.TrimSpace(r.URL.Query().Get("search"))}
	if len(filter.Event) > 128 || len(filter.Actor) > 128 || len(filter.Target) > 128 || len(filter.Search) > 256 {
		return filter, false
	}
	if raw := r.URL.Query().Get("page"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			return filter, false
		}
		filter.Page = value
	}
	if raw := r.URL.Query().Get("per_page"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			return filter, false
		}
		filter.PerPage = value
	}
	for _, item := range []struct {
		name string
		dst  **time.Time
	}{{"from", &filter.From}, {"to", &filter.To}} {
		raw := strings.TrimSpace(r.URL.Query().Get(item.name))
		if raw == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return filter, false
		}
		value := parsed.UTC()
		*item.dst = &value
	}
	if filter.From != nil && filter.To != nil && filter.From.After(*filter.To) {
		return filter, false
	}
	return filter, true
}

func queryOrganizationAudit(db *gorm.DB, organizationID uint, filter organizationAuditListFilter) ([]model.OrganizationAuditEvent, int64, error) {
	query := db.Model(&model.OrganizationAuditEvent{}).Where("organization_id = ?", organizationID)
	if filter.From != nil {
		query = query.Where("created_at >= ?", filter.From.UTC())
	}
	if filter.To != nil {
		query = query.Where("created_at <= ?", filter.To.UTC())
	}
	if filter.Event != "" {
		query = query.Where("event = ?", filter.Event)
	}
	if filter.Actor != "" {
		if id, err := strconv.ParseUint(filter.Actor, 10, 64); err == nil {
			query = query.Where("actor_id = ?", id)
		} else {
			query = query.Where("actor_name LIKE ?", "%"+filter.Actor+"%")
		}
	}
	if filter.Target != "" {
		if id, err := strconv.ParseUint(filter.Target, 10, 64); err == nil {
			query = query.Where("target_id = ?", id)
		} else {
			query = query.Where("target_name LIKE ?", "%"+filter.Target+"%")
		}
	}
	if filter.Search != "" {
		needle := "%" + filter.Search + "%"
		query = query.Where("event LIKE ? OR actor_name LIKE ? OR target_name LIKE ? OR details LIKE ?", needle, needle, needle, needle)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var events []model.OrganizationAuditEvent
	if err := query.Order("created_at DESC, id DESC").Offset((filter.Page - 1) * filter.PerPage).Limit(filter.PerPage).Find(&events).Error; err != nil {
		return nil, 0, err
	}
	return events, total, nil
}

func organizationAuditPageURL(r *http.Request, page int) string {
	query := r.URL.Query()
	query.Set("page", strconv.Itoa(page))
	if query.Get("per_page") == "" {
		query.Set("per_page", "25")
	}
	return r.URL.Path + "?" + query.Encode()
}

func timeValue(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}
