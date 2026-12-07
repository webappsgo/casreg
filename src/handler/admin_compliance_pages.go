package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type complianceBreachPageView struct {
	adminPageView
	Breaches           []model.Breach
	Breach             model.Breach
	NotificationTotals map[string]int64
	Standards          []string
	SelectedAction     string
}

// AdminComplianceBreachesPage serves the breach inventory and its report form.
func AdminComplianceBreachesPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_compliance_breaches.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil || pageErr != nil {
			http.Error(w, "Compliance breach information is unavailable", http.StatusInternalServerError)
			return
		}
		language := accountLanguage(cfg, r)
		view, err := newComplianceBreachPageView(cfg, db, r, admin, i18n.Translate(language, "admin_compliance.breaches.title"))
		if err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if err := db.Order("discovered_at DESC").Limit(500).Find(&view.Breaches).Error; err != nil {
			http.Error(w, "Compliance breach information is unavailable", http.StatusInternalServerError)
			return
		}
		view.Notice = complianceBreachNotice(r.URL.Query().Get("notice"), language)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminComplianceBreachDetailPage renders an individual breach and safe aggregate data.
func AdminComplianceBreachDetailPage(cfg *config.Config, db *gorm.DB, assets fs.FS, investigate bool) http.HandlerFunc {
	filename := "server/template/page/admin_compliance_breach.tmpl"
	if investigate {
		filename = "server/template/page/admin_compliance_investigate.tmpl"
	}
	page, pageErr := parseAdminShellPage(assets, filename)
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil || pageErr != nil {
			http.Error(w, "Compliance breach information is unavailable", http.StatusInternalServerError)
			return
		}
		id := chi.URLParam(r, "breach_id")
		var breach model.Breach
		if err := db.Where("breach_id = ?", id).First(&breach).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				http.NotFound(w, r)
			} else {
				http.Error(w, "Compliance breach information is unavailable", http.StatusInternalServerError)
			}
			return
		}
		language := accountLanguage(cfg, r)
		titleKey := "admin_compliance.breach.title"
		if investigate {
			titleKey = "admin_compliance.investigate.title"
		}
		view, err := newComplianceBreachPageView(cfg, db, r, admin, i18n.Translate(language, titleKey))
		if err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		view.Breach = breach
		view.SelectedAction = "detail"
		view.Notice = complianceBreachNotice(r.URL.Query().Get("notice"), language)
		view.NotificationTotals = breachNotificationTotals(db, id)
		if view.NotificationTotals == nil {
			http.Error(w, "Compliance breach information is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// AdminComplianceBreachWebAction adapts no-JavaScript forms to the existing API handlers.
func AdminComplianceBreachWebAction(cfg *config.Config, db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		base := pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/compliance/breaches")
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
			return
		}
		id := chi.URLParam(r, "breach_id")
		var payload any
		var response *httptest.ResponseRecorder
		switch action {
		case "create":
			count := 0
			if rawCount := strings.TrimSpace(r.FormValue("affected_count")); rawCount != "" {
				parsed, err := strconv.Atoi(rawCount)
				if err != nil || parsed < 0 {
					http.Redirect(w, r, base+"?notice=invalid", http.StatusSeeOther)
					return
				}
				count = parsed
			}
			payload = map[string]any{
				"severity": strings.TrimSpace(r.FormValue("severity")), "type": strings.TrimSpace(r.FormValue("type")),
				"summary": strings.TrimSpace(r.FormValue("summary")), "description": strings.TrimSpace(r.FormValue("description")),
				"affected_data": splitFormLines(r.FormValue("affected_data")), "detection_method": strings.TrimSpace(r.FormValue("detection_method")),
				"occurred_at": complianceFormTime(cfg, r.FormValue("occurred_at")), "discovered_at": complianceFormTime(cfg, r.FormValue("discovered_at")),
				"affected_count": count, "containment": strings.TrimSpace(r.FormValue("containment")),
			}
			body, _ := json.Marshal(payload)
			response = invokeComplianceAPI(r, http.MethodPost, body, "", "", AdminComplianceBreachesAPI(cfg, db))
			if response.Code == http.StatusCreated {
				var envelope struct {
					Data model.Breach `json:"data"`
				}
				if json.Unmarshal(response.Body.Bytes(), &envelope) == nil && envelope.Data.BreachID != "" {
					http.Redirect(w, r, base+"/"+envelope.Data.BreachID, http.StatusSeeOther)
					return
				}
			}
		case "update":
			payload = map[string]any{"status": r.FormValue("status"), "containment": r.FormValue("containment"), "root_cause": r.FormValue("root_cause"), "remediation": r.FormValue("remediation")}
			body, _ := json.Marshal(payload)
			response = invokeComplianceAPI(r, http.MethodPatch, body, id, "", AdminComplianceBreachAPI(db))
		case "investigate", "contain", "notify", "resolve":
			payload = map[string]any{}
			if action == "resolve" {
				payload = map[string]string{"root_cause": r.FormValue("root_cause"), "remediation": r.FormValue("remediation")}
			}
			body, _ := json.Marshal(payload)
			response = invokeComplianceAPI(r, http.MethodPost, body, id, action, AdminComplianceBreachActionAPI(db))
		default:
			http.NotFound(w, r)
			return
		}
		if response != nil && response.Code >= 200 && response.Code < 300 {
			http.Redirect(w, r, base+"/"+id+"?notice=updated", http.StatusSeeOther)
			return
		}
		notice := "failed"
		if response != nil && (response.Code == http.StatusBadRequest || response.Code == http.StatusUnprocessableEntity) {
			notice = "invalid"
		}
		target := base
		if id != "" {
			target += "/" + id
		}
		http.Redirect(w, r, target+"?notice="+notice, http.StatusSeeOther)
	}
}

// AdminComplianceBreachReportWeb serves authority reports as private attachments.
func AdminComplianceBreachReportWeb(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	api := AdminComplianceBreachReportAPI(cfg, db)
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		response := invokeComplianceAPI(r, http.MethodGet, nil, chi.URLParam(r, "breach_id"), "", api)
		w.Header().Set("Cache-Control", "no-store")
		if response.Code < 200 || response.Code >= 300 {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(response.Code)
			_, _ = w.Write(response.Body.Bytes())
			return
		}
		if strings.EqualFold(r.URL.Query().Get("format"), "md") {
			w.Header().Set("Content-Type", response.Header().Get("Content-Type"))
			w.Header().Set("Content-Disposition", response.Header().Get("Content-Disposition"))
			w.WriteHeader(response.Code)
			_, _ = w.Write(response.Body.Bytes())
			return
		}
		var envelope struct {
			Data any `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			http.Error(w, "Unable to create compliance report", http.StatusInternalServerError)
			return
		}
		body, err := json.MarshalIndent(envelope.Data, "", "  ")
		if err != nil {
			http.Error(w, "Unable to create compliance report", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="breach-`+chi.URLParam(r, "breach_id")+`.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}

// AdminComplianceReportWeb serves a completed compliance snapshot as a private attachment.
func AdminComplianceReportWeb(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if db == nil {
			http.Error(w, "Compliance report is unavailable", http.StatusServiceUnavailable)
			return
		}
		var report model.ComplianceReport
		if err := db.Where("report_id = ?", chi.URLParam(r, "report_id")).First(&report).Error; err != nil {
			http.NotFound(w, r)
			return
		}
		if report.Status != "completed" {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var snapshot json.RawMessage
		if err := json.Unmarshal([]byte(report.Snapshot), &snapshot); err != nil {
			http.Error(w, "Compliance report is unavailable", http.StatusInternalServerError)
			return
		}
		body, err := json.MarshalIndent(snapshot, "", "  ")
		if err != nil {
			http.Error(w, "Compliance report is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="compliance-`+report.ReportID+`.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}
}

func newComplianceBreachPageView(cfg *config.Config, db *gorm.DB, r *http.Request, admin *model.ServerAdmin, title string) (complianceBreachPageView, error) {
	language := accountLanguage(cfg, r)
	view := complianceBreachPageView{adminPageView: newAdminPageView(cfg, r, admin, title), Breaches: []model.Breach{}, NotificationTotals: map[string]int64{"queued": 0, "sent": 0, "failed": 0}, Standards: enabledStandardsFromConfig(cfg)}
	view.CurrentPage = "compliance"
	view.Description = i18n.Translate(language, "admin.compliance.description")
	if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
		return view, err
	}
	return view, nil
}

func splitFormLines(value string) []string {
	lines := strings.Split(value, "\n")
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			result = append(result, line)
		}
	}
	return result
}

func complianceBreachNotice(code, language string) string {
	if code == "" {
		return ""
	}
	key := "admin_compliance.breaches.notice_failed"
	switch code {
	case "updated":
		key = "admin_compliance.breaches.notice_updated"
	case "invalid":
		key = "admin_compliance.breaches.notice_invalid"
	}
	return i18n.Translate(language, key)
}

func complianceFormTime(cfg *config.Config, value string) string {
	value = strings.TrimSpace(value)
	if _, err := time.Parse(time.RFC3339, value); err == nil {
		return value
	}
	zone := "UTC"
	if cfg != nil && cfg.Server.Timezone != "" {
		zone = cfg.Server.Timezone
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location = time.UTC
	}
	parsed, err := time.ParseInLocation("2006-01-02T15:04", value, location)
	if err != nil {
		return value
	}
	return parsed.Format(time.RFC3339)
}

func breachNotificationTotals(db *gorm.DB, id string) map[string]int64 {
	counts := map[string]int64{"queued": 0, "sent": 0, "failed": 0}
	type row struct {
		Status string
		Count  int64
	}
	var rows []row
	if err := db.Model(&model.BreachNotification{}).Select("status, count(*) as count").Where("breach_id = ?", id).Group("status").Scan(&rows).Error; err != nil {
		return nil
	}
	for _, item := range rows {
		if _, ok := counts[item.Status]; ok {
			counts[item.Status] = item.Count
		}
	}
	return counts
}

func invokeComplianceAPI(r *http.Request, method string, body []byte, id, action string, api http.HandlerFunc) *httptest.ResponseRecorder {
	target := "/api/compliance"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	request := httptest.NewRequest(method, target, bytes.NewReader(body)).WithContext(r.Context())
	if id != "" || action != "" {
		route := chi.NewRouteContext()
		if id != "" {
			route.URLParams.Add("breach_id", id)
		}
		if action != "" {
			route.URLParams.Add("action", action)
		}
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
	}
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	return response
}
