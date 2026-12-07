package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminSecurityThanksPageUpdatesOnlyPublicAcknowledgmentFields(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.SecurityThanks{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	entry := model.SecurityThanks{TrackingID: "sec_publicthanks1234", Credit: "Researcher", Visible: true, Severity: "high"}
	if err := db.Create(&entry).Error; err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/security/thanks"
	router := chi.NewRouter()
	page := AdminSecurityThanksPage(cfg, db, server.Assets)
	router.Get(path, page)
	router.Head(path, page)
	router.Post(path, page)
	app := protectedAdminPage(cfg, db, router)
	request := func(method, target string, form url.Values, csrf string) *httptest.ResponseRecorder {
		var body *strings.Reader
		if form == nil {
			body = strings.NewReader("")
		} else {
			body = strings.NewReader(form.Encode())
		}
		req := httptest.NewRequest(method, target, body)
		req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		if csrf != "" {
			req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		app.ServeHTTP(response, req)
		return response
	}
	get := request(http.MethodGet, path, nil, "")
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Security acknowledgments") || !strings.Contains(get.Body.String(), entry.TrackingID) || !strings.Contains(get.Body.String(), `name="visible"`) {
		t.Fatalf("GET status=%d body=%s", get.Code, get.Body.String())
	}
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"csrf_token": {csrf}, "tracking_id": {entry.TrackingID}, "credit": {"Public Researcher"}, "handle": {"researcher"}, "visible": {"on"}}
	post := request(http.MethodPost, path, values, csrf)
	if post.Code != http.StatusSeeOther || !strings.Contains(post.Header().Get("Location"), "notice=saved") {
		t.Fatalf("POST status=%d location=%q body=%s", post.Code, post.Header().Get("Location"), post.Body.String())
	}
	var updated model.SecurityThanks
	if err := db.First(&updated, "tracking_id = ?", entry.TrackingID).Error; err != nil || updated.Credit != "Public Researcher" || updated.Handle == nil || *updated.Handle != "researcher" || !updated.Visible {
		t.Fatalf("updated entry=%+v err=%v", updated, err)
	}
	var audit model.AuditLog
	if err := db.Where("actor_id = ? AND action = ? AND entity_name = ?", admin.ID, "security.thanks_updated", entry.TrackingID).First(&audit).Error; err != nil {
		t.Fatalf("security acknowledgment update was not audited: %v", err)
	}
}

func TestAdminSecurityThanksPageHidesAndRejectsInvalidCredit(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.SecurityThanks{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	entry := model.SecurityThanks{TrackingID: "sec_privatethanks1234", Credit: "Private Researcher", Visible: true, Severity: "medium"}
	if err := db.Create(&entry).Error; err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/security/thanks"
	router := chi.NewRouter()
	router.Post(path, AdminSecurityThanksPage(cfg, db, server.Assets))
	app := protectedAdminPage(cfg, db, router)
	csrf, err := middleware.GenerateCSRFToken(cfg)
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{"csrf_token": {csrf}, "tracking_id": {entry.TrackingID}, "credit": {strings.Repeat("x", 121)}}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	response := httptest.NewRecorder()
	app.ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=invalid") {
		t.Fatalf("invalid POST status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	var unchanged model.SecurityThanks
	if err := db.First(&unchanged, "tracking_id = ?", entry.TrackingID).Error; err != nil || unchanged.Credit != entry.Credit || !unchanged.Visible {
		t.Fatalf("invalid update changed entry=%+v err=%v", unchanged, err)
	}
}
