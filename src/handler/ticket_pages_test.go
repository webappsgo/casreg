package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestSupportPageErrorMessages(t *testing.T) {
	cases := map[string]string{
		"enter a reply within the 20,000-character limit":                 "Enter a reply within the 20,000-character limit.",
		"this ticket action is unavailable":                               "This ticket action is unavailable.",
		"closed tickets are read-only; reopen the ticket before replying": "Closed tickets are read-only. Reopen the ticket before replying.",
		"this ticket cannot be reopened in its current state":             "This ticket cannot be reopened in its current state.",
		"enter a resolution within the 20,000-character limit":            "Enter a resolution within the 20,000-character limit.",
	}
	for input, expected := range cases {
		if got := supportPageErrorMessage(errors.New(input)); got != expected {
			t.Errorf("supportPageErrorMessage(%q) = %q, want %q", input, got, expected)
		}
	}
	if got := supportPageErrorMessage(errors.New("internal failure")); got != "Unable to update the ticket. Please try again." {
		t.Fatalf("unexpected fallback message: %q", got)
	}
}

func TestSupportTicketPagesRenderAndApplyScopedActions(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.Ticket{}, &model.TicketComment{}, &model.TicketAttachment{}, &model.SupportAgentProfile{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "page-ticket-owner", Email: "page-ticket-owner@example.test", Role: model.RoleUser, IsActive: true, Status: "active", Theme: "light", Timezone: "Asia/Tokyo"}
	staff := model.User{Username: "page-ticket-staff", Email: "page-ticket-staff@example.test", Role: model.RoleSupport, IsActive: true, Status: "active"}
	for _, user := range []*model.User{&owner, &staff} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&model.SupportAgentProfile{UserID: staff.ID, SupportMode: true}).Error; err != nil {
		t.Fatal(err)
	}
	updatedAt := time.Date(2024, time.December, 31, 23, 30, 0, 0, time.UTC)
	ticket := model.Ticket{Base: model.Base{UpdatedAt: updatedAt}, UserID: owner.ID, Title: "Upload problem", Description: "The upload stops before completion.", Priority: model.PriorityMedium, Category: model.TicketCategoryTechnical, Status: model.StatusOpen}
	if err := db.Create(&ticket).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := ticket.AddComment(db, staff.ID, "Staff-only note", true); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&ticket).Update("updated_at", updatedAt).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{APIVersion: "v1"}, Support: config.SupportConfig{Enabled: true}, I18n: config.I18nConfig{DefaultLanguage: "en", AvailableLanguages: []string{"en"}}}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	staffContext := context.WithValue(context.Background(), middleware.UserContextKey, &staff)
	router := chi.NewRouter()
	router.Get("/support/tickets", SupportTicketsPage(cfg, db, server.Assets))
	router.Post("/support/tickets", SupportTicketsPage(cfg, db, server.Assets))
	router.Get("/support/tickets/{id}", SupportTicketPage(cfg, db, server.Assets, ""))
	router.Post("/support/tickets/{id}/comments", SupportTicketPage(cfg, db, server.Assets, "comment"))
	router.Post("/support/tickets/{id}/reopen", SupportTicketPage(cfg, db, server.Assets, "reopen"))
	router.Post("/support/tickets/{id}/resolve", SupportTicketPage(cfg, db, server.Assets, "resolve"))

	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/support/tickets", nil).WithContext(ownerContext))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "Upload problem") || !strings.Contains(list.Body.String(), i18n.FormatTimeForRequest(updatedAt, "en", owner.Timezone, false)) || !strings.Contains(list.Body.String(), `name="csrf_token"`) || !strings.Contains(list.Body.String(), `class="theme-light"`) {
		t.Fatalf("ticket list status=%d body=%s", list.Code, list.Body.String())
	}
	detailPath := "/support/tickets/" + strconv.FormatUint(uint64(ticket.ID), 10)
	ownerDetail := httptest.NewRecorder()
	router.ServeHTTP(ownerDetail, httptest.NewRequest(http.MethodGet, detailPath, nil).WithContext(ownerContext))
	if ownerDetail.Code != http.StatusOK || strings.Contains(ownerDetail.Body.String(), "Staff-only note") {
		t.Fatalf("owner ticket detail exposed internal note: status=%d body=%s", ownerDetail.Code, ownerDetail.Body.String())
	}
	staffDetail := httptest.NewRecorder()
	router.ServeHTTP(staffDetail, httptest.NewRequest(http.MethodGet, detailPath, nil).WithContext(staffContext))
	if staffDetail.Code != http.StatusOK || !strings.Contains(staffDetail.Body.String(), "Staff-only note") || !strings.Contains(staffDetail.Body.String(), "Internal note") {
		t.Fatalf("staff ticket detail status=%d body=%s", staffDetail.Code, staffDetail.Body.String())
	}
	comment := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, detailPath+"/comments", strings.NewReader("comment=Please+check+the+upload")).WithContext(ownerContext)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	router.ServeHTTP(comment, request)
	if comment.Code != http.StatusSeeOther || !strings.Contains(comment.Header().Get("Location"), detailPath) {
		t.Fatalf("reply status=%d location=%q body=%s", comment.Code, comment.Header().Get("Location"), comment.Body.String())
	}
	var reply model.TicketComment
	if err := db.Where("ticket_id = ? AND comment = ?", ticket.ID, "Please check the upload").First(&reply).Error; err != nil || reply.IsInternal {
		t.Fatalf("public reply missing or incorrectly marked internal: comment=%+v err=%v", reply, err)
	}
	create := httptest.NewRecorder()
	createRequest := httptest.NewRequest(http.MethodPost, "/support/tickets", strings.NewReader("title=New+request&description=Something+happened&priority=medium&category=general-question")).WithContext(ownerContext)
	createRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	router.ServeHTTP(create, createRequest)
	if create.Code != http.StatusSeeOther || !strings.HasPrefix(create.Header().Get("Location"), "/support/tickets/") {
		t.Fatalf("ticket creation status=%d location=%q body=%s", create.Code, create.Header().Get("Location"), create.Body.String())
	}
}
