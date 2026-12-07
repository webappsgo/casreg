package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestTicketHandlersEnforceOwnerAndStaffAccess(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:ticket-handler-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Ticket{}, &model.TicketComment{}, &model.SupportAgentProfile{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "ticket-owner", Email: "ticket-owner@example.test", Role: model.RoleUser}
	other := model.User{Username: "ticket-other", Email: "ticket-other@example.test", Role: model.RoleUser}
	support := model.User{Username: "ticket-support", Email: "ticket-support@example.test", Role: model.RoleSupport}
	for _, user := range []*model.User{&owner, &other, &support} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&model.SupportAgentProfile{UserID: support.ID, SupportMode: true}).Error; err != nil {
		t.Fatal(err)
	}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	otherContext := context.WithValue(context.Background(), middleware.UserContextKey, &other)
	supportContext := context.WithValue(context.Background(), middleware.UserContextKey, &support)
	router := chi.NewRouter()
	router.Get("/tickets", ListTickets(db))
	router.Post("/tickets", CreateTicket(nil, db))
	router.Get("/tickets/{id}", GetTicket(db))
	router.Post("/tickets/{id}/comments", AddTicketComment(nil, db))

	create := httptest.NewRecorder()
	router.ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/tickets", strings.NewReader(`{"title":"Upload issue","description":"Upload fails","priority":"high"}`)).WithContext(ownerContext))
	if create.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", create.Code, create.Body.String())
	}
	var created struct {
		Data model.Ticket `json:"data"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	path := "/tickets/" + strconv.FormatUint(uint64(created.Data.ID), 10)

	comment := httptest.NewRecorder()
	router.ServeHTTP(comment, httptest.NewRequest(http.MethodPost, path+"/comments", strings.NewReader(`{"comment":"Internal note","is_internal":true}`)).WithContext(ownerContext))
	if comment.Code != http.StatusBadRequest {
		t.Fatalf("user internal comment status=%d body=%s", comment.Code, comment.Body.String())
	}
	staffComment := httptest.NewRecorder()
	router.ServeHTTP(staffComment, httptest.NewRequest(http.MethodPost, path+"/comments", strings.NewReader(`{"comment":"Staff note","is_internal":true}`)).WithContext(supportContext))
	if staffComment.Code != http.StatusCreated {
		t.Fatalf("support internal comment status=%d body=%s", staffComment.Code, staffComment.Body.String())
	}

	ownerRead := httptest.NewRecorder()
	router.ServeHTTP(ownerRead, httptest.NewRequest(http.MethodGet, path, nil).WithContext(ownerContext))
	if ownerRead.Code != http.StatusOK || strings.Contains(ownerRead.Body.String(), "Staff note") {
		t.Fatalf("owner response leaked internal comment: status=%d body=%s", ownerRead.Code, ownerRead.Body.String())
	}
	otherRead := httptest.NewRecorder()
	router.ServeHTTP(otherRead, httptest.NewRequest(http.MethodGet, path, nil).WithContext(otherContext))
	if otherRead.Code != http.StatusNotFound {
		t.Fatalf("non-owner ticket access status=%d", otherRead.Code)
	}
	staffRead := httptest.NewRecorder()
	router.ServeHTTP(staffRead, httptest.NewRequest(http.MethodGet, path, nil).WithContext(supportContext))
	if staffRead.Code != http.StatusOK || !strings.Contains(staffRead.Body.String(), "Staff note") {
		t.Fatalf("staff could not read ticket: status=%d body=%s", staffRead.Code, staffRead.Body.String())
	}
	staffList := httptest.NewRecorder()
	router.ServeHTTP(staffList, httptest.NewRequest(http.MethodGet, "/tickets", nil).WithContext(supportContext))
	if staffList.Code != http.StatusOK || !strings.Contains(staffList.Body.String(), "Upload issue") {
		t.Fatalf("staff ticket list status=%d body=%s", staffList.Code, staffList.Body.String())
	}
}

func TestTicketLifecycleRoutesApplyRolesAndTransitions(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:ticket-lifecycle-routes?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Ticket{}, &model.TicketComment{}, &model.SupportAgentProfile{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "lifecycle-owner", Email: "lifecycle-owner@example.test", Role: model.RoleUser}
	other := model.User{Username: "lifecycle-other", Email: "lifecycle-other@example.test", Role: model.RoleUser}
	support := model.User{Username: "lifecycle-support", Email: "lifecycle-support@example.test", Role: model.RoleSupport}
	for _, user := range []*model.User{&owner, &other, &support} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&model.SupportAgentProfile{UserID: support.ID, SupportMode: true}).Error; err != nil {
		t.Fatal(err)
	}
	ownerContext := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	otherContext := context.WithValue(context.Background(), middleware.UserContextKey, &other)
	supportContext := context.WithValue(context.Background(), middleware.UserContextKey, &support)
	router := chi.NewRouter()
	router.Post("/tickets", CreateTicket(nil, db))
	router.Get("/tickets/{id}", GetTicket(db))
	router.Put("/tickets/{id}", UpdateTicket(nil, db))
	router.Post("/tickets/{id}/comments", AddTicketComment(nil, db))
	router.Put("/tickets/{id}/comments/{comment_id}", EditTicketComment(db))
	router.Post("/tickets/{id}/assign", AssignTicket(nil, db))
	router.Post("/tickets/{id}/resolve", ResolveTicket(nil, db))
	router.Post("/tickets/{id}/close", CloseTicket(nil, db))
	router.Post("/tickets/{id}/reopen", ReopenTicket(nil, db))

	create := httptest.NewRecorder()
	router.ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/tickets", strings.NewReader(`{"title":"Verification","description":"Review this publisher","priority":"high","category":"verification-request"}`)).WithContext(ownerContext))
	if create.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", create.Code, create.Body.String())
	}
	var response struct {
		Data model.Ticket `json:"data"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	path := "/tickets/" + strconv.FormatUint(uint64(response.Data.ID), 10)

	update := httptest.NewRecorder()
	router.ServeHTTP(update, httptest.NewRequest(http.MethodPut, path, strings.NewReader(`{"title":"Publisher review"}`)).WithContext(ownerContext))
	if update.Code != http.StatusOK {
		t.Fatalf("unassigned owner update status=%d body=%s", update.Code, update.Body.String())
	}

	assign := httptest.NewRecorder()
	router.ServeHTTP(assign, httptest.NewRequest(http.MethodPost, path+"/assign", strings.NewReader(`{"user_id":`+strconv.FormatUint(uint64(support.ID), 10)+`}`)).WithContext(supportContext))
	if assign.Code != http.StatusOK {
		t.Fatalf("support assignment status=%d body=%s", assign.Code, assign.Body.String())
	}
	blockedUpdate := httptest.NewRecorder()
	router.ServeHTTP(blockedUpdate, httptest.NewRequest(http.MethodPut, path, strings.NewReader(`{"title":"Changed after assignment"}`)).WithContext(ownerContext))
	if blockedUpdate.Code != http.StatusNotFound {
		t.Fatalf("assigned owner update status=%d", blockedUpdate.Code)
	}

	staffReply := httptest.NewRecorder()
	router.ServeHTTP(staffReply, httptest.NewRequest(http.MethodPost, path+"/comments", strings.NewReader(`{"comment":"We are reviewing your request"}`)).WithContext(supportContext))
	if staffReply.Code != http.StatusCreated {
		t.Fatalf("staff reply status=%d body=%s", staffReply.Code, staffReply.Body.String())
	}
	var ticket model.Ticket
	if err := db.First(&ticket, response.Data.ID).Error; err != nil || ticket.Status != model.StatusAwaitingUser {
		t.Fatalf("agent reply did not wait for user: status=%q err=%v", ticket.Status, err)
	}

	ownerReply := httptest.NewRecorder()
	router.ServeHTTP(ownerReply, httptest.NewRequest(http.MethodPost, path+"/comments", strings.NewReader(`{"comment":"Here is more information"}`)).WithContext(ownerContext))
	if ownerReply.Code != http.StatusCreated {
		t.Fatalf("owner reply status=%d body=%s", ownerReply.Code, ownerReply.Body.String())
	}
	var commentResponse struct {
		Data model.TicketComment `json:"data"`
	}
	if err := json.Unmarshal(ownerReply.Body.Bytes(), &commentResponse); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&ticket, response.Data.ID).Error; err != nil || ticket.Status != model.StatusAwaitingAgent {
		t.Fatalf("owner reply did not return ticket to agent: status=%q err=%v", ticket.Status, err)
	}
	edit := httptest.NewRecorder()
	router.ServeHTTP(edit, httptest.NewRequest(http.MethodPut, path+"/comments/"+strconv.FormatUint(uint64(commentResponse.Data.ID), 10), strings.NewReader(`{"comment":"Updated details"}`)).WithContext(ownerContext))
	if edit.Code != http.StatusOK || !strings.Contains(edit.Body.String(), "Updated details") {
		t.Fatalf("comment edit status=%d body=%s", edit.Code, edit.Body.String())
	}

	resolve := httptest.NewRecorder()
	router.ServeHTTP(resolve, httptest.NewRequest(http.MethodPost, path+"/resolve", strings.NewReader(`{"resolution":"Publisher verification completed"}`)).WithContext(supportContext))
	if resolve.Code != http.StatusOK {
		t.Fatalf("resolve status=%d body=%s", resolve.Code, resolve.Body.String())
	}
	reopen := httptest.NewRecorder()
	router.ServeHTTP(reopen, httptest.NewRequest(http.MethodPost, path+"/reopen", nil).WithContext(ownerContext))
	if reopen.Code != http.StatusOK {
		t.Fatalf("reopen status=%d body=%s", reopen.Code, reopen.Body.String())
	}
	if err := db.First(&ticket, response.Data.ID).Error; err != nil || ticket.Status != model.StatusOpen || ticket.ReopenedAt == nil || ticket.Priority != model.PriorityCritical {
		t.Fatalf("reopen state was not persisted: %+v err=%v", ticket, err)
	}
	closeTicket := httptest.NewRecorder()
	router.ServeHTTP(closeTicket, httptest.NewRequest(http.MethodPost, path+"/close", nil).WithContext(supportContext))
	if closeTicket.Code != http.StatusOK {
		t.Fatalf("close status=%d body=%s", closeTicket.Code, closeTicket.Body.String())
	}
	closedRead := httptest.NewRecorder()
	router.ServeHTTP(closedRead, httptest.NewRequest(http.MethodGet, path, nil).WithContext(ownerContext))
	if closedRead.Code != http.StatusOK {
		t.Fatalf("closed ticket read status=%d", closedRead.Code)
	}
	closedReply := httptest.NewRecorder()
	router.ServeHTTP(closedReply, httptest.NewRequest(http.MethodPost, path+"/comments", strings.NewReader(`{"comment":"Too late"}`)).WithContext(ownerContext))
	if closedReply.Code != http.StatusConflict {
		t.Fatalf("closed ticket reply status=%d body=%s", closedReply.Code, closedReply.Body.String())
	}
	foreignReopen := httptest.NewRecorder()
	router.ServeHTTP(foreignReopen, httptest.NewRequest(http.MethodPost, path+"/reopen", nil).WithContext(otherContext))
	if foreignReopen.Code != http.StatusNotFound {
		t.Fatalf("foreign ticket reopen status=%d", foreignReopen.Code)
	}
}

func TestTicketListPaginationIsBoundedAndOwnerScoped(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:ticket-pagination?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Ticket{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "page-owner", Email: "page-owner@example.test", Role: model.RoleUser}
	other := model.User{Username: "page-other", Email: "page-other@example.test", Role: model.RoleUser}
	for _, user := range []*model.User{&owner, &other} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, ticket := range []model.Ticket{
		{UserID: owner.ID, Title: "First", Description: "First ticket"},
		{UserID: owner.ID, Title: "Second", Description: "Second ticket"},
		{UserID: owner.ID, Title: "Third", Description: "Third ticket"},
		{UserID: other.ID, Title: "Private", Description: "Other user's ticket"},
	} {
		if err := db.Create(&ticket).Error; err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.WithValue(context.Background(), middleware.UserContextKey, &owner)
	response := httptest.NewRecorder()
	ListTickets(db).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/tickets?page=2&per_page=1", nil).WithContext(ctx))
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Link"), `rel="next"`) || !strings.Contains(response.Header().Get("Link"), `rel="prev"`) {
		t.Fatalf("pagination status=%d Link=%q body=%s", response.Code, response.Header().Get("Link"), response.Body.String())
	}
	var result struct {
		Data       []model.Ticket `json:"data"`
		Pagination struct {
			Page    int   `json:"page"`
			PerPage int   `json:"per_page"`
			Total   int64 `json:"total"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Data) != 1 || result.Pagination.Page != 2 || result.Pagination.PerPage != 1 || result.Pagination.Total != 3 {
		t.Fatalf("unexpected paginated result: %+v", result)
	}
	invalid := httptest.NewRecorder()
	ListTickets(db).ServeHTTP(invalid, httptest.NewRequest(http.MethodGet, "/tickets?per_page=101", nil).WithContext(ctx))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("unbounded page size status=%d body=%s", invalid.Code, invalid.Body.String())
	}
}
