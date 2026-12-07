package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestSupportKnowledgePageFiltersPublicArticlesAndSearches(t *testing.T) {
	db := supportKnowledgeTestDB(t)
	owner := &model.User{Base: model.Base{ID: 14}, Role: model.RoleSupport}
	articles := []model.SupportArticle{
		{Slug: "public-volume", Title: "Volume upload help", Category: "Images", Body: "Resolve volume uploads", Visibility: model.VisibilityPublic, State: "published"},
		{Slug: "internal-volume", Title: "Internal volume notes", Category: "Images", Body: "Private staff keyword", Visibility: model.VisibilityInternal, State: "published"},
		{Slug: "draft-volume", Title: "Draft volume help", Category: "Images", Body: "Draft keyword", Visibility: model.VisibilityPublic, State: "draft", AuthorID: owner.ID},
	}
	for index := range articles {
		if err := db.Create(&articles[index]).Error; err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}}
	page := SupportKnowledgePage(cfg, db)
	public := httptest.NewRecorder()
	page.ServeHTTP(public, httptest.NewRequest(http.MethodGet, "/support/docs?state=draft", nil))
	if public.Code != http.StatusOK || !strings.Contains(public.Body.String(), "Volume upload help") || strings.Contains(public.Body.String(), "Internal volume notes") || strings.Contains(public.Body.String(), "Draft volume help") {
		t.Fatalf("public article filter status=%d body=%s", public.Code, public.Body.String())
	}
	search := httptest.NewRecorder()
	page.ServeHTTP(search, httptest.NewRequest(http.MethodGet, "/support/docs?q=volume", nil))
	if search.Code != http.StatusOK || !strings.Contains(search.Body.String(), "Volume upload help") || strings.Contains(search.Body.String(), "Internal volume notes") {
		t.Fatalf("public article search status=%d body=%s", search.Code, search.Body.String())
	}
	staffContext := context.WithValue(context.Background(), middleware.UserContextKey, owner)
	staff := httptest.NewRecorder()
	page.ServeHTTP(staff, httptest.NewRequest(http.MethodGet, "/support/docs?state=draft", nil).WithContext(staffContext))
	if staff.Code != http.StatusOK || !strings.Contains(staff.Body.String(), "Draft volume help") || strings.Contains(staff.Body.String(), "Internal volume notes") {
		t.Fatalf("staff draft filter status=%d body=%s", staff.Code, staff.Body.String())
	}
}

func TestSupportKnowledgePageDetailAndAuthoringPermissions(t *testing.T) {
	db := supportKnowledgeTestDB(t)
	author := model.User{Username: "knowledge-author", Email: "knowledge-author@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	admin := model.User{Username: "knowledge-admin", Email: "knowledge-admin@example.test", PasswordHash: "unused", Role: model.RoleAdmin}
	if err := db.Create(&author).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	article := model.SupportArticle{Slug: "public-guide", Title: "Public guide", Body: "# Guide\n\nRead **carefully**.", Visibility: model.VisibilityPublic, State: "published", AuthorID: author.ID}
	if err := db.Create(&article).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}}
	page := SupportKnowledgePage(cfg, db)
	detailRequest := httptest.NewRequest(http.MethodGet, "/support/docs/public-guide", nil)
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("id", "public-guide")
	detailRequest = detailRequest.WithContext(context.WithValue(detailRequest.Context(), chi.RouteCtxKey, ctx))
	detail := httptest.NewRecorder()
	page.ServeHTTP(detail, detailRequest)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "<h1>Guide</h1>") || !strings.Contains(detail.Body.String(), "<strong>carefully</strong>") {
		t.Fatalf("article detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	guestPost := httptest.NewRecorder()
	page.ServeHTTP(guestPost, httptest.NewRequest(http.MethodPost, "/support/docs", strings.NewReader("title=Nope")))
	if guestPost.Code != http.StatusForbidden {
		t.Fatalf("guest authoring status=%d, want forbidden", guestPost.Code)
	}
	form := url.Values{
		"title":      {"New draft"},
		"slug":       {"new-draft"},
		"category":   {"General"},
		"visibility": {model.VisibilityInternal},
		"state":      {"draft"},
		"body":       {"Draft body"},
	}
	createRequest := httptest.NewRequest(http.MethodPost, "/support/docs", strings.NewReader(form.Encode()))
	createRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createRequest = createRequest.WithContext(context.WithValue(createRequest.Context(), middleware.UserContextKey, &admin))
	created := httptest.NewRecorder()
	page.ServeHTTP(created, createRequest)
	if created.Code != http.StatusSeeOther || created.Header().Get("Location") != "/support/docs/new-draft" {
		t.Fatalf("article create status=%d location=%q body=%s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	var saved model.SupportArticle
	if err := db.Where("slug = ?", "new-draft").First(&saved).Error; err != nil || saved.AuthorID != admin.ID || saved.State != "draft" {
		t.Fatalf("created article = %+v, err=%v", saved, err)
	}
}

func supportKnowledgeTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:support-knowledge-page?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.SupportArticle{}); err != nil {
		t.Fatal(err)
	}
	return db
}
