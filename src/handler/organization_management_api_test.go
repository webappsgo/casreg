package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func organizationManagementTestDB(t *testing.T) (*gorm.DB, model.User, model.Organization) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.Organization{}, &model.OrganizationMember{}, &model.OrganizationPreference{}, &model.OrganizationEmailState{}, &model.OrganizationModerationState{}, &model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "owner", Email: "owner@example.test", PasswordHash: "hash", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, OrgVisibility: true, Timezone: "UTC", AvatarType: "gravatar"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	org := model.Organization{Name: "example-org", DisplayName: "Example Org", Visibility: model.VisibilityPublic, IsPublic: true}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationMember{OrganizationID: org.ID, UserID: user.ID, Role: model.OrgRoleOwner}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	return db, user, org
}

func organizationManagementRequest(method, target, body string, user *model.User, params map[string]string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	ctx := r.Context()
	if user != nil {
		ctx = context.WithValue(ctx, middleware.UserContextKey, user)
	}
	rctx := chi.NewRouteContext()
	for key, value := range params {
		rctx.URLParams.Add(key, value)
	}
	return r.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx))
}

func TestOrganizationMemberManagementUsesMembershipIDAndProtectsLastOwner(t *testing.T) {
	db, owner, org := organizationManagementTestDB(t)
	var member model.OrganizationMember
	if err := db.Where("organization_id = ? AND user_id = ?", org.ID, owner.ID).First(&member).Error; err != nil {
		t.Fatal(err)
	}
	request := organizationManagementRequest(http.MethodDelete, "/orgs/example-org/members/"+strconvUint(uint64(member.ID)), `{}`, &owner, map[string]string{"slug": org.Name, "member_id": strconvUint(uint64(member.ID))})
	response := httptest.NewRecorder()
	RemoveOrganizationMember(db).ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "LAST_OWNER") {
		t.Fatalf("last-owner removal status=%d body=%s", response.Code, response.Body.String())
	}
	request = organizationManagementRequest(http.MethodGet, "/orgs/example-org/members/not-a-number", "", &owner, map[string]string{"slug": org.Name, "member_id": "not-a-number"})
	response = httptest.NewRecorder()
	GetOrganizationMember(db).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("invalid member id status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOrganizationEmailPreferencesRequireAllSevenFields(t *testing.T) {
	db, owner, org := organizationManagementTestDB(t)
	body := `{"use_owner_email":false,"notify_new_member":true}`
	request := organizationManagementRequest(http.MethodPut, "/orgs/example-org/email/preferences", body, &owner, map[string]string{"slug": org.Name})
	response := httptest.NewRecorder()
	UpdateOrganizationEmailPreferences(db).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("partial preference PUT status=%d body=%s", response.Code, response.Body.String())
	}
	var count int64
	if err := db.Model(&model.OrganizationPreference{}).Where("organization_id = ?", org.ID).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("preference endpoint did not create the organization preference record")
	}
}

func TestOrganizationEmailConfirmationRequiresPostAndIsOneShot(t *testing.T) {
	db, _, org := organizationManagementTestDB(t)
	state := model.OrganizationEmailState{OrganizationID: org.ID, PendingEmail: "new@example.test", TokenHash: model.HashToken("one-time"), ExpiresAt: func() *time.Time { value := time.Now().UTC().Add(time.Hour); return &value }()}
	if err := db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	params := map[string]string{"slug": org.Name, "token": "one-time"}
	get := organizationManagementRequest(http.MethodGet, "/orgs/example-org/email/verify/one-time", "", nil, params)
	response := httptest.NewRecorder()
	ConfirmOrganizationEmail(db).ServeHTTP(response, get)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("verification GET status=%d body=%s", response.Code, response.Body.String())
	}
	post := organizationManagementRequest(http.MethodPost, "/orgs/example-org/email/verify/one-time", "", nil, params)
	response = httptest.NewRecorder()
	ConfirmOrganizationEmail(db).ServeHTTP(response, post)
	if response.Code != http.StatusOK {
		t.Fatalf("verification POST status=%d body=%s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	ConfirmOrganizationEmail(db).ServeHTTP(response, post)
	if response.Code != http.StatusNotFound {
		t.Fatalf("verification replay status=%d body=%s", response.Code, response.Body.String())
	}
}
