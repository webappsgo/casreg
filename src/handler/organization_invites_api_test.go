package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestOrganizationInvitationAPIAuthorizationValidationAndAcceptance(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.OrganizationInvite{}, &model.OrganizationPreference{}, &model.OrganizationModerationState{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "org-owner", Email: "owner@example.test", Role: model.RoleUser, IsActive: true, EmailVerified: true, Status: "active"}
	member := model.User{Username: "org-member", Email: "member@example.test", Role: model.RoleUser, IsActive: true, EmailVerified: true, Status: "active"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	organization := model.Organization{Name: "invite-org", DisplayName: "Invite Org", Status: "active"}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&[]model.OrganizationMember{{OrganizationID: organization.ID, UserID: owner.ID, Role: model.OrgRoleOwner}, {OrganizationID: organization.ID, UserID: member.ID, Role: model.OrgRoleMember}}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationPreference{OrganizationID: organization.ID, DefaultMemberRole: model.OrgRoleMember, AllowInvites: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Server.PublicOrigin = "https://registry.example.com"
	router := chi.NewRouter()
	router.Get("/api/v1/orgs/{slug}/invites", ListOrganizationInvites(db))
	router.Post("/api/v1/orgs/{slug}/invites", CreateOrganizationInvite(cfg, db))
	router.Delete("/api/v1/orgs/{slug}/invites/{invite_id}", RevokeOrganizationInvite(db))
	router.Post("/api/v1/org-invites/{token}/accept", AcceptOrganizationInvite(db))
	call := func(user *model.User, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if user != nil {
			request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, user))
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	listPath := "/api/v1/orgs/invite-org/invites"
	if got := call(nil, http.MethodGet, listPath, ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous invite list status=%d", got.Code)
	}
	if got := call(&member, http.MethodGet, listPath, ""); got.Code != http.StatusForbidden {
		t.Fatalf("member invite list status=%d", got.Code)
	}
	if got := call(&owner, http.MethodGet, "/api/v1/orgs/missing/invites", ""); got.Code != http.StatusNotFound {
		t.Fatalf("missing organization list status=%d", got.Code)
	}
	listed := call(&owner, http.MethodGet, listPath, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"data": []`) {
		t.Fatalf("owner invite list status=%d body=%s", listed.Code, listed.Body.String())
	}
	for _, test := range []struct {
		body string
		want int
	}{
		{`{"email":"bad","role":"member"}`, http.StatusBadRequest},
		{`{"email":"invitee@example.test","role":"owner"}`, http.StatusBadRequest},
		{`{"email":"invitee@example.test","role":"member","expires_at":"2000-01-01T00:00:00Z"}`, http.StatusBadRequest},
	} {
		if got := call(&owner, http.MethodPost, listPath, test.body); got.Code != test.want {
			t.Errorf("invalid invitation body %s status=%d body=%s, want %d", test.body, got.Code, got.Body.String(), test.want)
		}
	}
	if got := call(&owner, http.MethodPost, listPath, `{"email":"invitee@example.test","role":"member"}`); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("invite without SMTP status=%d body=%s", got.Code, got.Body.String())
	}
	duplicate := model.OrganizationInvite{OrganizationID: organization.ID, Email: "duplicate@example.test", Role: model.OrgRoleMember, TokenHash: model.HashToken("duplicate-token"), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := db.Create(&duplicate).Error; err != nil {
		t.Fatal(err)
	}
	if got := call(&owner, http.MethodPost, listPath, `{"email":"duplicate@example.test","role":"member"}`); got.Code != http.StatusConflict {
		t.Fatalf("duplicate invitation status=%d body=%s", got.Code, got.Body.String())
	}
	if got := call(&member, http.MethodPost, listPath, `{"email":"invitee@example.test","role":"member"}`); got.Code != http.StatusForbidden {
		t.Fatalf("member invitation create status=%d", got.Code)
	}
	if got := call(&owner, http.MethodDelete, listPath+"/missing", ""); got.Code != http.StatusNotFound {
		t.Fatalf("missing revoke status=%d", got.Code)
	}
	revocable := model.OrganizationInvite{OrganizationID: organization.ID, Email: "revoke@example.test", Role: model.OrgRoleMember, TokenHash: model.HashToken("revoke-token"), ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := db.Create(&revocable).Error; err != nil {
		t.Fatal(err)
	}
	if got := call(&member, http.MethodDelete, listPath+"/"+strconvUint(uint64(revocable.ID)), ""); got.Code != http.StatusForbidden {
		t.Fatalf("member revoke status=%d", got.Code)
	}
	if got := call(&owner, http.MethodDelete, listPath+"/"+strconvUint(uint64(revocable.ID)), ""); got.Code != http.StatusOK {
		t.Fatalf("owner revoke status=%d body=%s", got.Code, got.Body.String())
	}

	acceptPath := func(token string) string { return "/api/v1/org-invites/" + token + "/accept" }
	newUser := func(username, email string, verified bool) model.User {
		t.Helper()
		user := model.User{Username: username, Email: email, Role: model.RoleUser, IsActive: true, EmailVerified: verified, Status: "active"}
		if err := db.Create(&user).Error; err != nil {
			t.Fatal(err)
		}
		return user
	}
	createInvite := func(email, token string) model.OrganizationInvite {
		t.Helper()
		invite := model.OrganizationInvite{OrganizationID: organization.ID, Email: email, Role: model.OrgRoleMember, TokenHash: model.HashToken(token), ExpiresAt: time.Now().UTC().Add(time.Hour)}
		if err := db.Create(&invite).Error; err != nil {
			t.Fatal(err)
		}
		return invite
	}
	createInvite("unverified@example.test", "unverified-token")
	unverified := newUser("unverified", "unverified@example.test", false)
	if got := call(&unverified, http.MethodPost, acceptPath("unverified-token"), ""); got.Code != http.StatusForbidden {
		t.Fatalf("unverified acceptance status=%d body=%s", got.Code, got.Body.String())
	}
	createInvite("expected@example.test", "wrong-email-token")
	wrongEmail := newUser("wrong-email", "other@example.test", true)
	if got := call(&wrongEmail, http.MethodPost, acceptPath("wrong-email-token"), ""); got.Code != http.StatusForbidden {
		t.Fatalf("mismatched email acceptance status=%d", got.Code)
	}
	createInvite("joined@example.test", "valid-token")
	joined := newUser("joined-user", "joined@example.test", true)
	accepted := call(&joined, http.MethodPost, acceptPath("valid-token"), "")
	if accepted.Code != http.StatusOK || !strings.Contains(accepted.Body.String(), `"role": "member"`) {
		t.Fatalf("valid acceptance status=%d body=%s", accepted.Code, accepted.Body.String())
	}
	if repeated := call(&joined, http.MethodPost, acceptPath("valid-token"), ""); repeated.Code != http.StatusNotFound {
		t.Fatalf("replayed acceptance status=%d", repeated.Code)
	}
	if got := call(nil, http.MethodPost, acceptPath("valid-token"), ""); got.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous acceptance status=%d", got.Code)
	}
	if got := call(&joined, http.MethodPost, acceptPath("missing-token"), ""); got.Code != http.StatusNotFound {
		t.Fatalf("unknown invitation acceptance status=%d", got.Code)
	}
}
