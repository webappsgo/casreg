package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/model"
)

func TestTransferOrganizationOwnershipIsAtomicAndAudited(t *testing.T) {
	db, owner, org := organizationManagementTestDB(t)
	if err := owner.SetPassword("OldPassword1!"); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.User{}).Where("id = ?", owner.ID).Update("password_hash", owner.PasswordHash).Error; err != nil {
		t.Fatal(err)
	}
	recipient := model.User{Username: "recipient", Email: "recipient@example.test", PasswordHash: "unused", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, OrgVisibility: true, Timezone: "UTC", AvatarType: "gravatar"}
	if err := db.Create(&recipient).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationMember{OrganizationID: org.ID, UserID: recipient.ID, Role: model.OrgRoleMember}).Error; err != nil {
		t.Fatal(err)
	}
	var recipientMembership model.OrganizationMember
	if err := db.Where("organization_id = ? AND user_id = ?", org.ID, recipient.ID).First(&recipientMembership).Error; err != nil {
		t.Fatal(err)
	}
	body := `{"member_id":` + strconvUint(uint64(recipientMembership.ID)) + `,"password":"OldPassword1!","confirm":"example-org"}`
	request := organizationManagementRequest(http.MethodPost, "/orgs/example-org/transfer", body, &owner, map[string]string{"slug": org.Name})
	response := httptest.NewRecorder()
	TransferOrganizationOwnership(db).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("transfer status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Owner struct {
				MemberID uint   `json:"member_id"`
				Username string `json:"username"`
			} `json:"owner"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.Owner.MemberID != recipientMembership.ID || payload.Data.Owner.Username != recipient.Username {
		t.Fatalf("transfer response owner=%+v", payload.Data.Owner)
	}
	var oldOwner, newOwner model.OrganizationMember
	if err := db.Where("organization_id = ? AND user_id = ?", org.ID, owner.ID).First(&oldOwner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Where("organization_id = ? AND user_id = ?", org.ID, recipient.ID).First(&newOwner).Error; err != nil {
		t.Fatal(err)
	}
	if oldOwner.Role != model.OrgRoleAdmin || newOwner.Role != model.OrgRoleOwner {
		t.Fatalf("transferred roles: old=%q new=%q", oldOwner.Role, newOwner.Role)
	}
	var audits []model.AuditLog
	if err := db.Where("action = ? AND entity_id = ?", "org.ownership_transferred", org.ID).Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 || !strings.Contains(audits[0].Metadata, `"old_owner_id"`) || !strings.Contains(audits[0].Metadata, `"new_owner_id"`) {
		t.Fatalf("ownership transfer audit entries=%+v", audits)
	}
}

func TestTransferOrganizationOwnershipRejectsInvalidCredentialsAndConfirmation(t *testing.T) {
	db, owner, org := organizationManagementTestDB(t)
	if err := owner.SetPassword("OldPassword1!"); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.User{}).Where("id = ?", owner.ID).Update("password_hash", owner.PasswordHash).Error; err != nil {
		t.Fatal(err)
	}
	recipient := model.User{Username: "recipient", Email: "recipient@example.test", PasswordHash: "unused", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, OrgVisibility: true, Timezone: "UTC", AvatarType: "gravatar"}
	if err := db.Create(&recipient).Error; err != nil {
		t.Fatal(err)
	}
	member := model.OrganizationMember{OrganizationID: org.ID, UserID: recipient.ID, Role: model.OrgRoleMember}
	if err := db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, password, confirm string
		status                  int
		code                    string
	}{
		{name: "wrong password", password: "WrongPassword1!", confirm: org.Name, status: http.StatusUnauthorized, code: "INVALID_CREDENTIALS"},
		{name: "wrong confirmation", password: "OldPassword1!", confirm: "other-org", status: http.StatusBadRequest, code: "VALIDATION_FAILED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := `{"member_id":` + strconvUint(uint64(member.ID)) + `,"password":` + `"` + test.password + `","confirm":"` + test.confirm + `"}`
			request := organizationManagementRequest(http.MethodPost, "/orgs/example-org/transfer", body, &owner, map[string]string{"slug": org.Name})
			response := httptest.NewRecorder()
			TransferOrganizationOwnership(db).ServeHTTP(response, request)
			if response.Code != test.status || !strings.Contains(response.Body.String(), test.code) {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var ownerMembership, targetMembership model.OrganizationMember
			_ = db.Where("organization_id = ? AND user_id = ?", org.ID, owner.ID).First(&ownerMembership).Error
			_ = db.Where("organization_id = ? AND user_id = ?", org.ID, recipient.ID).First(&targetMembership).Error
			if ownerMembership.Role != model.OrgRoleOwner || targetMembership.Role != model.OrgRoleMember {
				t.Fatalf("rejected transfer changed roles: old=%q target=%q", ownerMembership.Role, targetMembership.Role)
			}
		})
	}
}

func TestTransferOrganizationOwnershipRequiresOwnerAndExistingMember(t *testing.T) {
	db, owner, org := organizationManagementTestDB(t)
	memberUser := model.User{Username: "member", Email: "member@example.test", PasswordHash: "unused", Role: model.RoleUser, IsActive: true, Status: "active", Visibility: model.VisibilityPublic, OrgVisibility: true, Timezone: "UTC", AvatarType: "gravatar"}
	if err := db.Create(&memberUser).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.OrganizationMember{OrganizationID: org.ID, UserID: memberUser.ID, Role: model.OrgRoleMember}).Error; err != nil {
		t.Fatal(err)
	}
	body := `{"member_id":999999,"password":"OldPassword1!","confirm":"example-org"}`
	request := organizationManagementRequest(http.MethodPost, "/orgs/example-org/transfer", body, &memberUser, map[string]string{"slug": org.Name})
	response := httptest.NewRecorder()
	TransferOrganizationOwnership(db).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "FORBIDDEN") {
		t.Fatalf("non-owner transfer status=%d body=%s", response.Code, response.Body.String())
	}
	if err := owner.SetPassword("OldPassword1!"); err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.User{}).Where("id = ?", owner.ID).Update("password_hash", owner.PasswordHash).Error; err != nil {
		t.Fatal(err)
	}
	request = organizationManagementRequest(http.MethodPost, "/orgs/example-org/transfer", body, &owner, map[string]string{"slug": org.Name})
	response = httptest.NewRecorder()
	TransferOrganizationOwnership(db).ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "MEMBER_NOT_FOUND") {
		t.Fatalf("missing target transfer status=%d body=%s", response.Code, response.Body.String())
	}
}
