package model

import (
	"errors"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestExternalIdentityStableLinkAndRefresh(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:external-identity-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&ExternalIdentity{}); err != nil {
		t.Fatal(err)
	}
	identity := ExternalIdentity{ProviderType: "oidc", ProviderName: "work", ExternalID: "subject-1", AccountType: "user", AccountID: 7, GroupsJSON: `["users"]`}
	if err := LinkExternalIdentity(db, identity); err != nil {
		t.Fatal(err)
	}
	identity.GroupsJSON = `["admins"]`
	if err := LinkExternalIdentity(db, identity); err != nil {
		t.Fatal(err)
	}
	stored, err := FindExternalIdentity(db, "oidc", "work", "subject-1")
	if err != nil || stored.GroupsJSON != `["admins"]` || stored.AccountID != 7 {
		t.Fatalf("stored identity=%+v err=%v", stored, err)
	}
	identity.AccountID = 8
	if err := LinkExternalIdentity(db, identity); !errors.Is(err, ErrExternalIdentityConflict) {
		t.Fatalf("relink error=%v; want identity conflict", err)
	}
}
