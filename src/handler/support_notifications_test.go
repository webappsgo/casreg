package handler

import (
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestSupportEmailRequiresSMTPPreferencesAndVerifiedAddress(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:support-notifications?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.UserPreference{}); err != nil {
		t.Fatal(err)
	}
	if err := sendSupportTicketEmail(nil, nil, 0, "guest@example.test", "subject", "message", "", supportTicketEmailPreference); err != nil {
		t.Fatalf("nil config attempted email delivery: %v", err)
	}
	if err := sendSupportTicketEmail(&config.Config{}, nil, 0, "guest@example.test", "subject", "message", "", supportTicketEmailPreference); err != nil {
		t.Fatalf("disabled SMTP attempted email delivery: %v", err)
	}
	cfg := &config.Config{SMTP: config.SMTPConfig{Enabled: true}}
	user := model.User{Username: "support-email-user", Email: "account@example.test", PasswordHash: "unused"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := sendSupportTicketEmail(cfg, db, 999, "guest@example.test", "subject", "message", "", supportTicketEmailPreference); err == nil {
		t.Fatal("missing user did not return its lookup failure")
	}
	if err := sendSupportTicketEmail(cfg, db, user.ID, "guest@example.test", "subject", "message", "", supportTicketEmailPreference); err != nil {
		t.Fatalf("missing notification preferences should suppress delivery: %v", err)
	}
	preferences := model.UserPreference{UserID: user.ID, Notifications: `{"email":{"support_ticket_updates":false}}`}
	if err := db.Create(&preferences).Error; err != nil {
		t.Fatal(err)
	}
	if err := sendSupportTicketEmail(cfg, db, user.ID, "guest@example.test", "subject", "message", "", supportTicketEmailPreference); err != nil {
		t.Fatalf("disabled event preference should suppress delivery: %v", err)
	}
	preferences.Notifications = `{"email":{"support_ticket_updates":true}}`
	if err := db.Save(&preferences).Error; err != nil {
		t.Fatal(err)
	}
	if err := sendSupportTicketEmail(cfg, db, user.ID, "guest@example.test", "subject", "message", "", supportTicketEmailPreference); err != nil {
		t.Fatalf("unverified account should suppress delivery without error: %v", err)
	}
}

func TestSupportTicketEmailURL(t *testing.T) {
	if got, want := ticketEmailURL(42), "/support/tickets/42"; got != want {
		t.Fatalf("ticketEmailURL = %q, want %q", got, want)
	}
}
