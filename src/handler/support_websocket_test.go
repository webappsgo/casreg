package handler

import (
	"net/http/httptest"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestSupportWebSocketMessageRechecksSessionStateAndParticipant(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:support-ws-state?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.User{}, &model.SupportChatSession{}, &model.SupportChatMessage{}, &model.SupportAgentProfile{}); err != nil {
		t.Fatal(err)
	}
	owner := model.User{Username: "ws-owner", Email: "ws-owner@example.test", PasswordHash: "unused", Role: model.RoleUser}
	agent := model.User{Username: "ws-agent", Email: "ws-agent@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	otherAgent := model.User{Username: "ws-other-agent", Email: "ws-other@example.test", PasswordHash: "unused", Role: model.RoleSupport}
	for _, user := range []*model.User{&owner, &agent, &otherAgent} {
		if err := db.Create(user).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&model.SupportAgentProfile{UserID: agent.ID, SupportMode: true}).Error; err != nil {
		t.Fatal(err)
	}
	closed := model.SupportChatSession{UserID: owner.ID, AgentID: &agent.ID, Status: "ended"}
	transferred := model.SupportChatSession{UserID: owner.ID, AgentID: &otherAgent.ID, Status: "open"}
	for _, session := range []*model.SupportChatSession{&closed, &transferred} {
		if err := db.Create(session).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, session := range []*model.SupportChatSession{&closed, &transferred} {
		if _, err := persistSupportWebSocketMessage(db, session.ID, agent.ID, "late message"); err == nil {
			t.Fatalf("message accepted for session %d", session.ID)
		}
	}
	var count int64
	if err := db.Model(&model.SupportChatMessage{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("saved %d messages for closed or reassigned sessions", count)
	}
}

func TestSupportWebSocketRequiresMatchingOriginScheme(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com")
	request := httptest.NewRequest("GET", "http://registry.example.com/api/v1/support/chat/sessions/1", nil)
	request.Header.Set("Origin", "https://registry.example.com")
	if sameSupportWebSocketOrigin(request) {
		t.Fatal("accepted an origin with a different scheme")
	}
	request.Header.Set("Origin", "http://registry.example.com")
	if !sameSupportWebSocketOrigin(request) {
		t.Fatal("rejected the matching same-origin request")
	}
}
