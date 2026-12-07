package model

import (
	"errors"
	"testing"
	"time"

	"gorm.io/gorm"
)

func TestProcessSupportSLAWarningsEscalationAndAutoClose(t *testing.T) {
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	db := behaviorDB(t, &User{}, &Ticket{}, &TicketComment{}, &AuditLog{}, &Notification{})
	if err := ProcessSupportSLA(nil, now); !errors.Is(err, gorm.ErrInvalidDB) {
		t.Fatalf("nil database error = %v", err)
	}
	agent := User{Username: "sla-agent", Email: "sla-agent@example.test", PasswordHash: "hash", Role: RoleSupport, IsActive: true}
	if err := db.Create(&agent).Error; err != nil {
		t.Fatal(err)
	}
	warning := Ticket{UserID: 0, Title: "Near SLA", Description: "Needs a reply", Status: StatusOpen, Priority: PriorityHigh}
	warning.CreatedAt = now.Add(-3*time.Hour - 30*time.Minute)
	if err := db.Create(&warning).Error; err != nil {
		t.Fatal(err)
	}
	overdue := Ticket{Title: "Overdue", Description: "Needs escalation", Status: StatusOpen, Priority: PriorityMedium}
	overdue.CreatedAt = now.Add(-25 * time.Hour)
	if err := db.Create(&overdue).Error; err != nil {
		t.Fatal(err)
	}
	resolvedAt := now.Add(-8 * 24 * time.Hour)
	resolved := Ticket{Title: "Resolved", Description: "Ready to close", Status: StatusResolved, Priority: PriorityLow, ResolvedAt: &resolvedAt}
	if err := db.Create(&resolved).Error; err != nil {
		t.Fatal(err)
	}
	awaitingUser := Ticket{Title: "Awaiting user", Description: "Do not escalate", Status: StatusAwaitingUser, Priority: PriorityLow}
	awaitingUser.CreatedAt = now.Add(-90 * 24 * time.Hour)
	if err := db.Create(&awaitingUser).Error; err != nil {
		t.Fatal(err)
	}
	if err := ProcessSupportSLA(db, now); err != nil {
		t.Fatal(err)
	}
	var savedWarning, savedOverdue, savedResolved, savedAwaiting Ticket
	for _, item := range []struct {
		id uint
		to *Ticket
	}{{warning.ID, &savedWarning}, {overdue.ID, &savedOverdue}, {resolved.ID, &savedResolved}, {awaitingUser.ID, &savedAwaiting}} {
		if err := db.First(item.to, item.id).Error; err != nil {
			t.Fatal(err)
		}
	}
	if savedWarning.Priority != PriorityHigh || savedOverdue.Priority != PriorityHigh || savedResolved.Status != StatusClosed || savedAwaiting.Status != StatusAwaitingUser {
		t.Fatalf("SLA results warning=%s overdue=%s resolved=%s awaiting=%s", savedWarning.Priority, savedOverdue.Priority, savedResolved.Status, savedAwaiting.Status)
	}
	var warnings, breaches, autoClosed, notifications int64
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_id = ?", "ticket.sla.warning", warning.ID).Count(&warnings).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_id = ?", "ticket.sla.breached", overdue.ID).Count(&breaches).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_id = ?", "ticket.auto_closed", resolved.ID).Count(&autoClosed).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&Notification{}).Where("user_id = ?", agent.ID).Count(&notifications).Error; err != nil {
		t.Fatal(err)
	}
	if warnings != 1 || breaches != 1 || autoClosed != 1 || notifications != 2 {
		t.Fatalf("SLA audit/notification counts warning=%d breach=%d close=%d notification=%d", warnings, breaches, autoClosed, notifications)
	}
	if err := ProcessSupportSLA(db, now); err != nil {
		t.Fatal(err)
	}
	var repeated int64
	if err := db.Model(&AuditLog{}).Where("action IN ?", []string{"ticket.sla.warning", "ticket.sla.breached"}).Count(&repeated).Error; err != nil || repeated != 2 {
		t.Fatalf("repeated SLA run emitted %d warning/breach events (err=%v), want 2", repeated, err)
	}
}

func TestProcessSupportChatTimeoutWarningEndAndBounds(t *testing.T) {
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	db := behaviorDB(t, &SupportChatSession{}, &AuditLog{}, &Notification{})
	if err := ProcessSupportChatTimeouts(nil, now); !errors.Is(err, gorm.ErrInvalidDB) {
		t.Fatalf("nil database error = %v", err)
	}
	agentID := uint(23)
	warning := SupportChatSession{UserID: 11, AgentID: &agentID, Status: "open", LastMessageAt: now.Add(-11 * time.Minute)}
	ended := SupportChatSession{UserID: 12, AgentID: &agentID, Status: "open", LastMessageAt: now.Add(-16 * time.Minute)}
	recent := SupportChatSession{UserID: 13, Status: "open", LastMessageAt: now.Add(-2 * time.Minute)}
	for _, session := range []*SupportChatSession{&warning, &ended, &recent} {
		if err := db.Create(session).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := ProcessSupportChatTimeouts(db, now); err != nil {
		t.Fatal(err)
	}
	var savedWarning, savedEnded, savedRecent SupportChatSession
	for _, item := range []struct {
		id uint
		to *SupportChatSession
	}{{warning.ID, &savedWarning}, {ended.ID, &savedEnded}, {recent.ID, &savedRecent}} {
		if err := db.First(item.to, item.id).Error; err != nil {
			t.Fatal(err)
		}
	}
	if savedWarning.Status != "open" || savedEnded.Status != "ended" || savedEnded.EndedAt == nil || savedRecent.Status != "open" {
		t.Fatalf("chat timeout states warning=%s ended=%s recent=%s", savedWarning.Status, savedEnded.Status, savedRecent.Status)
	}
	var warningEvents, endedEvents, notifications int64
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_id = ?", "chat.timeout_warning", warning.ID).Count(&warningEvents).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_id = ?", "chat.auto_ended", ended.ID).Count(&endedEvents).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&Notification{}).Count(&notifications).Error; err != nil {
		t.Fatal(err)
	}
	if warningEvents != 1 || endedEvents != 1 || notifications != 4 {
		t.Fatalf("chat timeout audit/notification counts warning=%d ended=%d notifications=%d", warningEvents, endedEvents, notifications)
	}
	clamped := SupportChatSession{UserID: 14, Status: "open", LastMessageAt: now.Add(-90 * time.Second)}
	if err := db.Create(&clamped).Error; err != nil {
		t.Fatal(err)
	}
	if err := ProcessSupportChatTimeouts(db, now, 1); err != nil {
		t.Fatal(err)
	}
	var clampedState SupportChatSession
	if err := db.First(&clampedState, clamped.ID).Error; err != nil {
		t.Fatal(err)
	}
	if clampedState.Status != "open" {
		t.Fatalf("one-minute timeout was not clamped: session status=%q", clampedState.Status)
	}
	if err := ProcessSupportChatTimeouts(db, now, 1); err != nil {
		t.Fatal(err)
	}
	var warningCount int64
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_id = ?", "chat.timeout_warning", clamped.ID).Count(&warningCount).Error; err != nil || warningCount != 1 {
		t.Fatalf("clamped chat warning count after repeated run=%d err=%v", warningCount, err)
	}
}

func TestSupportSLADurationEscalationAndOptionalIDs(t *testing.T) {
	if got, response := slaDurations(PriorityCritical); got != time.Hour || response != 4*time.Hour {
		t.Fatalf("critical SLA = %s/%s", got, response)
	}
	if got, response := slaDurations(PriorityLow); got != 72*time.Hour || response != 7*24*time.Hour {
		t.Fatalf("low SLA = %s/%s", got, response)
	}
	for priority, want := range map[string]string{PriorityLow: PriorityMedium, PriorityMedium: PriorityHigh, PriorityHigh: PriorityCritical, PriorityCritical: PriorityCritical} {
		if got := escalatedPriority(priority); got != want {
			t.Errorf("escalatedPriority(%q) = %q, want %q", priority, got, want)
		}
	}
	if uintString(0) != "0" || uintString(12345) != "12345" || nonzeroID(nil) != 0 {
		t.Fatal("support numeric helpers returned an incorrect result")
	}
	id := uint(17)
	if nonzeroID(&id) != id {
		t.Fatal("nonzeroID lost a populated agent identifier")
	}
}
