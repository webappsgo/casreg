package model

import (
	"errors"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func behaviorDB(t *testing.T, models ...interface{}) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(models...); err != nil {
		t.Fatal(err)
	}
	db = db.Set("casreg:encryption_key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").Session(&gorm.Session{})
	t.Cleanup(func() {
		raw, err := db.DB()
		if err == nil {
			_ = raw.Close()
		}
	})
	return db
}

func TestQuotaLimitsAndPersistence(t *testing.T) {
	q := Quota{Limit: 100, Used: 75, SoftLimit: 70, IsActive: true}
	if !q.HasSpace(25) || q.HasSpace(26) || !q.IsSoftLimitExceeded() || q.IsHardLimitExceeded() || q.GetUsagePercentage() != 75 || q.GetAvailable() != 25 {
		t.Fatalf("quota boundary calculation is incorrect: %+v", q)
	}
	q.Used = 101
	if !q.IsHardLimitExceeded() || q.GetAvailable() != 0 {
		t.Fatal("hard limit overflow not detected")
	}
	q.Limit = 0
	if !q.HasSpace(1) || q.IsHardLimitExceeded() || q.GetUsagePercentage() != 0 || q.GetAvailable() != -1 {
		t.Fatal("unlimited quota behavior is incorrect")
	}
	q.IsActive = false
	q.Limit = 1
	if !q.HasSpace(100) {
		t.Fatal("inactive quota should not restrict usage")
	}

	db := behaviorDB(t, &Quota{})
	persisted, err := CreateOrUpdateQuota(db, EntityTypeUser, 17, ResourceTypeStorage, 1000, 800, ResetPeriodDaily)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.NextReset == nil || persisted.LastReset == nil {
		t.Fatal("periodic quota reset timestamps were not initialized")
	}
	persisted.Used = 100
	if err := db.Save(persisted).Error; err != nil {
		t.Fatal(err)
	}
	if err := persisted.Increment(db, 50); err != nil {
		t.Fatal(err)
	}
	if persisted.Used != 150 {
		t.Fatalf("increment did not persist: %d", persisted.Used)
	}
	if err := persisted.Increment(db, 900); err == nil {
		t.Fatal("limit overflow was allowed")
	}
	if err := persisted.Decrement(db, 500); err != nil || persisted.Used != 0 {
		t.Fatalf("decrement clamp failed: used=%d err=%v", persisted.Used, err)
	}
	if err := persisted.SetUsage(db, -4); err != nil || persisted.Used != 0 {
		t.Fatalf("negative usage was not clamped: used=%d err=%v", persisted.Used, err)
	}
	if err := persisted.Reset(db); err != nil || persisted.Used != 0 {
		t.Fatalf("reset failed: used=%d err=%v", persisted.Used, err)
	}
	updated, err := CreateOrUpdateQuota(db, EntityTypeUser, 17, ResourceTypeStorage, 2000, 1500, ResetPeriodWeekly)
	if err != nil || updated.Limit != 2000 || updated.SoftLimit != 1500 {
		t.Fatalf("quota update failed: %+v %v", updated, err)
	}
	if err := CheckAndEnforceQuota(db, EntityTypeUser, 17, ResourceTypeStorage, 2001); err == nil {
		t.Fatal("enforcement allowed an over-limit request")
	}
	if err := CheckAndEnforceQuota(db, EntityTypeUser, 99, ResourceTypeStorage, 999); err != nil {
		t.Fatalf("undefined quota should allow use: %v", err)
	}
	if _, err := CreateOrUpdateQuota(db, "invalid", 1, ResourceTypeStorage, 1, 0, ResetPeriodNever); err == nil {
		t.Fatal("invalid entity type accepted")
	}
}

func TestOrganizationMembershipProtectsLastOwner(t *testing.T) {
	db := behaviorDB(t, &User{}, &Organization{}, &OrganizationMember{})
	owner := User{Username: "owner", Email: "owner@example.test", PasswordHash: "hash"}
	member := User{Username: "member", Email: "member@example.test", PasswordHash: "hash"}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&member).Error; err != nil {
		t.Fatal(err)
	}
	org := Organization{Name: "team", Visibility: "unknown", QuotaLimit: 10}
	if err := db.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	if org.Visibility != VisibilityPrivate {
		t.Fatalf("invalid visibility not defaulted: %s", org.Visibility)
	}
	if err := org.AddMember(db, owner.ID, OrgRoleOwner); err != nil {
		t.Fatal(err)
	}
	if err := org.AddMember(db, member.ID, "invalid"); err != nil {
		t.Fatal(err)
	}
	if !org.IsMember(db, member.ID) || !org.IsOwner(db, owner.ID) || !org.IsAdmin(db, owner.ID) {
		t.Fatal("membership roles were not recognized")
	}
	if err := org.RemoveMember(db, owner.ID); err == nil {
		t.Fatal("last owner was removed")
	}
	if err := org.UpdateMemberRole(db, owner.ID, OrgRoleAdmin); err == nil {
		t.Fatal("last owner was demoted")
	}
	if err := org.UpdateMemberRole(db, member.ID, "invalid"); err == nil {
		t.Fatal("invalid role accepted")
	}
	if err := org.UpdateMemberRole(db, member.ID, OrgRoleAdmin); err != nil {
		t.Fatal(err)
	}
	if !org.IsAdmin(db, member.ID) {
		t.Fatal("admin membership not persisted")
	}
	if err := org.RemoveMember(db, member.ID); err != nil {
		t.Fatal(err)
	}
	if !org.HasQuotaSpace(10) || org.HasQuotaSpace(11) {
		t.Fatal("organization quota boundary is incorrect")
	}
	if err := org.UpdateQuotaUsage(db, -50); err != nil || org.QuotaUsed != 0 {
		t.Fatalf("organization quota clamp failed: %d %v", org.QuotaUsed, err)
	}
	if _, err := org.GetMember(db, member.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("removed membership still exists: %v", err)
	}
}

func TestTicketLifecycleAndCommentVisibility(t *testing.T) {
	db := behaviorDB(t, &User{}, &Ticket{}, &TicketComment{})
	user := User{Username: "staff", Email: "staff@example.test", PasswordHash: "hash"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ticket := Ticket{UserID: user.ID, Title: "Help", Description: "Need help", Status: "bad", Priority: "bad", Category: "bad"}
	if err := db.Create(&ticket).Error; err != nil {
		t.Fatal(err)
	}
	if ticket.Status != StatusOpen || ticket.Priority != PriorityMedium || ticket.Category != TicketCategoryGeneral {
		t.Fatalf("ticket defaults not applied: %+v", ticket)
	}
	if err := ticket.Assign(db, 999); err == nil {
		t.Fatal("assignment to missing user succeeded")
	}
	if err := ticket.Assign(db, user.ID); err != nil || ticket.Status != StatusInProgress {
		t.Fatalf("ticket assignment failed: %v", err)
	}
	if _, err := ticket.AddComment(db, user.ID, "internal", true); err != nil {
		t.Fatal(err)
	}
	if err := ticket.Resolve(db, user.ID, "fixed"); err != nil {
		t.Fatal(err)
	}
	if ticket.IsClosed() || !ticket.IsResolved() || ticket.ResolvedAt == nil {
		t.Fatal("resolved status missing timestamp")
	}
	public, err := ticket.GetComments(db, false)
	if err != nil || len(public) != 1 || public[0].Comment != "fixed" {
		t.Fatalf("public comments incorrect: %+v %v", public, err)
	}
	all, err := ticket.GetComments(db, true)
	if err != nil || len(all) != 2 {
		t.Fatalf("all comments incorrect: %d %v", len(all), err)
	}
	if err := ticket.UpdateStatus(db, "invalid"); err == nil {
		t.Fatal("invalid ticket status accepted")
	}
	if err := ticket.Close(db); err != nil || ticket.ClosedAt == nil || !ticket.IsClosed() {
		t.Fatalf("close failed: %v", err)
	}
	if err := ticket.Reopen(db); err != nil || !ticket.IsOpen() || ticket.ClosedAt != nil || ticket.ResolvedAt != nil {
		t.Fatalf("reopen failed: %+v %v", ticket, err)
	}
}

func TestTicketWaitingStatesReopenHistoryAndSupportFields(t *testing.T) {
	db := behaviorDB(t, &User{}, &Ticket{}, &TicketComment{})
	user := User{Username: "support-flow", Email: "support-flow@example.test", PasswordHash: "hash"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ticket := Ticket{
		UserID: user.ID, Title: "Publisher verification", Description: "Request verification",
		Status: StatusOpen, Priority: PriorityLow, Category: TicketCategoryVerify,
		Tags: []string{"publisher", "review"}, BotMetadata: `{"attempts":3}`,
		Resolution: "", TimeSpent: 12,
	}
	if err := db.Create(&ticket).Error; err != nil {
		t.Fatal(err)
	}
	var stored Ticket
	if err := db.First(&stored, ticket.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Category != TicketCategoryVerify || len(stored.Tags) != 2 || stored.Tags[0] != "publisher" || stored.TimeSpent != 12 {
		t.Fatalf("support fields did not persist: %+v", stored)
	}
	if err := ticket.UpdateStatus(db, StatusInProgress); err != nil {
		t.Fatal(err)
	}
	if err := ticket.UpdateStatus(db, StatusAwaitingUser); err != nil {
		t.Fatal(err)
	}
	if err := ticket.UpdateStatus(db, StatusAwaitingAgent); err != nil {
		t.Fatal(err)
	}
	if err := ticket.UpdateStatus(db, StatusResolved); err != nil || ticket.ResolvedAt == nil {
		t.Fatalf("resolve transition failed: %+v %v", ticket, err)
	}
	if err := ticket.Reopen(db); err != nil || ticket.Status != StatusOpen || ticket.ReopenedAt == nil || ticket.Priority != PriorityMedium {
		t.Fatalf("reopen metadata was not recorded: %+v %v", ticket, err)
	}
	if err := ticket.UpdateStatus(db, StatusAwaitingUser); err == nil {
		t.Fatal("invalid status transition was allowed")
	}
	comment := TicketComment{TicketID: ticket.ID, UserID: user.ID, Comment: "Please see the attached logs", Attachments: []string{"support/attachments/log.txt"}}
	if err := db.Create(&comment).Error; err != nil {
		t.Fatal(err)
	}
	var storedComment TicketComment
	if err := db.First(&storedComment, comment.ID).Error; err != nil {
		t.Fatal(err)
	}
	if len(storedComment.Attachments) != 1 || storedComment.Attachments[0] != comment.Attachments[0] {
		t.Fatalf("comment attachments did not persist: %+v", storedComment)
	}
}

func TestIssueAndAuditValidationHelpers(t *testing.T) {
	db := behaviorDB(t, &Issue{}, &IssueComment{}, &IssueLabel{}, &AuditLog{})
	issue := Issue{RepositoryID: 4, Title: "Broken", State: "unknown"}
	if err := db.Create(&issue).Error; err != nil {
		t.Fatal(err)
	}
	if issue.State != IssueStateOpen || issue.Number != 1 {
		t.Fatalf("issue defaults/number incorrect: %+v", issue)
	}
	label := IssueLabel{RepositoryID: 4, Name: "bug"}
	if err := db.Create(&label).Error; err != nil {
		t.Fatal(err)
	}
	if label.Color != "#6200ea" {
		t.Fatalf("label default color incorrect: %s", label.Color)
	}
	if _, err := issue.AddComment(db, 1, "details"); err != nil {
		t.Fatal(err)
	}
	if err := issue.Close(db, 2); err != nil || !issue.IsClosed() {
		t.Fatalf("issue close failed: %v", err)
	}
	if err := issue.Reopen(db); err != nil || !issue.IsOpen() {
		t.Fatalf("issue reopen failed: %v", err)
	}
	if err := issue.Assign(db, 44); err == nil {
		t.Fatal("issue assigned to missing user")
	}
	entry := AuditLog{Action: AuditActionCreate, EntityType: AuditEntityIssue, Severity: "invalid", Category: "invalid"}
	if err := db.Create(&entry).Error; err != nil {
		t.Fatal(err)
	}
	if entry.Severity != AuditSeverityInfo || entry.Category != AuditCategorySystem {
		t.Fatalf("audit defaults incorrect: %+v", entry)
	}
	if err := entry.SetMetadata(map[string]interface{}{"key": "value"}); err != nil {
		t.Fatal(err)
	}
	metadata, err := entry.GetMetadata()
	if err != nil || metadata["key"] != "value" {
		t.Fatalf("audit metadata mismatch: %v %v", metadata, err)
	}
	if err := entry.SetChangesBefore(map[string]interface{}{"status": "old"}); err != nil {
		t.Fatal(err)
	}
	if err := entry.SetChangesAfter(map[string]interface{}{"status": "new"}); err != nil {
		t.Fatal(err)
	}
}

func TestNotificationAndWebhookState(t *testing.T) {
	db := behaviorDB(t, &Notification{}, &AdminNotification{}, &Webhook{}, &WebhookDelivery{})
	notif := Notification{UserID: 1, Type: NotificationTypeSystem, Title: "Notice", Message: "Message", Severity: "unknown"}
	if err := db.Create(&notif).Error; err != nil {
		t.Fatal(err)
	}
	if notif.Severity != NotificationSeverityInfo || notif.DeliveryChannels != DeliveryChannelInApp {
		t.Fatalf("notification defaults incorrect: %+v", notif)
	}
	if err := notif.SetMetadata(map[string]interface{}{"source": "test"}); err != nil {
		t.Fatal(err)
	}
	metadata, err := notif.GetMetadata()
	if err != nil || metadata["source"] != "test" {
		t.Fatalf("notification metadata incorrect: %v %v", metadata, err)
	}
	if err := notif.MarkAsRead(db); err != nil || !notif.IsRead || notif.ReadAt == nil {
		t.Fatalf("mark read failed: %v", err)
	}
	if err := notif.MarkAsUnread(db); err != nil || notif.IsRead || notif.ReadAt != nil {
		t.Fatalf("mark unread failed: %v", err)
	}
	expired := time.Now().Add(-time.Minute)
	old := Notification{UserID: 1, Type: NotificationTypeSystem, Title: "Old", Message: "Old", ExpiresAt: &expired}
	if err := db.Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	if !old.IsExpired() || DeleteExpiredNotifications(db) != nil {
		t.Fatal("expired notification cleanup failed")
	}

	webhook := Webhook{Name: "hook", URL: "https://example.test/hook", Events: WebhookEventPush}
	if err := db.Create(&webhook).Error; err != nil {
		t.Fatal(err)
	}
	if !webhook.HasEvent(WebhookEventPush) || webhook.HasEvent(WebhookEventPull) {
		t.Fatal("webhook event matching failed")
	}
	if err := webhook.SetCustomHeaders(map[string]string{"X-Test": "value"}); err != nil {
		t.Fatal(err)
	}
	headers, err := webhook.GetCustomHeaders()
	if err != nil || headers["X-Test"] != "value" {
		t.Fatalf("webhook headers mismatch: %v %v", headers, err)
	}
	delivery, err := webhook.CreateDelivery(db, WebhookEventPush, map[string]interface{}{"image": "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	if err := delivery.MarkFailed(db, 500, "offline", 7); err != nil {
		t.Fatal(err)
	}
	if err := delivery.Retry(db); err != nil {
		t.Fatal(err)
	}
	if err := delivery.MarkDelivered(db, 202, "ok", 3); err != nil {
		t.Fatal(err)
	}
	payload, err := delivery.GetPayload()
	if err != nil || payload["image"] != "alpine" {
		t.Fatalf("webhook payload mismatch: %v %v", payload, err)
	}
}

func TestNotificationOwnersAreSeparatedAndScoped(t *testing.T) {
	db := behaviorDB(t, &Notification{}, &AdminNotification{}, &ServerAdmin{})
	for _, userID := range []uint{11, 12} {
		if err := db.Create(&Notification{UserID: userID, Type: NotificationTypeSystem, Title: "Notice", Message: "Message"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	admins := []ServerAdmin{{Username: "first", PasswordHash: "hash", IsActive: true}, {Username: "second", PasswordHash: "hash", IsActive: true}}
	if err := db.Create(&admins).Error; err != nil {
		t.Fatal(err)
	}
	for _, admin := range admins {
		if err := db.Create(&AdminNotification{AdminID: admin.ID, Type: NotificationTypeAdmin, Title: "Admin notice", Message: "Message"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := MarkAllAsRead(db, 11); err != nil {
		t.Fatal(err)
	}
	var userRead, userUnread int64
	if err := db.Model(&Notification{}).Where("user_id = ? AND is_read = ?", 11, true).Count(&userRead).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&Notification{}).Where("user_id = ? AND is_read = ?", 12, false).Count(&userUnread).Error; err != nil {
		t.Fatal(err)
	}
	if userRead != 1 || userUnread != 1 {
		t.Fatalf("read-all crossed user owners: owner 11 read=%d, owner 12 unread=%d", userRead, userUnread)
	}
	if err := CreateSystemNotification(db, NotificationTypeOperational, "System", "Message", NotificationSeverityWarning); err != nil {
		t.Fatal(err)
	}
	var first, second, userSystem int64
	if err := db.Model(&AdminNotification{}).Where("admin_id = ? AND title = ?", admins[0].ID, "System").Count(&first).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&AdminNotification{}).Where("admin_id = ? AND title = ?", admins[1].ID, "System").Count(&second).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&Notification{}).Where("title = ?", "System").Count(&userSystem).Error; err != nil {
		t.Fatal(err)
	}
	if first != 1 || second != 1 || userSystem != 0 {
		t.Fatalf("system notification was not fanned out only to admins: first=%d second=%d user=%d", first, second, userSystem)
	}
}

func TestNotificationHistoryIsCappedPerOwner(t *testing.T) {
	db := behaviorDB(t, &Notification{}, &AdminNotification{}, &ServerAdmin{}, &User{})
	user := User{Username: "notice-owner", Email: "notice-owner@example.test", PasswordHash: "hash", IsActive: true, Status: "active"}
	admin := ServerAdmin{Username: "notice-admin", PasswordHash: "hash", IsActive: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	for range maxStoredNotifications + 1 {
		if err := CreateUserNotification(db, user.ID, NotificationTypeSystem, "User", "Message", NotificationSeverityInfo); err != nil {
			t.Fatal(err)
		}
		if err := CreateSystemNotification(db, NotificationTypeOperational, "Admin", "Message", NotificationSeverityInfo); err != nil {
			t.Fatal(err)
		}
	}
	var userCount, adminCount int64
	if err := db.Model(&Notification{}).Where("user_id = ?", user.ID).Count(&userCount).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&AdminNotification{}).Where("admin_id = ?", admin.ID).Count(&adminCount).Error; err != nil {
		t.Fatal(err)
	}
	if userCount != maxStoredNotifications || adminCount != maxStoredNotifications {
		t.Fatalf("notification history cap mismatch: user=%d admin=%d", userCount, adminCount)
	}
}
