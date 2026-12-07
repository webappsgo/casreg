package model

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

func TestPrivacyRequestOwnershipDeduplicationAndDeletionCapability(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{})
	now := time.Now().UTC().Truncate(time.Second)
	request, capability, created, err := CreatePrivacyDataRequest(db, 12, PrivacyRequestDeletion, now)
	if err != nil || !created || capability == "" || request.CapabilityHash == nil || *request.CapabilityHash == capability || request.NotBefore == nil || !request.NotBefore.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("deletion request = %+v capability_set=%t created=%t err=%v", request, capability != "", created, err)
	}
	if err := SetDeletionStatusCapabilityExpiry(db, request.ID, now.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	duplicate, duplicateCapability, duplicateCreated, err := CreatePrivacyDataRequest(db, 12, PrivacyRequestDeletion, now.Add(time.Minute))
	if err != nil || duplicate.ID != request.ID || duplicateCapability != "" || duplicateCreated {
		t.Fatalf("duplicate request = %+v created=%t err=%v", duplicate, duplicateCreated, err)
	}
	var subject PrivacySubject
	if err := db.Where("user_id = ?", 12).First(&subject).Error; err != nil || subject.SubjectRef != request.SubjectID {
		t.Fatalf("privacy subject mapping = %+v err=%v, request subject=%q", subject, err, request.SubjectID)
	}
	exportRequest, _, created, err := CreatePrivacyDataRequest(db, 12, PrivacyRequestExport, now.Add(2*time.Minute))
	if err != nil || !created || exportRequest.SubjectID != request.SubjectID {
		t.Fatalf("export request subject=%q created=%t err=%v, want shared subject %q", exportRequest.SubjectID, created, err, request.SubjectID)
	}
	if _, err := RequestForOwner(db, 13, request.ID); err == nil {
		t.Fatal("another account read a private request")
	}
	if err := db.Model(&PrivacyDataRequest{}).Where("id = ?", request.ID).Updates(map[string]any{"status": PrivacyRequestComplete, "finished_at": now.Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	status, err := ConsumeDeletionStatusCapability(db, request.ID, capability, now.Add(time.Hour))
	if err != nil || status.Status != PrivacyRequestComplete {
		t.Fatalf("consume status capability = %+v err=%v", status, err)
	}
	if _, err := ConsumeDeletionStatusCapability(db, request.ID, capability, now.Add(time.Hour)); err == nil {
		t.Fatal("status capability was reusable")
	}
}

func TestMigratePrivacySubjectMappingsUsesEarliestRequest(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{})
	first := PrivacyDataRequest{ID: "00000000-0000-4000-8000-000000000001", UserID: 12, SubjectID: "subject-first", Kind: PrivacyRequestExport, Status: PrivacyRequestExpired, CreatedAt: time.Unix(100, 0).UTC()}
	second := PrivacyDataRequest{ID: "00000000-0000-4000-8000-000000000002", UserID: 12, SubjectID: "subject-second", Kind: PrivacyRequestDeletion, Status: PrivacyRequestComplete, CreatedAt: time.Unix(200, 0).UTC()}
	if err := db.Create(&first).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&second).Error; err != nil {
		t.Fatal(err)
	}
	if err := migratePrivacySubjectMappings(db); err != nil {
		t.Fatalf("migratePrivacySubjectMappings() error = %v", err)
	}
	var subject PrivacySubject
	if err := db.Where("user_id = ?", 12).First(&subject).Error; err != nil || subject.SubjectRef != first.SubjectID || subject.CreatedAt != 100 {
		t.Fatalf("privacy subject mapping = %+v err=%v", subject, err)
	}
	var normalized []PrivacyDataRequest
	if err := db.Where("user_id = ?", 12).Order("created_at ASC").Find(&normalized).Error; err != nil {
		t.Fatal(err)
	}
	if len(normalized) != 2 || normalized[0].SubjectID != subject.SubjectRef || normalized[1].SubjectID != subject.SubjectRef {
		t.Fatalf("legacy request subject references were not normalized: %+v", normalized)
	}
}

func TestMigrateLegacyPrivacyRequestsPreservesCanonicalMetadata(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{}, &legacyPrivacyDataRequest{})
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	claimedAt := now.Add(time.Minute)
	finishedAt := now.Add(2 * time.Minute)
	expiresAt := now.Add(30 * 24 * time.Hour)
	usedAt := now.Add(3 * time.Minute)
	legacy := legacyPrivacyDataRequest{
		ID: "00000000-0000-4000-8000-000000000020", UserID: 42, SubjectID: "opaque-subject-42",
		Kind: PrivacyRequestExport, Status: PrivacyRequestReady, CreatedAt: now, NotBefore: &now,
		ClaimedAt: &claimedAt, ClaimedBy: "legacy-worker", Attempts: 2, CompletedAt: &finishedAt,
		ExportPath: "/private/exports/request.enc", ExportSize: 123, ErrorCode: "",
		CapabilityExpiresAt: &expiresAt, CapabilityUsedAt: &usedAt,
	}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	legacy.CapabilityHash = "status-hash"
	if err := db.Model(&legacyPrivacyDataRequest{}).Where("id = ?", legacy.ID).Update("capability_hash", legacy.CapabilityHash).Error; err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyPrivacyDataRequests(db); err != nil {
		t.Fatalf("migrateLegacyPrivacyDataRequests() error = %v", err)
	}
	if db.Migrator().HasTable("privacy_data_requests") {
		t.Fatal("legacy privacy request table remains after migration")
	}
	var migrated PrivacyDataRequest
	if err := db.First(&migrated, "id = ?", legacy.ID).Error; err != nil {
		t.Fatal(err)
	}
	if migrated.SubjectID != legacy.SubjectID || migrated.Status != PrivacyRequestReady || migrated.ExportPath != legacy.ExportPath || migrated.ExportSize != legacy.ExportSize || migrated.ClaimedBy != legacy.ClaimedBy || migrated.Attempts != legacy.Attempts || migrated.CompletedAt == nil || !migrated.CompletedAt.Equal(finishedAt) || migrated.ExportExpiresAt == nil || !migrated.ExportExpiresAt.Equal(finishedAt.Add(7*24*time.Hour)) || migrated.CapabilityHash == nil || *migrated.CapabilityHash != legacy.CapabilityHash {
		t.Fatalf("migrated privacy request lost metadata: %+v", migrated)
	}
	if migrated.ActiveKey == nil || *migrated.ActiveKey != privacyRequestTerminalKey(legacy.SubjectID, legacy.Kind, legacy.ID) {
		t.Fatalf("ready request should retain its terminal request key: %v", migrated.ActiveKey)
	}
	var storedCreatedAt int64
	if err := db.Table("privacy_requests").Select("created_at").Where("id = ?", legacy.ID).Scan(&storedCreatedAt).Error; err != nil || storedCreatedAt != now.Unix() {
		t.Fatalf("created_at stored as %d err=%v; want Unix seconds %d", storedCreatedAt, err, now.Unix())
	}
	export := PrivacyDataRequest{ID: "00000000-0000-4000-8000-000000000021", UserID: 43, SubjectID: "opaque-subject-43", Kind: PrivacyRequestExport, Status: PrivacyRequestQueued, CreatedAt: now}
	if err := db.Create(&export).Error; err != nil {
		t.Fatal(err)
	}
	var statusHash sql.NullString
	if err := db.Table("privacy_requests").Select("status_hash").Where("id = ?", export.ID).Scan(&statusHash).Error; err != nil || statusHash.Valid {
		t.Fatalf("export status_hash should be NULL: value=%+v err=%v", statusHash, err)
	}
	if db.Migrator().HasConstraint(&PrivacyDataRequest{}, "fk_privacy_requests_user") {
		t.Fatal("privacy request schema unexpectedly has a users foreign key")
	}
	if err := migrateLegacyPrivacyDataRequests(db); err != nil {
		t.Fatalf("second legacy migration call should be idempotent: %v", err)
	}
}

func TestPrivacyRequestSchemaUsesCanonicalColumns(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{})
	for _, column := range []string{"kind", "user_id", "subject_ref", "status", "active_key", "attempts", "claimed_at", "claimed_by", "error_code", "file_path", "file_size", "run_after", "status_hash", "status_expires_at", "status_used_at", "created_at", "updated_at", "finished_at"} {
		if !db.Migrator().HasColumn(&PrivacyDataRequest{}, column) {
			t.Errorf("canonical privacy_requests column %q is missing", column)
		}
	}
	for _, legacyColumn := range []string{"subject_id", "not_before", "completed_at", "terminal_at", "export_path", "capability_hash"} {
		if db.Migrator().HasColumn(&PrivacyDataRequest{}, legacyColumn) {
			t.Errorf("legacy privacy_requests column %q remains", legacyColumn)
		}
	}
}

func TestPrivacyDeletionCoolingOffCancellation(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{})
	now := time.Now().UTC()
	request, _, _, err := CreatePrivacyDataRequest(db, 42, PrivacyRequestDeletion, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := CancelPrivacyDeletion(db, 42, request.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var saved PrivacyDataRequest
	if err := db.First(&saved, "id = ?", request.ID).Error; err != nil || saved.Status != PrivacyRequestCancelled {
		t.Fatalf("cancellation did not persist: request=%+v err=%v", saved, err)
	}
	if err := CancelPrivacyDeletion(db, 42, request.ID, now.Add(25*time.Hour)); err == nil {
		t.Fatal("cancelled request could be cancelled again")
	}
}

func TestPrivacyWorkerMarksThirdAbandonedAttemptLost(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{})
	now := time.Now().UTC().Truncate(time.Second)
	claimed := now.Add(-16 * time.Minute)
	request := PrivacyDataRequest{ID: "00000000-0000-4000-8000-000000000010", UserID: 17, SubjectID: "00000000-0000-4000-8000-000000000011", Kind: PrivacyRequestExport, Status: PrivacyRequestProcess, CreatedAt: now.Add(-time.Hour), ClaimedAt: &claimed, Attempts: 3}
	if err := db.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	result, err := ClaimPrivacyDataRequest(db, "worker-test", now)
	if err != nil || result.Status != PrivacyRequestFailed || result.ErrorCode != "worker_lost" || result.Attempts != 3 || result.TerminalAt == nil {
		t.Fatalf("abandoned request = %+v err=%v", result, err)
	}
}

func TestPrivacyDeletionOutboxDrainIsBounded(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacyDeletionOutbox{})
	now := time.Now().UTC().Truncate(time.Second)
	requestID := "00000000-0000-4000-8000-000000000099"
	request := PrivacyDataRequest{ID: requestID, Kind: PrivacyRequestDeletion, Status: PrivacyRequestProcess, SubjectID: "opaque-subject", CreatedAt: now}
	if err := db.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	for index := 0; index < privacyDeletionOutboxBatchSize+1; index++ {
		row := PrivacyDeletionOutbox{
			ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", index+1), RequestID: requestID,
			Action: "avatar_cleanup", Payload: `{"owner_id":1,"files":"{}"}`,
			Status: "queued", RunAfter: now.Unix(), CreatedAt: now.Unix(), UpdatedAt: now.Unix(),
		}
		if err := db.Create(&row).Error; err != nil {
			t.Fatal(err)
		}
	}
	handled, err := DrainPrivacyDeletionOutbox(db, requestID, "bounded-test", now, func(uint, string) error { return nil }, nil)
	if err != nil || !handled {
		t.Fatalf("DrainPrivacyDeletionOutbox() handled=%t err=%v", handled, err)
	}
	var remaining int64
	if err := db.Model(&PrivacyDeletionOutbox{}).Where("request_id = ?", requestID).Count(&remaining).Error; err != nil || remaining != 1 {
		t.Fatalf("remaining outbox rows=%d err=%v, want 1 after bounded batch", remaining, err)
	}
	var saved PrivacyDataRequest
	if err := db.First(&saved, "id = ?", requestID).Error; err != nil || saved.Status != PrivacyRequestProcess {
		t.Fatalf("request advanced before the outbox drained: status=%q err=%v", saved.Status, err)
	}
}

func TestPrivacyDeletionOutboxRetriesWhenCleanupIsUnavailable(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacyDeletionOutbox{})
	now := time.Now().UTC().Truncate(time.Second)
	requestID := "00000000-0000-4000-8000-000000000098"
	request := PrivacyDataRequest{ID: requestID, Kind: PrivacyRequestDeletion, Status: PrivacyRequestProcess, SubjectID: "opaque-subject", CreatedAt: now}
	if err := db.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	row := PrivacyDeletionOutbox{
		ID: "00000000-0000-4000-8000-000000000097", RequestID: requestID,
		Action: "avatar_cleanup", Payload: `{"owner_id":1,"files":"avatar.webp"}`,
		Status: "queued", RunAfter: now.Unix(), CreatedAt: now.Unix(), UpdatedAt: now.Unix(),
	}
	if err := db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	handled, err := DrainPrivacyDeletionOutbox(db, requestID, "storage-unavailable", now, nil, nil)
	if err == nil || !handled {
		t.Fatalf("DrainPrivacyDeletionOutbox() handled=%t err=%v; want retryable cleanup failure", handled, err)
	}
	var saved PrivacyDeletionOutbox
	if err := db.First(&saved, "id = ?", row.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Status != "queued" || saved.Attempts != 1 || saved.ErrorCode != "external_cleanup_unavailable" || saved.ClaimedAt != 0 || saved.ClaimedBy != "" || saved.RunAfter != now.Add(time.Minute).Unix() {
		t.Fatalf("outbox retry state = %+v", saved)
	}
	var pending PrivacyDataRequest
	if err := db.First(&pending, "id = ?", requestID).Error; err != nil || pending.Status != PrivacyRequestProcess {
		t.Fatalf("request advanced without external cleanup: status=%q err=%v", pending.Status, err)
	}
}

func TestRunPrivacyRequestCreatesEncryptedExportAndIncludesAvatarAssets(t *testing.T) {
	db := behaviorDB(t, &User{}, &UserPreference{}, &UserSession{}, &UserActivity{}, &Registry{}, &OrganizationMember{}, &PrivacyDataRequest{}, &PrivacySubject{}, &AuditLog{}, &UserConsent{})
	user := User{Username: "export-user", Email: "export-user@example.test", PasswordHash: "secret-hash", AvatarFiles: `{"profile":{"avatar":"avatars/profile.webp"}}`}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request, _, created, err := CreatePrivacyDataRequest(db, user.ID, PrivacyRequestExport, now)
	if err != nil || !created {
		t.Fatalf("CreatePrivacyDataRequest() created=%t err=%v", created, err)
	}
	root := privacyRequestTempDir(t)
	key := []byte("0123456789abcdef0123456789abcdef")
	run, err := RunPrivacyRequest(db, root, key, "privacy-test-worker", now.Add(time.Second), func(owner uint, files string) (map[string]string, error) {
		if owner != user.ID || files != user.AvatarFiles {
			t.Fatalf("avatar callback owner=%d files=%q", owner, files)
		}
		return map[string]string{"avatars/profile.webp": "data:image/webp;base64,AA=="}, nil
	}, nil, nil)
	if err != nil || !run {
		t.Fatalf("RunPrivacyRequest() run=%t err=%v", run, err)
	}
	var saved PrivacyDataRequest
	if err := db.First(&saved, "id = ?", request.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Status != PrivacyRequestReady || saved.ExportPath == "" || saved.ExportSize <= 0 || saved.ExportExpiresAt == nil || !saved.ExportExpiresAt.Equal(now.Add(time.Second+7*24*time.Hour)) {
		t.Fatalf("export request state = %+v", saved)
	}
	next, _, nextCreated, err := CreatePrivacyDataRequest(db, user.ID, PrivacyRequestExport, now.Add(2*time.Second))
	if err != nil || !nextCreated || next.ID == request.ID {
		t.Fatalf("ready export blocked a new request: id=%q created=%t err=%v", next.ID, nextCreated, err)
	}
	contents, err := ReadEncryptedPrivacyExport(saved.ExportPath, saved.ID, key)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(contents, &payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "data:image/webp;base64,AA==") || strings.Contains(string(contents), "secret-hash") || payload["uploaded_profile_assets_content"] == nil {
		t.Fatalf("export did not include safe avatar content or exposed a secret: %s", contents)
	}
	var auditCount int64
	if err := db.Model(&AuditLog{}).Where("action = ?", "compliance.data_export_completed").Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("export audit count=%d err=%v", auditCount, err)
	}
}

func TestRunPrivacyRequestMarksFailedExportsAndCleansExpiredFiles(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{})
	now := time.Now().UTC().Truncate(time.Second)
	request, _, _, err := CreatePrivacyDataRequest(db, 81, PrivacyRequestExport, now)
	if err != nil {
		t.Fatal(err)
	}
	run, err := RunPrivacyRequest(db, privacyRequestTempDir(t), []byte("0123456789abcdef0123456789abcdef"), "privacy-test-worker", now.Add(time.Second), nil, nil, nil)
	if err == nil || !run {
		t.Fatalf("RunPrivacyRequest() run=%t err=%v, want missing-user failure", run, err)
	}
	var failed PrivacyDataRequest
	if err := db.First(&failed, "id = ?", request.ID).Error; err != nil || failed.Status != PrivacyRequestFailed || failed.ErrorCode != "export_failed" {
		t.Fatalf("failed export state=%+v err=%v", failed, err)
	}
	if err := MarkPrivacyRequestFailed(db, request.ID, strings.Repeat("x", 65), now.Add(2*time.Second)); err == nil {
		t.Fatal("terminal export failure was marked a second time")
	}
	ready, _, _, err := CreatePrivacyDataRequest(db, 82, PrivacyRequestExport, now)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := ClaimPrivacyDataRequest(db, "privacy-test-worker", now.Add(time.Second))
	if err != nil || claimed.ID != ready.ID {
		t.Fatalf("ClaimPrivacyDataRequest() request=%+v err=%v", claimed, err)
	}
	root := privacyRequestTempDir(t)
	filePath := filepath.Join(root, ready.ID+".enc")
	if err := os.WriteFile(filePath, []byte("encrypted"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MarkPrivacyExportReady(db, ready.ID, filePath, 9, now); err != nil {
		t.Fatal(err)
	}
	if err := CleanupPrivacyRequests(db, now.Add(8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired export file remains: %v", err)
	}
	var expired PrivacyDataRequest
	if err := db.First(&expired, "id = ?", ready.ID).Error; err != nil || expired.Status != PrivacyRequestExpired || expired.ExportPath != "" {
		t.Fatalf("expired export state=%+v err=%v", expired, err)
	}
	if err := CleanupPrivacyRequests(db, now.Add(39*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.First(&expired, "id = ?", ready.ID).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("terminal request was not purged after retention: %v", err)
	}
}

func TestProcessPrivacyDeletionProtectsOrganizationOwnersAndRemovesOwnedData(t *testing.T) {
	db := behaviorDB(t)
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations() error = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	owner := User{Username: "privacy-owner", Email: "privacy-owner@example.test", PasswordHash: "owner-hash"}
	user := User{Username: "privacy-delete", Email: "privacy-delete@example.test", PasswordHash: "delete-hash", AvatarFiles: `{"original":{"content_type":"image/png","digest":"avatar-original"}}`}
	if err := db.Create(&owner).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	organization := Organization{Name: "privacy-owner-team", Visibility: VisibilityPrivate}
	if err := db.Create(&organization).Error; err != nil {
		t.Fatal(err)
	}
	if err := organization.AddMember(db, owner.ID, OrgRoleOwner); err != nil {
		t.Fatal(err)
	}
	ownerRequest := insertPrivacyDeletionRequest(t, db, owner.ID, "00000000-0000-4000-8000-000000000081", now)
	if err := ProcessPrivacyDeletion(db, ownerRequest.ID, now, nil, nil); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("ProcessPrivacyDeletion() for last owner error = %v", err)
	}
	var survivingOwner User
	if err := db.First(&survivingOwner, owner.ID).Error; err != nil {
		t.Fatalf("last organization owner was deleted: %v", err)
	}
	var failedRequest PrivacyDataRequest
	if err := db.First(&failedRequest, "id = ?", ownerRequest.ID).Error; err != nil || failedRequest.Status != PrivacyRequestFailed || failedRequest.ErrorCode != "deletion_failed" {
		t.Fatalf("owner deletion request state=%+v err=%v", failedRequest, err)
	}

	token := Token{UserID: user.ID, Name: "personal", TokenHash: "privacy-delete-token-hash"}
	if err := db.Create(&token).Error; err != nil {
		t.Fatal(err)
	}
	session := UserSession{UserID: user.ID, TokenHash: "privacy-delete-session-hash", StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := GetOrCreateUserPreference(db, &user); err != nil {
		t.Fatal(err)
	}
	registry := Registry{Name: "privacy-delete-registry", OwnerType: "user", OwnerID: user.ID, Visibility: VisibilityPrivate}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	customerChat := SupportChatSession{UserID: user.ID, AgentID: &owner.ID, Status: "open", LastMessageAt: now}
	if err := db.Create(&customerChat).Error; err != nil {
		t.Fatal(err)
	}
	agentChat := SupportChatSession{UserID: owner.ID, AgentID: &user.ID, Status: "open", LastMessageAt: now}
	if err := db.Create(&agentChat).Error; err != nil {
		t.Fatal(err)
	}
	for _, message := range []SupportChatMessage{
		{SessionID: customerChat.ID, UserID: user.ID, Body: "customer message"},
		{SessionID: customerChat.ID, UserID: owner.ID, Body: "agent reply"},
		{SessionID: agentChat.ID, UserID: user.ID, Body: "agent message"},
		{SessionID: agentChat.ID, UserID: owner.ID, Body: "customer message"},
	} {
		if err := db.Create(&message).Error; err != nil {
			t.Fatal(err)
		}
	}
	request := insertPrivacyDeletionRequest(t, db, user.ID, "00000000-0000-4000-8000-000000000082", now)
	var cleanupOwner uint
	var cleanupFiles string
	cleanupAttempts := 0
	processErr := ProcessPrivacyDeletion(db, request.ID, now, func(ownerID uint, files string) error {
		cleanupOwner, cleanupFiles = ownerID, files
		cleanupAttempts++
		return errors.New("temporary cleanup failure")
	}, nil)
	if processErr == nil {
		t.Fatal("ProcessPrivacyDeletion() succeeded despite failed external cleanup")
	}
	var pendingOutbox int64
	if err := db.Model(&PrivacyDeletionOutbox{}).Where("request_id = ?", request.ID).Count(&pendingOutbox).Error; err != nil || pendingOutbox != 1 {
		t.Fatalf("pending privacy cleanup count=%d err=%v; deletion error=%v", pendingOutbox, err, processErr)
	}
	var processing PrivacyDataRequest
	if err := db.First(&processing, "id = ?", request.ID).Error; err != nil || processing.Status != PrivacyRequestProcess {
		t.Fatalf("request was not kept processing during external cleanup: status=%q err=%v", processing.Status, err)
	}
	handled, err := DrainPrivacyDeletionOutbox(db, request.ID, "privacy-retry-test", now.Add(2*time.Minute), func(ownerID uint, files string) error {
		cleanupOwner, cleanupFiles = ownerID, files
		cleanupAttempts++
		return nil
	}, nil)
	if err != nil || !handled {
		t.Fatalf("DrainPrivacyDeletionOutbox() handled=%t err=%v", handled, err)
	}
	if cleanupOwner != user.ID || cleanupFiles != user.AvatarFiles || cleanupAttempts != 2 {
		t.Fatalf("avatar cleanup owner=%d files=%q attempts=%d", cleanupOwner, cleanupFiles, cleanupAttempts)
	}
	var userCount int64
	if err := db.Unscoped().Model(&User{}).Where("id = ?", user.ID).Count(&userCount).Error; err != nil || userCount != 0 {
		t.Fatalf("deleted user count=%d err=%v", userCount, err)
	}
	for _, model := range []any{&Token{}, &UserSession{}, &UserPreference{}} {
		if err := db.Unscoped().Model(model).Where("user_id = ?", user.ID).Count(&userCount).Error; err != nil || userCount != 0 {
			t.Fatalf("owned data remains for %T: count=%d err=%v", model, userCount, err)
		}
	}
	if err := db.Unscoped().Model(&SupportChatSession{}).Where("id = ?", customerChat.ID).Count(&userCount).Error; err != nil || userCount != 0 {
		t.Fatalf("customer chat session remains: count=%d err=%v", userCount, err)
	}
	var survivingAgentChat SupportChatSession
	if err := db.Unscoped().First(&survivingAgentChat, agentChat.ID).Error; err != nil || survivingAgentChat.AgentID != nil {
		t.Fatalf("agent-owned chat was not preserved with its agent detached: session=%+v err=%v", survivingAgentChat, err)
	}
	if err := db.Unscoped().Model(&SupportChatMessage{}).Where("session_id = ?", customerChat.ID).Count(&userCount).Error; err != nil || userCount != 0 {
		t.Fatalf("customer transcript messages remain: count=%d err=%v", userCount, err)
	}
	var survivingSharedMessage SupportChatMessage
	if err := db.Unscoped().Where("session_id = ?", agentChat.ID).First(&survivingSharedMessage).Error; err != nil || survivingSharedMessage.UserID != owner.ID || survivingSharedMessage.Body != "customer message" {
		t.Fatalf("surviving other participant message=%+v err=%v", survivingSharedMessage, err)
	}
	if err := db.Unscoped().Model(&SupportChatMessage{}).Where("session_id = ? AND user_id = ?", agentChat.ID, user.ID).Count(&userCount).Error; err != nil || userCount != 0 {
		t.Fatalf("deleted user's message remains in another participant chat: count=%d err=%v", userCount, err)
	}
	if err := db.Unscoped().Model(&Registry{}).Where("owner_type = ? AND owner_id = ?", "user", user.ID).Count(&userCount).Error; err != nil || userCount != 0 {
		t.Fatalf("owned registry remains: count=%d err=%v", userCount, err)
	}
	var completed PrivacyDataRequest
	if err := db.First(&completed, "id = ?", request.ID).Error; err != nil || completed.Status != PrivacyRequestComplete || completed.UserID != 0 || completed.TerminalAt == nil {
		t.Fatalf("completed deletion request=%+v err=%v", completed, err)
	}
	if err := db.Model(&PrivacySubject{}).Where("user_id = ?", user.ID).Count(&userCount).Error; err != nil || userCount != 0 {
		t.Fatalf("privacy subject mapping remains after deletion: count=%d err=%v", userCount, err)
	}
	var auditCount int64
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_name = ?", "compliance.data_deletion_completed", request.ID).Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("deletion audit count=%d err=%v", auditCount, err)
	}
}

func TestPrivacyAvatarCleanupPayloadsSplitUniqueFiles(t *testing.T) {
	raw := `{"original":{"digest":"avatar-a","content_type":"image/png"},"256":{"digest":"avatar-a","content_type":"image/png"},"128":{"digest":"avatar-b","content_type":"image/png"}}`
	cleanups, err := privacyAvatarCleanupPayloads(17, raw)
	if err != nil {
		t.Fatalf("privacyAvatarCleanupPayloads() error = %v", err)
	}
	if len(cleanups) != 2 {
		t.Fatalf("cleanup count = %d, want one per unique file", len(cleanups))
	}
	seen := map[string]bool{}
	for _, cleanup := range cleanups {
		if cleanup.OwnerID != 17 {
			t.Fatalf("cleanup owner = %d, want 17", cleanup.OwnerID)
		}
		var variants map[string]struct {
			Digest string `json:"digest"`
		}
		if err := json.Unmarshal([]byte(cleanup.Files), &variants); err != nil {
			t.Fatalf("cleanup payload is invalid JSON: %v", err)
		}
		if len(variants) != 1 {
			t.Fatalf("cleanup payload has %d variants, want one", len(variants))
		}
		for _, variant := range variants {
			if variant.Digest == "" || seen[variant.Digest] {
				t.Fatalf("cleanup digest %q is empty or duplicated", variant.Digest)
			}
			seen[variant.Digest] = true
		}
	}
}

func TestPrivacyAvatarCleanupPayloadsRetainUndecryptableMetadata(t *testing.T) {
	raw := `{"original":{"content_type":"image/png"}}`
	cleanups, err := privacyAvatarCleanupPayloads(17, raw)
	if err != nil {
		t.Fatalf("privacyAvatarCleanupPayloads() error = %v", err)
	}
	if len(cleanups) != 1 || cleanups[0].OwnerID != 17 {
		t.Fatalf("cleanup payloads = %+v, want one retained cleanup", cleanups)
	}
	var variants map[string]struct {
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal([]byte(cleanups[0].Files), &variants); err != nil || variants["original"].Digest != "" {
		t.Fatalf("malformed avatar metadata was not retained for retry: payload=%q err=%v", cleanups[0].Files, err)
	}
}

func TestProcessPrivacyDeletionDrainsTicketAttachmentStorageOutbox(t *testing.T) {
	db := behaviorDB(t)
	if err := RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations() error = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	user := User{Username: "privacy-attachment", Email: "privacy-attachment@example.test", PasswordHash: "delete-hash"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	ticket := Ticket{UserID: user.ID, Title: "Attachment cleanup", Description: "Stored support file"}
	if err := db.Create(&ticket).Error; err != nil {
		t.Fatal(err)
	}
	attachment := TicketAttachment{TicketID: ticket.ID, OwnerID: user.ID, Name: "report.txt", MediaType: "text/plain", Size: 4, Digest: "sha256:" + strings.Repeat("a", 64)}
	if err := db.Create(&attachment).Error; err != nil {
		t.Fatal(err)
	}
	request := insertPrivacyDeletionRequest(t, db, user.ID, "00000000-0000-4000-8000-000000000083", now)
	cleanupAttempts := 0
	cleanup := func(ticketID uint, digest string) error {
		cleanupAttempts++
		if ticketID != ticket.ID || digest != attachment.Digest {
			t.Fatalf("attachment cleanup ticket=%d digest=%q", ticketID, digest)
		}
		if cleanupAttempts == 1 {
			return errors.New("temporary storage failure")
		}
		return nil
	}
	if err := ProcessPrivacyDeletion(db, request.ID, now, nil, cleanup); err == nil {
		t.Fatal("ProcessPrivacyDeletion() succeeded despite failed attachment cleanup")
	}
	var processing PrivacyDataRequest
	if err := db.First(&processing, "id = ?", request.ID).Error; err != nil || processing.Status != PrivacyRequestProcess {
		t.Fatalf("request advanced before attachment cleanup: status=%q err=%v", processing.Status, err)
	}
	var attachmentRows int64
	if err := db.Unscoped().Model(&TicketAttachment{}).Where("id = ?", attachment.ID).Count(&attachmentRows).Error; err != nil || attachmentRows != 0 {
		t.Fatalf("attachment metadata count=%d err=%v", attachmentRows, err)
	}
	handled, err := DrainPrivacyDeletionOutbox(db, request.ID, "attachment-retry", now.Add(2*time.Minute), nil, cleanup)
	if err != nil || !handled {
		t.Fatalf("DrainPrivacyDeletionOutbox() handled=%t err=%v", handled, err)
	}
	var completed PrivacyDataRequest
	if err := db.First(&completed, "id = ?", request.ID).Error; err != nil || completed.Status != PrivacyRequestComplete {
		t.Fatalf("completed request=%+v err=%v", completed, err)
	}
	if cleanupAttempts != 2 {
		t.Fatalf("attachment cleanup attempts=%d, want 2", cleanupAttempts)
	}
}

func insertPrivacyDeletionRequest(t *testing.T, db *gorm.DB, userID uint, id string, now time.Time) PrivacyDataRequest {
	t.Helper()
	activeKey := privacyRequestActiveKey("subject-"+id, PrivacyRequestDeletion)
	request := PrivacyDataRequest{ID: id, UserID: userID, SubjectID: "subject-" + id, Kind: PrivacyRequestDeletion, Status: PrivacyRequestProcess, CreatedAt: now, NotBefore: &now, ActiveKey: &activeKey}
	subject := PrivacySubject{SubjectRef: request.SubjectID, UserID: userID, CreatedAt: now.Unix()}
	if err := db.Create(&subject).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	return request
}

func privacyRequestTempDir(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(base, "casreg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func TestEncryptedPrivacyExportIsPrivateAndAuthenticated(t *testing.T) {
	base := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(base, "casreg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	id := "00000000-0000-4000-8000-000000000001"
	path, size, err := WriteEncryptedPrivacyExport(root, id, key, map[string]any{"format": 1, "email": "person@example.test"})
	if err != nil || size == 0 {
		t.Fatalf("write encrypted export path=%q size=%d err=%v", path, size, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("export mode=%v", info.Mode().Perm())
	}
	plain, err := ReadEncryptedPrivacyExport(path, id, key)
	if err != nil || string(plain) != `{"email":"person@example.test","format":1}` {
		t.Fatalf("read export=%s err=%v", plain, err)
	}
	key[0] ^= 0xff
	if _, err := ReadEncryptedPrivacyExport(path, id, key); err == nil {
		t.Fatal("export decrypted with the wrong key")
	}
	if _, err := ReadEncryptedPrivacyExport(filepath.Join(root, "other.enc"), id, key); err == nil {
		t.Fatal("export reader accepted a different filename")
	}
}

func TestUserConsentDecisionsAppendHistoryAndReturnLatestValues(t *testing.T) {
	db := behaviorDB(t, &User{}, &UserConsent{}, &AuditLog{})
	user := User{Username: "consent-test", Email: "consent-test@example.test", PasswordHash: "hash"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := AppendUserConsentDecision(db, user.ID, map[string]bool{"preferences": true, "analytics": false}, "v1", "account_update", now); err != nil {
		t.Fatal(err)
	}
	if err := AppendUserConsentDecision(db, user.ID, map[string]bool{"preferences": false}, "v2", "user_import", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	latest, history, err := UserConsentHistory(db, user.ID)
	if err != nil || latest["preferences"] || latest["analytics"] || len(history) != 3 {
		t.Fatalf("latest=%v history=%+v err=%v", latest, history, err)
	}
	var saved []UserConsent
	if err := db.Where("source = ? AND category = ? AND granted = ?", "account_update", "preferences", true).Find(&saved).Error; err != nil || len(saved) != 1 || saved[0].ID == "" || saved[0].PolicyVersion != "v1" {
		t.Fatalf("consent rows do not match the persisted schema: %+v err=%v", saved, err)
	}
	var events int64
	if err := db.Model(&AuditLog{}).Where("action = ?", "compliance.consent_updated").Count(&events).Error; err != nil || events != 3 {
		t.Fatalf("consent audit event count=%d err=%v", events, err)
	}
	if err := AppendUserConsentDecision(db, user.ID, map[string]bool{"essential": false}, "v2", "account_update", now); err == nil {
		t.Fatal("essential consent was accepted as a caller-controlled category")
	}
}

func TestConsumePrivacyReauthProofIsOneTimeAndMappedToPrivacyError(t *testing.T) {
	db := behaviorDB(t, &ReauthProof{})
	now := time.Now().UTC().Truncate(time.Second)
	proof := ReauthProof{ID: "00000000-0000-4000-8000-000000000091", UserID: 19, Binding: HashToken("session-binding"), ExpiresAt: now.Add(time.Minute).Unix()}
	if err := db.Create(&proof).Error; err != nil {
		t.Fatal(err)
	}
	if err := ConsumePrivacyReauthProof(db, proof.UserID, "session-binding", now); err != nil {
		t.Fatalf("ConsumePrivacyReauthProof() error = %v", err)
	}
	var saved ReauthProof
	if err := db.First(&saved, "id = ?", proof.ID).Error; err != nil || saved.UsedAt == nil || *saved.UsedAt != now.Unix() {
		t.Fatalf("reauth proof consumption = %+v err=%v", saved, err)
	}
	if err := ConsumePrivacyReauthProof(db, proof.UserID, "session-binding", now); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("replayed proof error = %v", err)
	}
	if err := ConsumePrivacyReauthProof(db, 0, "session-binding", now); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("invalid owner proof error = %v", err)
	}
}

func TestPrivacyExportRejectsInvalidInputsAndUnsafeFiles(t *testing.T) {
	root := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	requestID := "00000000-0000-4000-8000-000000000101"
	path, _, err := WriteEncryptedPrivacyExport(root, requestID, key, map[string]string{"value": "private"})
	if err != nil {
		t.Fatal(err)
	}

	writeCases := []struct {
		name, id string
		key      []byte
		payload  any
		root     string
	}{
		{name: "invalid request id", id: "not-a-uuid", key: key, payload: map[string]bool{}, root: root},
		{name: "invalid key size", id: requestID, key: []byte("short"), payload: map[string]bool{}, root: root},
		{name: "unserializable payload", id: requestID, key: key, payload: make(chan int), root: root},
	}
	fileRoot := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(fileRoot, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	writeCases = append(writeCases, struct {
		name, id string
		key      []byte
		payload  any
		root     string
	}{name: "root path is a file", id: requestID, key: key, payload: map[string]bool{}, root: fileRoot})
	for _, test := range writeCases {
		t.Run(test.name, func(t *testing.T) {
			path, size, err := WriteEncryptedPrivacyExport(test.root, test.id, test.key, test.payload)
			if err == nil || path != "" || size != 0 {
				t.Fatalf("WriteEncryptedPrivacyExport() path=%q size=%d err=%v, want failure", path, size, err)
			}
		})
	}
	linkRoot := filepath.Join(root, "symlink-root")
	if err := os.Symlink(root, linkRoot); err != nil {
		t.Fatal(err)
	}
	if _, _, err := WriteEncryptedPrivacyExport(linkRoot, requestID, key, map[string]bool{}); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("symlink export root error=%v, want ErrPrivacyRequest", err)
	}

	readCases := []struct {
		name     string
		path     string
		id       string
		key      []byte
		makeFile func(t *testing.T) string
	}{
		{name: "wrong request id", path: path, id: "00000000-0000-4000-8000-000000000102", key: key},
		{name: "invalid key size", path: path, id: requestID, key: []byte("short")},
		{name: "missing file", path: filepath.Join(root, "00000000-0000-4000-8000-000000000103.enc"), id: "00000000-0000-4000-8000-000000000103", key: key},
		{name: "permissive mode", id: requestID, key: key, makeFile: func(t *testing.T) string {
			candidate := filepath.Join(t.TempDir(), requestID+".enc")
			if err := os.WriteFile(candidate, []byte("ciphertext"), 0644); err != nil {
				t.Fatal(err)
			}
			return candidate
		}},
		{name: "symlink file", id: requestID, key: key, makeFile: func(t *testing.T) string {
			candidate := filepath.Join(t.TempDir(), requestID+".enc")
			if err := os.Symlink(path, candidate); err != nil {
				t.Fatal(err)
			}
			return candidate
		}},
		{name: "tampered ciphertext", id: requestID, key: key, makeFile: func(t *testing.T) string {
			ciphertext, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			ciphertext[len(ciphertext)-1] ^= 0xff
			candidate := filepath.Join(t.TempDir(), requestID+".enc")
			if err := os.WriteFile(candidate, ciphertext, 0600); err != nil {
				t.Fatal(err)
			}
			return candidate
		}},
		{name: "truncated ciphertext", id: requestID, key: key, makeFile: func(t *testing.T) string {
			candidate := filepath.Join(t.TempDir(), requestID+".enc")
			if err := os.WriteFile(candidate, []byte("short"), 0600); err != nil {
				t.Fatal(err)
			}
			return candidate
		}},
	}
	for _, test := range readCases {
		t.Run(test.name, func(t *testing.T) {
			candidate := test.path
			if test.makeFile != nil {
				candidate = test.makeFile(t)
			}
			plain, err := ReadEncryptedPrivacyExport(candidate, test.id, test.key)
			if !errors.Is(err, ErrPrivacyRequest) || plain != nil {
				t.Fatalf("ReadEncryptedPrivacyExport() plaintext=%q err=%v, want ErrPrivacyRequest", plain, err)
			}
		})
	}
}

func TestPrivacyRequestOwnerAndCapabilityRejectInvalidState(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{})
	now := time.Now().UTC().Truncate(time.Second)
	request, capability, created, err := CreatePrivacyDataRequest(db, 91, PrivacyRequestDeletion, now)
	if err != nil || !created || capability == "" {
		t.Fatalf("CreatePrivacyDataRequest() created=%t capability_set=%t err=%v", created, capability != "", err)
	}
	for _, test := range []struct {
		name  string
		owner uint
		id    string
	}{
		{name: "zero owner", id: request.ID},
		{name: "malformed id", owner: 91, id: "not-a-uuid"},
		{name: "missing id", owner: 91, id: "00000000-0000-4000-8000-000000000199"},
		{name: "different owner", owner: 92, id: request.ID},
	} {
		t.Run("owner lookup "+test.name, func(t *testing.T) {
			if _, err := RequestForOwner(db, test.owner, test.id); !errors.Is(err, ErrPrivacyRequest) {
				t.Fatalf("RequestForOwner() error=%v, want ErrPrivacyRequest", err)
			}
		})
	}
	if err := SetDeletionStatusCapabilityExpiry(db, "not-a-uuid", now.Add(time.Hour)); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("invalid capability request id error=%v", err)
	}
	if err := SetDeletionStatusCapabilityExpiry(db, request.ID, now.Add(-time.Second)); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("past capability expiry error=%v", err)
	}
	if err := SetDeletionStatusCapabilityExpiry(db, "00000000-0000-4000-8000-000000000199", now.Add(time.Hour)); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("missing capability request error=%v", err)
	}
	if _, err := ConsumeDeletionStatusCapability(db, request.ID, "wrong-capability", now); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("wrong capability error=%v", err)
	}
	if _, err := ConsumeDeletionStatusCapability(db, request.ID, capability, now); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("nonterminal request capability error=%v", err)
	}
	if err := db.Model(&request).Updates(map[string]any{"status": PrivacyRequestFailed, "status_expires_at": now.Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeDeletionStatusCapability(db, request.ID, capability, now); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("expired capability error=%v", err)
	}
}

func TestCleanupPrivacyRequestsReturnsFileRemovalFailure(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{}, &PrivacySubject{})
	now := time.Now().UTC().Truncate(time.Second)
	request, _, _, err := CreatePrivacyDataRequest(db, 101, PrivacyRequestExport, now)
	if err != nil {
		t.Fatal(err)
	}
	claimedAt := now.Add(-time.Hour)
	if err := db.Model(&request).Updates(map[string]any{"status": PrivacyRequestProcess, "claimed_at": claimedAt.Unix()}).Error; err != nil {
		t.Fatal(err)
	}
	claimed, err := ClaimPrivacyDataRequest(db, "privacy-test-worker", now.Add(time.Second))
	if err != nil || claimed.ID != request.ID {
		t.Fatalf("ClaimPrivacyDataRequest() request=%+v err=%v", claimed, err)
	}
	nonEmptyDirectory := filepath.Join(t.TempDir(), "export.enc")
	if err := os.Mkdir(nonEmptyDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDirectory, "keep"), []byte("content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := MarkPrivacyExportReady(db, request.ID, nonEmptyDirectory, 7, now); err != nil {
		t.Fatal(err)
	}
	if err := CleanupPrivacyRequests(db, now.Add(8*24*time.Hour)); err == nil {
		t.Fatal("cleanup concealed an export-file removal failure")
	}
	var saved PrivacyDataRequest
	if err := db.First(&saved, "id = ?", request.ID).Error; err != nil {
		t.Fatal(err)
	}
	if saved.Status != PrivacyRequestReady || saved.ExportPath != nonEmptyDirectory {
		t.Fatalf("failed file cleanup changed request state: %+v", saved)
	}
}
