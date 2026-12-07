package model

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

func TestPrivacyRequestOwnershipDeduplicationAndDeletionCapability(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{})
	now := time.Now().UTC().Truncate(time.Second)
	request, capability, created, err := CreatePrivacyDataRequest(db, 12, PrivacyRequestDeletion, now)
	if err != nil || !created || capability == "" || request.CapabilityHash == capability || request.NotBefore == nil || !request.NotBefore.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("deletion request = %+v capability_set=%t created=%t err=%v", request, capability != "", created, err)
	}
	if err := SetDeletionStatusCapabilityExpiry(db, request.ID, now.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	duplicate, duplicateCapability, duplicateCreated, err := CreatePrivacyDataRequest(db, 12, PrivacyRequestDeletion, now.Add(time.Minute))
	if err != nil || duplicate.ID != request.ID || duplicateCapability != "" || duplicateCreated {
		t.Fatalf("duplicate request = %+v created=%t err=%v", duplicate, duplicateCreated, err)
	}
	if _, err := RequestForOwner(db, 13, request.ID); err == nil {
		t.Fatal("another account read a private request")
	}
	if err := db.Model(&PrivacyDataRequest{}).Where("id = ?", request.ID).Updates(map[string]any{"status": PrivacyRequestComplete, "terminal_at": now}).Error; err != nil {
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

func TestPrivacyDeletionCoolingOffCancellation(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{})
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
	db := behaviorDB(t, &PrivacyDataRequest{})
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

func TestRunPrivacyRequestCreatesEncryptedExportAndIncludesAvatarAssets(t *testing.T) {
	db := behaviorDB(t, &User{}, &UserPreference{}, &UserSession{}, &UserActivity{}, &Registry{}, &OrganizationMember{}, &PrivacyDataRequest{}, &AuditLog{}, &UserConsent{})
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
	}, nil)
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
	db := behaviorDB(t, &PrivacyDataRequest{})
	now := time.Now().UTC().Truncate(time.Second)
	request, _, _, err := CreatePrivacyDataRequest(db, 81, PrivacyRequestExport, now)
	if err != nil {
		t.Fatal(err)
	}
	run, err := RunPrivacyRequest(db, privacyRequestTempDir(t), []byte("0123456789abcdef0123456789abcdef"), "privacy-test-worker", now.Add(time.Second), nil, nil)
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
	user := User{Username: "privacy-delete", Email: "privacy-delete@example.test", PasswordHash: "delete-hash", AvatarFiles: `{"profile":{"avatar":"avatar/profile.webp"}}`}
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
	if err := ProcessPrivacyDeletion(db, ownerRequest.ID, now, nil); !errors.Is(err, ErrPrivacyRequest) {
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
	request := insertPrivacyDeletionRequest(t, db, user.ID, "00000000-0000-4000-8000-000000000082", now)
	var cleanupOwner uint
	var cleanupFiles string
	if err := ProcessPrivacyDeletion(db, request.ID, now, func(ownerID uint, files string) error {
		cleanupOwner, cleanupFiles = ownerID, files
		return nil
	}); err != nil {
		t.Fatalf("ProcessPrivacyDeletion() error = %v", err)
	}
	if cleanupOwner != user.ID || cleanupFiles != user.AvatarFiles {
		t.Fatalf("avatar cleanup owner=%d files=%q", cleanupOwner, cleanupFiles)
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
	if err := db.Unscoped().Model(&Registry{}).Where("owner_type = ? AND owner_id = ?", "user", user.ID).Count(&userCount).Error; err != nil || userCount != 0 {
		t.Fatalf("owned registry remains: count=%d err=%v", userCount, err)
	}
	var completed PrivacyDataRequest
	if err := db.First(&completed, "id = ?", request.ID).Error; err != nil || completed.Status != PrivacyRequestComplete || completed.UserID != 0 || completed.TerminalAt == nil {
		t.Fatalf("completed deletion request=%+v err=%v", completed, err)
	}
	var auditCount int64
	if err := db.Model(&AuditLog{}).Where("action = ? AND entity_name = ?", "compliance.data_deletion_completed", request.ID).Count(&auditCount).Error; err != nil || auditCount != 1 {
		t.Fatalf("deletion audit count=%d err=%v", auditCount, err)
	}
}

func insertPrivacyDeletionRequest(t *testing.T, db *gorm.DB, userID uint, id string, now time.Time) PrivacyDataRequest {
	t.Helper()
	request := PrivacyDataRequest{ID: id, UserID: userID, SubjectID: "subject-" + id, Kind: PrivacyRequestDeletion, Status: PrivacyRequestProcess, CreatedAt: now, NotBefore: &now}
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
	db := behaviorDB(t, &PrivacyDataRequest{})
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
	if err := db.Model(&request).Updates(map[string]any{"status": PrivacyRequestFailed, "capability_expires_at": now}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeDeletionStatusCapability(db, request.ID, capability, now); !errors.Is(err, ErrPrivacyRequest) {
		t.Fatalf("expired capability error=%v", err)
	}
}

func TestCleanupPrivacyRequestsReturnsFileRemovalFailure(t *testing.T) {
	db := behaviorDB(t, &PrivacyDataRequest{})
	now := time.Now().UTC().Truncate(time.Second)
	request, _, _, err := CreatePrivacyDataRequest(db, 101, PrivacyRequestExport, now)
	if err != nil {
		t.Fatal(err)
	}
	claimedAt := now.Add(-time.Hour)
	if err := db.Model(&request).Updates(map[string]any{"status": PrivacyRequestProcess, "claimed_at": claimedAt}).Error; err != nil {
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
