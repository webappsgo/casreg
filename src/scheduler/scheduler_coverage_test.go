package scheduler

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/securitydata"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
)

func TestSchedulerTaskSettingsUpdateAndEnablement(t *testing.T) {
	db := schedulerCoverageDB(t)
	if err := db.Create(&model.SchedulerTask{ID: "job@node-one", Name: "Job", TaskType: "local", Enabled: true, Schedule: "@hourly", RetryDelay: "5m", Timeout: "1h"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.SchedulerTask{ID: "unregistered", Name: "Old task", TaskType: "global", Enabled: true, Schedule: "@hourly"}).Error; err != nil {
		t.Fatal(err)
	}
	s := New(&config.Config{Scheduler: config.SchedulerConfig{Timezone: "UTC", ClusterMode: true, NodeID: "node-one"}}, db, nil)
	if err := s.Register("job", "Job", "@hourly", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Register("session_cleanup", "Session cleanup", "@hourly", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}

	settings, err := s.TaskSettings()
	if err != nil {
		t.Fatal(err)
	}
	if len(settings) != 1 || settings[0].ID != "job@node-one" {
		t.Fatalf("registered persisted task settings = %+v", settings)
	}
	if _, err := s.TaskSettingsByID("job@node-one"); err != nil {
		t.Fatalf("read task by node-scoped ID: %v", err)
	}
	if _, err := s.TaskSettingsByID("unregistered"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("unregistered task lookup error = %v", err)
	}
	if err := s.UpdateTaskConfiguration("missing", "@hourly", false, "", "1h", nil); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing task update error = %v", err)
	}
	if err := s.UpdateTaskConfiguration("job", "invalid", false, "", "1h", nil); err == nil {
		t.Fatal("invalid task schedule was accepted")
	}
	if err := s.UpdateTaskConfiguration("job", "@every 5m", true, "0s", "1h", nil); err == nil {
		t.Fatal("non-positive retry delay was accepted")
	}
	if err := s.UpdateTaskConfiguration("job", "@every 5m", false, "", "0s", nil); err == nil {
		t.Fatal("non-positive timeout was accepted")
	}
	disabled := false
	if err := s.UpdateTaskConfiguration("job@node-one", "@every 5m", true, "10m", "30m", &disabled); err != nil {
		t.Fatal(err)
	}
	updated, err := s.TaskSettingsByID("job")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Enabled || updated.Schedule != "@every 5m" || !updated.RetryOnFail || updated.RetryDelay != "10m" || updated.Timeout != "30m" || updated.NextRun != nil {
		t.Fatalf("persisted task settings after update = %+v", updated)
	}
	if err := s.SetTaskEnabled("job", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTaskEnabled("job", false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTaskEnabled("session_cleanup", false); err == nil {
		t.Fatal("required session cleanup task was disabled")
	}
	if TaskCanBeDisabled("session_cleanup@node-one") || !TaskCanBeDisabled("custom@node-one") {
		t.Fatal("task disable policy did not normalize node-scoped IDs")
	}
}

func TestRunTaskNowValidatesAndPersistsSuccessfulExecution(t *testing.T) {
	db := schedulerCoverageDB(t)
	s := New(nil, db, nil)
	if err := s.RunTaskNow("missing"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("unknown task error = %v", err)
	}
	if err := s.Register("job", "Job", "@hourly", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.SchedulerTask{ID: "job", Name: "Job", TaskType: "local", Enabled: false, Schedule: "@hourly"}).Error; err != nil {
		t.Fatal(err)
	}
	s.tasks["job"] = registeredTask{name: "Job", schedule: "@hourly", taskType: "local", enabled: false, timeout: "1h", run: func(context.Context) error { return nil }}
	s.running.Store(true)
	s.ctx = context.Background()
	if err := s.RunTaskNow("job"); err == nil {
		t.Fatal("disabled task was run")
	}
	s.running.Store(false)
	s.tasks["job"] = registeredTask{name: "Job", schedule: "@hourly", taskType: "local", enabled: true, timeout: "1h", run: func(context.Context) error { return nil }}
	if err := s.RunTaskNow("job"); err == nil {
		t.Fatal("task ran while scheduler was stopped")
	}
	s.running.Store(true)
	s.active["job"] = true
	if err := s.RunTaskNow("job"); err == nil {
		t.Fatal("already-running task was started again")
	}
	delete(s.active, "job")
	done := make(chan struct{}, 1)
	s.tasks["job"] = registeredTask{name: "Job", schedule: "@hourly", taskType: "local", enabled: true, timeout: "1h", run: func(context.Context) error {
		done <- struct{}{}
		return nil
	}}
	if err := s.RunTaskNow("job"); err != nil {
		t.Fatalf("run task now: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("task callback did not run")
	}
	s.wg.Wait()
	s.running.Store(false)
	var persisted model.SchedulerTask
	if err := db.First(&persisted, "id = ?", "job").Error; err != nil {
		t.Fatal(err)
	}
	if persisted.RunCount != 1 || persisted.LastStatus == nil || *persisted.LastStatus != "success" || persisted.LockedBy != nil {
		t.Fatalf("task execution state = %+v", persisted)
	}
}

func TestRunStorageGarbageCollectionsDeletesOnlyUnreferencedBlobs(t *testing.T) {
	db := schedulerCoverageDB(t)
	registry := model.Registry{Name: "gc-registry", ImageType: model.ImageTypeOCI, IsPublic: true, Visibility: model.VisibilityPublic, OwnerType: "user", OwnerID: 1}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{RegistryID: registry.ID, Name: "gc-image", Visibility: "inherit", IsPublic: true}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	blobs := []model.Blob{
		{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: "sha256:orphan", MediaType: "application/octet-stream", Size: 128, StoragePath: "orphan", RefCount: 0},
		{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: "sha256:referenced", MediaType: "application/octet-stream", Size: 256, StoragePath: "referenced", RefCount: 1},
	}
	for _, blob := range blobs {
		if err := db.Create(&blob).Error; err != nil {
			t.Fatal(err)
		}
	}
	operation := model.StorageGarbageCollection{ID: "gc-operation", RequestedBy: 1, Status: "queued"}
	if err := db.Create(&operation).Error; err != nil {
		t.Fatal(err)
	}
	store := &schedulerStorageStub{}
	if err := runStorageGarbageCollections(context.Background(), db, store); err != nil {
		t.Fatal(err)
	}
	var completed model.StorageGarbageCollection
	if err := db.First(&completed, "id = ?", operation.ID).Error; err != nil {
		t.Fatal(err)
	}
	if completed.Status != "completed" || completed.ScannedBlobs != 1 || completed.DeletedBlobs != 1 || completed.ReclaimedBytes != 128 || completed.StartedAt == nil || completed.FinishedAt == nil {
		t.Fatalf("completed GC operation = %+v", completed)
	}
	if len(store.deleted) != 1 || store.deleted[0] != "gc-registry/gc-image/sha256:orphan" {
		t.Fatalf("deleted blob paths = %v", store.deleted)
	}
	var remaining int64
	if err := db.Model(&model.Blob{}).Count(&remaining).Error; err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("remaining blob count = %d, want referenced blob only", remaining)
	}
}

func TestRunStorageGarbageCollectionFailureAndCancellation(t *testing.T) {
	db := schedulerCoverageDB(t)
	registry := model.Registry{Name: "gc-error-registry", ImageType: model.ImageTypeOCI, IsPublic: true, Visibility: model.VisibilityPublic, OwnerType: "user", OwnerID: 1}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := model.Repository{RegistryID: registry.ID, Name: "gc-error-image", Visibility: "inherit", IsPublic: true}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	blob := model.Blob{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: "sha256:error", MediaType: "application/octet-stream", Size: 128, StoragePath: "error", RefCount: 0}
	if err := db.Create(&blob).Error; err != nil {
		t.Fatal(err)
	}
	operation := model.StorageGarbageCollection{ID: "gc-failure", RequestedBy: 1, Status: "running"}
	if err := db.Create(&operation).Error; err != nil {
		t.Fatal(err)
	}
	store := &schedulerStorageStub{deleteErr: errors.New("storage unavailable")}
	if err := runStorageGarbageCollection(context.Background(), db, store, operation.ID); err == nil {
		t.Fatal("storage deletion failure was ignored")
	}
	var failed model.StorageGarbageCollection
	if err := db.First(&failed, "id = ?", operation.ID).Error; err != nil {
		t.Fatal(err)
	}
	if failed.Status != "failed" || failed.Error != "an unreferenced blob could not be deleted" || failed.ScannedBlobs != 1 {
		t.Fatalf("failed GC operation = %+v", failed)
	}
	var remaining int64
	if err := db.Model(&model.Blob{}).Count(&remaining).Error; err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatal("blob row was removed despite storage deletion failure")
	}

	queued := model.StorageGarbageCollection{ID: "gc-canceled", RequestedBy: 1, Status: "queued"}
	if err := db.Create(&queued).Error; err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runStorageGarbageCollections(ctx, db, &schedulerStorageStub{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled garbage collection error = %v", err)
	}
	var stillQueued model.StorageGarbageCollection
	if err := db.First(&stillQueued, "id = ?", queued.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stillQueued.Status != "queued" {
		t.Fatalf("canceled operation status = %q, want queued", stillQueued.Status)
	}
}

func TestSecurityDataTaskRegistrationAndFailureReporting(t *testing.T) {
	s := New(&config.Config{Security: config.SecurityConfig{Blocklists: config.BlocklistsConfig{AutoUpdate: false}}}, nil, nil)
	if err := s.RegisterSecurityDataTasks(nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(s.tasks) != 0 {
		t.Fatalf("registered tasks without managers = %d", len(s.tasks))
	}
	if err := s.RegisterSecurityDataTasks(&securitydata.BlocklistManager{}, nil); err != nil {
		t.Fatal(err)
	}
	if task, ok := s.tasks["blocklist_update"]; !ok {
		t.Fatal("blocklist update task was not registered")
	} else if err := task.run(context.Background()); err != nil {
		t.Fatalf("disabled blocklist auto-update returned an error: %v", err)
	}
	if err := reportDatasetUpdateFailures(nil); err != nil {
		t.Fatalf("empty update results returned an error: %v", err)
	}
	if err := reportDatasetUpdateFailures([]securitydata.BlocklistUpdateResult{{ID: "country", Status: "error", ErrorCode: "download_failed"}}); err == nil {
		t.Fatal("dataset update failure was ignored")
	}
}

func TestPrivacyAttachmentHandlerDeletesTicketScopedObject(t *testing.T) {
	store := &schedulerStorageStub{}
	cleanup := privacyAttachmentHandler(store)
	if cleanup == nil {
		t.Fatal("privacyAttachmentHandler() returned nil for configured storage")
	}
	if err := cleanup(42, "sha256:attachment-digest"); err != nil {
		t.Fatalf("cleanup() error = %v", err)
	}
	if len(store.deleted) != 1 || store.deleted[0] != "support/42/sha256:attachment-digest" {
		t.Fatalf("deleted storage keys = %v", store.deleted)
	}
}

func schedulerCoverageDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}, &model.StorageGarbageCollection{}, &model.Registry{}, &model.Repository{}, &model.Blob{}); err != nil {
		t.Fatal(err)
	}
	return db
}

type schedulerStorageStub struct {
	deleted   []string
	deleteErr error
}

func (s *schedulerStorageStub) Get(string, string, string) (io.ReadCloser, error) {
	return nil, errors.New("unexpected storage read")
}

func (s *schedulerStorageStub) Put(string, string, io.Reader, int64) (string, error) {
	return "", errors.New("unexpected storage write")
}

func (s *schedulerStorageStub) Delete(registry, repository, digest string) error {
	s.deleted = append(s.deleted, registry+"/"+repository+"/"+digest)
	return s.deleteErr
}

func (s *schedulerStorageStub) Exists(string, string, string) (bool, error) {
	return false, errors.New("unexpected storage existence check")
}

func (s *schedulerStorageStub) List(string, string) ([]string, error) {
	return nil, errors.New("unexpected storage listing")
}

var _ storage.Storage = (*schedulerStorageStub)(nil)

func TestPrivacyAvatarCleanupRejectsMissingDigest(t *testing.T) {
	store := &schedulerStorageStub{}
	_, cleanup := privacyAvatarHandlers(store)
	if err := cleanup(7, `{"original":{"content_type":"image/png"}}`); err == nil {
		t.Fatal("avatar cleanup accepted metadata without a storage digest")
	}
	if len(store.deleted) != 0 {
		t.Fatalf("deleted objects = %v, want none", store.deleted)
	}
}
