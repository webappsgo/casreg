package scheduler

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
)

func TestNextOccurrenceSupportsCronAndIntervals(t *testing.T) {
	start := time.Date(2026, time.January, 2, 12, 34, 20, 0, time.UTC)
	cases := []struct {
		schedule string
		want     time.Time
	}{
		{"*/15 * * * *", time.Date(2026, time.January, 2, 12, 45, 0, 0, time.UTC)},
		{"@hourly", time.Date(2026, time.January, 2, 13, 0, 0, 0, time.UTC)},
		{"@every 30s", start.Add(30 * time.Second)},
	}
	for _, test := range cases {
		got, err := nextOccurrence(test.schedule, start)
		if err != nil {
			t.Errorf("nextOccurrence(%q): %v", test.schedule, err)
			continue
		}
		if !got.Equal(test.want) {
			t.Errorf("nextOccurrence(%q) = %s, want %s", test.schedule, got, test.want)
		}
	}
	if _, err := nextOccurrence("not-a-schedule", start); err == nil {
		t.Fatal("invalid schedule was accepted")
	}
}

func TestScheduleValidationAndCronDaySemantics(t *testing.T) {
	start := time.Date(2026, time.January, 2, 12, 34, 20, 0, time.UTC)
	if _, err := nextOccurrence("@every 9s", start); err == nil {
		t.Fatal("interval below ten seconds was accepted")
	}
	for _, schedule := range []string{"*/0 * * * *", "60 * * * *", "1,,2 * * * *", "1x * * * *", "0 0 * * 8"} {
		if _, err := nextOccurrence(schedule, start); err == nil {
			t.Errorf("invalid schedule %q was accepted", schedule)
		}
	}
	fridayMorning := time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC)
	got, err := nextOccurrence("0 0 1 * 5", fridayMorning)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, time.January, 9, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("day-of-month and weekday OR occurrence = %s, want %s", got, want)
	}
}

func TestNextOccurrenceUsesTimezoneAndHandlesDSTTransitions(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	springStart := time.Date(2026, time.March, 8, 1, 0, 0, 0, location)
	springWant := time.Date(2026, time.March, 8, 3, 0, 0, 0, location)
	if got, err := nextOccurrenceIn("30 2 * * *", springStart, location); err != nil || !got.Equal(springWant) {
		t.Fatalf("spring-forward occurrence = %s, %v; want %s", got, err, springWant)
	}
	fallStart := time.Date(2026, time.November, 1, 1, 0, 0, 0, time.FixedZone("EDT", -4*60*60)).In(location)
	firstFallWant := time.Date(2026, time.November, 1, 1, 30, 0, 0, time.FixedZone("EDT", -4*60*60)).In(location)
	if got, err := nextOccurrenceIn("30 1 * * *", fallStart, location); err != nil || !got.Equal(firstFallWant) {
		t.Fatalf("first fall-back occurrence = %s, %v; want %s", got, err, firstFallWant)
	}
	firstFallOccurrence := time.Date(2026, time.November, 1, 1, 31, 0, 0, time.FixedZone("EDT", -4*60*60)).In(location)
	fallWant := time.Date(2026, time.November, 2, 1, 30, 0, 0, location)
	if got, err := nextOccurrenceIn("30 1 * * *", firstFallOccurrence, location); err != nil || !got.Equal(fallWant) {
		t.Fatalf("fall-back occurrence = %s, %v; want %s", got, err, fallWant)
	}
	utcStart := time.Date(2026, time.January, 2, 12, 34, 20, 0, time.UTC)
	want := time.Date(2026, time.January, 2, 9, 0, 0, 0, location)
	if got, err := nextOccurrenceIn("0 9 * * *", utcStart, location); err != nil || !got.Equal(want) {
		t.Fatalf("localized occurrence = %s, %v; want %s", got, err, want)
	}
}

func TestStartupOccurrenceHonorsCatchUpWindow(t *testing.T) {
	now := time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC)
	next := func(_ string, after time.Time) (time.Time, error) { return after.Add(time.Hour), nil }
	withinWindow := now.Add(-30 * time.Minute).Unix()
	if got := startupOccurrence("@hourly", &withinWindow, now, time.Hour, next); !got.Equal(time.Unix(withinWindow, 0)) {
		t.Fatalf("missed occurrence within catch-up window = %s", got)
	}
	outsideWindow := now.Add(-2 * time.Hour).Unix()
	if got := startupOccurrence("@hourly", &outsideWindow, now, time.Hour, next); !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("missed occurrence outside catch-up window = %s", got)
	}
	future := now.Add(10 * time.Minute).Unix()
	if got := startupOccurrence("@hourly", &future, now, time.Hour, next); !got.Equal(time.Unix(future, 0)) {
		t.Fatalf("future persisted occurrence = %s", got)
	}
}

func TestClusterTaskClaimsArePrimaryOnlyAndUseNodeScopedLocalRows(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateClusterState(db); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.ClusterState{Key: "cluster.primary_node_id", Value: `"node-one"`}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.SchedulerTask{ID: "global_task", Name: "Global task", TaskType: "global", Enabled: true, Schedule: "@hourly"}).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	first := New(&config.Config{Scheduler: config.SchedulerConfig{Timezone: "UTC", ClusterMode: true, NodeID: "node-one"}}, db, nil)
	second := New(&config.Config{Scheduler: config.SchedulerConfig{Timezone: "UTC", ClusterMode: true, NodeID: "node-two"}}, db, nil)
	task := registeredTask{taskType: "global", enabled: true, timeout: "1h", schedule: "@hourly"}
	if !first.claim("global_task", task, now, false) {
		t.Fatal("first cluster node did not acquire the free task lease")
	}
	if second.claim("global_task", task, now.Add(time.Minute), false) {
		t.Fatal("secondary cluster node acquired a global task")
	}
	if err := db.Model(&model.ClusterState{}).Where("key = ?", "cluster.primary_node_id").Update("value", `"node-two"`).Error; err != nil {
		t.Fatal(err)
	}
	if !second.claim("global_task", task, now.Add(3*time.Hour), false) {
		t.Fatal("new primary could not recover an expired task lease")
	}
	local := registeredTask{taskType: "local"}
	if got := first.stateID("backup_daily", local); got != "backup_daily@node-one" {
		t.Fatalf("local task state ID = %q", got)
	}
}

func TestPanickingTaskIsRecordedAsFailed(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	state := model.SchedulerTask{ID: "explode", Name: "Explode", TaskType: "local", Enabled: true, Schedule: "@hourly"}
	if err := db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	s := New(nil, db, nil)
	task := registeredTask{taskType: "local", enabled: true, run: func(context.Context) error { panic("broken") }}
	if !s.claim("explode", task, time.Now(), false) {
		t.Fatal("could not claim task before execution")
	}
	s.wg.Add(1)
	s.execute(context.Background(), "explode", task)
	var updated model.SchedulerTask
	if err := db.First(&updated, "id = ?", "explode").Error; err != nil {
		t.Fatal(err)
	}
	if updated.LastStatus == nil || *updated.LastStatus != "failed" || updated.FailCount != 1 || updated.LastError == nil {
		t.Fatalf("panic was not persisted as failure: %+v", updated)
	}
	var history model.SchedulerHistory
	if err := db.First(&history, "task_id = ?", "explode").Error; err != nil {
		t.Fatal(err)
	}
	if history.Status != "failed" || history.Error == nil {
		t.Fatalf("failed run history missing error: %+v", history)
	}
}

func TestRegisterValidatesAndRejectsLateRegistration(t *testing.T) {
	s := New(nil, nil, nil)
	task := func(context.Context) error { return nil }
	if err := s.Register("task", "Task", "@hourly", "local", true, task); err != nil {
		t.Fatal(err)
	}
	if err := s.Register("bad", "Bad", "invalid", "local", true, task); err == nil {
		t.Fatal("invalid schedule accepted")
	}
	if err := s.Register("bad-type", "Bad", "@hourly", "other", true, task); err == nil {
		t.Fatal("invalid task type accepted")
	}
	if err := s.Register("nil", "Nil", "@hourly", "local", true, nil); err == nil {
		t.Fatal("nil task accepted")
	}
	s.Start()
	if err := s.Register("late", "Late", "@hourly", "local", true, task); err == nil {
		t.Fatal("late registration accepted")
	}
	s.Start()
	s.Stop()
	s.Stop()
}

func TestRegisterAppliesSchedulerSettingsAndProtectsRequiredTasks(t *testing.T) {
	cfg := &config.Config{Scheduler: config.SchedulerConfig{Timezone: "UTC", Tasks: map[string]config.SchedulerTaskConfig{
		"custom":          {Enabled: true, Schedule: "@every 2m", RetryOnFail: true, RetryDelay: "10m", Timeout: "30m"},
		"session_cleanup": {Enabled: false, Schedule: "@every 15m", Timeout: "45m"},
	}}}
	s := New(cfg, nil, nil)
	if err := s.Register("custom", "Custom", "@hourly", "local", false, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if task := s.tasks["custom"]; !task.enabled || task.schedule != "@every 2m" || !task.retryOnFail || task.retryDelay != "10m" || task.timeout != "30m" {
		t.Fatalf("registered task settings = %+v", task)
	}
	if err := s.Register("session_cleanup", "Session cleanup", "@hourly", "global", false, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if task := s.tasks["session_cleanup"]; !task.enabled || task.timeout != "45m" {
		t.Fatalf("required task settings = %+v", task)
	}
}

func TestSchedulerHealthTracksLoopLifecycle(t *testing.T) {
	s := New(nil, nil, nil)
	if s.Healthy() {
		t.Fatal("scheduler reports healthy before start")
	}
	if err := s.Register("fast", "Fast", "@every 10s", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	s.Start()
	if !s.Healthy() {
		t.Fatal("scheduler heartbeat is not healthy after start")
	}
	s.Stop()
	if s.Healthy() {
		t.Fatal("scheduler reports healthy after stop")
	}
}

func TestSchedulerHealthRejectsStaleHeartbeat(t *testing.T) {
	s := New(nil, nil, nil)
	s.shortestInterval = 10 * time.Second
	s.running.Store(true)
	s.heartbeat.Store(time.Now().Add(-21 * time.Second).UnixNano())
	if s.Healthy() {
		t.Fatal("scheduler reports healthy with a stale loop heartbeat")
	}
}

func TestStartupPreservesPersistedTaskDisablement(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.SchedulerTask{ID: "optional_task", Name: "Optional task", TaskType: "global", Enabled: false, Schedule: "@hourly"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.SchedulerTask{}).Where("id = ?", "optional_task").Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	s := New(nil, db, nil)
	if err := s.Register("optional_task", "Optional task", "@hourly", "global", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	s.Start()
	s.Stop()
	var state model.SchedulerTask
	if err := db.First(&state, "id = ?", "optional_task").Error; err != nil {
		t.Fatal(err)
	}
	if state.Enabled {
		t.Fatal("scheduler startup re-enabled a task disabled in persistent state")
	}
}

func TestCoreCleanupTasksRegisterAndRemoveOnlyExpiredCredentials(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	models := []any{&model.User{}, &model.UserSession{}, &model.ServerAdmin{}, &model.AdminSession{}, &model.Token{}, &model.ServerAdminAPIToken{}, &model.WebAuthnChallenge{}, &model.CaptchaChallenge{}, &model.ReauthProof{}, &model.RecoveryKey{}, &model.RecoveryAcknowledgement{}, &model.TOTPSecret{}, &model.TOTPEnrollment{}, &model.Passkey{}, &model.PendingPasskey{}, &model.IPBlock{}, &model.SchedulerTask{}, &model.SchedulerHistory{}}
	if err := db.AutoMigrate(models...); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "cleanup-user", Email: "cleanup@example.test", IsActive: true}
	if err := user.SetPassword(testutil.Credential(t, "")); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "cleanup-admin", IsActive: true}
	if err := admin.SetPassword(testutil.Credential(t, "")); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	userSessions := []model.UserSession{{UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: now.Add(-time.Hour), LastActiveAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)}, {UserID: user.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), StartedAt: now, LastActiveAt: now, ExpiresAt: now.Add(time.Hour)}}
	for _, session := range userSessions {
		if err := db.Create(&session).Error; err != nil {
			t.Fatal(err)
		}
	}
	adminSessions := []model.AdminSession{{AdminID: admin.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), ExpiresAt: now.Add(-time.Minute)}, {AdminID: admin.ID, TokenHash: model.HashSessionToken(testutil.Credential(t, "")), ExpiresAt: now.Add(time.Hour)}}
	for _, session := range adminSessions {
		if err := db.Create(&session).Error; err != nil {
			t.Fatal(err)
		}
	}
	userTokens := []model.Token{{UserID: user.ID, Name: "expired", TokenHash: model.HashToken(testutil.Credential(t, "")), IsActive: true, ExpiresAt: timePointer(now.Add(-time.Minute))}, {UserID: user.ID, Name: "active", TokenHash: model.HashToken(testutil.Credential(t, "")), IsActive: true, ExpiresAt: timePointer(now.Add(time.Hour))}}
	for _, token := range userTokens {
		if err := db.Create(&token).Error; err != nil {
			t.Fatal(err)
		}
	}
	adminTokens := []model.ServerAdminAPIToken{{AdminID: admin.ID, Name: "expired", TokenHash: model.HashToken(testutil.Credential(t, "")), IsActive: true, ExpiresAt: timePointer(now.Add(-time.Minute))}, {AdminID: admin.ID, Name: "active", TokenHash: model.HashToken(testutil.Credential(t, "")), IsActive: true, ExpiresAt: timePointer(now.Add(time.Hour))}}
	for _, token := range adminTokens {
		if err := db.Create(&token).Error; err != nil {
			t.Fatal(err)
		}
	}
	oldSetID := "old-pending-set"
	currentSetID := "current-pending-set"
	recoveryKeys := []model.RecoveryKey{
		{UserType: "user", UserID: user.ID, SetID: oldSetID, KeyHash: "old-pending-key", State: "pending_ack", CreatedAt: now.Add(-16 * time.Minute).Unix()},
		{UserType: "user", UserID: user.ID, SetID: currentSetID, KeyHash: "current-pending-key", State: "pending_ack", CreatedAt: now.Add(-time.Minute).Unix()},
		{UserType: "user", UserID: user.ID, SetID: "active-set", KeyHash: "active-key", State: "active", CreatedAt: now.Add(-time.Hour).Unix()},
	}
	for _, key := range recoveryKeys {
		if err := db.Create(&key).Error; err != nil {
			t.Fatal(err)
		}
	}
	expiredBlock := model.IPBlock{Network: "192.0.2.10/32", Type: model.IPBlockTemporary, Reason: "expired", BlockedAt: now.Add(-time.Hour), ExpiresAt: timePointer(now.Add(-time.Minute))}
	futureBlock := model.IPBlock{Network: "192.0.2.11/32", Type: model.IPBlockTemporary, Reason: "active", BlockedAt: now, ExpiresAt: timePointer(now.Add(time.Hour))}
	if err := db.Create(&expiredBlock).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&futureBlock).Error; err != nil {
		t.Fatal(err)
	}
	acknowledgements := []model.RecoveryAcknowledgement{
		{IDHash: "expired-ack", UserType: "user", UserID: user.ID, CredentialKind: "totp", CredentialID: "1", SetID: currentSetID, ExpiresAt: now.Add(-time.Minute).Unix()},
		{IDHash: "used-ack", UserType: "user", UserID: user.ID, CredentialKind: "totp", CredentialID: "1", SetID: currentSetID, ExpiresAt: now.Add(time.Hour).Unix(), UsedAt: int64Pointer(now.Unix())},
		{IDHash: "valid-ack", UserType: "user", UserID: user.ID, CredentialKind: "totp", CredentialID: "1", SetID: currentSetID, ExpiresAt: now.Add(time.Hour).Unix()},
	}
	for _, acknowledgement := range acknowledgements {
		if err := db.Create(&acknowledgement).Error; err != nil {
			t.Fatal(err)
		}
	}
	legacyExpiry := now.Add(-time.Minute)
	enrollments := []model.TOTPEnrollment{
		{UserType: "user", UserID: user.ID, EncryptedSecret: "enc:v1:expired", ExpiresAt: legacyExpiry},
		{UserType: "user", UserID: user.ID + 1, EncryptedSecret: "enc:v1:valid", ExpiresAt: now.Add(time.Hour)},
	}
	for _, enrollment := range enrollments {
		if err := db.Create(&enrollment).Error; err != nil {
			t.Fatal(err)
		}
	}
	pendingPasskeys := []model.PendingPasskey{
		{ID: "expired-pending-passkey", UserType: "user", UserID: user.ID, Credential: "expired", Name: "expired", RecoveryKeyHashes: "[]", RecoveryKeySetHash: "expired", AcknowledgementHash: "expired", ExpiresAt: legacyExpiry},
		{ID: "valid-pending-passkey", UserType: "user", UserID: user.ID + 1, Credential: "valid", Name: "valid", RecoveryKeyHashes: "[]", RecoveryKeySetHash: "valid", AcknowledgementHash: "valid", ExpiresAt: now.Add(time.Hour)},
	}
	for _, pendingPasskey := range pendingPasskeys {
		if err := db.Create(&pendingPasskey).Error; err != nil {
			t.Fatal(err)
		}
	}

	s := New(nil, db, nil)
	if err := s.RegisterCoreTasks(); err != nil {
		t.Fatal(err)
	}
	if len(s.tasks) != 11 {
		t.Fatalf("registered core task count=%d, want 11", len(s.tasks))
	}
	for _, id := range []string{"support_sla", "privacy_request_worker", "privacy_request_cleanup", "ip_block_cleanup", "keyserver_retry"} {
		if _, ok := s.tasks[id]; !ok {
			t.Errorf("core task %q was not registered", id)
		}
	}
	for _, id := range []string{"session_cleanup", "token_cleanup"} {
		if err := s.tasks[id].run(context.Background()); err != nil {
			t.Fatalf("run %s: %v", id, err)
		}
	}
	if err := s.tasks["ip_block_cleanup"].run(context.Background()); err != nil {
		t.Fatalf("run ip_block_cleanup: %v", err)
	}
	var updatedExpiredBlock, updatedFutureBlock model.IPBlock
	if err := db.First(&updatedExpiredBlock, expiredBlock.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.First(&updatedFutureBlock, futureBlock.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updatedExpiredBlock.ReleasedAt == nil || updatedFutureBlock.ReleasedAt != nil {
		t.Fatalf("IP block cleanup states = expired:%v active:%v", updatedExpiredBlock.ReleasedAt, updatedFutureBlock.ReleasedAt)
	}
	for _, check := range []struct {
		model any
		want  int64
	}{{&model.UserSession{}, 1}, {&model.AdminSession{}, 1}, {&model.Token{}, 1}, {&model.ServerAdminAPIToken{}, 1}, {&model.RecoveryAcknowledgement{}, 1}, {&model.RecoveryKey{}, 2}, {&model.TOTPEnrollment{}, 1}, {&model.PendingPasskey{}, 1}, {&model.CaptchaChallenge{}, 0}} {
		var count int64
		if err := db.Model(check.model).Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count != check.want {
			t.Errorf("remaining %T rows=%d, want %d", check.model, count, check.want)
		}
	}
}

func timePointer(value time.Time) *time.Time { return &value }

func TestTaskErrorsArePersisted(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	state := model.SchedulerTask{ID: "fails", Name: "Fails", TaskType: "local", Enabled: true, Schedule: "@hourly"}
	if err := db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	s := New(nil, db, nil)
	task := registeredTask{taskType: "local", enabled: true, run: func(context.Context) error { return errors.New("failure") }}
	if !s.claim("fails", task, time.Now(), false) {
		t.Fatal("could not claim task before execution")
	}
	s.wg.Add(1)
	s.execute(context.Background(), "fails", task)
	var updated model.SchedulerTask
	if err := db.First(&updated, "id = ?", "fails").Error; err != nil {
		t.Fatal(err)
	}
	if updated.FailCount != 1 || updated.LastError == nil || *updated.LastError != "failure" {
		t.Fatalf("task error state not persisted: %+v", updated)
	}
}

func TestExecutionReportsBoundedMetrics(t *testing.T) {
	s := New(nil, nil, nil)
	observer := &taskObserverRecorder{}
	s.SetObserver(observer)
	s.wg.Add(1)
	s.execute(context.Background(), "private-task-id", registeredTask{taskType: "global", run: func(context.Context) error { return nil }})
	if observer.taskID != "private-task-id" || observer.status != "success" || observer.duration <= 0 {
		t.Fatalf("unexpected task metric observation: %+v", observer)
	}
}

type taskObserverRecorder struct {
	taskID   string
	status   string
	duration time.Duration
}

func (r *taskObserverRecorder) RecordSchedulerTaskStarted(string) {}

func (r *taskObserverRecorder) RecordSchedulerTask(taskID, status string, duration time.Duration) {
	r.taskID = taskID
	r.status = status
	r.duration = duration
}

func TestCompletionPersistenceErrorsAreLogged(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.SchedulerTask{}, &model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	state := model.SchedulerTask{ID: "missing-history", Name: "Missing history", TaskType: "local", Enabled: true, Schedule: "@hourly"}
	if err := db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&model.SchedulerHistory{}); err != nil {
		t.Fatal(err)
	}
	s := New(nil, db, nil)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	task := registeredTask{taskType: "local", enabled: true, run: func(context.Context) error { return nil }}
	if !s.claim(state.ID, task, time.Now(), false) {
		t.Fatal("could not claim task before execution")
	}
	s.wg.Add(1)
	s.execute(context.Background(), state.ID, task)
	if !strings.Contains(logs.String(), "could not persist scheduled task completion") {
		t.Fatalf("persistence failure was not logged: %q", logs.String())
	}
	var updated model.SchedulerTask
	if err := db.First(&updated, "id = ?", state.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updated.RunCount != 0 {
		t.Fatalf("task state changed despite failed transaction: run_count=%d", updated.RunCount)
	}
}

func TestRunDueClaimsOnlyEnabledUnlockedTasksThatAreDue(t *testing.T) {
	db := schedulerCoverageDB(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, state := range []model.SchedulerTask{
		{ID: "due", Name: "Due", TaskType: "local", Enabled: true, Schedule: "@hourly", Timeout: "1h", NextRun: int64Pointer(now.Add(-time.Minute).Unix())},
		{ID: "future", Name: "Future", TaskType: "local", Enabled: true, Schedule: "@hourly", Timeout: "1h", NextRun: int64Pointer(now.Add(time.Hour).Unix())},
		{ID: "disabled", Name: "Disabled", TaskType: "local", Enabled: false, Schedule: "@hourly", Timeout: "1h", NextRun: int64Pointer(now.Add(-time.Minute).Unix())},
		{ID: "leased", Name: "Leased", TaskType: "local", Enabled: true, Schedule: "@hourly", Timeout: "1h", NextRun: int64Pointer(now.Add(-time.Minute).Unix()), LockedBy: stringPointer("another-node"), LockedAt: int64Pointer(now.Unix())},
	} {
		if err := db.Create(&state).Error; err != nil {
			t.Fatal(err)
		}
	}
	s := New(&config.Config{Scheduler: config.SchedulerConfig{Timezone: "UTC", NodeID: "node-one"}}, db, nil)
	var dueRuns atomic.Int32
	for _, id := range []string{"due", "future", "disabled", "leased"} {
		s.tasks[id] = registeredTask{name: id, schedule: "@hourly", taskType: "local", enabled: id != "disabled", timeout: "1h", run: func(context.Context) error {
			if id == "due" {
				dueRuns.Add(1)
			}
			return nil
		}}
		s.next[id] = now
	}
	s.next["future"] = now.Add(time.Hour)
	s.runDue(context.Background(), now)
	s.wg.Wait()
	if got := dueRuns.Load(); got != 1 {
		t.Fatalf("due task executions=%d, want 1", got)
	}
	for _, check := range []struct {
		id     string
		status string
		runs   uint64
	}{{"due", "success", 1}, {"future", "", 0}, {"disabled", "", 0}, {"leased", "", 0}} {
		var state model.SchedulerTask
		if err := db.First(&state, "id = ?", check.id).Error; err != nil {
			t.Fatal(err)
		}
		status := ""
		if state.LastStatus != nil {
			status = *state.LastStatus
		}
		if status != check.status || state.RunCount != check.runs {
			t.Errorf("task %q status=%q runs=%d, want status=%q runs=%d", check.id, status, state.RunCount, check.status, check.runs)
		}
	}
	var leased model.SchedulerTask
	if err := db.First(&leased, "id = ?", "leased").Error; err != nil {
		t.Fatal(err)
	}
	if leased.LockedBy == nil || *leased.LockedBy != "another-node" {
		t.Fatalf("unclaimed task lease changed: %+v", leased)
	}
}

func TestExecuteRetriesThenPersistsSuccess(t *testing.T) {
	db := schedulerCoverageDB(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	state := model.SchedulerTask{ID: "retry", Name: "Retry", TaskType: "local", Enabled: true, Schedule: "@hourly", Timeout: "1h"}
	if err := db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	s := New(nil, db, nil)
	if !s.claim(state.ID, registeredTask{timeout: "1h"}, time.Now(), false) {
		t.Fatal("could not acquire task lease")
	}
	var attempts atomic.Int32
	s.wg.Add(1)
	s.execute(context.Background(), state.ID, registeredTask{taskType: "local", retryOnFail: true, retryDelay: "1ms", timeout: "1h", run: func(context.Context) error {
		if attempts.Add(1) < 3 {
			return errors.New("temporary failure")
		}
		return nil
	}})
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempt count=%d, want 3", got)
	}
	var updated model.SchedulerTask
	if err := db.First(&updated, "id = ?", state.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updated.LastStatus == nil || *updated.LastStatus != "success" || updated.RunCount != 1 || updated.FailCount != 0 || updated.LastError != nil || updated.LockedBy != nil {
		t.Fatalf("successful retry state = %+v", updated)
	}
	var history []model.SchedulerHistory
	if err := db.Where("task_id = ?", state.ID).Find(&history).Error; err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].Status != "success" {
		t.Fatalf("successful retry history = %+v", history)
	}
}

func TestExecuteTimeoutPersistsFailure(t *testing.T) {
	db := schedulerCoverageDB(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	state := model.SchedulerTask{ID: "timeout", Name: "Timeout", TaskType: "local", Enabled: true, Schedule: "@hourly", Timeout: "1h"}
	if err := db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	s := New(nil, db, nil)
	task := registeredTask{taskType: "local", timeout: "10ms", run: func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}}
	if !s.claim(state.ID, task, time.Now(), false) {
		t.Fatal("could not acquire task lease")
	}
	s.wg.Add(1)
	s.execute(context.Background(), state.ID, task)
	var updated model.SchedulerTask
	if err := db.First(&updated, "id = ?", state.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updated.LastStatus == nil || *updated.LastStatus != "failed" || updated.FailCount != 1 || updated.LastError == nil || !strings.Contains(*updated.LastError, context.DeadlineExceeded.Error()) {
		t.Fatalf("timeout state = %+v", updated)
	}
}

func TestTaskSettingsReturnDatabaseErrors(t *testing.T) {
	db := schedulerCoverageDB(t)
	s := New(nil, db, nil)
	if err := s.Register("job", "Job", "@hourly", "local", true, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&model.SchedulerTask{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TaskSettings(); err == nil {
		t.Fatal("task settings read succeeded after its table was dropped")
	}
	if _, err := s.TaskSettingsByID("job"); err == nil {
		t.Fatal("task lookup succeeded after its table was dropped")
	}
	if err := s.UpdateTaskConfiguration("job", "@every 1m", false, "", "1h", nil); err == nil {
		t.Fatal("task settings update succeeded after its table was dropped")
	}
	if err := s.SetTaskEnabled("job", false); err == nil {
		t.Fatal("task enablement update succeeded after its table was dropped")
	}
}

func TestStopCancelsRunningTaskAndPersistsInterruptedStatus(t *testing.T) {
	db := schedulerCoverageDB(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	s := New(nil, db, nil)
	started := make(chan struct{})
	if err := s.Register("shutdown", "Shutdown", "@hourly", "local", true, func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	s.Start()
	task := s.tasks["shutdown"]
	if !s.claim("shutdown", task, time.Now(), false) {
		s.Stop()
		t.Fatal("could not acquire task lease")
	}
	s.wg.Add(1)
	go s.execute(s.ctx, "shutdown", task)
	select {
	case <-started:
	case <-time.After(time.Second):
		s.Stop()
		t.Fatal("task did not start")
	}
	s.Stop()
	var updated model.SchedulerTask
	if err := db.First(&updated, "id = ?", "shutdown").Error; err != nil {
		t.Fatal(err)
	}
	if updated.LastStatus == nil || *updated.LastStatus != "interrupted" || updated.LockedBy != nil || updated.LockedAt != nil {
		t.Fatalf("task state after Stop = %+v", updated)
	}
	var history model.SchedulerHistory
	if err := db.First(&history, "task_id = ?", "shutdown").Error; err != nil {
		t.Fatal(err)
	}
	if history.Status != "interrupted" || history.Error == nil || !strings.Contains(*history.Error, context.Canceled.Error()) {
		t.Fatalf("task history after Stop = %+v", history)
	}
}

func TestMarkInterruptedRecoversStaleRunningTask(t *testing.T) {
	db := schedulerCoverageDB(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	lockedAt := time.Now().Add(-time.Minute).Unix()
	state := model.SchedulerTask{ID: "stale", Name: "Stale", TaskType: "local", Enabled: true, Schedule: "@hourly", LastStatus: stringPointer("running"), LockedBy: stringPointer("node-one"), LockedAt: &lockedAt}
	if err := db.Create(&state).Error; err != nil {
		t.Fatal(err)
	}
	s := New(&config.Config{Scheduler: config.SchedulerConfig{NodeID: "node-one"}}, db, nil)
	s.markInterrupted()
	var updated model.SchedulerTask
	if err := db.First(&updated, "id = ?", state.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updated.LastStatus == nil || *updated.LastStatus != "interrupted" || updated.LockedBy != nil || updated.LockedAt != nil || updated.LastError == nil {
		t.Fatalf("recovered stale task state = %+v", updated)
	}
	var history model.SchedulerHistory
	if err := db.First(&history, "task_id = ?", state.ID).Error; err != nil {
		t.Fatal(err)
	}
	if history.Status != "interrupted" || history.DurationMS == nil || *history.DurationMS < 0 {
		t.Fatalf("recovered stale task history = %+v", history)
	}
	var audit model.AuditLog
	if err := db.Where("action = ?", "scheduler.task.interrupted").First(&audit).Error; err != nil {
		t.Fatalf("interruption audit entry missing: %v", err)
	}
}
