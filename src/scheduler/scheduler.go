package scheduler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/securitykey"
	"github.com/webappsgo/casreg/src/storage"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const pollInterval = time.Second
const shutdownTimeout = 30 * time.Second
const defaultTimezone = "America/New_York"

// Task is an executable scheduled operation.
type Task func(context.Context) error

// Scheduler manages persistent scheduled tasks.
type Scheduler struct {
	cfg              *config.Config
	db               *gorm.DB
	storage          interface{}
	logger           *slog.Logger
	logFile          *os.File
	mu               sync.Mutex
	tasks            map[string]registeredTask
	active           map[string]bool
	next             map[string]time.Time
	cancel           context.CancelFunc
	ctx              context.Context
	wg               sync.WaitGroup
	observer         TaskObserver
	running          atomic.Bool
	heartbeat        atomic.Int64
	shortestInterval time.Duration
	location         *time.Location
	catchUpWindow    time.Duration
	nodeID           string
	clusterMode      bool
	clusterRemoved   func() error
}

// TaskObserver receives bounded scheduled task execution metrics.
type TaskObserver interface {
	RecordSchedulerTaskStarted(taskID string)
	RecordSchedulerTask(taskID, status string, duration time.Duration)
}

type registeredTask struct {
	name        string
	schedule    string
	taskType    string
	enabled     bool
	retryOnFail bool
	retryDelay  string
	timeout     string
	run         Task
}

// SetObserver attaches a metrics observer before Start.
func (s *Scheduler) SetObserver(observer TaskObserver) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observer = observer
}

// SetClusterRemovedHandler installs the node-local cleanup invoked when its row is gone.
func (s *Scheduler) SetClusterRemovedHandler(handler func() error) {
	s.mu.Lock()
	s.clusterRemoved = handler
	s.mu.Unlock()
}

// New creates a scheduler. Database state is persisted when db is a GORM handle.
func New(cfg *config.Config, db interface{}, storage interface{}) *Scheduler {
	gormDB, _ := db.(*gorm.DB)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	location, _ := time.LoadLocation(defaultTimezone)
	if location == nil {
		location = time.UTC
	}
	catchUpWindow := time.Hour
	nodeID := "standalone"
	clusterMode := false
	timezoneIssue := ""
	timezoneFallback := ""
	if cfg != nil {
		if timezone := strings.TrimSpace(cfg.Scheduler.Timezone); timezone != "" {
			configured, err := time.LoadLocation(timezone)
			if err == nil {
				location = configured
			} else if fallback, fallbackErr := time.LoadLocation(defaultTimezone); fallbackErr == nil {
				location = fallback
				timezoneIssue, timezoneFallback = timezone, defaultTimezone
			} else {
				location = time.UTC
				timezoneIssue, timezoneFallback = timezone, "UTC"
			}
		}
		if cfg.Scheduler.CatchUpWindow > 0 {
			catchUpWindow = cfg.Scheduler.CatchUpWindow
		}
		if cfg.Scheduler.NodeID != "" {
			nodeID = cfg.Scheduler.NodeID
		}
		clusterMode = cfg.Scheduler.ClusterMode
	}
	s := &Scheduler{cfg: cfg, db: gormDB, storage: storage, logger: logger, tasks: make(map[string]registeredTask), active: make(map[string]bool), next: make(map[string]time.Time), location: location, catchUpWindow: catchUpWindow, nodeID: nodeID, clusterMode: clusterMode}
	if cfg != nil && (cfg.LogDir != "" || cfg.ConfigDir != "") {
		logDir := cfg.LogDir
		if logDir == "" {
			logDir = filepath.Join(cfg.ConfigDir, "logs")
		}
		if os.MkdirAll(logDir, 0o750) == nil {
			if file, err := os.OpenFile(filepath.Join(logDir, "scheduler.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
				s.logFile = file
				s.logger = slog.New(slog.NewTextHandler(file, nil))
			}
		}
	}
	if timezoneIssue != "" {
		s.logger.Warn("invalid scheduler timezone; using fallback", "key", "server.scheduler.timezone", "configured", timezoneIssue, "fallback", timezoneFallback)
	}
	return s
}

// Register adds or replaces a named task before or while the scheduler runs.
func (s *Scheduler) Register(id, name, schedule, taskType string, enabled bool, run Task) error {
	id = strings.TrimSpace(id)
	if id == "" || run == nil {
		return fmt.Errorf("task id and function are required")
	}
	if taskType != "global" && taskType != "local" {
		return fmt.Errorf("task %q has invalid type %q", id, taskType)
	}
	if configured, ok := s.schedulerTaskConfig(id); ok {
		if configured.Schedule != "" {
			schedule = configured.Schedule
		}
		enabled = configured.Enabled
		if !enabled && nonSkippableTask(id) {
			enabled = true
		}
	}
	if _, err := s.nextOccurrence(schedule, time.Now()); err != nil {
		return fmt.Errorf("task %q: %w", id, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return fmt.Errorf("tasks cannot be registered after scheduler start")
	}
	registered := registeredTask{name: name, schedule: schedule, taskType: taskType, enabled: enabled, retryDelay: "5m", timeout: "1h", run: run}
	if configured, ok := s.schedulerTaskConfig(id); ok {
		registered.retryOnFail = configured.RetryOnFail
		if configured.RetryDelay != "" {
			registered.retryDelay = configured.RetryDelay
		}
		if configured.Timeout != "" {
			registered.timeout = configured.Timeout
		}
	}
	s.tasks[id] = registered
	s.recalculateShortestIntervalLocked()
	return nil
}

func (s *Scheduler) recalculateShortestIntervalLocked() {
	s.shortestInterval = 0
	for _, task := range s.tasks {
		interval := scheduleInterval(task.schedule)
		if s.shortestInterval == 0 || interval < s.shortestInterval {
			s.shortestInterval = interval
		}
	}
}

func (s *Scheduler) schedulerTaskConfig(id string) (config.SchedulerTaskConfig, bool) {
	if s.cfg == nil || s.cfg.Scheduler.Tasks == nil {
		return config.SchedulerTaskConfig{}, false
	}
	value, ok := s.cfg.Scheduler.Tasks[id]
	return value, ok
}

func (s *Scheduler) nextOccurrence(schedule string, after time.Time) (time.Time, error) {
	location := s.location
	if location == nil {
		location = after.Location()
	}
	return nextOccurrenceIn(schedule, after, location)
}

func (s *Scheduler) stateID(id string, task registeredTask) string {
	if s.clusterMode && task.taskType == "local" {
		return id + "@" + s.nodeID
	}
	return id
}

// TaskSettings returns persisted scheduler task records in stable ID order.
func (s *Scheduler) TaskSettings() ([]model.SchedulerTask, error) {
	if s.db == nil {
		return nil, fmt.Errorf("scheduler database is unavailable")
	}
	s.mu.Lock()
	registered := make(map[string]struct{}, len(s.tasks))
	for id, task := range s.tasks {
		registered[s.stateID(id, task)] = struct{}{}
	}
	s.mu.Unlock()
	var tasks []model.SchedulerTask
	if err := s.db.Order("id ASC").Find(&tasks).Error; err != nil {
		return nil, err
	}
	active := tasks[:0]
	for _, task := range tasks {
		if _, ok := registered[task.ID]; ok {
			active = append(active, task)
		}
	}
	return active, nil
}

// TaskSettingsByID returns the persisted settings for one task.
func (s *Scheduler) TaskSettingsByID(id string) (model.SchedulerTask, error) {
	var task model.SchedulerTask
	if s.db == nil {
		return task, fmt.Errorf("scheduler database is unavailable")
	}
	s.mu.Lock()
	canonicalID, registeredTask, registered := s.registeredTaskForStateID(id)
	s.mu.Unlock()
	if !registered {
		return task, gorm.ErrRecordNotFound
	}
	err := s.db.First(&task, "id = ?", s.stateID(canonicalID, registeredTask)).Error
	return task, err
}

func (s *Scheduler) registeredTaskForStateID(id string) (string, registeredTask, bool) {
	if task, ok := s.tasks[id]; ok {
		return id, task, true
	}
	for taskID, task := range s.tasks {
		if s.stateID(taskID, task) == id {
			return taskID, task, true
		}
	}
	return "", registeredTask{}, false
}

// UpdateTaskSettings persists schedule and retry settings and applies them to
// the live task when the task is registered.
func (s *Scheduler) UpdateTaskSettings(id, schedule string, retryOnFail bool, retryDelay, timeout string) error {
	return s.UpdateTaskConfiguration(id, schedule, retryOnFail, retryDelay, timeout, nil)
}

// UpdateTaskConfiguration atomically persists settings and an optional enabled
// state change before applying them to the live task.
func (s *Scheduler) UpdateTaskConfiguration(id, schedule string, retryOnFail bool, retryDelay, timeout string, enabled *bool) error {
	if s.db == nil {
		return fmt.Errorf("scheduler database is unavailable")
	}
	if retryOnFail || retryDelay != "" {
		if delay, err := time.ParseDuration(retryDelay); err != nil || delay <= 0 {
			return fmt.Errorf("retry delay must be a positive duration")
		}
	}
	if duration, err := time.ParseDuration(timeout); err != nil || duration <= 0 {
		return fmt.Errorf("timeout must be a positive duration")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	canonicalID, task, exists := s.registeredTaskForStateID(id)
	if !exists {
		return gorm.ErrRecordNotFound
	}
	if _, err := s.nextOccurrence(schedule, time.Now()); err != nil {
		return fmt.Errorf("invalid task schedule: %w", err)
	}
	stateID := s.stateID(canonicalID, task)
	var persisted model.SchedulerTask
	if err := s.db.First(&persisted, "id = ?", stateID).Error; err != nil {
		return err
	}
	if enabled != nil && !*enabled && nonSkippableTask(canonicalID) {
		return fmt.Errorf("task %q cannot be disabled", canonicalID)
	}
	if enabled != nil {
		persisted.Enabled = *enabled
	}
	updates := map[string]interface{}{
		"schedule": schedule, "retry_on_fail": retryOnFail, "retry_delay": retryDelay, "timeout": timeout,
	}
	if enabled != nil {
		updates["enabled"] = *enabled
	}
	var upcoming *int64
	if persisted.Enabled {
		next, err := s.nextOccurrence(schedule, time.Now())
		if err != nil {
			return err
		}
		upcoming = int64Pointer(next.Unix())
	}
	updates["next_run"] = upcoming
	if err := s.db.Model(&model.SchedulerTask{}).Where("id = ?", stateID).Updates(updates).Error; err != nil {
		return err
	}
	if exists {
		task.schedule, task.retryOnFail, task.retryDelay, task.timeout = schedule, retryOnFail, retryDelay, timeout
		if enabled != nil {
			task.enabled = *enabled
		}
		s.tasks[canonicalID] = task
		if task.enabled {
			s.next[canonicalID] = time.Unix(*upcoming, 0)
		} else {
			delete(s.next, canonicalID)
		}
		s.recalculateShortestIntervalLocked()
	}
	return nil
}

// SetTaskEnabled changes a task's enabled state in persistence and in the
// running scheduler. Core safety tasks cannot be disabled.
func (s *Scheduler) SetTaskEnabled(id string, enabled bool) error {
	if s.db == nil {
		return fmt.Errorf("scheduler database is unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	canonicalID, task, registered := s.registeredTaskForStateID(id)
	if !registered {
		return gorm.ErrRecordNotFound
	}
	if !enabled && nonSkippableTask(canonicalID) {
		return fmt.Errorf("task %q cannot be disabled", canonicalID)
	}
	var nextRun *int64
	stateID := s.stateID(canonicalID, task)
	if enabled {
		next, err := s.nextOccurrence(task.schedule, time.Now())
		if err != nil {
			return err
		}
		nextRun = int64Pointer(next.Unix())
	}
	result := s.db.Model(&model.SchedulerTask{}).Where("id = ?", stateID).Updates(map[string]interface{}{"enabled": enabled, "next_run": nextRun})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	task.enabled = enabled
	s.tasks[canonicalID] = task
	if enabled {
		s.next[canonicalID] = time.Unix(*nextRun, 0)
	} else {
		delete(s.next, canonicalID)
	}
	return nil
}

// RunTaskNow starts one registered task immediately and records its result
// through the same execution path used by scheduled runs.
func (s *Scheduler) RunTaskNow(id string) error {
	s.mu.Lock()
	canonicalID, task, ok := s.registeredTaskForStateID(id)
	if !ok {
		s.mu.Unlock()
		return gorm.ErrRecordNotFound
	}
	if !task.enabled {
		s.mu.Unlock()
		return fmt.Errorf("task %q is disabled", id)
	}
	if !s.running.Load() {
		s.mu.Unlock()
		return fmt.Errorf("scheduler is not running")
	}
	if s.db == nil {
		s.mu.Unlock()
		return fmt.Errorf("scheduler database is unavailable")
	}
	if s.clusterMode && task.taskType == "global" && !s.isCurrentPrimary() {
		s.mu.Unlock()
		return fmt.Errorf("task %q can run only on the current cluster primary", id)
	}
	if s.active[canonicalID] {
		s.mu.Unlock()
		return fmt.Errorf("task %q is already running", id)
	}
	ctx := s.ctx
	s.wg.Add(1)
	s.mu.Unlock()
	if !s.claim(canonicalID, task, time.Now(), false) {
		s.wg.Done()
		return fmt.Errorf("task %q is already running on this node or another cluster node", canonicalID)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	go s.execute(ctx, canonicalID, task)
	return nil
}

func nonSkippableTask(id string) bool {
	switch id {
	case "ssl_renewal", "security_cleanup", "keyserver_retry", "session_cleanup", "privacy_request_worker", "privacy_request_cleanup", "ip_block_cleanup", "token_cleanup", "healthcheck_self", "health_probe", "tor_health", "i2p_health", "cluster_heartbeat", "cluster_prune":
		return true
	default:
		return false
	}
}

// TaskCanBeDisabled reports whether the task ID is marked skippable by AI.md.
func TaskCanBeDisabled(id string) bool {
	id, _, _ = strings.Cut(id, "@")
	return !nonSkippableTask(id)
}

// Healthy reports whether the scheduler is running and its loop heartbeat is
// newer than twice the shortest registered task interval.
func (s *Scheduler) Healthy() bool {
	if !s.running.Load() {
		return false
	}
	last := s.heartbeat.Load()
	if last == 0 {
		return false
	}
	s.mu.Lock()
	interval := s.shortestInterval
	s.mu.Unlock()
	if interval <= 0 {
		interval = time.Minute
	}
	return time.Since(time.Unix(0, last)) <= 2*interval
}

func (s *Scheduler) isCurrentPrimary() bool {
	if !s.clusterMode {
		return true
	}
	primaryID, err := model.ClusterPrimaryNodeID(s.db)
	return err == nil && primaryID != "" && primaryID == s.nodeID
}

// RegisterCoreTasks wires built-in database-backed maintenance tasks.
func (s *Scheduler) RegisterCoreTasks() error {
	if s.db == nil {
		return fmt.Errorf("scheduler database is required for core tasks")
	}
	if err := s.registerSecurityCleanupTask(); err != nil {
		return fmt.Errorf("register security cleanup task: %w", err)
	}
	if err := s.Register("keyserver_retry", "Security keyserver publication retries", "@every 1m", "local", true, func(context.Context) error {
		if s.cfg == nil {
			return nil
		}
		keys, err := securitykey.NewManager(s.cfg, s.db)
		if err != nil {
			return fmt.Errorf("initialize security key manager: %w", err)
		}
		return keys.RetryKeyservers(time.Now().UTC())
	}); err != nil {
		return fmt.Errorf("register keyserver retry task: %w", err)
	}
	if err := s.Register("storage_garbage_collection", "Storage garbage collection", "@every 1m", "global", true, func(ctx context.Context) error {
		store, ok := s.storage.(storage.Storage)
		if !ok || store == nil {
			return fmt.Errorf("storage backend is unavailable")
		}
		return runStorageGarbageCollections(ctx, s.db, store)
	}); err != nil {
		return err
	}
	if err := s.Register("session_cleanup", "Expired session cleanup", "@every 15m", "local", true, func(context.Context) error {
		now := time.Now().UTC()
		return s.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("expires_at <= ?", now).Delete(&model.UserSession{}).Error; err != nil {
				return fmt.Errorf("remove expired user sessions: %w", err)
			}
			if err := tx.Where("expires_at <= ?", now).Delete(&model.AdminSession{}).Error; err != nil {
				return fmt.Errorf("remove expired administrator sessions: %w", err)
			}
			return nil
		})
	}); err != nil {
		return err
	}
	if err := s.Register("privacy_request_worker", "Privacy request worker", "@every 1m", "global", true, func(ctx context.Context) error {
		if s.cfg == nil || s.cfg.DataDir == "" {
			return fmt.Errorf("privacy export data directory is unavailable")
		}
		key, err := base64.StdEncoding.DecodeString(s.cfg.Security.EncryptionKey)
		if err != nil || len(key) != 32 {
			return fmt.Errorf("privacy export encryption key is unavailable")
		}
		readAvatar, cleanupAvatar := privacyAvatarHandlers(s.storage)
		cleanupAttachment := privacyAttachmentHandler(s.storage)
		_, err = model.RunPrivacyRequest(s.db, filepath.Join(s.cfg.DataDir, "privacy", "exports"), key, s.nodeID, time.Now().UTC(), readAvatar, cleanupAvatar, cleanupAttachment)
		return err
	}); err != nil {
		return err
	}
	if err := s.Register("privacy_request_cleanup", "Privacy request retention cleanup", "0 3 * * *", "global", true, func(context.Context) error {
		return model.CleanupPrivacyRequests(s.db, time.Now().UTC())
	}); err != nil {
		return err
	}
	if err := s.Register("ip_block_cleanup", "Expired IP block cleanup", "@every 1m", "global", true, func(context.Context) error {
		now := time.Now().UTC()
		return s.db.Model(&model.IPBlock{}).Where("released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?", now).Update("released_at", now).Error
	}); err != nil {
		return err
	}
	if err := s.Register("support_sla", "Support ticket SLA processing", "@every 1m", "global", true, func(context.Context) error {
		return model.ProcessSupportSLA(s.db, time.Now().UTC())
	}); err != nil {
		return err
	}
	chatTimeout := 15
	if s.cfg != nil && s.cfg.Support.ChatTimeoutMin > 0 {
		chatTimeout = s.cfg.Support.ChatTimeoutMin
	}
	if err := s.Register("support_chat_cleanup", "Inactive support chat cleanup", "@every 1m", "global", true, func(context.Context) error {
		return model.ProcessSupportChatTimeouts(s.db, time.Now().UTC(), chatTimeout)
	}); err != nil {
		return err
	}
	agentInactivity := 15
	if s.cfg != nil && s.cfg.Support.AgentInactivityMin > 0 {
		agentInactivity = s.cfg.Support.AgentInactivityMin
	}
	if err := s.Register("support_agent_presence", "Support agent presence cleanup", "@every 1m", "global", true, func(context.Context) error {
		inactiveBefore := time.Now().UTC().Add(-time.Duration(agentInactivity) * time.Minute)
		return s.db.Model(&model.SupportAgentProfile{}).Where("availability = ? AND last_activity < ?", "available", inactiveBefore).Update("availability", "away").Error
	}); err != nil {
		return err
	}
	if err := s.Register("token_cleanup", "Expired token cleanup", "@every 15m", "local", true, func(context.Context) error {
		now := time.Now().UTC()
		if err := s.db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("expires_at IS NOT NULL AND expires_at <= ?", now).Delete(&model.Token{}).Error; err != nil {
				return fmt.Errorf("remove expired user tokens: %w", err)
			}
			if err := tx.Where("expires_at IS NOT NULL AND expires_at <= ?", now).Delete(&model.ServerAdminAPIToken{}).Error; err != nil {
				return fmt.Errorf("remove expired administrator tokens: %w", err)
			}
			nowUnix := now.Unix()
			if err := tx.Where("expires_at <= ? OR used_at IS NOT NULL", nowUnix).Delete(&model.WebAuthnChallenge{}).Error; err != nil {
				return fmt.Errorf("remove expired WebAuthn challenges: %w", err)
			}
			if err := tx.Where("expires_at <= ?", now).Delete(&model.CaptchaChallenge{}).Error; err != nil {
				return fmt.Errorf("remove expired simple captcha challenges: %w", err)
			}
			if err := tx.Where("expires_at <= ? OR used_at IS NOT NULL", nowUnix).Delete(&model.ReauthProof{}).Error; err != nil {
				return fmt.Errorf("remove expired reauthentication proofs: %w", err)
			}
			if err := tx.Where("state != ? AND pending_expires_at IS NOT NULL AND pending_expires_at <= ?", "active", nowUnix).Delete(&model.TOTPSecret{}).Error; err != nil {
				return fmt.Errorf("remove expired pending TOTP secrets: %w", err)
			}
			if err := tx.Where("state = ? AND pending_expires_at IS NOT NULL AND pending_expires_at <= ?", "pending_ack", nowUnix).Delete(&model.Passkey{}).Error; err != nil {
				return fmt.Errorf("remove expired pending passkeys: %w", err)
			}
			if err := tx.Where("expires_at <= ?", now).Delete(&model.TOTPEnrollment{}).Error; err != nil {
				return fmt.Errorf("remove expired TOTP enrollments: %w", err)
			}
			if err := tx.Where("expires_at <= ?", now).Delete(&model.PendingPasskey{}).Error; err != nil {
				return fmt.Errorf("remove expired pending passkey records: %w", err)
			}
			if err := tx.Where("expires_at <= ? OR used_at IS NOT NULL", nowUnix).Delete(&model.RecoveryAcknowledgement{}).Error; err != nil {
				return fmt.Errorf("remove expired recovery-key acknowledgements: %w", err)
			}
			if err := tx.Where("state = ? AND created_at <= ?", "pending_ack", now.Add(-15*time.Minute).Unix()).Delete(&model.RecoveryKey{}).Error; err != nil {
				return fmt.Errorf("remove expired pending recovery keys: %w", err)
			}
			return nil
		}); err != nil {
			return err
		}
		if s.cfg == nil || strings.TrimSpace(s.cfg.DataDir) == "" {
			return nil
		}
		return model.ProcessOrganizationAuditExports(s.db, s.cfg.DataDir, now)
	}); err != nil {
		return err
	}
	if s.clusterMode {
		if err := s.Register("cluster_heartbeat", "Cluster node heartbeat", "@every 30s", "local", true, s.writeClusterHeartbeat); err != nil {
			return err
		}
		return s.Register("cluster_prune", "Prune inactive cluster nodes", "@every 1m", "global", true, func(context.Context) error {
			if s.cfg == nil || s.cfg.Scheduler.ClusterPruneAfter < 0 {
				return fmt.Errorf("cluster prune threshold is invalid")
			}
			primaryID, err := model.ClusterPrimaryNodeID(s.db)
			if err != nil {
				return fmt.Errorf("read cluster primary: %w", err)
			}
			if primaryID == "" || primaryID != s.nodeID {
				return nil
			}
			_, err = model.PruneClusterNodes(s.db, primaryID, s.cfg.Scheduler.ClusterPruneAfter, time.Now().UTC())
			return err
		})
	}
	return nil
}

func runStorageGarbageCollections(ctx context.Context, db *gorm.DB, store storage.Storage) error {
	var operations []model.StorageGarbageCollection
	if err := db.Where("status = ?", "queued").Order("created_at ASC, id ASC").Limit(10).Find(&operations).Error; err != nil {
		return fmt.Errorf("load queued storage garbage collections: %w", err)
	}
	var firstErr error
	for _, operation := range operations {
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now().UTC()
		claimed := db.Model(&model.StorageGarbageCollection{}).Where("id = ? AND status = ?", operation.ID, "queued").Updates(map[string]any{"status": "running", "started_at": now})
		if claimed.Error != nil {
			if firstErr == nil {
				firstErr = claimed.Error
			}
			continue
		}
		if claimed.RowsAffected != 1 {
			continue
		}
		if err := runStorageGarbageCollection(ctx, db, store, operation.ID); err != nil {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func runStorageGarbageCollection(ctx context.Context, db *gorm.DB, store storage.Storage, operationID string) error {
	var maxID uint
	if err := db.Model(&model.Blob{}).Select("COALESCE(MAX(id), 0)").Scan(&maxID).Error; err != nil {
		return finishStorageGC(db, operationID, "failed", err.Error())
	}
	var afterID uint
	for {
		if err := ctx.Err(); err != nil {
			return finishStorageGC(db, operationID, "failed", "operation canceled")
		}
		var ids []uint
		if err := db.Model(&model.Blob{}).Where("id > ? AND id <= ? AND ref_count <= 0", afterID, maxID).Order("id ASC").Limit(250).Pluck("id", &ids).Error; err != nil {
			return finishStorageGC(db, operationID, "failed", "eligible blobs could not be listed")
		}
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			afterID = id
			var reclaimed int64
			deleted, err := deleteUnreferencedBlob(db, store, id, &reclaimed)
			if err != nil {
				_ = db.Model(&model.StorageGarbageCollection{}).Where("id = ?", operationID).Updates(map[string]any{"scanned_blobs": gorm.Expr("scanned_blobs + 1")}).Error
				return finishStorageGC(db, operationID, "failed", "an unreferenced blob could not be deleted")
			}
			updates := map[string]any{"scanned_blobs": gorm.Expr("scanned_blobs + 1")}
			if deleted {
				updates["deleted_blobs"] = gorm.Expr("deleted_blobs + 1")
				updates["reclaimed_bytes"] = gorm.Expr("reclaimed_bytes + ?", reclaimed)
			}
			if err := db.Model(&model.StorageGarbageCollection{}).Where("id = ? AND status = ?", operationID, "running").Updates(updates).Error; err != nil {
				return finishStorageGC(db, operationID, "failed", "operation progress could not be saved")
			}
		}
	}
	return finishStorageGC(db, operationID, "completed", "")
}

func deleteUnreferencedBlob(db *gorm.DB, store storage.Storage, id uint, reclaimed *int64) (bool, error) {
	deleted := false
	err := db.Transaction(func(tx *gorm.DB) error {
		var blob model.Blob
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&blob, id).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				return nil
			}
			return err
		}
		if blob.RefCount > 0 {
			return nil
		}
		var registry model.Registry
		if err := tx.Select("id", "name").First(&registry, blob.RegistryID).Error; err != nil {
			return err
		}
		var repository model.Repository
		if err := tx.Select("id", "name").First(&repository, blob.RepositoryID).Error; err != nil {
			return err
		}
		if err := tx.Unscoped().Delete(&blob).Error; err != nil {
			return err
		}
		if err := store.Delete(registry.Name, repository.Name, blob.Digest); err != nil {
			return err
		}
		*reclaimed = blob.Size
		deleted = true
		return nil
	})
	return deleted, err
}

func finishStorageGC(db *gorm.DB, operationID, status, message string) error {
	finished := time.Now().UTC()
	updates := map[string]any{"status": status, "finished_at": finished, "error": message}
	if err := db.Model(&model.StorageGarbageCollection{}).Where("id = ? AND status = ?", operationID, "running").Updates(updates).Error; err != nil {
		return fmt.Errorf("finish storage garbage collection: %w", err)
	}
	if status == "failed" {
		return fmt.Errorf("storage garbage collection failed: %s", message)
	}
	return nil
}

func privacyAvatarHandlers(value any) (func(uint, string) (map[string]string, error), func(uint, string) error) {
	store, ok := value.(storage.Storage)
	if !ok || store == nil {
		return nil, nil
	}
	type variant struct {
		Digest string `json:"digest"`
	}
	variantsFor := func(raw string) (map[string]variant, error) {
		variants := map[string]variant{}
		if err := json.Unmarshal([]byte(raw), &variants); err != nil {
			return nil, err
		}
		return variants, nil
	}
	read := func(userID uint, raw string) (map[string]string, error) {
		variants, err := variantsFor(raw)
		if err != nil {
			return nil, err
		}
		content := make(map[string]string, len(variants))
		cache := map[string]string{}
		for name, avatar := range variants {
			if avatar.Digest == "" {
				continue
			}
			if data, ok := cache[avatar.Digest]; ok {
				content[name] = data
				continue
			}
			file, err := store.Get("avatars", fmt.Sprintf("users/%d", userID), avatar.Digest)
			if err != nil {
				return nil, err
			}
			data, readErr := io.ReadAll(io.LimitReader(file, (2<<20)+1))
			closeErr := file.Close()
			if readErr != nil {
				return nil, readErr
			}
			if closeErr != nil {
				return nil, closeErr
			}
			if len(data) > 2<<20 {
				return nil, fmt.Errorf("profile asset exceeds the export limit")
			}
			encoded := base64.StdEncoding.EncodeToString(data)
			cache[avatar.Digest] = encoded
			content[name] = encoded
		}
		return content, nil
	}
	cleanup := func(userID uint, raw string) error {
		variants, err := variantsFor(raw)
		if err != nil {
			return err
		}
		seen := map[string]bool{}
		for name, avatar := range variants {
			if avatar.Digest == "" {
				return fmt.Errorf("avatar variant %q has no storage digest", name)
			}
			if seen[avatar.Digest] {
				continue
			}
			if err := store.Delete("avatars", fmt.Sprintf("users/%d", userID), avatar.Digest); err != nil {
				return err
			}
			seen[avatar.Digest] = true
		}
		return nil
	}
	return read, cleanup
}

func privacyAttachmentHandler(value any) func(uint, string) error {
	store, ok := value.(storage.Storage)
	if !ok || store == nil {
		return nil
	}
	return func(ticketID uint, digest string) error {
		return store.Delete("support", strconv.FormatUint(uint64(ticketID), 10), digest)
	}
}

// Start loads task state and starts the scheduler loop exactly once.
func (s *Scheduler) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.ctx = ctx
	s.heartbeat.Store(time.Now().UnixNano())
	s.running.Store(true)
	if s.clusterMode {
		s.wg.Add(1)
		go func(heartbeatCtx context.Context) {
			defer s.wg.Done()
			if err := s.writeClusterHeartbeat(heartbeatCtx); err != nil {
				s.logger.Warn("initial cluster heartbeat failed", "error", err)
			}
		}(ctx)
	}
	registered := make([]string, 0, len(s.tasks))
	now := time.Now()
	for id, task := range s.tasks {
		if err := s.upsertTask(id, task); err != nil {
			s.logger.Warn("could not persist scheduled task", "task", id, "error", err)
			continue
		}
		stateID := s.stateID(id, task)
		var state model.SchedulerTask
		if s.db != nil {
			if err := s.db.First(&state, "id = ?", stateID).Error; err != nil {
				s.logger.Warn("could not load persisted task settings", "task", id, "error", err)
				continue
			}
			task.enabled, task.schedule = state.Enabled, state.Schedule
			task.retryOnFail, task.retryDelay, task.timeout = state.RetryOnFail, state.RetryDelay, state.Timeout
			if !task.enabled && nonSkippableTask(id) {
				task.enabled = true
				if err := s.db.Model(&model.SchedulerTask{}).Where("id = ?", stateID).Update("enabled", true).Error; err != nil {
					s.logger.Warn("could not restore required task enablement", "task", id, "error", err)
				}
			}
			s.tasks[id] = task
		}
		if !task.enabled {
			delete(s.next, id)
			registered = append(registered, id)
			continue
		}
		next := startupOccurrence(task.schedule, state.NextRun, now, s.catchUpWindow, s.nextOccurrence)
		if next.IsZero() {
			var err error
			next, err = s.nextOccurrence(task.schedule, now)
			if err != nil {
				s.logger.Warn("could not schedule task", "task", id, "error", err)
				continue
			}
		}
		s.next[id] = next
		if s.db != nil && (state.NextRun == nil || !next.Equal(time.Unix(*state.NextRun, 0))) {
			if err := s.db.Model(&model.SchedulerTask{}).Where("id = ?", stateID).Update("next_run", next.Unix()).Error; err != nil {
				s.logger.Warn("could not persist scheduled task next run", "task", id, "error", err)
			}
		}
		registered = append(registered, id)
	}
	s.logger.Info("Scheduler started", "tasks", registered)
	s.wg.Add(1)
	go s.loop(ctx)
}

func startupOccurrence(schedule string, persistedNext *int64, now time.Time, catchUpWindow time.Duration, next func(string, time.Time) (time.Time, error)) time.Time {
	if persistedNext != nil {
		planned := time.Unix(*persistedNext, 0)
		if planned.After(now) || now.Sub(planned) <= catchUpWindow {
			return planned
		}
	}
	upcoming, err := next(schedule, now)
	if err != nil {
		return time.Time{}
	}
	return upcoming
}

// Stop halts scheduling and waits for the loop and running tasks to finish.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	cancel := s.cancel
	s.cancel = nil
	s.ctx = nil
	s.running.Store(false)
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		timer := time.NewTimer(shutdownTimeout)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			s.markInterrupted()
		}
	}
	if s.logFile != nil {
		_ = s.logFile.Close()
		s.logFile = nil
	}
}

func (s *Scheduler) markInterrupted() {
	if s.db == nil {
		return
	}
	var tasks []model.SchedulerTask
	if err := s.db.Where("locked_by = ? AND last_status = ?", s.nodeID, "running").Find(&tasks).Error; err != nil {
		s.logger.Error("could not load scheduler tasks during shutdown", "error", err)
		return
	}
	for _, task := range tasks {
		finished := time.Now().UTC()
		started := finished.Unix()
		if task.LockedAt != nil {
			started = *task.LockedAt
		}
		duration := finished.Sub(time.Unix(started, 0)).Milliseconds()
		message := "scheduler shutdown exceeded 30 seconds"
		interrupted := false
		err := s.db.Transaction(func(tx *gorm.DB) error {
			result := tx.Model(&model.SchedulerTask{}).Where("id = ? AND locked_by = ? AND last_status = ?", task.ID, s.nodeID, "running").Updates(map[string]interface{}{
				"last_run": finished.Unix(), "last_status": "interrupted", "last_error": message, "locked_by": nil, "locked_at": nil,
			})
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 1 {
				return nil
			}
			interrupted = true
			return tx.Create(&model.SchedulerHistory{TaskID: task.ID, StartedAt: started, FinishedAt: int64Pointer(finished.Unix()), Status: "interrupted", Error: stringPointer(message), DurationMS: &duration}).Error
		})
		if err != nil {
			s.logger.Error("could not record interrupted scheduler task", "task", task.ID, "error", err)
		} else if interrupted {
			if err := model.CreateAuditLog(s.db, 0, "scheduler.task.interrupted", model.AuditEntitySystem, 0, task.ID, "Scheduled task was interrupted during shutdown", "", model.AuditCategorySystem); err != nil {
				s.logger.Warn("could not audit interrupted scheduler task", "task", task.ID, "error", err)
			}
		}
	}
}

func (s *Scheduler) loop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.heartbeat.Store(now.UnixNano())
			s.runDue(ctx, now)
		}
	}
}

func (s *Scheduler) runDue(ctx context.Context, now time.Time) {
	s.mu.Lock()
	tasks := make(map[string]registeredTask, len(s.tasks))
	for id, task := range s.tasks {
		tasks[id] = task
	}
	s.mu.Unlock()
	ids := make([]string, 0, len(tasks))
	for id := range tasks {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		s.mu.Lock()
		first, second := s.next[ids[i]], s.next[ids[j]]
		s.mu.Unlock()
		if first.Equal(second) {
			return ids[i] < ids[j]
		}
		return first.Before(second)
	})
	for _, id := range ids {
		task := tasks[id]
		if !task.enabled || ctx.Err() != nil {
			continue
		}
		if s.clusterMode && task.taskType == "global" && !s.isCurrentPrimary() {
			continue
		}
		s.mu.Lock()
		next := s.next[id]
		s.mu.Unlock()
		if next.IsZero() || next.After(now) {
			continue
		}
		if !s.claim(id, task, now, true) {
			continue
		}
		upcoming, err := s.nextOccurrence(task.schedule, now)
		if err != nil {
			continue
		}
		s.mu.Lock()
		s.next[id] = upcoming
		s.mu.Unlock()
		s.wg.Add(1)
		go s.execute(ctx, id, task)
	}
}

func (s *Scheduler) claim(id string, task registeredTask, now time.Time, scheduled bool) bool {
	if s.clusterMode && task.taskType == "global" && !s.isCurrentPrimary() {
		return false
	}
	s.mu.Lock()
	if s.active[id] {
		s.mu.Unlock()
		return false
	}
	s.active[id] = true
	s.mu.Unlock()
	if s.db == nil {
		return true
	}
	stateID := s.stateID(id, task)
	lease := taskLease(task.timeout)
	cutoff := now.Add(-lease).Unix()
	updates := map[string]interface{}{"last_status": "running", "locked_by": s.nodeID, "locked_at": now.Unix()}
	if scheduled {
		next, err := s.nextOccurrence(task.schedule, now)
		if err != nil {
			s.mu.Lock()
			delete(s.active, id)
			s.mu.Unlock()
			return false
		}
		updates["next_run"] = next.Unix()
	}
	result := s.db.Model(&model.SchedulerTask{}).Where("id = ? AND enabled = ? AND (locked_by IS NULL OR locked_at IS NULL OR locked_at <= ?)", stateID, true, cutoff).Updates(updates)
	if result.Error == nil && result.RowsAffected == 1 {
		return true
	}
	s.mu.Lock()
	delete(s.active, id)
	s.mu.Unlock()
	return false
}

func (s *Scheduler) execute(ctx context.Context, id string, task registeredTask) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.active, id)
		s.mu.Unlock()
	}()
	started := time.Now()
	s.mu.Lock()
	observer := s.observer
	s.mu.Unlock()
	if observer != nil {
		observer.RecordSchedulerTaskStarted(id)
	}
	status := "success"
	var taskErr error
	attempts := 0
	taskCtx := ctx
	cancel := func() {}
	if timeout, err := time.ParseDuration(task.timeout); err == nil && timeout > 0 {
		taskCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	for attempt := 0; ; attempt++ {
		attempts = attempt + 1
		taskErr = s.invokeTask(id, taskCtx, task.run)
		if taskErr == nil || !task.retryOnFail || attempt >= 3 {
			break
		}
		delay, err := time.ParseDuration(task.retryDelay)
		if err != nil || delay <= 0 {
			break
		}
		delay *= time.Duration(1 << attempt)
		timer := time.NewTimer(delay)
		select {
		case <-taskCtx.Done():
			if timer.Stop() {
				<-timer.C
			}
			taskErr = taskCtx.Err()
			attempt = 3
		case <-timer.C:
		}
		if taskCtx.Err() != nil {
			break
		}
	}
	cancel()
	if errors.Is(taskErr, context.Canceled) && !s.running.Load() {
		status = "interrupted"
	} else if taskErr != nil {
		status = "failed"
	}
	if taskErr != nil {
		if status == "interrupted" {
			s.logger.Warn("scheduled task interrupted during shutdown", "task", id)
		} else if task.retryOnFail && attempts >= 4 {
			s.logger.Error("scheduled task failed after retries", "task", id, "error", taskErr)
		} else {
			s.logger.Warn("scheduled task failed", "task", id, "error", taskErr)
		}
	} else {
		s.logger.Debug("scheduled task completed", "task", id)
	}
	finished := time.Now()
	s.mu.Lock()
	observer = s.observer
	s.mu.Unlock()
	if observer != nil {
		observer.RecordSchedulerTask(id, status, finished.Sub(started))
	}
	if s.db == nil {
		return
	}
	errText := ""
	if taskErr != nil {
		errText = taskErr.Error()
	}
	duration := finished.Sub(started).Milliseconds()
	stateID := s.stateID(id, task)
	updates := map[string]interface{}{"last_run": finished.Unix(), "last_status": status, "last_error": nil, "locked_by": nil, "locked_at": nil}
	switch status {
	case "failed":
		updates["last_error"] = errText
		updates["fail_count"] = gorm.Expr("fail_count + 1")
	case "success":
		updates["run_count"] = gorm.Expr("run_count + 1")
	}
	if err := s.db.Transaction(func(tx *gorm.DB) error {
		result := tx.Model(&model.SchedulerTask{}).Where("id = ? AND locked_by = ? AND last_status = ?", stateID, s.nodeID, "running").Updates(updates)
		if result.Error != nil {
			return fmt.Errorf("update task state: %w", result.Error)
		}
		if result.RowsAffected != 1 {
			return nil
		}
		if err := tx.Create(&model.SchedulerHistory{TaskID: stateID, StartedAt: started.Unix(), FinishedAt: int64Pointer(finished.Unix()), Status: status, Error: stringPointer(errText), DurationMS: &duration}).Error; err != nil {
			return fmt.Errorf("record task history: %w", err)
		}
		return nil
	}); err != nil {
		s.logger.Error("could not persist scheduled task completion", "task", id, "error", err)
	}
	if status == "failed" && s.cfg != nil && s.cfg.Server.Notifications.SecurityAlerts {
		if err := model.CreateSystemNotification(s.db, "scheduler_failure", "Scheduled task failed", fmt.Sprintf("Task %s failed: %s", id, taskErr), "error"); err != nil {
			s.logger.Warn("could not notify administrators about scheduled task failure", "task", id, "error", err)
		}
	}
	if err := model.CreateAuditLog(s.db, 0, "scheduler.task."+status, model.AuditEntitySystem, 0, id, fmt.Sprintf("Scheduled task %s completed with status %s", id, status), "", model.AuditCategorySystem); err != nil {
		s.logger.Warn("could not audit scheduled task execution", "task", id, "error", err)
	}
}

func (s *Scheduler) invokeTask(id string, ctx context.Context, run Task) (taskErr error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			taskErr = fmt.Errorf("task panic: %v", recovered)
			s.logger.Error("scheduled task panicked", "task", id, "stack", string(debug.Stack()))
		}
	}()
	return run(ctx)
}

func (s *Scheduler) upsertTask(id string, task registeredTask) error {
	if s.db == nil {
		return nil
	}
	var nextRun *int64
	if task.enabled {
		next, err := s.nextOccurrence(task.schedule, time.Now())
		if err != nil {
			return err
		}
		nextRun = int64Pointer(next.Unix())
	}
	stateID := s.stateID(id, task)
	state := model.SchedulerTask{ID: stateID, Name: task.name, TaskType: task.taskType, Enabled: task.enabled, Schedule: task.schedule, RetryOnFail: task.retryOnFail, RetryDelay: task.retryDelay, Timeout: task.timeout, NextRun: nextRun}
	return s.db.Where("id = ?", stateID).Assign(map[string]interface{}{"name": state.Name, "task_type": state.TaskType}).FirstOrCreate(&state).Error
}

func taskLease(timeout string) time.Duration {
	duration, err := time.ParseDuration(timeout)
	if err != nil || duration <= 0 {
		duration = time.Hour
	}
	lease := 2 * duration
	if lease < 10*time.Minute {
		lease = 10 * time.Minute
	}
	return lease
}

func int64Pointer(value int64) *int64 { return &value }

func stringPointer(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func nextOccurrence(schedule string, after time.Time) (time.Time, error) {
	return nextOccurrenceIn(schedule, after, after.Location())
}

func nextOccurrenceIn(schedule string, after time.Time, location *time.Location) (time.Time, error) {
	schedule = strings.TrimSpace(schedule)
	if strings.HasPrefix(schedule, "@every ") {
		interval, err := time.ParseDuration(strings.TrimPrefix(schedule, "@every "))
		if err != nil || interval < 10*time.Second {
			return time.Time{}, fmt.Errorf("invalid interval schedule %q", schedule)
		}
		return after.Add(interval), nil
	}
	var minute, hour, day, month, weekday string
	fields := strings.Fields(schedule)
	if len(fields) != 5 {
		switch schedule {
		case "@hourly":
			fields = []string{"0", "*", "*", "*", "*"}
		case "@daily", "@midnight":
			fields = []string{"0", "0", "*", "*", "*"}
		case "@weekly":
			fields = []string{"0", "0", "*", "*", "0"}
		case "@monthly":
			fields = []string{"0", "0", "1", "*", "*"}
		default:
			return time.Time{}, fmt.Errorf("invalid cron schedule %q", schedule)
		}
	}
	minute, hour, day, month, weekday = fields[0], fields[1], fields[2], fields[3], fields[4]
	for _, field := range []struct {
		expression string
		minimum    int
		maximum    int
	}{{minute, 0, 59}, {hour, 0, 23}, {day, 1, 31}, {month, 1, 12}, {weekday, 0, 7}} {
		if err := validateCronField(field.expression, field.minimum, field.maximum); err != nil {
			return time.Time{}, fmt.Errorf("invalid cron schedule %q: %w", schedule, err)
		}
	}
	afterLocal := after.In(location)
	for i := 1; i <= 60*24*366*5; i++ {
		candidate := after.Truncate(time.Minute).Add(time.Duration(i) * time.Minute).In(location)
		previous := candidate.Add(-time.Minute).In(location)
		_, previousOffset := previous.Zone()
		_, candidateOffset := candidate.Zone()
		if candidateOffset > previousOffset {
			gapMinutes := (candidateOffset - previousOffset) / 60
			previousWall := previous.Hour()*60 + previous.Minute()
			for offset := 1; offset <= gapMinutes; offset++ {
				wall := previousWall + offset
				date := previous
				for wall >= 24*60 {
					date = date.AddDate(0, 0, 1)
					wall -= 24 * 60
				}
				if cronMatches(minute, hour, day, month, weekday, date, wall/60, wall%60) {
					return candidate, nil
				}
			}
		}
		if !sameLocalDate(afterLocal, candidate) || wallTimeAfter(candidate, afterLocal) {
			if cronMatches(minute, hour, day, month, weekday, candidate, candidate.Hour(), int(candidate.Minute())) {
				return candidate, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("cron schedule %q has no occurrence in five years", schedule)
}

func cronMatches(minute, hour, day, month, weekday string, date time.Time, hourValue, minuteValue int) bool {
	dayMatches := matches(day, date.Day(), 1, 31)
	weekdayMatches := matches(weekday, int(date.Weekday()), 0, 7) || (date.Weekday() == time.Sunday && matches(weekday, 7, 0, 7))
	dayRestricted := day != "*"
	weekdayRestricted := weekday != "*"
	calendarMatches := dayMatches && weekdayMatches
	if dayRestricted && weekdayRestricted {
		calendarMatches = dayMatches || weekdayMatches
	}
	return matches(minute, minuteValue, 0, 59) && matches(hour, hourValue, 0, 23) && matches(month, int(date.Month()), 1, 12) && calendarMatches
}

func sameLocalDate(first, second time.Time) bool {
	firstYear, firstMonth, firstDay := first.Date()
	secondYear, secondMonth, secondDay := second.Date()
	return firstYear == secondYear && firstMonth == secondMonth && firstDay == secondDay
}

func wallTimeAfter(first, second time.Time) bool {
	firstValue := first.Hour()*60 + first.Minute()
	secondValue := second.Hour()*60 + second.Minute()
	return firstValue > secondValue
}

func scheduleInterval(schedule string) time.Duration {
	schedule = strings.TrimSpace(schedule)
	if strings.HasPrefix(schedule, "@every ") {
		interval, err := time.ParseDuration(strings.TrimPrefix(schedule, "@every "))
		if err == nil && interval >= 10*time.Second {
			return interval
		}
	}
	return time.Minute
}

func matches(expression string, value, minimum, maximum int) bool {
	for _, part := range strings.Split(expression, ",") {
		step := 1
		base := part
		if strings.Contains(part, "/") {
			pieces := strings.SplitN(part, "/", 2)
			base = pieces[0]
			var err error
			step, err = parseInt(pieces[1])
			if err != nil || step < 1 {
				continue
			}
		}
		start, end := minimum, maximum
		switch {
		case base == "*":
		case strings.Contains(base, "-"):
			pieces := strings.SplitN(base, "-", 2)
			var err error
			start, err = parseInt(pieces[0])
			if err != nil {
				continue
			}
			end, err = parseInt(pieces[1])
			if err != nil {
				continue
			}
		case base != "":
			var err error
			start, err = parseInt(base)
			if err != nil {
				continue
			}
			end = start
		}
		if start < minimum || end > maximum || start > end {
			continue
		}
		if value >= start && value <= end && (value-start)%step == 0 {
			return true
		}
	}
	return false
}

func parseInt(value string) (int, error) {
	return strconv.Atoi(value)
}

func validateCronField(expression string, minimum, maximum int) error {
	if expression == "" {
		return fmt.Errorf("empty field")
	}
	for _, part := range strings.Split(expression, ",") {
		if part == "" {
			return fmt.Errorf("empty list item")
		}
		step := 1
		base := part
		if strings.Contains(part, "/") {
			pieces := strings.Split(part, "/")
			if len(pieces) != 2 {
				return fmt.Errorf("invalid step %q", part)
			}
			parsed, err := parseInt(pieces[1])
			if err != nil || parsed < 1 {
				return fmt.Errorf("invalid step %q", part)
			}
			step, base = parsed, pieces[0]
		}
		start, end := minimum, maximum
		switch {
		case base == "*":
		case strings.Contains(base, "-"):
			pieces := strings.Split(base, "-")
			if len(pieces) != 2 {
				return fmt.Errorf("invalid range %q", part)
			}
			var err error
			start, err = parseInt(pieces[0])
			if err != nil {
				return fmt.Errorf("invalid range %q", part)
			}
			end, err = parseInt(pieces[1])
			if err != nil {
				return fmt.Errorf("invalid range %q", part)
			}
		case base != "":
			var err error
			start, err = parseInt(base)
			if err != nil {
				return fmt.Errorf("invalid value %q", part)
			}
			end = start
		default:
			return fmt.Errorf("invalid field %q", part)
		}
		if start < minimum || end > maximum || start > end || step < 1 {
			return fmt.Errorf("value out of range %q", part)
		}
	}
	return nil
}
