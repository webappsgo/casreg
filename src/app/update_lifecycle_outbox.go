package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/logging"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const maxUpdateLifecycleOutboxSize = 1 << 20
const maxUpdateLifecycleFieldValue = 1024

type updateLifecycleEvent struct {
	ID           string            `json:"id"`
	Action       string            `json:"action,omitempty"`
	Notification string            `json:"notification,omitempty"`
	Fields       map[string]string `json:"fields"`
	CreatedAt    time.Time         `json:"created_at"`
}

type updateLifecycleOutbox struct {
	path string
	mu   sync.Mutex
}

func newUpdateLifecycleOutbox(path string) *updateLifecycleOutbox {
	return &updateLifecycleOutbox{path: path}
}

func updateLifecycleOutboxForExecutable(executable string) (*updateLifecycleOutbox, error) {
	current, err := resolveInstalledBinaryPath(executable)
	if err != nil {
		return nil, err
	}
	return newUpdateLifecycleOutbox(current + ".update-lifecycle.jsonl"), nil
}

func currentUpdateLifecycleOutbox() (*updateLifecycleOutbox, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable for update lifecycle outbox: %w", err)
	}
	return updateLifecycleOutboxForExecutable(executable)
}

func (outbox *updateLifecycleOutbox) hooks() updateLifecycleHooks {
	return updateLifecycleHooks{
		Record: func(action string, fields map[string]string) error {
			return outbox.append(updateLifecycleEvent{Action: action, Fields: fields})
		},
		Notify: func(event string, fields map[string]string) error {
			return outbox.append(updateLifecycleEvent{Notification: event, Fields: fields})
		},
	}
}

func (outbox *updateLifecycleOutbox) append(event updateLifecycleEvent) error {
	outbox.mu.Lock()
	defer outbox.mu.Unlock()
	if event.Action == "" && event.Notification == "" || event.Fields == nil {
		return errors.New("update lifecycle event is incomplete")
	}
	if event.Action != "" && !isUpdateLifecycleAction(event.Action) {
		return errors.New("update lifecycle action is invalid")
	}
	if event.Notification != "" && event.Notification != "update_failed" {
		return errors.New("update lifecycle notification is invalid")
	}
	if err := validateUpdateLifecycleFields(event.Fields); err != nil {
		return err
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}
	var err error
	event.ID, err = model.NewAuditID(event.CreatedAt)
	if err != nil {
		return fmt.Errorf("create update lifecycle event ID: %w", err)
	}
	line, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode update lifecycle event: %w", err)
	}
	line = append(line, '\n')
	if len(line) > maxUpdateLifecycleOutboxSize {
		return errors.New("update lifecycle event exceeds the size limit")
	}
	if err := os.MkdirAll(filepath.Dir(outbox.path), 0o700); err != nil {
		return fmt.Errorf("create update lifecycle directory: %w", err)
	}
	directoryInfo, err := os.Lstat(filepath.Dir(outbox.path))
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("update lifecycle directory must be a real directory")
	}
	if err := validateUpdateLifecycleDirectory(directoryInfo); err != nil {
		return err
	}
	var existing []byte
	info, err := os.Lstat(outbox.path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
			return errors.New("update lifecycle outbox must be a mode-0600 regular file")
		}
		if err := validateUpdateLifecycleOwner(info); err != nil {
			return err
		}
		existing, err = os.ReadFile(outbox.path)
		if err != nil {
			return fmt.Errorf("read update lifecycle outbox: %w", err)
		}
		if len(existing)+len(line) > maxUpdateLifecycleOutboxSize {
			return errors.New("update lifecycle outbox exceeds the size limit")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect update lifecycle outbox: %w", err)
	}
	updated := append(existing, line...)
	temporary, err := os.CreateTemp(filepath.Dir(outbox.path), ".lifecycle-*")
	if err != nil {
		return fmt.Errorf("create update lifecycle outbox replacement: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(updated); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, outbox.path); err != nil {
		return fmt.Errorf("publish update lifecycle outbox: %w", err)
	}
	return syncStagedUpdateDirectory(filepath.Dir(outbox.path))
}

func isUpdateLifecycleAction(action string) bool {
	switch action {
	case "update.applied", "update.installed", "update.rollback_started", "update.rolled_back":
		return true
	default:
		return false
	}
}

func validateUpdateLifecycleFields(fields map[string]string) error {
	if len(fields) == 0 || len(fields) > 8 {
		return errors.New("update lifecycle fields are invalid")
	}
	for key, value := range fields {
		switch key {
		case "previous_version", "attempted_version", "new_version", "version", "failure_stage", "reason":
		default:
			return errors.New("update lifecycle field name is invalid")
		}
		if len(value) > maxUpdateLifecycleFieldValue {
			return errors.New("update lifecycle field value exceeds the size limit")
		}
	}
	return nil
}

func (outbox *updateLifecycleOutbox) read() ([]updateLifecycleEvent, error) {
	directoryInfo, err := os.Lstat(filepath.Dir(outbox.path))
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("update lifecycle directory must be a real directory")
	}
	if err := validateUpdateLifecycleDirectory(directoryInfo); err != nil {
		return nil, err
	}
	info, err := os.Lstat(outbox.path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect update lifecycle outbox: %w", err)
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		return nil, errors.New("update lifecycle outbox must be a mode-0600 regular file")
	}
	if err := validateUpdateLifecycleOwner(info); err != nil {
		return nil, err
	}
	content, err := os.ReadFile(outbox.path)
	if err != nil {
		return nil, fmt.Errorf("read update lifecycle outbox: %w", err)
	}
	if len(content) > maxUpdateLifecycleOutboxSize {
		return nil, errors.New("update lifecycle outbox exceeds the size limit")
	}
	var events []updateLifecycleEvent
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 4096), maxUpdateLifecycleOutboxSize)
	for scanner.Scan() {
		var event updateLifecycleEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			return nil, fmt.Errorf("decode update lifecycle outbox: %w", err)
		}
		if event.ID == "" || event.CreatedAt.IsZero() || event.Fields == nil || (event.Action == "") == (event.Notification == "") || event.Action != "" && !isUpdateLifecycleAction(event.Action) || event.Notification != "" && event.Notification != "update_failed" {
			return nil, errors.New("update lifecycle outbox contains an invalid event")
		}
		if err := validateUpdateLifecycleFields(event.Fields); err != nil {
			return nil, fmt.Errorf("update lifecycle outbox contains invalid fields: %w", err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan update lifecycle outbox: %w", err)
	}
	return events, nil
}

func flushUpdateLifecycleAudit(outbox *updateLifecycleOutbox, hook *logging.Hook) error {
	if outbox == nil || hook == nil {
		return nil
	}
	events, err := outbox.read()
	if err != nil {
		return err
	}
	for _, event := range events {
		if event.Action == "" {
			continue
		}
		entry := updateLifecycleAuditEntry(event)
		if err := hook.AppendAudit(entry); err != nil {
			return fmt.Errorf("append update lifecycle audit event: %w", err)
		}
	}
	return nil
}

func persistUpdateLifecycleDatabase(outbox *updateLifecycleOutbox, cfg *config.Config, db *gorm.DB) error {
	if outbox == nil || db == nil {
		return nil
	}
	events, err := outbox.read()
	if err != nil {
		return err
	}
	for _, event := range events {
		if event.Action != "" {
			entry := updateLifecycleAuditEntry(event)
			var count int64
			marker := `"update_event_id":"` + event.ID + `"`
			if err := db.Model(&model.AuditLog{}).Where("metadata LIKE ?", "%"+marker+"%").Count(&count).Error; err != nil {
				return fmt.Errorf("check update lifecycle audit mirror: %w", err)
			}
			if count == 0 {
				if err := db.Create(entry).Error; err != nil {
					return fmt.Errorf("persist update lifecycle audit mirror: %w", err)
				}
			}
		}
		if event.Notification != "" {
			if err := persistUpdateLifecycleNotification(db, cfg, event); err != nil {
				return err
			}
		}
	}
	if len(events) == 0 {
		return nil
	}
	if err := os.Remove(outbox.path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove processed update lifecycle outbox: %w", err)
	}
	return syncStagedUpdateDirectory(filepath.Dir(outbox.path))
}

func updateLifecycleAuditEntry(event updateLifecycleEvent) *model.AuditLog {
	fields := make(map[string]interface{}, len(event.Fields)+1)
	for key, value := range event.Fields {
		fields[key] = value
	}
	fields["update_event_id"] = event.ID
	entry := &model.AuditLog{
		AuditID: event.ID, Action: event.Action, EntityType: model.AuditEntitySystem,
		EntityName: "server update", Description: "Server update lifecycle event",
		Severity: model.AuditSeverityInfo, Category: model.AuditCategorySystem,
		CreatedAt: event.CreatedAt.UTC(),
	}
	if reason := event.Fields["reason"]; reason != "" {
		entry.Description += ": " + reason
	}
	_ = entry.SetMetadata(fields)
	return entry
}

func persistUpdateLifecycleNotification(db *gorm.DB, cfg *config.Config, event updateLifecycleEvent) error {
	marker := `"update_event_id":"` + event.ID + `"`
	var count int64
	if err := db.Model(&model.AdminNotification{}).Where("metadata LIKE ?", "%"+marker+"%").Count(&count).Error; err != nil {
		return fmt.Errorf("check update lifecycle notification: %w", err)
	}
	if count != 0 {
		return nil
	}
	version := event.Fields["attempted_version"]
	if version == "" {
		version = event.Fields["new_version"]
	}
	if version == "" {
		version = event.Fields["version"]
	}
	metadata, err := json.Marshal(map[string]string{
		"event": event.Notification, "version": version,
		"failure_stage": event.Fields["failure_stage"], "update_event_id": event.ID,
	})
	if err != nil {
		return fmt.Errorf("encode update lifecycle notification: %w", err)
	}
	title := i18n.Translate(cfg.I18n.DefaultLanguage, "admin.notifications.preferences.events."+event.Notification)
	message := fmt.Sprintf("Update %s failed during %s.", version, event.Fields["failure_stage"])
	if err := model.CreateSystemAdminNotification(db, model.AdminNotification{
		Type: model.NotificationTypeOperational, Title: title, Message: message,
		Severity: model.NotificationSeverityError, Metadata: string(metadata),
	}); err != nil {
		return fmt.Errorf("persist update lifecycle notification: %w", err)
	}
	return nil
}
