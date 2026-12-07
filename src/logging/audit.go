package logging

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

const emptyAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"
const maxAuditLineSize = 8 << 20

type auditActor struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

type auditRecord struct {
	ID       string         `json:"id"`
	Time     string         `json:"time"`
	Event    string         `json:"event"`
	Category string         `json:"category"`
	Severity string         `json:"severity"`
	Actor    auditActor     `json:"actor"`
	Target   map[string]any `json:"target,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
	Result   string         `json:"result"`
	Source   string         `json:"source,omitempty"`
	Prev     string         `json:"prev"`
}

type auditWriter struct {
	mu        sync.Mutex
	path      string
	anchor    string
	file      *os.File
	prev      string
	settings  config.LogKindConfig
	issue     func(reason string, line int)
	broken    bool
	reported  bool
	line      int
	groupID   int
	groupRead bool
	seen      map[string]struct{}
}

func newAuditWriter(dir string, settings config.LogKindConfig, issue func(string, int)) (*auditWriter, error) {
	if settings.Filename == "" || filepath.IsAbs(settings.Filename) || filepath.Base(settings.Filename) != settings.Filename || strings.HasPrefix(settings.Filename, "..") {
		return nil, errors.New("invalid audit log filename")
	}
	path := filepath.Join(dir, settings.Filename)
	anchor := filepath.Join(dir, strings.TrimSuffix(settings.Filename, filepath.Ext(settings.Filename))+".anchor")
	writer := &auditWriter{path: path, anchor: anchor, prev: emptyAuditHash, settings: settings, issue: issue, seen: make(map[string]struct{})}
	prev, broken, line, err := verifyAuditFile(path, anchor)
	if err != nil {
		return nil, err
	}
	writer.prev = prev
	writer.broken, writer.line = broken, line
	if err := writer.loadAuditIDs(); err != nil {
		return nil, err
	}
	if broken && issue != nil {
		issue(auditVerificationReason(path, anchor, line), line)
		writer.reported = true
	}
	return writer, nil
}

func verifyAuditFile(path, anchorPath string) (lastHash string, broken bool, lineNumber int, resultErr error) {
	anchor := emptyAuditHash
	anchorBytes, err := os.ReadFile(anchorPath)
	if err == nil {
		anchor = strings.TrimSpace(string(anchorBytes))
		if len(anchor) != 64 {
			return "", true, 0, nil
		}
	} else if !os.IsNotExist(err) {
		return "", false, 0, err
	}
	file, err := os.Open(path)
	if os.IsNotExist(err) {
		if anchor != emptyAuditHash {
			return anchor, true, 1, nil
		}
		return emptyAuditHash, false, 0, nil
	}
	if err != nil {
		return "", false, 0, err
	}
	defer func() {
		if err := file.Close(); err != nil && resultErr == nil {
			resultErr = err
		}
	}()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), maxAuditLineSize)
	prev := anchor
	for scanner.Scan() {
		lineNumber++
		line := append([]byte(nil), scanner.Bytes()...)
		var record struct {
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(line, &record); err != nil {
			return prev, true, lineNumber, nil
		}
		if record.Prev != prev {
			return prev, true, lineNumber, nil
		}
		prev = hashAuditLine(line)
	}
	if err := scanner.Err(); err != nil {
		return "", false, 0, err
	}
	return prev, false, 0, nil
}

func auditVerificationReason(path, anchorPath string, line int) string {
	_, anchorErr := os.Stat(anchorPath)
	if os.IsNotExist(anchorErr) && line > 0 {
		return "anchor_missing"
	}
	if line == 0 && anchorErr == nil || line == 1 {
		return "anchor_mismatch"
	}
	return "chain_mismatch"
}

func hashAuditLine(line []byte) string {
	hash := sha256.Sum256(line)
	return hex.EncodeToString(hash[:])
}

func (w *auditWriter) Append(entry *model.AuditLog) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if entry == nil {
		return errors.New("audit entry is nil")
	}
	if entry.AuditID != "" {
		if _, exists := w.seen[entry.AuditID]; exists {
			return nil
		}
	}
	if !w.settings.Enabled {
		return nil
	}
	group := auditEventGroup(entry)
	if enabled, configured := w.settings.Events[group]; configured && !enabled {
		return nil
	}
	if w.file == nil {
		file, err := openLogFile(w.path)
		if err != nil {
			return fmt.Errorf("open audit log: %w", err)
		}
		w.file = file
		if err := w.setPermissions(file); err != nil {
			return err
		}
	}
	if info, err := w.file.Stat(); err != nil {
		return err
	} else if shouldRotate(w.settings.Rotate, info, 0, time.Now().UTC()) {
		if err := w.rotateLocked(time.Now().UTC()); err != nil {
			return err
		}
	}
	record := recordFromModel(entry, w.prev, w.settings.IncludeUserAgent, w.settings.MaskUsernames)
	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode audit entry: %w", err)
	}
	if len(line) > maxAuditLineSize {
		return errors.New("audit entry exceeds the maximum line size")
	}
	line = append(line, '\n')
	if err := writeAuditBytes(w.file, line); err != nil {
		return fmt.Errorf("append audit entry: %w", err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync audit entry: %w", err)
	}
	w.prev = hashAuditLine(line[:len(line)-1])
	if entry.AuditID != "" {
		w.seen[entry.AuditID] = struct{}{}
	}
	return nil
}

func (w *auditWriter) loadAuditIDs() error {
	file, err := os.Open(w.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open audit log identifiers: %w", err)
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), maxAuditLineSize)
	for scanner.Scan() {
		var record struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
			break
		}
		if record.ID != "" {
			w.seen[record.ID] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan audit log identifiers: %w", err)
	}
	return nil
}

func writeAuditBytes(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func recordFromModel(entry *model.AuditLog, prev string, includeUserAgent, maskUsernames bool) auditRecord {
	actorType := entry.ActorKind
	if actorType == "" {
		actorType = "system"
		if entry.UserID > 0 {
			actorType = "user"
		}
	}
	actor := auditActor{Type: actorType, IP: maskEmails(sanitizeValue(entry.IPAddress))}
	if actorType != "system" && actorType != "anonymous" {
		if entry.ActorID > 0 {
			actor.ID = fmt.Sprint(entry.ActorID)
		} else if entry.UserID > 0 {
			actor.ID = fmt.Sprint(entry.UserID)
		} else if entry.EntityName != "" {
			actor.ID = maskEmails(sanitizeValue(entry.EntityName))
		}
	}
	if includeUserAgent {
		actor.UserAgent = maskEmails(sanitizeValue(entry.UserAgent))
	}
	actor.ID = maskEmails(actor.ID)
	if maskUsernames && actor.ID != "" {
		actor.ID = maskName(actor.ID)
	}
	details, _ := entry.GetMetadata()
	delete(details, "audit_id")
	for key, value := range details {
		if secretField.MatchString(key) {
			details[key] = "xxxxx"
		} else {
			details[key] = sanitizeAuditValue(value)
		}
	}
	if entry.Description != "" {
		details["description"] = maskEmails(sanitizeValue(entry.Description))
	}
	if entry.Method != "" {
		details["method"] = sanitizeValue(entry.Method)
	}
	if entry.Path != "" {
		details["path"] = maskEmails(sanitizeValue(entry.Path))
	}
	result, severity := "success", entry.Severity
	if strings.Contains(strings.ToLower(entry.Action), "denied") || strings.EqualFold(entry.Action, "login_failed") || entry.StatusCode >= 400 {
		result, severity = "failure", "warn"
	}
	if severity == "warning" {
		severity = "warn"
	}
	if severity != "info" && severity != "warn" && severity != "error" && severity != "critical" {
		severity = "info"
	}
	target := map[string]any{}
	if entry.EntityType != "" {
		target["type"] = entry.EntityType
	}
	if entry.EntityID > 0 {
		target["id"] = fmt.Sprint(entry.EntityID)
	}
	if entry.EntityName != "" && actor.ID != entry.EntityName {
		target["name"] = maskEmails(sanitizeValue(entry.EntityName))
		if maskUsernames {
			target["name"] = maskName(fmt.Sprint(target["name"]))
		}
	}
	return auditRecord{ID: entry.AuditID, Time: entry.CreatedAt.UTC().Format("2006-01-02T15:04:05.000Z"), Event: eventName(entry), Category: entry.Category, Severity: severity, Actor: actor, Target: target, Details: details, Result: result, Source: entry.Source, Prev: prev}
}

func auditEventGroup(entry *model.AuditLog) string {
	event := strings.ToLower(entry.Action)
	switch {
	case strings.Contains(event, "token.use") || strings.Contains(event, "token_used"):
		return "token_usage"
	case strings.HasPrefix(event, "token") || entry.EntityType == model.AuditEntityToken:
		return "tokens"
	case strings.HasPrefix(event, "user") || entry.EntityType == model.AuditEntityUser:
		return "users"
	case strings.HasPrefix(event, "backup"):
		return "backup"
	case strings.HasPrefix(event, "cluster"):
		return "cluster"
	case strings.HasPrefix(event, "server"):
		return "server"
	case strings.HasPrefix(event, "update."):
		return "server"
	case strings.HasPrefix(event, "config") || strings.HasPrefix(event, "admin.settings") || entry.Category == model.AuditCategoryConfiguration:
		return "configuration"
	case strings.Contains(event, "login") || strings.Contains(event, "logout") || entry.Category == model.AuditCategoryAuthentication:
		return "authentication"
	case strings.Contains(event, "security") || entry.Category == model.AuditCategorySecurity || entry.Category == model.AuditCategoryAuthorization:
		return "security"
	default:
		return ""
	}
}

func eventName(entry *model.AuditLog) string {
	if strings.Contains(entry.Action, ".") {
		return entry.Action
	}
	return strings.ReplaceAll(entry.EntityType+"."+entry.Action, " ", "_")
}

func sanitizeAuditValue(value any) any {
	switch item := value.(type) {
	case string:
		return maskEmails(sanitizeValue(item))
	case map[string]any:
		for key, nested := range item {
			if secretField.MatchString(key) {
				item[key] = "xxxxx"
			} else {
				item[key] = sanitizeAuditValue(nested)
			}
		}
		return item
	case []any:
		for index, nested := range item {
			item[index] = sanitizeAuditValue(nested)
		}
		return item
	default:
		return item
	}
}

func maskEmails(value string) string {
	return emailValue.ReplaceAllStringFunc(value, func(address string) string {
		parts := strings.Split(address, "@")
		if len(parts) != 2 {
			return "xxxxx"
		}
		domain := parts[1]
		if dot := strings.LastIndexByte(domain, '.'); dot > 0 {
			domain = maskName(domain[:dot]) + domain[dot:]
		} else {
			domain = maskName(domain)
		}
		return maskName(parts[0]) + "@" + domain
	})
}

func maskName(value string) string {
	if len(value) < 2 {
		return "*"
	}
	return value[:1] + strings.Repeat("*", len(value)-2) + value[len(value)-1:]
}

var emailValue = regexp.MustCompile(`(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`)

func (w *auditWriter) RotateDue() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	info, err := w.file.Stat()
	if err != nil {
		return err
	}
	if !shouldRotate(w.settings.Rotate, info, 0, time.Now().UTC()) {
		return nil
	}
	return w.rotateLocked(time.Now().UTC())
}

func (w *auditWriter) rotateLocked(now time.Time) error {
	if _, broken, line, err := verifyAuditFile(w.path, w.anchor); err != nil {
		return err
	} else if broken && !w.reported && w.issue != nil {
		w.issue(auditVerificationReason(w.path, w.anchor, line), line)
		w.reported = true
	}
	if err := w.file.Sync(); err != nil {
		return err
	}
	if err := writeAnchor(w.anchor, w.prev); err != nil {
		return err
	}
	if err := w.file.Close(); err != nil {
		return err
	}
	if w.settings.Keep == "" || w.settings.Keep == "none" {
		if err := os.Remove(w.path); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		archive, err := nextArchivePath(w.path, now)
		if err != nil {
			return err
		}
		if err := os.Rename(w.path, archive); err != nil {
			return err
		}
		if w.settings.Compress {
			if err := compressArchive(archive); err != nil {
				return err
			}
		}
		if err := (&Hook{dir: filepath.Dir(w.path)}).pruneArchives(filepath.Base(w.path), w.settings.Keep, now); err != nil {
			return err
		}
	}
	w.file = nil
	file, err := openLogFile(w.path)
	if err != nil {
		return err
	}
	w.file = file
	if err := w.setPermissions(file); err != nil {
		return err
	}
	return nil
}

func (w *auditWriter) setPermissions(file *os.File) error {
	mode := os.FileMode(0o600)
	if w.groupRead {
		mode = 0o640
		if err := file.Chown(-1, w.groupID); err != nil {
			return err
		}
	}
	return file.Chmod(mode)
}

func writeAnchor(path, value string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".audit-anchor-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(temporary)
		return err
	}
	anchorLine := value + "\n"
	anchorBytes, writeErr := file.WriteString(anchorLine)
	if writeErr == nil && anchorBytes != len(anchorLine) {
		writeErr = io.ErrShortWrite
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr = directory.Sync()
	closeErr = directory.Close()
	return errors.Join(syncErr, closeErr)
}

func (w *auditWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	return w.file.Close()
}
