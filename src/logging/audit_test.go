package logging

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

func TestAuditWriterAppendsRedactedHashChainedJSON(t *testing.T) {
	dir := t.TempDir()
	settings, _ := config.DefaultLogsConfig().Effective("audit")
	writer, err := newAuditWriter(dir, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	entry := &model.AuditLog{AuditID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", CreatedAt: time.Date(2026, 12, 3, 8, 9, 10, 123000000, time.UTC), Action: "admin.login", Category: "authentication", Severity: "info", ActorKind: "admin", ActorID: 9, IPAddress: "192.0.2.1", UserAgent: "test-agent", EntityType: "session", Metadata: `{"email":"person@example.com","token":"sensitive","mfa_used":true}`}
	if err := writer.Append(entry); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var record auditRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record); err != nil {
		t.Fatal(err)
	}
	if record.Prev != emptyAuditHash || record.Actor.ID != "9" || record.Actor.UserAgent != "test-agent" || record.Details["email"] != "p****n@e*****e.com" || record.Details["token"] != "xxxxx" {
		t.Fatalf("audit record was not chained and sanitized: %+v", record)
	}
	if record.Time != "2026-12-03T08:09:10.123Z" || record.Result != "success" {
		t.Fatalf("unexpected audit record metadata: %+v", record)
	}
	if _, broken, line, err := verifyAuditFile(filepath.Join(dir, "audit.log"), filepath.Join(dir, "audit.anchor")); err != nil || broken || line != 0 {
		t.Fatalf("new audit chain did not verify: broken=%v line=%d err=%v", broken, line, err)
	}
}

func TestAuditWriterDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	settings, _ := config.DefaultLogsConfig().Effective("audit")
	writer, err := newAuditWriter(dir, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	for index, action := range []string{"user.created", "user.updated"} {
		id := strings.Repeat("0", 25) + string(rune('1'+index))
		if err := writer.Append(&model.AuditLog{AuditID: id, CreatedAt: time.Now().UTC(), Action: action, Category: "data", Severity: "info", ActorKind: "system"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.log")
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		t.Fatal("expected audit entry")
	}
	first := strings.Replace(scanner.Text(), "user.created", "user.deleted", 1)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(first+"\n"+strings.SplitN(string(mustReadFile(t, path)), "\n", 2)[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	_, broken, line, err := verifyAuditFile(path, filepath.Join(dir, "audit.anchor"))
	if err != nil || !broken || line != 2 {
		t.Fatalf("tampered chain not detected: broken=%v line=%d err=%v", broken, line, err)
	}
}

func TestAuditWriterIgnoresRepeatedStableID(t *testing.T) {
	dir := t.TempDir()
	settings, _ := config.DefaultLogsConfig().Effective("audit")
	writer, err := newAuditWriter(dir, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	entry := &model.AuditLog{AuditID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", CreatedAt: time.Now().UTC(), Action: "update.applied", Category: "system", Severity: "info", ActorKind: "system"}
	if err := writer.Append(entry); err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(entry); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "update.applied"); got != 1 {
		t.Fatalf("stable audit ID produced %d records, want one", got)
	}
}

func TestAuditWriterRotationAnchorsDeletedHistory(t *testing.T) {
	dir := t.TempDir()
	settings, _ := config.DefaultLogsConfig().Effective("audit")
	settings.Keep = "none"
	writer, err := newAuditWriter(dir, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(&model.AuditLog{AuditID: "01JHZQ8M3K5N7P9R2T4V6W8X0Y", CreatedAt: time.Now().UTC(), Action: "server.started", Category: "system", Severity: "info", ActorKind: "system"}); err != nil {
		t.Fatal(err)
	}
	info, err := writer.file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "audit.log"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := writer.RotateDue(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Append(&model.AuditLog{AuditID: "01JHZQ8M3K5N7P9R2T4V6W8X0Z", CreatedAt: time.Now().UTC(), Action: "server.ready", Category: "system", Severity: "info", ActorKind: "system"}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	anchor, err := os.ReadFile(filepath.Join(dir, "audit.anchor"))
	if err != nil || strings.TrimSpace(string(anchor)) == emptyAuditHash {
		t.Fatalf("rotation did not preserve the previous tail hash: anchor=%q err=%v", anchor, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var record auditRecord
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record); err != nil || record.Prev != strings.TrimSpace(string(anchor)) {
		t.Fatalf("new file did not continue the hash chain: record=%+v anchor=%q err=%v", record, anchor, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log."+old.UTC().Format("2006-01-02"))); !os.IsNotExist(err) {
		t.Fatalf("keep:none retained rotated audit file: %v (stat before rotation size=%d)", err, info.Size())
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
