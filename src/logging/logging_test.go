package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
)

func TestHookWritesRedactedServerAndErrorFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := hook.Close(); err != nil {
			t.Errorf("close log files: %v", err)
		}
	}()
	entry := &logrus.Entry{
		Time:    time.Date(2026, time.December, 2, 12, 30, 0, 123000000, time.UTC),
		Level:   logrus.ErrorLevel,
		Message: "request failed; Bearer token-value",
		Data:    logrus.Fields{"password": "do-not-write", "request_id": "req-1"},
	}
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	for _, filename := range []string{"server.log", "error.log"} {
		data, err := os.ReadFile(filepath.Join(dir, filename))
		if err != nil {
			t.Fatalf("read %s: %v", filename, err)
		}
		text := string(data)
		if !strings.Contains(text, "xxxxx") || !strings.Contains(text, "request failed") || strings.Contains(text, "do-not-write") || strings.Contains(text, "token-value") {
			t.Errorf("%s contains unexpected log content: %q", filename, text)
		}
		info, err := os.Stat(filepath.Join(dir, filename))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %04o, want 0600", filename, info.Mode().Perm())
		}
	}
}

func TestHookUsesJSONFormatAndDisablesConfiguredFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	cfg.Logs.Server.Format = "json"
	cfg.Logs.Error.Enabled = false
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	entry := &logrus.Entry{Time: time.Unix(1, 0), Level: logrus.ErrorLevel, Message: "failed", Data: logrus.Fields{"api_key": "private"}}
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || !strings.Contains(string(data), `"level":"ERROR"`) || !strings.Contains(string(data), `"api_key":"xxxxx"`) {
		t.Fatalf("JSON output was not redacted: data=%q error=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "error.log")); !os.IsNotExist(err) {
		t.Fatalf("disabled error file exists or stat failed unexpectedly: %v", err)
	}
}

func TestHookWritesAccessRequestsUsingConfiguredFormat(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	cfg.Logs.Server.Enabled = false
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	entry := &logrus.Entry{
		Time:  time.Date(2026, time.December, 2, 12, 30, 0, 0, time.UTC),
		Level: logrus.InfoLevel, Message: "HTTP request",
		Data: logrus.Fields{"remote_addr": "192.0.2.1", "method": "GET", "path": "/healthz", "proto": "HTTP/1.1", "status": 200, "bytes": 12, "referer": "-", "user_agent": "test-agent"},
	}
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"GET /healthz HTTP/1.1" 200 12`) || !strings.Contains(string(data), `"test-agent"`) {
		t.Fatalf("access log does not use Apache combined format: %q", data)
	}
}

func TestHookRotatesOldFilesAndRetainsConfiguredArchiveCount(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	cfg.Logs.Server.Rotate = "weekly"
	cfg.Logs.Server.Keep = "1"
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	entry := &logrus.Entry{Time: time.Now(), Level: logrus.InfoLevel, Data: logrus.Fields{}}
	entry.Message = "first"
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "server.log"), old, old); err != nil {
		t.Fatal(err)
	}
	entry.Message = "second"
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "server.log."+time.Now().UTC().Format("2006-01-02"))
	data, err := os.ReadFile(archive)
	if err != nil || !strings.Contains(string(data), "first") {
		t.Fatalf("rotated archive does not preserve the prior log: data=%q error=%v", data, err)
	}
	current, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || !strings.Contains(string(current), "second") || strings.Contains(string(current), "first") {
		t.Fatalf("current log does not contain only post-rotation entry: data=%q error=%v", current, err)
	}
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHookDeletesOldFilesWhenRetentionIsNone(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	cfg.Logs.Server.Rotate = "daily"
	cfg.Logs.Server.Keep = "none"
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	entry := &logrus.Entry{Time: time.Now(), Level: logrus.InfoLevel, Data: logrus.Fields{}, Message: "before"}
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "server.log"), old, old); err != nil {
		t.Fatal(err)
	}
	entry.Message = "after"
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || !strings.Contains(string(current), "after") || strings.Contains(string(current), "before") {
		t.Fatalf("retention none did not replace the old log: data=%q error=%v", current, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("retention none left archived files: %v", entries)
	}
}

func TestRotateDueRotatesIdleFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	cfg.Logs.Server.Rotate = "weekly"
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := hook.Fire(&logrus.Entry{Time: time.Now(), Level: logrus.InfoLevel, Message: "old entry", Data: logrus.Fields{}}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "server.log"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := hook.RotateDue(); err != nil {
		t.Fatal(err)
	}
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
	current, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil || len(current) != 0 {
		t.Fatalf("idle log was not rotated at the scheduled check: data=%q error=%v", current, err)
	}
}

func TestHookWritesSecurityAndEnabledDebugStreams(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	cfg.Logs.Debug.Enabled = true
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	entry := &logrus.Entry{Time: time.Now(), Level: logrus.InfoLevel, Message: "Login failed", Data: logrus.Fields{"event": "user.login_failed", "password": "secret"}}
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	entry.Level = logrus.DebugLevel
	entry.Message = "debug trace"
	entry.Data = logrus.Fields{}
	if err := hook.Fire(entry); err != nil {
		t.Fatal(err)
	}
	if err := hook.Close(); err != nil {
		t.Fatal(err)
	}
	security, err := os.ReadFile(filepath.Join(dir, "security.log"))
	if err != nil || !strings.Contains(string(security), "[security] Login failed") || strings.Contains(string(security), "secret") {
		t.Fatalf("security log was not formatted/redacted: data=%q error=%v", security, err)
	}
	debug, err := os.ReadFile(filepath.Join(dir, "debug.log"))
	if err != nil || !strings.Contains(string(debug), "debug trace") {
		t.Fatalf("enabled debug log did not receive debug event: data=%q error=%v", debug, err)
	}
}

func TestHookRejectsLogFileSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.log")
	if err := os.WriteFile(target, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "server.log")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cfg := &config.Config{LogDir: dir, Logs: config.DefaultLogsConfig()}
	hook, err := NewHook(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = hook.Fire(&logrus.Entry{Time: time.Now(), Level: logrus.InfoLevel, Message: "must fail", Data: logrus.Fields{}})
	if err == nil {
		t.Fatal("log symlink was followed")
	}
	if closeErr := hook.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "preserve" {
		t.Fatalf("symlink target changed: data=%q error=%v", data, err)
	}
}

func TestSanitizeValueMasksValidPaymentCardNumbers(t *testing.T) {
	if got := sanitizeValue("card 4111 1111 1111 1111"); got != "card xxxxx" {
		t.Fatalf("valid card was not masked: %q", got)
	}
	if got := sanitizeValue("reference 4111 1111 1111 1112"); got == "reference xxxxx" {
		t.Fatalf("non-card reference was unexpectedly masked: %q", got)
	}
}

func TestSanitizeValueMasksRecoveryAndPrivateKeyMaterial(t *testing.T) {
	value := sanitizeValue("recovery_key=do-not-log key=-----BEGIN PRIVATE KEY-----\nprivate-material\n-----END PRIVATE KEY-----")
	if strings.Contains(value, "do-not-log") || strings.Contains(value, "private-material") || !strings.Contains(value, "xxxxx") || !strings.Contains(value, "PRIVATE KEY REDACTED") {
		t.Fatalf("recovery or private key material was not redacted: %q", value)
	}
}
