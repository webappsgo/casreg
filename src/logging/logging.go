package logging

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

var (
	ConsoleMu       sync.Mutex
	secretField     = regexp.MustCompile(`(?i)(authorization|cookie|set-cookie|password|passwd|secret|token|api[_-]?key|private[_-]?key|recovery[_-]?key|totp|session[_-]?token|credential)`)
	secretValue     = regexp.MustCompile(`(?i)(authorization|cookie|set-cookie|password|passwd|secret|token|api[_-]?key|private[_-]?key|recovery[_-]?key|totp|session[_-]?token)(["']?\s*[:=]\s*["']?)([^\s,;"'}&]+)`)
	bearerValue     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	ansiEscape      = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	cardNumber      = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	privateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

type consoleWriter struct{ writer io.Writer }

func (writer consoleWriter) Write(value []byte) (int, error) {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	return writer.writer.Write(value)
}

func LockConsoleWriter(writer io.Writer) io.Writer { return consoleWriter{writer: writer} }

// Hook writes application and error events to their configured local files.
type Hook struct {
	config config.LogsConfig
	dir    string
	mu     sync.Mutex
	files  map[string]*os.File
	active map[string]config.LogKindConfig
	audit  *auditWriter
}

func NewHook(cfg *config.Config) (*Hook, error) {
	if cfg == nil || strings.TrimSpace(cfg.LogDir) == "" {
		return nil, errors.New("log directory is not configured")
	}
	dir, err := filepath.Abs(filepath.Clean(cfg.LogDir))
	if err != nil {
		return nil, fmt.Errorf("resolve log directory: %w", err)
	}
	mode := os.FileMode(0o700)
	var auditGID int
	auditGroupRead := false
	current, currentErr := user.Current()
	systemMode := currentErr == nil && current.Uid == "0"
	auditSettings, _ := cfg.Logs.Effective("audit")
	if systemMode {
		mode = 0o755
		if auditSettings.Group != "" {
			group, groupErr := user.LookupGroup(auditSettings.Group)
			if groupErr == nil {
				auditGID, err = strconv.Atoi(group.Gid)
				if err != nil {
					auditGID = -1
					logrus.Warn("Malformed audit log group identifier; using private audit file permissions")
				} else {
					auditGroupRead = true
				}
			} else {
				logrus.Warn("Unknown audit log group; using private audit file permissions")
			}
			if auditGroupRead {
				mode = 0o2750
			} else {
				auditGID = -1
			}
		}
	} else if auditSettings.Group != "" {
		logrus.Warn("Ignoring audit log group outside system mode")
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() {
		if err != nil {
			return nil, fmt.Errorf("inspect log directory: %w", err)
		}
		return nil, errors.New("log directory must not be a symlink")
	}
	if auditGroupRead {
		if err := os.Chown(dir, -1, auditGID); err != nil {
			return nil, fmt.Errorf("set audit log directory group: %w", err)
		}
	}
	if err := os.Chmod(dir, mode); err != nil {
		return nil, fmt.Errorf("secure log directory: %w", err)
	}
	hook := &Hook{config: cfg.Logs, dir: dir, files: make(map[string]*os.File), active: make(map[string]config.LogKindConfig)}
	if audit, ok := cfg.Logs.Effective("audit"); ok && audit.Enabled {
		writer, err := newAuditWriter(dir, audit, nil)
		if err != nil {
			return nil, err
		}
		writer.groupID = auditGID
		writer.groupRead = auditGroupRead
		hook.audit = writer
	}
	return hook, nil
}

// AppendAudit writes the authoritative audit record before its database mirror.
func (h *Hook) AppendAudit(entry *model.AuditLog) error {
	if h == nil || h.audit == nil {
		return errors.New("audit file logging is disabled")
	}
	return h.audit.Append(entry)
}

// SetAuditIssueHandler reports chain verification failures without exposing entries.
func (h *Hook) SetAuditIssueHandler(handler func(reason string, line int)) {
	if h != nil && h.audit != nil {
		h.audit.issue = handler
		if h.audit.broken && !h.audit.reported && handler != nil {
			handler(auditVerificationReason(h.audit.path, h.audit.anchor, h.audit.line), h.audit.line)
			h.audit.reported = true
		}
	}
}

func (h *Hook) Levels() []logrus.Level {
	return logrus.AllLevels
}

func (h *Hook) Fire(entry *logrus.Entry) error {
	line, err := h.format("server", entry)
	if err != nil {
		return err
	}
	if server, ok := h.config.Effective("server"); ok && server.Enabled {
		if err := h.append(server, line); err != nil {
			return err
		}
	}
	if entry.Level <= logrus.ErrorLevel {
		errorSettings, ok := h.config.Effective("error")
		if ok && errorSettings.Enabled {
			errorLine, err := h.format("error", entry)
			if err != nil {
				return err
			}
			if err := h.append(errorSettings, errorLine); err != nil {
				return err
			}
		}
	}
	if entry.Level == logrus.DebugLevel || entry.Level == logrus.TraceLevel {
		debug, ok := h.config.Effective("debug")
		if ok && debug.Enabled {
			debugLine, err := h.format("debug", entry)
			if err != nil {
				return err
			}
			if err := h.append(debug, debugLine); err != nil {
				return err
			}
		}
	}
	if isSecurityEvent(entry) {
		security, ok := h.config.Effective("security")
		if ok && security.Enabled {
			securityLine, err := h.formatSecurity(security, entry)
			if err != nil {
				return err
			}
			if err := h.append(security, securityLine); err != nil {
				return err
			}
		}
	}
	if entry.Message == "HTTP request" {
		access, ok := h.config.Effective("access")
		if ok && access.Enabled {
			accessLine, err := h.formatAccess(access, entry)
			if err != nil {
				return err
			}
			if err := h.append(access, accessLine); err != nil {
				return err
			}
		}
	}
	return nil
}

func isSecurityEvent(entry *logrus.Entry) bool {
	event, _ := entry.Data["event"].(string)
	return strings.HasPrefix(event, "security.") || strings.HasSuffix(event, ".login_failed") ||
		strings.Contains(event, ".login") || strings.Contains(event, ".mfa_") ||
		strings.Contains(event, ".token_") || strings.Contains(event, ".password_")
}

func (h *Hook) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var closeErr error
	if h.audit != nil {
		closeErr = errors.Join(closeErr, h.audit.Close())
	}
	for name, file := range h.files {
		if err := file.Close(); err != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("close %s: %w", name, err))
		}
		delete(h.files, name)
		delete(h.active, name)
	}
	return closeErr
}

func (h *Hook) append(settings config.LogKindConfig, line []byte) error {
	name := filepath.Clean(settings.Filename)
	if name == "." || filepath.IsAbs(name) || name != filepath.Base(name) || strings.HasPrefix(name, "..") {
		return fmt.Errorf("invalid log filename %q", settings.Filename)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	file := h.files[name]
	path := filepath.Join(h.dir, name)
	if file != nil {
		info, err := file.Stat()
		if err != nil {
			return fmt.Errorf("stat log file %s: %w", name, err)
		}
		if shouldRotate(settings.Rotate, info, int64(len(line)), time.Now().UTC()) {
			if err := h.rotate(name, path, file, settings, time.Now().UTC()); err != nil {
				return err
			}
			file = h.files[name]
		}
	}
	if file == nil {
		opened, err := openLogFile(path)
		if err != nil {
			return fmt.Errorf("open log file %s: %w", name, err)
		}
		file = opened
		h.files[name] = file
		h.active[name] = settings
	}
	if _, err := file.Write(line); err != nil {
		return fmt.Errorf("write log file %s: %w", name, err)
	}
	return nil
}

func (h *Hook) RotateDue() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UTC()
	var rotateErr error
	if h.audit != nil {
		if err := h.audit.RotateDue(); err != nil {
			rotateErr = errors.Join(rotateErr, err)
		}
	}
	for name, file := range h.files {
		settings, ok := h.active[name]
		if !ok {
			continue
		}
		info, err := file.Stat()
		if err != nil {
			rotateErr = errors.Join(rotateErr, fmt.Errorf("stat log file %s: %w", name, err))
			continue
		}
		if !shouldRotate(settings.Rotate, info, 0, now) {
			continue
		}
		if err := h.rotate(name, filepath.Join(h.dir, name), file, settings, now); err != nil {
			rotateErr = errors.Join(rotateErr, err)
		}
	}
	return rotateErr
}

func openLogFile(path string) (*os.File, error) {
	observed, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil && !observed.Mode().IsRegular() {
		return nil, errors.New("log path must be a regular file")
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("opened log path is not a regular file")
	}
	current, err := os.Lstat(path)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(opened, current) || observed != nil && !os.SameFile(observed, current) {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("log path changed while opening")
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func shouldRotate(policy string, info os.FileInfo, nextSize int64, now time.Time) bool {
	if info.Size() == 0 {
		return false
	}
	for _, raw := range strings.Split(policy, ",") {
		part := strings.ToLower(strings.TrimSpace(raw))
		switch part {
		case "daily", "weekly", "monthly", "yearly":
			if rotationPeriod(info.ModTime(), part).Before(rotationPeriod(now, part)) {
				return true
			}
		default:
			limit := rotationSize(part)
			if limit > 0 && info.Size()+nextSize >= limit {
				return true
			}
		}
	}
	return false
}

func rotationPeriod(value time.Time, period string) time.Time {
	value = value.UTC()
	switch period {
	case "daily":
		return time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
	case "weekly":
		weekdayOffset := (int(value.Weekday()) + 6) % 7
		start := time.Date(value.Year(), value.Month(), value.Day()-weekdayOffset, 0, 0, 0, 0, time.UTC)
		return start
	case "monthly":
		return time.Date(value.Year(), value.Month(), 1, 0, 0, 0, 0, time.UTC)
	case "yearly":
		return time.Date(value.Year(), time.January, 1, 0, 0, 0, 0, time.UTC)
	default:
		return time.Time{}
	}
}

func rotationSize(value string) int64 {
	unit := int64(0)
	switch {
	case strings.HasSuffix(value, "mb"):
		unit = 1 << 20
		value = strings.TrimSuffix(value, "mb")
	case strings.HasSuffix(value, "gb"):
		unit = 1 << 30
		value = strings.TrimSuffix(value, "gb")
	default:
		return 0
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount < 1 || amount > int64(^uint64(0)>>1)/unit {
		return 0
	}
	return amount * unit
}

func (h *Hook) rotate(name, path string, file *os.File, settings config.LogKindConfig, now time.Time) error {
	if err := file.Close(); err != nil {
		return fmt.Errorf("close log file %s for rotation: %w", name, err)
	}
	delete(h.files, name)
	if settings.Keep == "" || settings.Keep == "none" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove rotated log file %s: %w", name, err)
		}
	} else {
		archive, err := nextArchivePath(path, now)
		if err != nil {
			return err
		}
		if err := os.Rename(path, archive); err != nil {
			return fmt.Errorf("archive log file %s: %w", name, err)
		}
		if settings.Compress {
			if err := compressArchive(archive); err != nil {
				return err
			}
		}
		if err := h.pruneArchives(name, settings.Keep, now); err != nil {
			return err
		}
	}
	opened, err := openLogFile(path)
	if err != nil {
		return fmt.Errorf("reopen log file %s after rotation: %w", name, err)
	}
	h.files[name] = opened
	return nil
}

func nextArchivePath(path string, now time.Time) (string, error) {
	base := path + "." + now.UTC().Format("2006-01-02")
	for suffix := 0; suffix < 10000; suffix++ {
		candidate := base
		if suffix > 0 {
			candidate += "." + strconv.Itoa(suffix)
		}
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			if _, gzipErr := os.Lstat(candidate + ".gz"); os.IsNotExist(gzipErr) {
				return candidate, nil
			} else if gzipErr != nil {
				return "", fmt.Errorf("inspect compressed log archive: %w", gzipErr)
			}
		} else if err != nil {
			return "", fmt.Errorf("inspect log archive: %w", err)
		}
	}
	return "", errors.New("log archive suffix limit exceeded")
}

func compressArchive(path string) error {
	input, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open log archive for compression: %w", err)
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create compressed log archive: %w", err)
	}
	writer := gzip.NewWriter(output)
	_, copyErr := io.Copy(writer, input)
	closeGzipErr := writer.Close()
	closeOutputErr := output.Close()
	if err := errors.Join(copyErr, closeGzipErr, closeOutputErr); err != nil {
		return fmt.Errorf("compress log archive: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove uncompressed log archive: %w", err)
	}
	return nil
}

func (h *Hook) pruneArchives(filename, policy string, now time.Time) error {
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		return fmt.Errorf("read log directory for retention: %w", err)
	}
	prefix := filename + "."
	type archive struct {
		name    string
		modTime time.Time
	}
	archives := make([]archive, 0)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		archives = append(archives, archive{name: name, modTime: info.ModTime()})
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].modTime.After(archives[j].modTime) })
	retentionCount, retentionAge, valid := parseRetention(policy)
	if !valid {
		return fmt.Errorf("unsupported log retention policy %q", policy)
	}
	for index, archived := range archives {
		expired := retentionAge > 0 && now.Sub(archived.modTime) > retentionAge
		overCount := retentionCount >= 0 && index >= retentionCount
		if expired || overCount {
			if err := os.Remove(filepath.Join(h.dir, archived.name)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove expired log archive %s: %w", archived.name, err)
			}
		}
	}
	return nil
}

func parseRetention(policy string) (count int, age time.Duration, valid bool) {
	if policy == "forever" {
		return -1, 0, true
	}
	if strings.HasSuffix(policy, "d") || strings.HasSuffix(policy, "w") || strings.HasSuffix(policy, "m") {
		unit := time.Hour * 24
		value := policy[:len(policy)-1]
		switch policy[len(policy)-1] {
		case 'w':
			unit *= 7
		case 'm':
			unit = time.Hour * 24 * 365 / 12
		}
		amount, err := strconv.Atoi(value)
		return -1, time.Duration(amount) * unit, err == nil && amount > 0
	}
	amount, err := strconv.Atoi(policy)
	return amount, 0, err == nil && amount >= 0
}

func (h *Hook) format(kind string, entry *logrus.Entry) ([]byte, error) {
	settings, ok := h.config.Effective(kind)
	if !ok {
		return nil, fmt.Errorf("unknown log kind %q", kind)
	}
	data := make(map[string]any, len(entry.Data)+3)
	for key, value := range entry.Data {
		if secretField.MatchString(key) {
			data[key] = "xxxxx"
			continue
		}
		data[key] = sanitizeValue(fmt.Sprint(value))
	}
	data["time"] = entry.Time.UTC().Format(time.RFC3339Nano)
	data["level"] = strings.ToUpper(entry.Level.String())
	data["msg"] = sanitizeValue(entry.Message)
	if settings.Format == "json" {
		encoded, err := json.Marshal(data)
		if err != nil {
			return nil, fmt.Errorf("encode log entry: %w", err)
		}
		return append(encoded, '\n'), nil
	}
	keys := make([]string, 0, len(entry.Data))
	for key := range entry.Data {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var line bytes.Buffer
	level := strings.ToUpper(entry.Level.String())
	fmt.Fprintf(&line, "%s %-5s %s", entry.Time.UTC().Format("2006-01-02 15:04:05.000"), level, data["msg"])
	for _, key := range keys {
		fmt.Fprintf(&line, " %s=%q", key, data[key])
	}
	line.WriteByte('\n')
	return line.Bytes(), nil
}

func (h *Hook) formatAccess(settings config.LogKindConfig, entry *logrus.Entry) ([]byte, error) {
	if settings.Format == "json" {
		return h.format("access", entry)
	}
	fields := entry.Data
	remote := sanitizeValue(fmt.Sprint(fields["remote_addr"]))
	method := sanitizeValue(fmt.Sprint(fields["method"]))
	path := sanitizeValue(fmt.Sprint(fields["path"]))
	protocol := sanitizeValue(fmt.Sprint(fields["proto"]))
	status := fmt.Sprint(fields["status"])
	bytesSent := fmt.Sprint(fields["bytes"])
	userAgent := sanitizeValue(fmt.Sprint(fields["user_agent"]))
	referer := sanitizeValue(fmt.Sprint(fields["referer"]))
	var rendered string
	switch settings.Format {
	case "apache":
		rendered = fmt.Sprintf("%s - - [%s] %q %s %s %q %q", remote, entry.Time.Format("02/Jan/2006:15:04:05 -0700"), method+" "+path+" "+protocol, status, bytesSent, referer, userAgent)
	case "nginx":
		rendered = fmt.Sprintf("%s - - [%s] %q %s %s", remote, entry.Time.Format("02/Jan/2006:15:04:05 -0700"), method+" "+path+" "+protocol, status, bytesSent)
	case "custom":
		values := map[string]string{
			"{time}": entry.Time.UTC().Format("15:04:05"), "{date}": entry.Time.UTC().Format("2006-01-02"),
			"{datetime}": entry.Time.UTC().Format(time.RFC3339Nano), "{remote_ip}": remote, "{method}": method,
			"{path}": path, "{query}": sanitizeValue(fmt.Sprint(fields["query"])), "{status}": status,
			"{bytes}": bytesSent, "{latency}": fmt.Sprintf("%sms", fields["duration_ms"]), "{latency_ms}": fmt.Sprint(fields["duration_ms"]),
			"{user_agent}": userAgent, "{referer}": referer, "{request_id}": sanitizeValue(fmt.Sprint(fields["request_id"])),
			"{fqdn}": sanitizeValue(fmt.Sprint(fields["host"])), "{protocol}": protocol, "{tls_version}": sanitizeValue(fmt.Sprint(fields["tls_version"])),
			"{country}": sanitizeValue(fmt.Sprint(fields["country"])), "{asn}": sanitizeValue(fmt.Sprint(fields["asn"])),
		}
		rendered = settings.Custom
		for key, value := range values {
			rendered = strings.ReplaceAll(rendered, key, value)
		}
	default:
		return nil, fmt.Errorf("unsupported access log format %q", settings.Format)
	}
	return []byte(sanitizeValue(rendered) + "\n"), nil
}

func (h *Hook) formatSecurity(settings config.LogKindConfig, entry *logrus.Entry) ([]byte, error) {
	if settings.Format == "json" || settings.Format == "text" {
		return h.format("security", entry)
	}
	event, _ := entry.Data["event"].(string)
	if event == "" {
		event = "security.event"
	}
	message := sanitizeValue(entry.Message)
	switch settings.Format {
	case "fail2ban":
		return []byte(fmt.Sprintf("%s [security] %s\n", entry.Time.UTC().Format(time.RFC3339), message)), nil
	case "syslog":
		hostname, _ := os.Hostname()
		severity := map[logrus.Level]int{logrus.ErrorLevel: 3, logrus.WarnLevel: 4, logrus.InfoLevel: 6, logrus.DebugLevel: 7, logrus.TraceLevel: 7}[entry.Level]
		return []byte(fmt.Sprintf("<%d>1 %s %s casreg - %s - %s\n", 8+severity, entry.Time.UTC().Format(time.RFC3339), sanitizeValue(hostname), sanitizeValue(event), message)), nil
	case "cef":
		severity := map[logrus.Level]int{logrus.PanicLevel: 10, logrus.FatalLevel: 10, logrus.ErrorLevel: 8, logrus.WarnLevel: 6, logrus.InfoLevel: 3, logrus.DebugLevel: 1, logrus.TraceLevel: 1}[entry.Level]
		name := escapeCEF(event)
		msg := escapeCEF(message)
		return []byte(fmt.Sprintf("CEF:0|casreg|casreg|1|%s|%s|%d|msg=%s\n", name, name, severity, msg)), nil
	default:
		return nil, fmt.Errorf("unsupported security log format %q", settings.Format)
	}
}

func escapeCEF(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	return strings.ReplaceAll(value, "|", "\\|")
}

func sanitizeValue(value string) string {
	value = ansiEscape.ReplaceAllString(value, "")
	value = secretValue.ReplaceAllString(value, "${1}${2}xxxxx")
	value = bearerValue.ReplaceAllString(value, "Bearer xxxxx")
	value = privateKeyBlock.ReplaceAllString(value, "[PRIVATE KEY REDACTED]")
	value = cardNumber.ReplaceAllStringFunc(value, func(candidate string) string {
		digits := strings.Map(func(character rune) rune {
			if character >= '0' && character <= '9' {
				return character
			}
			return -1
		}, candidate)
		if validCardNumber(digits) {
			return "xxxxx"
		}
		return candidate
	})
	value = strings.NewReplacer("\r", "\\r", "\n", "\\n", "\x00", "").Replace(value)
	return strings.Map(func(character rune) rune {
		if character < 0x20 || character > 0x7e {
			return '?'
		}
		return character
	}, value)
}

func validCardNumber(value string) bool {
	if len(value) < 13 || len(value) > 19 {
		return false
	}
	sum := 0
	double := false
	for index := len(value) - 1; index >= 0; index-- {
		digit := int(value[index] - '0')
		if double {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		double = !double
	}
	return sum%10 == 0
}
