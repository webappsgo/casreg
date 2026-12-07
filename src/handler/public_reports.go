package handler

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

const publicReportBodyLimit = 256 << 10

var (
	reportPathSecret = regexp.MustCompile(`(?i)(token|secret|password|key|auth)=([^/?&#]+)`)
	reportIPState    = struct {
		sync.Mutex
		buckets map[string]reportBucket
	}{buckets: make(map[string]reportBucket)}
)

type reportBucket struct {
	tokens   float64
	updated  time.Time
	lastSeen time.Time
}

// PublicReportsAPI accepts anonymous browser telemetry and writes only sanitized
// report fields to the configured application logs.
func PublicReportsAPI(_ *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		name := chi.URLParam(r, "name")
		if !supportedPublicReport(name) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Report endpoint not found", nil)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || !supportedReportMediaType(name, mediaType) {
			writeError(w, r, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Unsupported report content type", nil)
			return
		}
		clientIP := middleware.ClientIP(r)
		if clientIP == "" {
			clientIP = middleware.OriginalPeerIP(r)
		}
		if !allowPublicReport(clientIP, time.Now()) {
			w.Header().Set("Retry-After", "1")
			writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Report rate limit exceeded", nil)
			return
		}
		payload, readErr := io.ReadAll(io.LimitReader(r.Body, publicReportBodyLimit+1))
		if readErr != nil || len(payload) > publicReportBodyLimit {
			logPublicReport(name, mediaType, nil, clientIP, r.UserAgent(), true)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		reports, parseErr := decodePublicReports(name, mediaType, payload)
		if parseErr != nil {
			logPublicReport(name, mediaType, nil, clientIP, r.UserAgent(), true)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		for _, report := range reports {
			logPublicReport(name, mediaType, report, clientIP, r.UserAgent(), false)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func supportedPublicReport(name string) bool {
	switch name {
	case "csp", "nel", "default", "deprecation", "intervention", "crash", "error":
		return true
	default:
		return false
	}
}

func supportedReportMediaType(name, mediaType string) bool {
	switch name {
	case "csp":
		return mediaType == "application/csp-report" || mediaType == "application/reports+json"
	case "error":
		return mediaType == "application/json"
	default:
		return mediaType == "application/reports+json"
	}
}

func decodePublicReports(name, mediaType string, payload []byte) ([]map[string]any, error) {
	if name == "error" {
		var input map[string]any
		if err := json.Unmarshal(payload, &input); err != nil {
			return nil, err
		}
		return []map[string]any{allowReportFields(input, []string{"message", "source", "lineno", "colno", "stack"})}, nil
	}
	if name == "csp" && mediaType == "application/csp-report" {
		var input map[string]map[string]any
		if err := json.Unmarshal(payload, &input); err != nil {
			return nil, err
		}
		return []map[string]any{allowReportFields(input["csp-report"], cspReportFields)}, nil
	}
	var input []map[string]any
	if err := json.Unmarshal(payload, &input); err != nil {
		return nil, err
	}
	allowed := reportingReportFields(name)
	reports := make([]map[string]any, 0, min(len(input), 20))
	for _, item := range input[:min(len(input), 20)] {
		report := allowReportFields(item, allowed)
		if body, ok := item["body"].(map[string]any); ok {
			if fields := reportingBodyFields(name); len(fields) > 0 {
				report["body"] = allowReportFields(body, fields)
			}
		}
		reports = append(reports, report)
	}
	return reports, nil
}

var cspReportFields = []string{
	"document-uri", "referrer", "blocked-uri", "violated-directive", "effective-directive",
	"original-policy", "disposition", "status-code", "script-sample", "source-file",
	"line-number", "column-number", "documentURL", "blockedURL", "effectiveDirective",
	"originalPolicy", "statusCode", "sample", "sourceFile", "lineNumber", "columnNumber",
}

func reportingReportFields(name string) []string {
	switch name {
	case "nel":
		return []string{"age", "type", "url", "user_agent", "body"}
	case "deprecation":
		return []string{"age", "type", "url", "user_agent", "body"}
	case "intervention":
		return []string{"age", "type", "url", "user_agent", "body"}
	case "crash":
		return []string{"age", "type", "url", "user_agent", "body"}
	default:
		return []string{"age", "type", "url", "user_agent", "body"}
	}
}

func reportingBodyFields(name string) []string {
	switch name {
	case "nel":
		return []string{"sampling_fraction", "phase", "protocol", "referrer", "server_ip", "status_code", "elapsed_time"}
	case "deprecation":
		return []string{"id", "anticipatedRemoval", "message", "sourceFile", "lineNumber", "columnNumber"}
	case "intervention":
		return []string{"id", "message", "sourceFile", "lineNumber", "columnNumber"}
	case "crash":
		return []string{"reason", "message", "stack", "sourceFile", "lineNumber", "columnNumber"}
	default:
		return nil
	}
}

func allowReportFields(input map[string]any, fields []string) map[string]any {
	if input == nil {
		return map[string]any{}
	}
	allowed := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		allowed[field] = struct{}{}
	}
	output := make(map[string]any, len(input))
	for key, value := range input {
		if _, ok := allowed[key]; !ok {
			continue
		}
		output[key] = sanitizeReportValue(key, value)
	}
	return output
}

func sanitizeReportValue(key string, value any) any {
	switch typed := value.(type) {
	case string:
		if isReportURLField(key) {
			return sanitizeReportURL(typed)
		}
		if isReportStackField(key) {
			return sanitizeReportStack(typed)
		}
		return truncateRunes(strings.TrimSpace(typed), 200)
	case float64:
		if len(key) > 32 {
			return nil
		}
		return typed
	case bool, nil:
		return typed
	case map[string]any:
		fields := make([]string, 0, len(typed))
		for field := range typed {
			fields = append(fields, field)
		}
		sort.Strings(fields)
		return allowReportFields(typed, fields)
	case []any:
		result := make([]any, 0, min(len(typed), 20))
		for _, item := range typed[:min(len(typed), 20)] {
			if itemMap, ok := item.(map[string]any); ok {
				result = append(result, sanitizeReportValue(key, itemMap))
			}
		}
		return result
	default:
		return nil
	}
}

func isReportURLField(key string) bool {
	lower := strings.ToLower(key)
	return lower == "source" || strings.Contains(lower, "url") || strings.Contains(lower, "uri") || strings.Contains(lower, "referrer") || strings.Contains(lower, "source-file")
}

func isReportStackField(key string) bool {
	lower := strings.ToLower(key)
	return strings.Contains(lower, "stack")
}

func sanitizeReportURL(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err == nil {
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		parsed.User = nil
		value = parsed.String()
	}
	return reportPathSecret.ReplaceAllString(value, "$1=xxxxx")
}

func sanitizeReportStack(value string) string {
	parts := strings.Fields(value)
	for index, part := range parts {
		if strings.Contains(part, "/") {
			trimmed := strings.Trim(part, "(:),;]")
			base := path.Base(trimmed)
			start := strings.Index(part, trimmed)
			if start >= 0 {
				parts[index] = part[:start] + base + part[start+len(trimmed):]
			}
		}
	}
	return truncateRunes(strings.Join(parts, " "), 2048)
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit])
}

func logPublicReport(name, mediaType string, report map[string]any, peerIP, userAgent string, malformed bool) {
	fields := publicReportLogFields(name, mediaType, peerIP, userAgent, malformed)
	for key, value := range report {
		fields[key] = value
	}
	event := "security.browser_report"
	switch name {
	case "csp":
		event = "security.csp_violation"
	case "nel", "error":
		event = "security.browser_report"
	}
	entry := logrus.WithFields(fields)
	if name == "deprecation" || name == "intervention" || name == "crash" || name == "default" {
		entry = entry.WithField("event", "browser.report")
	} else {
		entry = entry.WithField("event", event)
	}
	entry.Info("Browser report received")
}

func publicReportLogFields(name, mediaType, peerIP, userAgent string, malformed bool) logrus.Fields {
	return logrus.Fields{
		"report_type": name,
		"media_type":  mediaType,
		"source_ip":   peerIP,
		"user_agent":  truncateRunes(userAgent, 512),
		"malformed":   malformed,
	}
}

func allowPublicReport(ip string, now time.Time) bool {
	if ip == "" {
		ip = "unknown"
	}
	now = now.UTC()
	reportIPState.Lock()
	defer reportIPState.Unlock()
	if len(reportIPState.buckets) > 20000 {
		for key, bucket := range reportIPState.buckets {
			if now.Sub(bucket.lastSeen) > 10*time.Minute {
				delete(reportIPState.buckets, key)
			}
		}
	}
	bucket, exists := reportIPState.buckets[ip]
	if !exists {
		if len(reportIPState.buckets) >= 20000 {
			oldestIP := ""
			var oldest time.Time
			for candidate, current := range reportIPState.buckets {
				if oldestIP == "" || current.lastSeen.Before(oldest) {
					oldestIP, oldest = candidate, current.lastSeen
				}
			}
			delete(reportIPState.buckets, oldestIP)
		}
		bucket = reportBucket{tokens: 10, updated: now, lastSeen: now}
	} else {
		bucket.tokens = minFloat(10, bucket.tokens+now.Sub(bucket.updated).Seconds())
		bucket.updated = now
		bucket.lastSeen = now
	}
	if bucket.tokens < 1 {
		reportIPState.buckets[ip] = bucket
		return false
	}
	bucket.tokens--
	reportIPState.buckets[ip] = bucket
	return true
}

func minFloat(left, right float64) float64 {
	if left < right {
		return left
	}
	return right
}
