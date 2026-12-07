package middleware

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

const submissionResponseRetention = 5 * time.Second

type submissionResult struct {
	done     chan struct{}
	response capturedResponse
	keys     []string
}

type capturedResponse struct {
	header http.Header
	status int
	body   []byte
}

type captureResponseWriter struct {
	header      http.Header
	status      int
	wroteHeader bool
	body        bytes.Buffer
}

func (writer *captureResponseWriter) Header() http.Header { return writer.header }

func (writer *captureResponseWriter) WriteHeader(status int) {
	if writer.wroteHeader {
		return
	}
	writer.status = status
	writer.wroteHeader = true
}

func (writer *captureResponseWriter) Write(body []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	return writer.body.Write(body)
}

type submissionGuard struct {
	mu        sync.Mutex
	entries   map[string]*submissionResult
	maxBody   int64
	retention time.Duration
}

// InFlightSubmissions coalesces identical POST requests while an action is
// running and briefly replays its completed response to late duplicates.
func InFlightSubmissions(cfg *config.Config) func(http.Handler) http.Handler {
	maxBody := int64(10 << 20)
	if cfg != nil && cfg.Server.Limits.MaxBodySize > 0 {
		maxBody = cfg.Server.Limits.MaxBodySize
	}
	return newInFlightSubmissions(maxBody, submissionResponseRetention)
}

func newInFlightSubmissions(maxBody int64, retention time.Duration) func(http.Handler) http.Handler {
	if maxBody <= 0 {
		maxBody = 10 << 20
	}
	guard := &submissionGuard{entries: make(map[string]*submissionResult), maxBody: maxBody, retention: retention}
	return guard.middleware
}

func (guard *submissionGuard) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		if guard.maxBody > 0 && r.ContentLength > guard.maxBody {
			next.ServeHTTP(w, r)
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, guard.maxBody+1))
		if err != nil || guard.maxBody > 0 && int64(len(body)) > guard.maxBody {
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
			next.ServeHTTP(w, r)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}

		key := submissionKey(r, body)
		guard.mu.Lock()
		if existing := guard.entries[key]; existing != nil {
			guard.mu.Unlock()
			select {
			case <-r.Context().Done():
				return
			case <-existing.done:
				replayCapturedResponse(w, existing.response)
				return
			}
		}
		entry := &submissionResult{done: make(chan struct{})}
		guard.entries[key] = entry
		guard.mu.Unlock()

		capture := &captureResponseWriter{header: make(http.Header)}
		next.ServeHTTP(capture, r)
		if !capture.wroteHeader {
			capture.WriteHeader(http.StatusOK)
		}
		entry.response = capturedResponse{
			header: capture.header.Clone(), status: capture.status, body: bytes.Clone(capture.body.Bytes()),
		}
		entry.keys = []string{key}
		if ownerKey := submissionOwnerCookieAlias(r, body, entry.response.header); ownerKey != "" && ownerKey != key {
			guard.mu.Lock()
			if guard.entries[ownerKey] == nil {
				guard.entries[ownerKey] = entry
				entry.keys = append(entry.keys, ownerKey)
			}
			guard.mu.Unlock()
		}
		close(entry.done)
		guard.releaseLater(entry)
		replayCapturedResponse(w, entry.response)
	})
}

func (guard *submissionGuard) releaseLater(entry *submissionResult) {
	time.AfterFunc(guard.retention, func() {
		guard.mu.Lock()
		defer guard.mu.Unlock()
		for _, key := range entry.keys {
			if guard.entries[key] == entry {
				delete(guard.entries, key)
			}
		}
	})
}

func submissionKey(r *http.Request, body []byte) string {
	identity := ""
	for _, name := range []string{UserSessionCookie, AdminSessionCookie, "owner_token"} {
		if cookie, err := r.Cookie(name); err == nil && cookie.Value != "" {
			identity = name + ":" + cookie.Value
			break
		}
	}
	if identity == "" {
		if authorization := r.Header.Get("Authorization"); authorization != "" {
			identity = "authorization:" + authorization
		} else {
			identity = "address:" + submissionClientAddress(r)
		}
	}
	return submissionKeyForIdentity(identity, r.Method, r.URL.Path, body)
}

func submissionKeyForIdentity(identity, method, path string, body []byte) string {
	bodyHash := sha256.Sum256(body)
	keyMaterial := strings.Join([]string{identity, method, path, hex.EncodeToString(bodyHash[:])}, "\x00")
	key := sha256.Sum256([]byte(keyMaterial))
	return hex.EncodeToString(key[:])
}

func submissionOwnerCookieAlias(r *http.Request, body []byte, headers http.Header) string {
	for _, value := range headers.Values("Set-Cookie") {
		response := &http.Response{Header: http.Header{"Set-Cookie": []string{value}}}
		for _, cookie := range response.Cookies() {
			if cookie.Name == "owner_token" && cookie.Value != "" && cookie.MaxAge >= 0 {
				return submissionKeyForIdentity("owner_token:"+cookie.Value, r.Method, r.URL.Path, body)
			}
		}
	}
	return ""
}

func submissionClientAddress(r *http.Request) string {
	if clientIP := ClientIP(r); clientIP != "" {
		return clientIP
	}
	if strings.HasPrefix(r.RemoteAddr, "tor:") {
		return r.RemoteAddr
	}
	remoteAddr := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func replayCapturedResponse(w http.ResponseWriter, response capturedResponse) {
	for name, values := range response.header {
		w.Header()[name] = append([]string(nil), values...)
	}
	w.WriteHeader(response.status)
	_, _ = w.Write(response.body)
}
