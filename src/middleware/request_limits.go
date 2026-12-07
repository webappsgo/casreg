package middleware

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/config"
)

// RequestLimits caps request bodies and executing handlers without queuing work.
func RequestLimits(cfg *config.Config) func(http.Handler) http.Handler {
	maxBodySize := int64(10 << 20)
	maxActiveRequests := 128
	if cfg != nil {
		if cfg.Server.Limits.MaxBodySize > 0 {
			maxBodySize = cfg.Server.Limits.MaxBodySize
		}
		if cfg.Server.Limits.MaxActiveRequests > 0 {
			maxActiveRequests = cfg.Server.Limits.MaxActiveRequests
		}
	}
	active := make(chan struct{}, maxActiveRequests)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > maxBodySize {
				writeRequestLimitError(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "Request body exceeds the configured size limit")
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
			}
			select {
			case active <- struct{}{}:
				defer func() { <-active }()
				next.ServeHTTP(w, r)
			default:
				w.Header().Set("Retry-After", "1")
				writeRequestLimitError(w, r, http.StatusServiceUnavailable, "SERVER_BUSY", "The server is handling its maximum number of active requests")
			}
		})
	}
}

func writeRequestLimitError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodHead {
		w.WriteHeader(status)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v2/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": "UNKNOWN", "message": message}}})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": code, "message": message})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(message + "\n"))
}
