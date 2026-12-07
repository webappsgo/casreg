package middleware

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/sirupsen/logrus"
)

// responseWriter wraps http.ResponseWriter to capture status code
type responseWriter struct {
	http.ResponseWriter
	statusCode int
	written    int64
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	n, err := rw.ResponseWriter.Write(b)
	rw.written += int64(n)
	return n, err
}

func (rw *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := rw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (rw *responseWriter) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

// Logging middleware logs all HTTP requests with structured logging
func Logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Wrap response writer to capture status code
		ww := &responseWriter{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
		}

		// Get request ID from context (set by chi middleware)
		requestID := middleware.GetReqID(r.Context())

		// Process request
		next.ServeHTTP(ww, r)
		if ww.statusCode >= http.StatusOK && ww.statusCode < http.StatusMultipleChoices && isSuccessfulHealthCheck(r) {
			return
		}

		// Calculate request duration
		duration := time.Since(start)

		// Get user from context if authenticated
		var userID uint
		user := GetUserFromContext(r.Context())
		if user != nil {
			userID = user.ID
		}
		route := routePattern(r)

		// Get real IP from context (set by proxy middleware)
		realIP := r.RemoteAddr
		if ip := r.Context().Value(clientIPContextKey{}); ip != nil {
			if ipStr, ok := ip.(string); ok {
				realIP = ipStr
			}
		}

		// Log with structured fields
		logrus.WithFields(logrus.Fields{
			"request_id":  requestID,
			"method":      r.Method,
			"route":       route,
			"path":        r.URL.EscapedPath(),
			"query":       r.URL.RawQuery,
			"status":      ww.statusCode,
			"duration_ms": duration.Milliseconds(),
			"bytes":       ww.written,
			"remote_addr": realIP,
			"user_agent":  r.UserAgent(),
			"referer":     r.Referer(),
			"host":        r.Host,
			"user_id":     userID,
			"proto":       r.Proto,
			"tls_version": requestTLSVersion(r),
			"country":     "",
			"asn":         "",
		}).Info("HTTP request")

		// Log warnings for slow requests (>1s)
		if duration > time.Second {
			logrus.WithFields(logrus.Fields{
				"request_id":  requestID,
				"method":      r.Method,
				"route":       route,
				"duration_ms": duration.Milliseconds(),
			}).Warn("Slow request detected")
		}

		// Log errors for 5xx responses
		if ww.statusCode >= 500 {
			logrus.WithFields(logrus.Fields{
				"request_id": requestID,
				"method":     r.Method,
				"route":      route,
				"status":     ww.statusCode,
			}).Error("Server error response")
		}
	})
}

func requestTLSVersion(r *http.Request) string {
	if r.TLS == nil {
		return ""
	}
	return map[uint16]string{tls.VersionTLS10: "TLS1.0", tls.VersionTLS11: "TLS1.1", tls.VersionTLS12: "TLS1.2", tls.VersionTLS13: "TLS1.3"}[r.TLS.Version]
}

func isSuccessfulHealthCheck(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	path := r.URL.Path
	return path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" ||
		strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/server/healthz")
}

// LogEntry logs a custom message with request context
func LogEntry(r *http.Request) *logrus.Entry {
	requestID := middleware.GetReqID(r.Context())

	fields := logrus.Fields{
		"request_id": requestID,
		"method":     r.Method,
		"route":      routePattern(r),
	}

	user := GetUserFromContext(r.Context())
	if user != nil {
		fields["user_id"] = user.ID
	}

	return logrus.WithFields(fields)
}

func routePattern(r *http.Request) string {
	routeContext := chi.RouteContext(r.Context())
	if routeContext == nil || routeContext.RoutePattern() == "" {
		return "<unmatched>"
	}
	return routeContext.RoutePattern()
}
