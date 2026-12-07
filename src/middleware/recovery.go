package middleware

import (
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"

	chimid "github.com/go-chi/chi/v5/middleware"
	"github.com/sirupsen/logrus"
)

type ErrorRenderer func(http.ResponseWriter, *http.Request, int)

// Recovery catches panics and returns a non-disclosing fallback response.
func Recovery(next http.Handler) http.Handler {
	return RecoveryWithRenderer(renderRecoveryFallback)(next)
}

// RecoveryWithRenderer catches panics and delegates them to the themed error renderer.
func RecoveryWithRenderer(render ErrorRenderer) func(http.Handler) http.Handler {
	if render == nil {
		render = renderRecoveryFallback
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recovered := recover(); recovered != nil {
					requestID := chimid.GetReqID(r.Context())
					fields := logrus.Fields{
						"request_id":  requestID,
						"method":      r.Method,
						"uri":         r.RequestURI,
						"remote_addr": r.RemoteAddr,
						"panic":       recovered,
						"stack_trace": string(debug.Stack()),
					}
					if user := GetUserFromContext(r.Context()); user != nil {
						fields["user_id"] = user.ID
						fields["username"] = user.Username
					}
					logrus.WithFields(fields).Error("Panic recovered")
					func() {
						defer func() {
							if fallbackPanic := recover(); fallbackPanic != nil {
								logrus.WithField("panic", fallbackPanic).Error("Error renderer panicked")
								renderRecoveryFallback(w, r, http.StatusInternalServerError)
							}
						}()
						render(w, r, http.StatusInternalServerError)
					}()
				}
			}()

			next.ServeHTTP(w, r)
		})
	}
}

func renderRecoveryFallback(w http.ResponseWriter, r *http.Request, status int) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.Contains(r.Header.Get("Accept"), "application/json") || strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "{\"ok\":false,\"error\":\"SERVER_ERROR\",\"message\":%q}\n", http.StatusText(status))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>%d %s</title></head><body><main><h1>%d %s</h1><p><a href=\"/\">Home</a></p></main></body></html>", status, http.StatusText(status), status, http.StatusText(status))
}
