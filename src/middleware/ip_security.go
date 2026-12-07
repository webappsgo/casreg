package middleware

import (
	"context"
	"net/http"
	"time"

	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type allowlistedContextKey struct{}

// IPSecurity applies persisted IP blocks and marks trusted addresses before rate limiting.
func IPSecurity(db *gorm.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if db == nil {
				next.ServeHTTP(w, r)
				return
			}
			address := ClientIP(r)
			if address == "" {
				next.ServeHTTP(w, r)
				return
			}
			allowed, _, err := model.IPAllowlistContains(db, address)
			if err != nil {
				writeSecurityError(w, http.StatusServiceUnavailable, "IP_SECURITY_UNAVAILABLE", "IP security checks are temporarily unavailable")
				return
			}
			if allowed {
				r = r.WithContext(context.WithValue(r.Context(), allowlistedContextKey{}, true))
				next.ServeHTTP(w, r)
				return
			}
			blocked, _, err := model.IPBlocked(db, address, time.Now().UTC())
			if err != nil {
				writeSecurityError(w, http.StatusServiceUnavailable, "IP_SECURITY_UNAVAILABLE", "IP security checks are temporarily unavailable")
				return
			}
			if blocked {
				writeSecurityError(w, http.StatusForbidden, "IP_BLOCKED", "Access from this network is blocked")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// IsAllowlisted reports whether IPSecurity marked the request address as trusted.
func IsAllowlisted(ctx context.Context) bool {
	allowed, _ := ctx.Value(allowlistedContextKey{}).(bool)
	return allowed
}
