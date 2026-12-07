package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/securitydata"
)

var geoIPUnavailableWarning sync.Once

// SecurityData applies IP/domain blocklists and the GeoIP deny policy after
// the persistent allowlist and, for GeoIP, after the rate limiter.
func SecurityData(cfg *config.Config, blocklists *securitydata.BlocklistManager, geoip *securitydata.GeoIPManager, torAddress func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return BlocklistSecurity(cfg, blocklists)(GeoIPSecurity(cfg, geoip, torAddress)(next))
	}
}

// BlocklistSecurity checks every non-allowlisted request before rate limiting.
func BlocklistSecurity(cfg *config.Config, blocklists *securitydata.BlocklistManager) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			if cfg != nil && cfg.Security.Blocklists.Enabled && blocklists != nil {
				if blocked, lists, _, err := blocklists.CheckIP(ClientIP(r)); err == nil && blocked {
					blocklistReject(w, r, cfg, lists)
					return
				}
				if host := requestHostname(r); host != "" {
					if blocked, lists, err := blocklists.CheckDomain(host); err == nil && blocked {
						blocklistReject(w, r, cfg, lists)
						return
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// GeoIPSecurity applies the country deny policy after rate limiting and fails
// open when the client address or country database is unavailable.
func GeoIPSecurity(cfg *config.Config, geoip *securitydata.GeoIPManager, torAddress func() string) func(http.Handler) http.Handler {
	if cfg != nil && geoip == nil {
		geoIPUnavailableWarning.Do(func() { logrus.Warn("GeoIP service is unavailable; country lookups are degraded") })
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAllowlisted(r.Context()) || cfg == nil || geoIPAllowsRequest(cfg, geoip, r, torAddress) {
				next.ServeHTTP(w, r)
				return
			}
			writeSecurityError(w, http.StatusForbidden, "GEOIP_BLOCKED", "Access from this location is restricted")
		})
	}
}

// GeoIPContentSecurity enforces a content restriction for a stable public
// resource ID supplied by the route that owns the resource.
func GeoIPContentSecurity(geoip *securitydata.GeoIPManager, torAddress func() string, resourceID func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAllowlisted(r.Context()) || geoip == nil || resourceID == nil {
				next.ServeHTTP(w, r)
				return
			}
			id := strings.TrimSpace(resourceID(r))
			if id == "" {
				next.ServeHTTP(w, r)
				return
			}
			tor := false
			if torAddress != nil {
				address := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(torAddress())), ".")
				tor = address != "" && strings.EqualFold(requestHostname(r), address)
			}
			if !geoip.AllowsContent(ClientIP(r), id, tor) {
				writeSecurityError(w, http.StatusForbidden, "GEOIP_CONTENT_RESTRICTED", "This content is not available from your location")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func blocklistReject(w http.ResponseWriter, r *http.Request, cfg *config.Config, lists []string) {
	if cfg.Security.Blocklists.LogBlocked {
		logrus.WithFields(logrus.Fields{"ip": ClientIP(r), "path": r.URL.Path, "lists": lists}).Warn("request blocked by a network blocklist")
	}
	if cfg.Security.Blocklists.Action == "drop" {
		if hijacker, ok := w.(http.Hijacker); ok {
			connection, _, err := hijacker.Hijack()
			if err == nil {
				_ = connection.Close()
			}
			return
		}
		panic(http.ErrAbortHandler)
	}
	message := cfg.Security.Blocklists.RejectMessage
	if message == "" {
		message = "Access from this network is blocked"
	}
	writeSecurityError(w, http.StatusForbidden, "BLOCKLISTED", message)
}

func geoIPAllowsRequest(cfg *config.Config, geoip *securitydata.GeoIPManager, r *http.Request, torAddress func() string) bool {
	tor := false
	if torAddress != nil {
		address := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(torAddress())), ".")
		if address != "" && strings.EqualFold(requestHostname(r), address) {
			tor = true
		}
	}
	if geoip == nil {
		return !tor || cfg.GeoIP.TorBehavior != "block"
	}
	return geoip.AllowsIP(ClientIP(r), tor)
}

func requestHostname(r *http.Request) string {
	host := r.Host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if address, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return address.String()
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
