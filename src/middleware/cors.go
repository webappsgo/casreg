package middleware

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type learnedCORSOriginSet struct {
	sync.RWMutex
	origins  map[string]struct{}
	loadOnce sync.Once
}

var learnedCORSOrigins sync.Map

// CORS applies the web.cors origin policy to every route.
func CORS(cfg *config.Config, onionAddresses ...func() string) func(http.Handler) http.Handler {
	return CORSWithDB(cfg, nil, onionAddresses...)
}

// CORSWithDB adds persisted trusted-proxy origins to the request origin policy.
func CORSWithDB(cfg *config.Config, db *gorm.DB, onionAddresses ...func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loadLearnedCORSOrigins(cfg, db)
			origins, allowAll, explicit, disabled := config.CORSOrigins(cfg)
			if disabled {
				next.ServeHTTP(w, r)
				return
			}
			learnCORSOriginFromTrustedProxy(cfg, db, r)
			origins = append(origins, learnedCORSOriginList(cfg)...)
			if allowAll && len(origins) > 0 {
				allowAll = false
			}
			allowed := make(map[string]struct{}, len(origins))
			for _, origin := range origins {
				if normalized, ok := normalizeOrigin(origin); ok {
					allowed[normalized] = struct{}{}
				}
			}
			origin := r.Header.Get("Origin")
			if origin != "" {
				if !allowAll {
					w.Header().Add("Vary", "Origin")
				}
				normalized, valid := normalizeOrigin(origin)
				_, permitted := allowed[normalized]
				permitted = permitted || allowAll
				if IsTorRequest(r) {
					expectedHost := strings.ToLower(r.Host)
					if len(onionAddresses) > 0 && onionAddresses[0] != nil {
						if address := strings.TrimSpace(onionAddresses[0]()); address != "" && IsTorHost(r.Host, address) {
							expectedHost = strings.ToLower(address)
						}
					}
					permitted = normalized == "http://"+expectedHost
				} else if len(onionAddresses) > 0 && onionAddresses[0] != nil {
					if address := strings.TrimSpace(onionAddresses[0]()); address != "" && normalized == "http://"+strings.ToLower(address) {
						permitted = true
					}
				}
				if !valid || !permitted {
					if r.Method == http.MethodOptions {
						writeCORSForbidden(w)
						return
					}
					next.ServeHTTP(w, r)
					return
				}
				if allowAll {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else {
					w.Header().Set("Access-Control-Allow-Origin", normalized)
				}
				if explicit && !allowAll && isExplicitCORSOrigin(cfg, normalized) {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}
			}

			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name")
				w.Header().Set("Access-Control-Max-Age", "86400")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func learnCORSOriginFromTrustedProxy(cfg *config.Config, db *gorm.DB, r *http.Request) {
	if cfg == nil || r == nil || !IsTrustedPeer(r, cfg) || !urlLearningEnabled(cfg) {
		return
	}
	forwardedHost := ""
	for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		if value := strings.TrimSpace(strings.SplitN(r.Header.Get(name), ",", 2)[0]); value != "" {
			forwardedHost = value
			break
		}
	}
	host, err := model.NormalizeLearnedOriginHost(forwardedHost)
	if err != nil || !learnableProxyDomain(host, config.IsDevelopmentMode(cfg.Server.Mode)) {
		return
	}
	scheme := "http"
	if r.TLS != nil || IsTrustedHTTPS(r) {
		scheme = "https"
	} else if r.URL != nil && (r.URL.Scheme == "http" || r.URL.Scheme == "https") {
		scheme = r.URL.Scheme
	}
	origin, ok := normalizeOrigin(scheme + "://" + host)
	if !ok {
		return
	}
	stateValue, _ := learnedCORSOrigins.LoadOrStore(cfg, &learnedCORSOriginSet{origins: make(map[string]struct{})})
	state := stateValue.(*learnedCORSOriginSet)
	if db != nil {
		created, recordErr := model.RecordLearnedOrigin(db, host, time.Now().UTC(), scheme)
		if recordErr != nil {
			logrus.WithError(recordErr).Warn("Could not persist trusted-proxy origin")
		} else if created && cfg.Server.URLDetection.LogChanges {
			logrus.WithField("host", host).Info("Learned trusted-proxy origin")
		}
	}
	state.Lock()
	state.origins[origin] = struct{}{}
	state.Unlock()
}

func loadLearnedCORSOrigins(cfg *config.Config, db *gorm.DB) {
	if cfg == nil || db == nil || !urlLearningEnabled(cfg) {
		return
	}
	stateValue, _ := learnedCORSOrigins.LoadOrStore(cfg, &learnedCORSOriginSet{origins: make(map[string]struct{})})
	state := stateValue.(*learnedCORSOriginSet)
	state.loadOnce.Do(func() {
		origins, err := model.ReadLearnedOrigins(db, time.Now().UTC())
		if err != nil {
			logrus.WithError(err).Warn("Could not load trusted-proxy origins")
			return
		}
		fallbackScheme := learnedOriginScheme(cfg)
		state.Lock()
		defer state.Unlock()
		for _, learned := range origins {
			if !config.IsValidHost(corsOriginHost(learned.Host), config.IsDevelopmentMode(cfg.Server.Mode), config.InternalName) {
				continue
			}
			scheme := learned.Scheme
			if scheme != "http" && scheme != "https" {
				scheme = fallbackScheme
			}
			if origin, ok := normalizeOrigin(scheme + "://" + learned.Host); ok {
				state.origins[origin] = struct{}{}
			}
		}
	})
}

func corsOriginHost(host string) string {
	if parsed, err := url.Parse("//" + host); err == nil {
		return parsed.Hostname()
	}
	return ""
}

func urlLearningEnabled(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	settings := cfg.Server.URLDetection
	return settings == (config.URLDetectionConfig{}) || settings.Learning
}

func learnedOriginScheme(cfg *config.Config) string {
	if origin, err := config.NormalizePublicOrigin(cfg.Server.PublicOrigin, config.IsDevelopmentMode(cfg.Server.Mode)); err == nil {
		if parsed, parseErr := url.Parse(origin); parseErr == nil {
			return parsed.Scheme
		}
	}
	if cfg.Server.SSLEnabled || cfg.Server.Port == 443 || cfg.Server.HTTPSPort > 0 {
		return "https"
	}
	return "http"
}

func learnableProxyDomain(host string, development ...bool) bool {
	name := strings.ToLower(host)
	if colon := strings.LastIndex(name, ":"); colon > -1 {
		name = name[:colon]
	}
	devMode := len(development) > 0 && development[0]
	if !config.IsValidHost(name, devMode, config.InternalName) {
		return false
	}
	domains := config.ValidDomainEntries(os.Getenv("DOMAIN"), devMode)
	if len(domains) >= 2 {
		return false
	}
	if len(domains) == 1 {
		base := domains[0]
		if colon := strings.LastIndex(base, ":"); colon > -1 {
			base = base[:colon]
		}
		if name == base || !strings.HasSuffix(name, "."+base) {
			return false
		}
	}
	return true
}

func learnedCORSOriginList(cfg *config.Config) []string {
	stateValue, ok := learnedCORSOrigins.Load(cfg)
	if !ok {
		return nil
	}
	state := stateValue.(*learnedCORSOriginSet)
	state.RLock()
	defer state.RUnlock()
	origins := make([]string, 0, len(state.origins))
	for origin := range state.origins {
		origins = append(origins, origin)
	}
	return origins
}

func isExplicitCORSOrigin(cfg *config.Config, origin string) bool {
	if cfg == nil || cfg.Server.WebCORS == "" || cfg.Server.WebCORS == "*" {
		return false
	}
	for _, candidate := range strings.Split(cfg.Server.WebCORS, ",") {
		if normalized, ok := normalizeOrigin(strings.TrimSpace(candidate)); ok && normalized == origin {
			return true
		}
	}
	return false
}

func normalizeOrigin(value string) (string, bool) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(parsed.Host), true
}

func writeCORSForbidden(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusForbidden)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(map[string]any{
		"ok":      false,
		"error":   "FORBIDDEN",
		"message": "Origin is not allowed",
	})
}
