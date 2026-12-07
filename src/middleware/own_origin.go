package middleware

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

// IsOwnOrigin reports whether value is an origin belonging to this node.
// It deliberately never uses the request Host as an origin authority.
func IsOwnOrigin(r *http.Request, cfg *config.Config, db *gorm.DB, value string) bool {
	origin, ok := normalizeOwnOrigin(value)
	if !ok {
		return false
	}
	allowed := make(map[string]struct{})
	add := func(scheme, host string) {
		if scheme == "" || host == "" {
			return
		}
		if normalized, valid := normalizeOwnOrigin(scheme + "://" + host); valid {
			allowed[normalized] = struct{}{}
		}
	}
	if cfg != nil && strings.TrimSpace(cfg.Server.PublicOrigin) != "" {
		if normalized, valid := normalizeOwnOrigin(cfg.Server.PublicOrigin); valid {
			allowed[normalized] = struct{}{}
		}
	}
	devMode := cfg != nil && config.IsDevelopmentMode(cfg.Server.Mode)
	domains := config.ValidDomainEntries(os.Getenv("DOMAIN"), devMode)
	for _, host := range domains {
		for _, listener := range ownOriginListeners(cfg) {
			add(listener.scheme, withOwnPort(host, listener.port, listener.defaultPort))
		}
	}
	if cfg != nil {
		tor, i2p := OverlayAddresses(r)
		if cfg.Server.Tor.Expose {
			add("http", tor)
		}
		if cfg.Server.I2P.Expose {
			add("http", i2p)
		}
	}
	if db != nil {
		if origins, err := model.ReadLearnedOrigins(db, time.Now().UTC()); err == nil {
			fallbackScheme := learnedOwnOriginScheme(cfg)
			for _, learned := range origins {
				scheme := learned.Scheme
				if scheme != "http" && scheme != "https" {
					scheme = fallbackScheme
				}
				if !config.IsValidHost(ownHostWithoutPort(learned.Host), devMode, config.InternalName) {
					continue
				}
				add(scheme, learned.Host)
			}
		}
	}
	if len(domains) == 0 && (cfg == nil || strings.TrimSpace(cfg.Server.PublicOrigin) == "") {
		hosts := []string{"localhost", "127.0.0.1", "::1"}
		if hostname, err := os.Hostname(); err == nil && hostname != "" {
			hosts = append(hosts, hostname)
		}
		if interfaces, err := net.Interfaces(); err == nil {
			for _, iface := range interfaces {
				addresses, _ := iface.Addrs()
				for _, address := range addresses {
					if ip, _, err := net.ParseCIDR(address.String()); err == nil {
						hosts = append(hosts, ip.String())
					}
				}
			}
		}
		for _, host := range hosts {
			for _, listener := range ownOriginListeners(cfg) {
				add(listener.scheme, withOwnPort(host, listener.port, listener.defaultPort))
			}
		}
	}
	_, exists := allowed[origin]
	return exists
}

func ownHostWithoutPort(host string) string {
	parsed, err := url.Parse("//" + host)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// IsOwnOriginRequest validates the request's Origin header against node identity.
func IsOwnOriginRequest(r *http.Request, cfg *config.Config, db *gorm.DB) bool {
	return IsOwnOrigin(r, cfg, db, r.Header.Get("Origin"))
}

type ownOriginListener struct {
	scheme      string
	port        int
	defaultPort int
}

func ownOriginListeners(cfg *config.Config) []ownOriginListener {
	if cfg == nil {
		return []ownOriginListener{{scheme: "http", defaultPort: 80}}
	}
	var listeners []ownOriginListener
	if cfg.Server.HTTPSPort > 0 {
		listeners = append(listeners, ownOriginListener{scheme: "https", port: cfg.Server.HTTPSPort, defaultPort: 443})
	}
	if cfg.Server.Port > 0 {
		scheme, defaultPort := "http", 80
		if cfg.Server.SSLEnabled || cfg.Server.Port == 443 {
			scheme, defaultPort = "https", 443
		}
		listeners = append(listeners, ownOriginListener{scheme: scheme, port: cfg.Server.Port, defaultPort: defaultPort})
	}
	if len(listeners) == 0 {
		listeners = append(listeners, ownOriginListener{scheme: "http", defaultPort: 80})
	}
	return listeners
}

func withOwnPort(host string, port, defaultPort int) string {
	if port == 0 || port == defaultPort {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func learnedOwnOriginScheme(cfg *config.Config) string {
	if cfg != nil {
		if parsed, ok := normalizeOwnOrigin(cfg.Server.PublicOrigin); ok {
			return strings.SplitN(parsed, ":", 2)[0]
		}
		if cfg.Server.SSLEnabled || cfg.Server.HTTPSPort > 0 || cfg.Server.Port == 443 {
			return "https"
		}
	}
	return "http"
}

func normalizeOwnOrigin(value string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return "", false
	}
	port := parsed.Port()
	if port != "" && (parsed.Scheme != "http" || port != "80") && (parsed.Scheme != "https" || port != "443") {
		host = net.JoinHostPort(host, port)
	}
	return strings.ToLower(parsed.Scheme) + "://" + host, true
}
