package app

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
)

func dualPortHTTPRedirect(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := r.RemoteAddr
		if host, _, err := net.SplitHostPort(peer); err == nil {
			peer = host
		}
		ip := net.ParseIP(peer)
		host := redirectHost(r.Host, redirectHostnames(cfg))
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || ip != nil && ip.IsLoopback() || redirectOverlayHost(r.Host) || host == "" {
			next.ServeHTTP(w, r)
			return
		}
		port := ""
		if cfg.Server.HTTPSPort != 443 {
			port = ":" + strconv.Itoa(cfg.Server.HTTPSPort)
		}
		requestURI := r.URL.RequestURI()
		if requestURI == "" {
			requestURI = "/"
		}
		http.Redirect(w, r, "https://"+host+port+requestURI, http.StatusPermanentRedirect)
	})
}

func redirectHostnames(cfg *config.Config) []string {
	devMode := cfg != nil && config.IsDevelopmentMode(cfg.Server.Mode)
	values := config.ValidDomainEntries(os.Getenv("DOMAIN"), devMode)
	if hostname, err := os.Hostname(); err == nil {
		values = append(values, hostname)
	}
	if hostname := os.Getenv("HOSTNAME"); hostname != "" {
		values = append(values, hostname)
	}
	return values
}

func redirectHost(requestHost string, allowed []string) string {
	host := strings.TrimSpace(requestHost)
	if parsed, err := url.Parse("//" + host); err == nil {
		host = parsed.Hostname()
	} else {
		return redirectPrimaryHost(allowed)
	}
	if validRedirectHostname(host) {
		for _, candidate := range allowed {
			candidate = redirectHostname(candidate)
			if candidate == "" || strings.Contains(candidate, "*") {
				continue
			}
			if strings.EqualFold(strings.TrimSuffix(candidate, "."), strings.TrimSuffix(host, ".")) {
				return formatRedirectHostname(host)
			}
		}
	}
	return redirectPrimaryHost(allowed)
}

func redirectPrimaryHost(allowed []string) string {
	for _, candidate := range allowed {
		candidate = redirectHostname(candidate)
		if candidate == "" || strings.Contains(candidate, "*") {
			continue
		}
		if validRedirectHostname(candidate) {
			return formatRedirectHostname(candidate)
		}
	}
	return ""
}

func redirectHostname(value string) string {
	value = strings.TrimSpace(value)
	if ip := net.ParseIP(strings.Trim(value, "[]")); ip != nil {
		return ip.String()
	}
	parsed, err := url.Parse("//" + value)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func formatRedirectHostname(host string) string {
	ip := net.ParseIP(host)
	if ip != nil && ip.To4() == nil {
		return "[" + ip.String() + "]"
	}
	return strings.ToLower(host)
}

func validRedirectHostname(host string) bool {
	if host == "" || strings.ContainsAny(host, "@/\\?#%\r\n\t ") {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(host), "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			letter := char >= 'a' && char <= 'z'
			digit := char >= '0' && char <= '9'
			if !letter && !digit && char != '-' {
				return false
			}
		}
	}
	return true
}

func redirectOverlayHost(host string) bool {
	parsed, err := url.Parse("//" + host)
	if err != nil {
		return false
	}
	name := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	return strings.HasSuffix(name, ".onion") || strings.HasSuffix(name, ".i2p")
}
