package handler

import (
	"context"
	"crypto/subtle"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"golang.org/x/net/publicsuffix"
	"gorm.io/gorm"
)

// AutodiscoverData is the public response schema shared by the discovery URL
// and the versioned API root.
type AutodiscoverData struct {
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	API           AutodiscoverAPI   `json:"api"`
	URLs          []string          `json:"urls"`
	CLIVersions   map[string]string `json:"cli_versions"`
	AgentVersions map[string]string `json:"agent_versions,omitempty"`
	Onion         string            `json:"onion,omitempty"`
	I2P           string            `json:"i2p,omitempty"`
}

// AutodiscoverAPI contains the active REST API version.
type AutodiscoverAPI struct {
	CurrentVersion string `json:"current_version"`
}

var publicIPHostCache struct {
	sync.RWMutex
	hosts       []string
	initialized bool
}

var ipLookupServices = []string{
	"http://ifcfg.us",
	"http://ifconfig.co",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
}

// RefreshPublicIPHosts refreshes the ordered public IP address
// fallback used when configured and hostname-based origins are unavailable.
func RefreshPublicIPHosts() error {
	ips, err := discoverPublicIPs()
	if err != nil {
		return err
	}
	var ipv6, ipv4 []string
	for _, ip := range ips {
		if ip.To4() == nil {
			ipv6 = append(ipv6, ip.String())
		} else {
			ipv4 = append(ipv4, ip.To4().String())
		}
	}
	hosts := append(ipv6, ipv4...)
	publicIPHostCache.Lock()
	publicIPHostCache.hosts = hosts
	publicIPHostCache.initialized = true
	publicIPHostCache.Unlock()
	return nil
}

func discoverPublicIPs() ([]net.IP, error) {
	return discoverPublicIPsWithLookup(fetchPublicIP, localGlobalIPv6)
}

func discoverPublicIPsWithLookup(lookup func(string, string) net.IP, ipv6Fallback func() net.IP) ([]net.IP, error) {
	var ips []net.IP
	for _, network := range []string{"tcp4", "tcp6"} {
		for _, endpoint := range ipLookupServices {
			ip := lookup(endpoint, network)
			if isPublicLookupIP(ip) && (network == "tcp4") == (ip.To4() != nil) {
				ips = append(ips, ip)
				break
			}
		}
	}
	hasIPv6 := false
	for _, ip := range ips {
		hasIPv6 = hasIPv6 || ip.To4() == nil
	}
	if !hasIPv6 && ipv6Fallback != nil {
		if ip := ipv6Fallback(); ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() && !isUniqueLocalIPv6(ip) {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("failed to discover public IP")
	}
	return ips, nil
}

func isPublicLookupIP(ip net.IP) bool {
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

func fetchPublicIP(endpoint, network string) net.IP {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
	}}
	defer client.CloseIdleConnections()
	response, err := client.Get(endpoint)
	if err != nil {
		return nil
	}
	if response.StatusCode != http.StatusOK {
		if closeErr := response.Body.Close(); closeErr != nil {
			return nil
		}
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 64))
	closeErr := response.Body.Close()
	if err != nil || closeErr != nil {
		return nil
	}
	return parsePublicIPResponse(response.StatusCode, body)
}

func parsePublicIPResponse(status int, body []byte) net.IP {
	if status != http.StatusOK {
		return nil
	}
	return net.ParseIP(strings.TrimSpace(string(body)))
}

func localGlobalIPv6() net.IP {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var ip net.IP
			switch value := address.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil && ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !isUniqueLocalIPv6(ip) {
				return ip
			}
		}
	}
	return nil
}

func isUniqueLocalIPv6(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc
}

func cachedPublicIPHosts() ([]string, bool) {
	publicIPHostCache.RLock()
	defer publicIPHostCache.RUnlock()
	return append([]string(nil), publicIPHostCache.hosts...), publicIPHostCache.initialized
}

// Autodiscover serves the public, versioned client connection metadata.
func Autodiscover(cfg *config.Config, overlayAddresses ...func() string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSpace(cfg.Application.Name)
		if name == "" {
			name = config.InternalName
		}
		version := cfg.Version
		apiVersion := cfg.Server.APIVersion
		if apiVersion == "" {
			apiVersion = "v1"
		}
		pages := &PublicPages{cfg: cfg}
		var torAddress string
		if len(overlayAddresses) > 0 && overlayAddresses[0] != nil {
			pages.SetTorAddressProvider(overlayAddresses[0])
			torAddress = overlayAddresses[0]()
		}
		i2pAddress := ""
		if len(overlayAddresses) > 1 && overlayAddresses[1] != nil {
			pages.SetI2PAddressProvider(overlayAddresses[1])
			i2pAddress = overlayAddresses[1]()
		}
		origin := pages.buildURL(r, "")
		urls := []string{}
		torRequest := middleware.IsTorHost(r.Host, torAddress)
		i2pRequest := middleware.IsI2PHost(r.Host, i2pAddress)
		if origin != "" && !torRequest && !i2pRequest {
			urls = []string{origin}
		}
		data := AutodiscoverData{
			Name:        name,
			Version:     version,
			API:         AutodiscoverAPI{CurrentVersion: apiVersion},
			URLs:        urls,
			CLIVersions: map[string]string{},
		}
		if cfg.Server.Tor.Expose && torAddress != "" && !i2pRequest {
			data.Onion = torAddress
		}
		if cfg.Server.I2P.Expose && i2pAddress != "" && !torRequest {
			data.I2P = i2pAddress
		}
		writeSuccess(w, r, http.StatusOK, data)
	}
}

// TokenCheck validates a supplied bearer credential without echoing it or
// mutating token usage state.
func TokenCheck(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
			writeInvalidToken(w, r)
			return
		}
		credential := parts[1]
		if operatorTokenMatches(cfg.Security.OperatorToken, credential) {
			writeSuccess(w, r, http.StatusOK, map[string]string{"kind": "operator"})
			return
		}
		now := time.Now().UTC()
		if strings.HasPrefix(credential, "adm_") {
			var token model.ServerAdminAPIToken
			if err := db.Where("token_hash = ? AND is_active = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", model.HashToken(credential), true, now).First(&token).Error; err == nil {
				var admin model.ServerAdmin
				if db.First(&admin, token.AdminID).Error == nil && admin.IsActive && (admin.LockedUntil == nil || !now.Before(*admin.LockedUntil)) {
					data := map[string]string{"kind": "owner"}
					if hasAgentScope(token.Scopes) {
						data["scope"] = "agent"
					}
					writeSuccess(w, r, http.StatusOK, data)
					return
				}
			}
		}
		if strings.HasPrefix(credential, "usr_") {
			var token model.Token
			if err := db.Where("token_hash = ? AND is_active = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", model.HashToken(credential), true, now).First(&token).Error; err == nil {
				var user model.User
				if db.First(&user, token.UserID).Error == nil && user.IsActive && user.Status == "active" {
					data := map[string]string{"kind": "user"}
					if hasAgentScope(token.Scopes) {
						data["scope"] = "agent"
					}
					writeSuccess(w, r, http.StatusOK, data)
					return
				}
			}
		}
		writeInvalidToken(w, r)
	}
}

func writeInvalidToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
}

func operatorTokenMatches(expected, actual string) bool {
	return expected != "" && len(expected) == len(actual) && subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1
}

func hasAgentScope(scopes string) bool {
	for _, scope := range strings.Split(scopes, ",") {
		if strings.TrimSpace(scope) == model.ScopeAgent {
			return true
		}
	}
	return false
}

func requestOrigin(r *http.Request, configured string, configs ...*config.Config) string {
	var cfg *config.Config
	if len(configs) > 0 {
		cfg = configs[0]
	}
	return requestOriginWithFallback(r, configured, cfg, true)
}

func requestOriginWithFallback(r *http.Request, configured string, cfg *config.Config, allowMachineFallback bool) string {
	return requestOriginWithFallbackScheme(r, configured, cfg, allowMachineFallback, "http")
}

func requestOriginWithFallbackScheme(r *http.Request, configured string, cfg *config.Config, allowMachineFallback bool, fallbackScheme string) string {
	if origin := configuredOrigin(configured); origin != "" {
		return origin
	}
	if r == nil {
		return startupOrigin(cfg)
	}

	trusted := middleware.IsTrustedPeer(r, cfg)
	scheme := requestScheme(r, cfg, fallbackScheme)

	host := ""
	forwardedPort := ""
	if trusted {
		for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			candidate := strings.TrimSpace(firstHeaderValue(r.Header.Get(name)))
			if validPublicHost(candidate) && isPublicURLHost(candidate) {
				host = candidate
				break
			}
		}
		forwardedPort = strings.TrimSpace(firstHeaderValue(r.Header.Get("X-Forwarded-Port")))
	}
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if !validPublicHost(host) || !isPublicURLHost(host) {
		host = ""
	}

	domains := configuredPublicDomains(os.Getenv("DOMAIN"), isDevelopmentConfig(cfg))
	if len(domains) > 0 {
		if host != "" && !domainAllowed(domains, hostWithoutPort(host)) {
			host = ""
		}
		if host == "" {
			host = domains[0]
		}
	}
	if host == "" {
		if allowMachineFallback {
			host = fallbackPublicHost()
		}
		if host == "" {
			return ""
		}
	}
	if forwardedPort != "" && validPort(forwardedPort) {
		host = net.JoinHostPort(hostWithoutPort(host), forwardedPort)
	} else if parsed, err := url.Parse("//" + host); err == nil && parsed.Port() == "" {
		port := 0
		if cfg != nil {
			port = cfg.Server.Port
			if scheme == "https" && cfg.Server.HTTPSPort > 0 {
				port = cfg.Server.HTTPSPort
			}
		}
		if port > 0 && (port != 80 || scheme != "http") && (port != 443 || scheme != "https") {
			host = net.JoinHostPort(parsed.Hostname(), strconv.Itoa(port))
		}
	}
	parsed := &url.URL{Scheme: scheme, Host: host}
	if parsed.Port() == "80" && scheme == "http" || parsed.Port() == "443" && scheme == "https" {
		parsed.Host = parsed.Hostname()
	}
	return parsed.String()
}

func requestScheme(r *http.Request, cfg *config.Config, fallback string) string {
	if r == nil {
		return fallback
	}
	scheme := fallback
	if r.TLS != nil {
		scheme = "https"
	}
	if !middleware.IsTrustedPeer(r, cfg) {
		return scheme
	}
	for _, value := range []string{r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Ssl"), r.Header.Get("X-Url-Scheme")} {
		value = strings.ToLower(strings.TrimSpace(firstHeaderValue(value)))
		if config.IsTruthy(value) {
			return "https"
		}
		if config.IsFalsy(value) {
			return "http"
		}
		if value == "http" || value == "https" {
			return value
		}
	}
	return scheme
}

func startupOrigin(cfg *config.Config, databases ...*gorm.DB) string {
	if cfg == nil {
		return ""
	}
	publicScheme := ""
	if origin := validatedPublicOrigin(cfg.Server.PublicOrigin, isDevelopmentConfig(cfg)); origin != "" {
		if parsed, err := url.Parse(origin); err == nil {
			publicScheme = parsed.Scheme
		}
	}
	var learned []model.LearnedOrigin
	learning := cfg.Server.URLDetection == (config.URLDetectionConfig{}) || cfg.Server.URLDetection.Learning
	if learning && len(databases) > 0 && databases[0] != nil {
		learned, _ = model.ReadLearnedOrigins(databases[0], time.Now().UTC())
	}
	host := ""
	var selectedLearned *model.LearnedOrigin
	for _, origin := range learned {
		if config.IsValidHost(hostWithoutPort(origin.Host), isDevelopmentConfig(cfg), config.InternalName) {
			selected := origin
			selectedLearned = &selected
			break
		}
	}
	if domains := configuredPublicDomains(os.Getenv("DOMAIN"), isDevelopmentConfig(cfg)); len(domains) > 0 {
		host = domains[0]
	} else if selectedLearned != nil {
		host = selectedLearned.Host
	} else {
		host = fallbackPublicHost()
	}
	if host == "" {
		return ""
	}
	scheme := "http"
	port := cfg.Server.Port
	if publicScheme != "" {
		scheme = publicScheme
	}
	if publicScheme == "" && (cfg.Server.SSLEnabled || cfg.Server.Port == 443 || cfg.Server.HTTPSPort > 0) {
		scheme = "https"
		if cfg.Server.HTTPSPort > 0 {
			port = cfg.Server.HTTPSPort
		}
	} else if publicScheme == "" && selectedLearned != nil && (selectedLearned.Scheme == "http" || selectedLearned.Scheme == "https") {
		scheme = selectedLearned.Scheme
	}
	if publicScheme == "https" && cfg.Server.HTTPSPort > 0 {
		port = cfg.Server.HTTPSPort
	}
	if port == 0 && cfg.Server.Port > 0 {
		port = cfg.Server.Port
	}
	if port > 0 && (port != 80 || scheme != "http") && (port != 443 || scheme != "https") {
		name := strings.Trim(host, "[]")
		host = net.JoinHostPort(name, strconv.Itoa(port))
	}
	return (&url.URL{Scheme: scheme, Host: host}).String()
}

// domainAllowed limits request-derived public hosts to the configured domain
// list and its inferred wildcard, preventing trusted-proxy host injection.
func domainAllowed(domains []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if containsDomain(domains, host) {
		return true
	}
	if len(domains) < 2 {
		return false
	}
	base := ""
	strictSubdomain := false
	for _, domain := range domains {
		name := strings.ToLower(hostWithoutPort(domain))
		candidate, err := publicsuffix.EffectiveTLDPlusOne(name)
		if err != nil {
			return false
		}
		if base == "" {
			base = candidate
		} else if base != candidate {
			return false
		}
		if name != candidate && strings.HasSuffix(name, "."+candidate) {
			strictSubdomain = true
		}
	}
	return base != "" && strictSubdomain && strings.HasSuffix(host, "."+base)
}

func inferredDomainWildcard(domains []string) string {
	return inferredDomainWildcardWithMinimum(domains, 2)
}

func inferredDomainWildcardWithMinimum(domains []string, minimum int) string {
	if minimum < 2 {
		minimum = 2
	}
	if len(domains) < 2 {
		return ""
	}
	base := ""
	strictSubdomain := false
	for _, domain := range domains {
		host := strings.ToLower(hostWithoutPort(domain))
		candidate, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil {
			return ""
		}
		if base != "" && base != candidate {
			return ""
		}
		base = candidate
		if host != candidate && strings.HasSuffix(host, "."+candidate) {
			strictSubdomain = true
		}
	}
	if !strictSubdomain || len(domains) < minimum {
		return ""
	}
	return "*." + base
}

func configuredOrigin(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !validPublicHost(parsed.Host) || !isPublicURLHost(parsed.Host) {
		return ""
	}
	if parsed.Port() == "80" && parsed.Scheme == "http" || parsed.Port() == "443" && parsed.Scheme == "https" {
		parsed.Host = parsed.Hostname()
	}
	return parsed.Scheme + "://" + parsed.Host
}

func firstHeaderValue(value string) string {
	value, _, _ = strings.Cut(value, ",")
	return strings.TrimSpace(value)
}

func fallbackPublicHost() string {
	if host, err := os.Hostname(); err == nil {
		host = strings.TrimSuffix(strings.TrimSpace(host), ".")
		if validPublicFQDN(host) {
			return host
		}
	}
	host := strings.TrimSuffix(strings.TrimSpace(os.Getenv("HOSTNAME")), ".")
	if validPublicFQDN(host) {
		return host
	}
	hosts, initialized := cachedPublicIPHosts()
	if !initialized {
		if RefreshPublicIPHosts() != nil {
			return ""
		}
		hosts, _ = cachedPublicIPHosts()
	}
	if len(hosts) == 0 {
		return ""
	}
	if net.ParseIP(hosts[0]).To4() == nil {
		return "[" + hosts[0] + "]"
	}
	return hosts[0]
}

func validPublicFQDN(host string) bool {
	if !validPublicHost(host) || !isPublicURLHost(host) {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func configuredPublicDomains(value string, development ...bool) []string {
	devMode := len(development) > 0 && development[0]
	var domains []string
	for _, candidate := range config.ValidDomainEntries(value, devMode) {
		if validPublicHost(candidate) && hostWithoutPort(candidate) == candidate && isPublicURLHost(candidate) {
			if len(domains) == 0 || !containsDomain(domains, candidate) {
				domains = append(domains, candidate)
			}
		}
	}
	return domains
}

func isDevelopmentConfig(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return config.IsDevelopmentMode(cfg.Server.Mode)
}

func containsDomain(domains []string, host string) bool {
	for _, domain := range domains {
		if strings.EqualFold(domain, host) {
			return true
		}
	}
	return false
}

func hostWithoutPort(host string) string {
	parsed, err := url.Parse("//" + host)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

func isPublicURLHost(host string) bool {
	name := hostWithoutPort(host)
	if name == "" || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return false
	}
	if ip := net.ParseIP(name); ip != nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate()
	}
	return true
}
