package middleware

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
)

type (
	clientIPContextKey struct{}
	peerIPContextKey   struct{}
)

// Default trusted IP ranges (private networks and loopback)
var defaultTrustedRanges = []string{
	"127.0.0.0/8",
	"::1/128",
	"169.254.0.0/16",
	"fe80::/10",
	"fc00::/7",
}

// ProxyHeaders middleware handles reverse proxy headers and extracts real client IP
func ProxyHeaders(cfg *config.Config) func(http.Handler) http.Handler {
	// Parse trusted IP ranges
	trustedNets := trustedProxyNets(cfg)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Get the immediate remote address
			remoteAddr := r.RemoteAddr
			if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
				remoteAddr = host
			}

			// Check if the request is from a trusted proxy
			isTrusted := isIPTrusted(remoteAddr, trustedNets)

			var realIP string

			if isTrusted {
				// Process proxy headers in order of preference
				header := "auto"
				if cfg != nil {
					header = cfg.Server.TrustedProxies.ClientIPHeader
				}
				realIP = extractRealIPWithHeader(r, remoteAddr, trustedNets, header)

				// Log proxy header processing for debugging
				logrus.WithFields(logrus.Fields{
					"remote_addr":      remoteAddr,
					"real_ip":          realIP,
					"x_forwarded_for":  r.Header.Get("X-Forwarded-For"),
					"x_real_ip":        r.Header.Get("X-Real-IP"),
					"cf_connecting_ip": r.Header.Get("CF-Connecting-IP"),
					"true_client_ip":   r.Header.Get("True-Client-IP"),
				}).Debug("Processing proxy headers")
			} else {
				// Not from trusted proxy, use direct connection address
				realIP = remoteAddr

				// Log untrusted proxy attempt if headers are present
				if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "" {
					logrus.WithFields(logrus.Fields{
						"remote_addr":     remoteAddr,
						"x_forwarded_for": r.Header.Get("X-Forwarded-For"),
						"x_real_ip":       r.Header.Get("X-Real-IP"),
					}).Warn("Proxy headers from untrusted source ignored")
				}
			}

			ctx := context.WithValue(r.Context(), clientIPContextKey{}, realIP)
			ctx = context.WithValue(ctx, peerIPContextKey{}, remoteAddr)

			// Process other forwarded headers if trusted
			if isTrusted {
				// X-Forwarded-Proto (http/https)
				if proto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); proto == "http" || proto == "https" {
					r.URL.Scheme = proto
					if proto == "https" {
						ctx = context.WithValue(ctx, trustedHTTPSContextKey, true)
					}
				}

				// X-Forwarded-Host
				if host := r.Header.Get("X-Forwarded-Host"); host != "" {
					r.Host = host
				}

				// X-Forwarded-Port
				if port := r.Header.Get("X-Forwarded-Port"); port != "" {
					r.URL.Host = net.JoinHostPort(r.Host, port)
				}
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func OriginalPeerIP(r *http.Request) string {
	if peer, ok := r.Context().Value(peerIPContextKey{}).(string); ok {
		return peer
	}
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		return parseIP(host)
	}
	return parseIP(peer)
}

// ClientIP returns the peer-validated client IP stored by ProxyHeaders.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	clientIP, ok := r.Context().Value(clientIPContextKey{}).(string)
	if !ok {
		return ""
	}
	return parseIP(clientIP)
}

func IsTrustedPeer(r *http.Request, cfg *config.Config) bool {
	return isIPTrusted(OriginalPeerIP(r), trustedProxyNets(cfg))
}

func trustedProxyNets(cfg *config.Config) []*net.IPNet {
	var configured []string
	if cfg != nil {
		configured = append(configured, cfg.Security.TrustedIPs...)
		configured = append(configured, cfg.Server.TrustedProxies.Additional...)
		if ip := net.ParseIP(cfg.Server.Host); ip != nil {
			prefix := 64
			if ip.To4() != nil {
				prefix = 24
			}
			configured = append(configured, ip.String()+"/"+strconv.Itoa(prefix))
		}
	}
	return parseTrustedIPs(configured)
}

func extractRealIPWithHeader(r *http.Request, peer string, trustedNets []*net.IPNet, selected string) string {
	if selected != "" && selected != "auto" {
		values := r.Header.Values(selected)
		for index := len(values) - 1; index >= 0; index-- {
			if selected == "X-Forwarded-For" {
				chain := strings.Split(values[index], ",")
				if ip := resolveProxyChain(chain, peer, trustedNets); ip != "" {
					return ip
				}
				continue
			}
			if selected == "Forwarded" {
				if ip := resolveProxyChain(forwardedHops(values[index]), peer, trustedNets); ip != "" {
					return ip
				}
				continue
			}
			if ip := parseIP(values[index]); ip != "" {
				return ip
			}
		}
		return parseIP(peer)
	}
	for _, header := range []string{"X-Forwarded-For", "Forwarded"} {
		values := r.Header.Values(header)
		if len(values) == 0 {
			continue
		}
		var chain []string
		if header == "X-Forwarded-For" {
			for _, value := range values {
				chain = append(chain, strings.Split(value, ",")...)
			}
		} else {
			for _, value := range values {
				chain = append(chain, forwardedHops(value)...)
			}
		}
		return resolveProxyChain(chain, peer, trustedNets)
	}
	for _, header := range []string{"CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"} {
		if values := r.Header.Values(header); len(values) > 0 {
			if ip := parseIP(values[len(values)-1]); ip != "" {
				return ip
			}
		}
	}
	if ip := parseIP(peer); ip != "" {
		return ip
	}
	return ""
}

func resolveProxyChain(chain []string, peer string, trustedNets []*net.IPNet) string {
	peerIP := parseIP(peer)
	nearest := peerIP
	if len(chain) > 32 {
		chain = chain[len(chain)-32:]
	}
	for index := len(chain) - 1; index >= 0; index-- {
		ip := parseIP(chain[index])
		if ip == "" {
			return nearest
		}
		if !isIPTrusted(ip, trustedNets) {
			return ip
		}
		nearest = ip
	}
	if len(chain) > 0 {
		if ip := parseIP(chain[0]); ip != "" {
			return ip
		}
	}
	return nearest
}

func forwardedHops(value string) []string {
	var hops []string
	for _, element := range strings.Split(value, ",") {
		for _, parameter := range strings.Split(element, ";") {
			key, candidate, found := strings.Cut(strings.TrimSpace(parameter), "=")
			if found && strings.EqualFold(key, "for") {
				hops = append(hops, strings.TrimSpace(candidate))
				break
			}
		}
	}
	return hops
}

// parseIP validates and returns a clean IP address
func parseIP(ipStr string) string {
	ipStr = strings.TrimSpace(ipStr)
	ipStr = strings.Trim(ipStr, `"`)
	if strings.HasPrefix(ipStr, "[") {
		if end := strings.IndexByte(ipStr, ']'); end > 0 {
			ipStr = ipStr[1:end]
		}
	} else if host, _, err := net.SplitHostPort(ipStr); err == nil {
		ipStr = host
	}
	if zone := strings.LastIndexByte(ipStr, '%'); zone >= 0 {
		ipStr = ipStr[:zone]
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ""
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4.String()
	}
	return ip.String()
}

// parseTrustedIPs parses trusted IP ranges from config and defaults
func parseTrustedIPs(configTrusted []string) []*net.IPNet {
	var nets []*net.IPNet

	// Parse default trusted ranges
	for _, cidr := range defaultTrustedRanges {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			logrus.WithError(err).Warnf("Failed to parse default trusted range: %s", cidr)
			continue
		}
		nets = append(nets, ipNet)
	}

	// Parse config trusted IPs
	for _, cidr := range configTrusted {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}

		// If no CIDR notation, assume /32 for IPv4 or /128 for IPv6
		if !strings.Contains(cidr, "/") {
			ip := net.ParseIP(cidr)
			if ip == nil {
				logrus.Warnf("Invalid IP address in trusted IPs: %s", cidr)
				continue
			}
			if ip.To4() != nil {
				cidr = cidr + "/32"
			} else {
				cidr = cidr + "/128"
			}
		}

		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			logrus.WithError(err).Warnf("Failed to parse trusted IP range: %s", cidr)
			continue
		}
		nets = append(nets, ipNet)
	}

	logrus.Infof("Loaded %d trusted IP ranges", len(nets))
	return nets
}

// isIPTrusted checks if an IP is in the trusted ranges
func isIPTrusted(ipStr string, trustedNets []*net.IPNet) bool {
	ip := net.ParseIP(parseIP(ipStr))
	if ip == nil {
		return false
	}

	for _, ipNet := range trustedNets {
		if ipNet.Contains(ip) {
			return true
		}
	}

	return false
}
