package middleware

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"gorm.io/gorm"
)

type securityContextKey string

const (
	trustedHTTPSContextKey securityContextKey = "trusted_https"
	torRequestContextKey   securityContextKey = "tor_request"
	i2pRequestContextKey   securityContextKey = "i2p_request"
	torAddressContextKey   securityContextKey = "tor_address"
	i2pAddressContextKey   securityContextKey = "i2p_address"
	csrfContextKey         securityContextKey = "csrf_token"
)

// Security adds browser security headers and signed double-submit CSRF protection.
func Security(cfg *config.Config, databases ...*gorm.DB) func(http.Handler) http.Handler {
	var db *gorm.DB
	if len(databases) > 0 {
		db = databases[0]
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			setSecurityHeaders(w, r, cfg)
			if r.Method == http.MethodGet && !isBackendPath(r.URL.Path) {
				token := csrfCookieToken(cfg, r)
				if token == "" {
					var err error
					token, err = GenerateCSRFToken(cfg)
					if err != nil {
						writeSecurityError(w, http.StatusInternalServerError, "SERVER_ERROR", "Unable to issue CSRF token")
						return
					}
					setCSRFCookie(w, r, token)
					w.Header().Set("Cache-Control", "private, no-store")
				}
				r = r.WithContext(context.WithValue(r.Context(), csrfContextKey, token))
			}
			if requiresCSRF(r) && !validCSRFRequest(cfg, db, r) {
				writeSecurityError(w, http.StatusForbidden, "CSRF_FAILED", "CSRF token validation failed")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func setSecurityHeaders(w http.ResponseWriter, r *http.Request, cfg *config.Config) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	connectSources := []string{"'self'"}
	origins, allowAll, _, disabled := config.CORSOrigins(cfg)
	if allowAll && !disabled {
		connectSources = append(connectSources, "*")
	} else {
		origins = append(origins, learnedCORSOriginList(cfg)...)
		for _, origin := range origins {
			if normalized, ok := normalizeOrigin(origin); ok {
				connectSources = append(connectSources, normalized)
			}
		}
	}
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; font-src 'self' data:; connect-src "+strings.Join(connectSources, " ")+"; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	w.Header().Set("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), usb=()")
	if !IsTorRequest(r) && !IsI2PRequest(r) && (r.TLS != nil || r.Context().Value(trustedHTTPSContextKey) == true) && cfg != nil && cfg.Web.HSTS.Enabled && cfg.Web.HSTS.MaxAgeSeconds > 0 {
		value := "max-age=" + strconv.FormatInt(cfg.Web.HSTS.MaxAgeSeconds, 10)
		if cfg.Web.HSTS.IncludeSubdomains {
			value += "; includeSubDomains"
		}
		if cfg.Web.HSTS.Preload && cfg.Web.HSTS.IncludeSubdomains && cfg.Web.HSTS.MaxAgeSeconds >= 31536000 {
			value += "; preload"
		}
		w.Header().Set("Strict-Transport-Security", value)
	}
}

func requiresCSRF(r *http.Request) bool {
	if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		return false
	}
	if isBackendPath(r.URL.Path) || strings.HasPrefix(r.URL.Path, "/v2/") || strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Authorization")), "bearer ") {
		return false
	}
	return true
}

func validCSRFRequest(cfg *config.Config, db *gorm.DB, r *http.Request) bool {
	if !requestOriginMatches(cfg, db, r) {
		return false
	}
	cookie, err := r.Cookie("csrf_token")
	if err != nil {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.FormValue("csrf_token")
	}
	if token == "" || !hmac.Equal([]byte(token), []byte(cookie.Value)) {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	providedMAC, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(nonce) != 32 {
		return false
	}
	expected := csrfMAC(cfg.Security.CSRFSecret, parts[0])
	return hmac.Equal(providedMAC, expected)
}

func requestOriginMatches(cfg *config.Config, db *gorm.DB, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	return IsOwnOrigin(r, cfg, db, origin)
}

func isBackendPath(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

func csrfCookieToken(cfg *config.Config, r *http.Request) string {
	cookie, err := r.Cookie("csrf_token")
	if err != nil {
		return ""
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 2 {
		return ""
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(nonce) != 32 {
		return ""
	}
	provided, err := hex.DecodeString(parts[1])
	if err != nil || !hmac.Equal(provided, csrfMAC(cfg.Security.CSRFSecret, parts[0])) {
		return ""
	}
	return cookie.Value
}

// CSRFTokenFromContext returns the token issued to a frontend request.
func CSRFTokenFromContext(r *http.Request) string {
	token, _ := r.Context().Value(csrfContextKey).(string)
	return token
}

// IsTrustedHTTPS reports whether the request arrived over HTTPS or a trusted HTTPS proxy.
func IsTrustedHTTPS(r *http.Request) bool {
	return r.TLS != nil || r.Context().Value(trustedHTTPSContextKey) == true
}

// IsTorRequest reports whether runtime request resolution matched the active onion hostname.
func IsTorRequest(r *http.Request) bool {
	return r != nil && r.Context().Value(torRequestContextKey) == true
}

func IsI2PRequest(r *http.Request) bool {
	return r != nil && r.Context().Value(i2pRequestContextKey) == true
}

func OverlayAddresses(r *http.Request) (string, string) {
	if r == nil {
		return "", ""
	}
	tor, _ := r.Context().Value(torAddressContextKey).(string)
	i2p, _ := r.Context().Value(i2pAddressContextKey).(string)
	return tor, i2p
}

// TorRequest marks requests whose resolved Host matches the active onion hostname.
func TorRequest(onionAddress func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			onion := ""
			if onionAddress != nil {
				onion = onionAddress()
			}
			if IsTorHost(r.Host, onion) {
				r = r.WithContext(context.WithValue(r.Context(), torRequestContextKey, true))
			}
			next.ServeHTTP(w, r)
		})
	}
}

func OverlayRequest(torAddress, i2pAddress func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			tor, i2p := "", ""
			if torAddress != nil {
				tor = torAddress()
				ctx = context.WithValue(ctx, torAddressContextKey, tor)
			}
			if i2pAddress != nil {
				i2p = i2pAddress()
				ctx = context.WithValue(ctx, i2pAddressContextKey, i2p)
			}
			if IsTorHost(r.Host, tor) {
				ctx = context.WithValue(ctx, torRequestContextKey, true)
			}
			if IsI2PHost(r.Host, i2p) {
				ctx = context.WithValue(ctx, i2pRequestContextKey, true)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func IsI2PHost(host, address string) bool {
	host = strings.TrimSpace(host)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return address != "" && strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(strings.TrimSpace(address), "."))
}

// IsTorHost compares a request authority with the active onion hostname.
func IsTorHost(host, onion string) bool {
	host = strings.TrimSpace(host)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	return onion != "" && strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(strings.TrimSpace(onion), "."))
}

// CookieSecure reports whether a cookie should use Secure for this request.
func CookieSecure(r *http.Request) bool {
	if IsI2PRequest(r) {
		return false
	}
	return IsTorRequest(r) || IsTrustedHTTPS(r)
}

func csrfMAC(secret, nonce string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("csrf-v1|" + nonce))
	return mac.Sum(nil)
}

// GenerateCSRFToken returns a signed token for server-rendered forms.
func GenerateCSRFToken(cfg *config.Config) (string, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	nonceText := base64.RawURLEncoding.EncodeToString(nonce)
	macText := hex.EncodeToString(csrfMAC(cfg.Security.CSRFSecret, nonceText))
	return nonceText + "." + macText, nil
}

// CSRFTokenHandler issues a signed token cookie for server-rendered forms.
func CSRFTokenHandler(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, err := GenerateCSRFToken(cfg)
		if err != nil {
			writeSecurityError(w, http.StatusInternalServerError, "SERVER_ERROR", "Unable to issue CSRF token")
			return
		}
		setCSRFCookie(w, r, token)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_ = json.NewEncoder(w).Encode(map[string]string{"csrf_token": token})
		}
	}
}

func setCSRFCookie(w http.ResponseWriter, r *http.Request, token string) {
	secure := CookieSecure(r)
	http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: token, Path: "/", Secure: secure, HttpOnly: false, SameSite: http.SameSiteStrictMode, MaxAge: 3600})
}

func writeSecurityError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	_ = encoder.Encode(map[string]any{"ok": false, "error": code, "message": message})
}
