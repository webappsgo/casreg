package handler

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestDiscoverPublicIPsUsesOrderedFamilyLookupsAndIPv6Fallback(t *testing.T) {
	var calls []string
	lookup := func(endpoint, network string) net.IP {
		calls = append(calls, network+" "+endpoint)
		if network == "tcp4" && endpoint == ipLookupServices[1] {
			return net.ParseIP("8.8.8.8")
		}
		if network == "tcp6" {
			return nil
		}
		return nil
	}
	fallback := func() net.IP { return net.ParseIP("2001:4860:4860::8888") }
	ips, err := discoverPublicIPsWithLookup(lookup, fallback)
	if err != nil || len(ips) != 2 || ips[0].String() != "8.8.8.8" || ips[1].String() != "2001:4860:4860::8888" {
		t.Fatalf("discovered public IPs = %v, %v", ips, err)
	}
	if len(calls) != len(ipLookupServices)+2 || calls[0] != "tcp4 "+ipLookupServices[0] || calls[1] != "tcp4 "+ipLookupServices[1] || calls[len(ipLookupServices)+1] != "tcp6 "+ipLookupServices[len(ipLookupServices)-1] {
		t.Fatalf("lookup order = %v", calls)
	}
	if got := parsePublicIPResponse(http.StatusForbidden, []byte("8.8.8.8")); got != nil {
		t.Fatalf("non-200 lookup returned %v", got)
	}
	if got := parsePublicIPResponse(http.StatusOK, []byte("8.8.8.8\n")); got == nil || got.String() != "8.8.8.8" {
		t.Fatalf("valid bare address parsed as %v", got)
	}
}

func TestDiscoverPublicIPsFailsWithoutValidLookupOrIPv6Fallback(t *testing.T) {
	ips, err := discoverPublicIPsWithLookup(func(string, string) net.IP { return nil }, func() net.IP { return net.ParseIP("fd00::1") })
	if err == nil || len(ips) != 0 {
		t.Fatalf("private lookup/fallback result = %v, %v", ips, err)
	}
}

func TestDiscoverPublicIPsRejectsLinkLocalIPv6Fallback(t *testing.T) {
	for _, fallback := range []string{"fe80::1", "::"} {
		t.Run(fallback, func(t *testing.T) {
			ips, err := discoverPublicIPsWithLookup(func(string, string) net.IP { return nil }, func() net.IP { return net.ParseIP(fallback) })
			if err == nil || len(ips) != 0 {
				t.Fatalf("link-local or unspecified IPv6 fallback = %v, %v; want no discovered address", ips, err)
			}
		})
	}
}

func TestAutodiscoverReturnsPublicClientMetadata(t *testing.T) {
	cfg := &config.Config{Version: "1.2.3", Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{APIVersion: "v2", PublicOrigin: "https://registry.example.com"}}
	request := httptest.NewRequest(http.MethodGet, "https://registry.example.com/api/autodiscover", nil)
	response := httptest.NewRecorder()
	Autodiscover(cfg).ServeHTTP(response, request)
	var envelope struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !envelope.OK || envelope.Data["name"] != "casreg" || envelope.Data["version"] != "1.2.3" {
		t.Fatalf("unexpected discovery response: %d %s", response.Code, response.Body.String())
	}
	if envelope.Data["urls"].([]any)[0] != "https://registry.example.com" {
		t.Fatalf("discovery origin included a path or internal host: %v", envelope.Data["urls"])
	}
	api := envelope.Data["api"].(map[string]any)
	if api["current_version"] != "v2" || envelope.Data["cli_versions"] == nil || envelope.Data["agent_versions"] != nil || envelope.Data["agent_min_version"] != nil {
		t.Fatalf("required discovery fields missing: %v", envelope.Data)
	}
	for _, private := range []string{"database", "settings", "config", "secret", "token"} {
		if strings.Contains(strings.ToLower(response.Body.String()), private) {
			t.Errorf("discovery response exposed private field %q: %s", private, response.Body.String())
		}
	}
}

func TestAutodiscoverKeepsOverlayAddressOutOfURLsAndGatesExposure(t *testing.T) {
	address := strings.Repeat("a", 56) + ".onion"
	for _, exposed := range []bool{false, true} {
		t.Run(map[bool]string{false: "hidden", true: "exposed"}[exposed], func(t *testing.T) {
			cfg := &config.Config{Application: config.ApplicationConfig{Name: "casreg"}, Server: config.ServerConfig{PublicOrigin: "https://registry.example.com", Tor: config.TorConfig{Expose: exposed}}}
			request := httptest.NewRequest(http.MethodGet, "http://"+address+"/api/autodiscover", nil)
			request.Host = address
			response := httptest.NewRecorder()
			Autodiscover(cfg, func() string { return address }).ServeHTTP(response, request)
			var envelope struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if urls := envelope.Data["urls"].([]any); len(urls) != 0 {
				t.Fatalf("Tor request returned public origins in urls: %v", urls)
			}
			if exposed && envelope.Data["onion"] != address {
				t.Fatalf("exposed onion field = %v", envelope.Data["onion"])
			}
			if !exposed && envelope.Data["onion"] != nil {
				t.Fatalf("unexposed onion address was returned: %v", envelope.Data["onion"])
			}
		})
	}
}

func TestRequestOriginRejectsUnresolvedAndUnlistedHosts(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com,mirror.example.com")
	for _, host := range []string{"localhost:8080", "attacker.other.com"} {
		request := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		origin := requestOrigin(request, "", &config.Config{})
		if origin != "http://registry.example.com" {
			t.Errorf("request host %q resolved to %q", host, origin)
		}
	}
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
	origin := requestOrigin(request, "", &config.Config{})
	fallback := fallbackPublicHost()
	if fallback == "" && origin != "" {
		t.Fatalf("unresolved host produced public origin %q", origin)
	}
	if fallback != "" && origin != "http://"+fallback {
		t.Fatalf("host fallback origin = %q, want http://%s", origin, fallback)
	}
}

func TestRequestOriginUsesTrustedForwardedHostSchemeAndPort(t *testing.T) {
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "http://internal.example.com/", nil)
	request.RemoteAddr = "127.0.0.1:9000"
	request.Header.Set("X-Forwarded-Host", "registry.example.com, ignored.example.com")
	request.Header.Set("X-Forwarded-Proto", "https, http")
	request.Header.Set("X-Forwarded-Port", "8443")
	if got := requestOrigin(request, "", &config.Config{}); got != "https://registry.example.com:8443" {
		t.Fatalf("trusted forwarded origin = %q", got)
	}

	request.Header.Set("X-Forwarded-Port", "443")
	if got := requestOrigin(request, "", &config.Config{}); got != "https://registry.example.com" {
		t.Fatalf("default forwarded port was not stripped: %q", got)
	}

	request.Header.Set("X-Forwarded-Port", "invalid")
	if got := requestOrigin(request, "", &config.Config{}); got != "https://registry.example.com" {
		t.Fatalf("invalid forwarded port changed the origin: %q", got)
	}
}

func TestRequestOriginFallsBackToConfiguredListenerPort(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := &config.Config{Server: config.ServerConfig{Port: 8080}}
	request := httptest.NewRequest(http.MethodGet, "http://registry.example.com/", nil)
	request.Host = "registry.example.com"
	request.RemoteAddr = "203.0.113.10:5000"
	if got := requestOrigin(request, "", cfg); got != "http://registry.example.com:8080" {
		t.Fatalf("HTTP listener fallback origin = %q", got)
	}
	cfg.Server.HTTPSPort = 8443
	request = httptest.NewRequest(http.MethodGet, "https://registry.example.com/", nil)
	request.Host = "registry.example.com"
	request.RemoteAddr = "203.0.113.10:5000"
	if got := requestOrigin(request, "", cfg); got != "https://registry.example.com:8443" {
		t.Fatalf("HTTPS listener fallback origin = %q", got)
	}
}

func TestRequestOriginConstrainsTrustedProxyHostsToConfiguredDomain(t *testing.T) {
	t.Setenv("DOMAIN", "registry.example.com,mirror.example.com")
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:9000"
	request.Header.Set("X-Forwarded-Host", "attacker.other.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	if got := requestOrigin(request, "", &config.Config{}); got != "https://registry.example.com" {
		t.Fatalf("unlisted trusted-proxy host resolved to %q", got)
	}
	request.Header.Set("X-Forwarded-Host", "images.registry.example.com")
	if got := requestOrigin(request, "", &config.Config{}); got != "https://images.registry.example.com" {
		t.Fatalf("configured wildcard subdomain resolved to %q", got)
	}
}

func TestDomainAllowedRequiresWildcardEvidence(t *testing.T) {
	if domainAllowed([]string{"registry.example.com"}, "images.registry.example.com") {
		t.Fatal("a single DOMAIN entry must not infer a wildcard before a trusted subdomain is learned")
	}
	if !domainAllowed([]string{"registry.example.com", "mirror.example.com"}, "images.registry.example.com") {
		t.Fatal("matching DOMAIN entries should infer their shared wildcard")
	}
	if domainAllowed([]string{"example.com", "example.com"}, "images.example.com") {
		t.Fatal("duplicate apex entries are not evidence for a wildcard")
	}
	if domainAllowed([]string{"registry.example.com", "other.example.com.net"}, "images.registry.example.com") {
		t.Fatal("different eTLD+1 values must not infer a wildcard")
	}
	if domains := configuredPublicDomains("registry.example.com, REGISTRY.example.com"); len(domains) != 1 {
		t.Fatalf("duplicate DOMAIN values were not deduplicated: %#v", domains)
	}
	if domains := configuredPublicDomains("203.0.113.4, registry.example.com, registry.example.com"); len(domains) != 1 || domains[0] != "registry.example.com" {
		t.Fatalf("production configured domains = %v", domains)
	}
	if domains := configuredPublicDomains("localhost, app.test, 127.0.0.1", true); len(domains) != 1 || domains[0] != "app.test" {
		t.Fatalf("development configured domains = %v", domains)
	}
}

func TestInferredDomainWildcardRequiresSharedBaseAndStrictSubdomain(t *testing.T) {
	for _, tc := range []struct {
		domains []string
		want    string
	}{
		{[]string{"example.com", "www.example.com"}, "*.example.com"},
		{[]string{"example.com", "example.com"}, ""},
		{[]string{"example.com", "api.other.com"}, ""},
		{[]string{"example.co.uk", "api.example.co.uk"}, "*.example.co.uk"},
	} {
		if got := inferredDomainWildcard(tc.domains); got != tc.want {
			t.Errorf("inferredDomainWildcard(%v) = %q, want %q", tc.domains, got, tc.want)
		}
	}
}

func TestRequestOriginIgnoresForwardedHeadersFromUntrustedPeer(t *testing.T) {
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "http://public.example.com/", nil)
	request.RemoteAddr = "203.0.113.9:9000"
	request.Header.Set("X-Forwarded-Host", "attacker.other.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	if got := requestOrigin(request, "", &config.Config{}); got != "http://public.example.com" {
		t.Fatalf("untrusted forwarded headers affected origin: %q", got)
	}
}

func TestTokenCheckAcceptsOnlyActiveBearerCredentials(t *testing.T) {
	db := identityTestDB(t)
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.ServerAdminAPIToken{}); err != nil {
		t.Fatal(err)
	}
	user := model.User{Username: "discovery-user", Email: "discovery@example.test", Role: model.RoleUser, IsActive: true, Status: "active"}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	userCredential := testutil.Credential(t, "usr_")
	if err := db.Create(&model.Token{UserID: user.ID, Name: "discovery", TokenHash: model.HashToken(userCredential), Scopes: model.ScopeAgent, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "discovery-admin", IsActive: true, IsPrimary: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	adminCredential := testutil.Credential(t, "adm_")
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "discovery", TokenHash: model.HashToken(adminCredential), Scopes: model.ScopeAgent, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	expired := time.Now().UTC().Add(-time.Minute)
	expiredCredential := testutil.Credential(t, "usr_")
	if err := db.Create(&model.Token{UserID: user.ID, Name: "expired", TokenHash: model.HashToken(expiredCredential), Scopes: model.ScopeRead, IsActive: true, ExpiresAt: &expired}).Error; err != nil {
		t.Fatal(err)
	}
	operatorCredential := testutil.Credential(t, "operator-")
	unknownCredential := testutil.Credential(t, "usr_")
	cfg := &config.Config{Security: config.SecurityConfig{OperatorToken: operatorCredential}}
	handler := TokenCheck(cfg, db)
	for _, test := range []struct {
		name       string
		credential string
		want       string
		status     int
	}{
		{name: "operator", credential: operatorCredential, want: `"kind": "operator"`, status: http.StatusOK},
		{name: "user agent token", credential: userCredential, want: `"kind": "user"`, status: http.StatusOK},
		{name: "admin agent token", credential: adminCredential, want: `"kind": "owner"`, status: http.StatusOK},
		{name: "expired token", credential: expiredCredential, status: http.StatusUnauthorized},
		{name: "unknown token", credential: unknownCredential, status: http.StatusUnauthorized},
		{name: "missing token", status: http.StatusUnauthorized},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
			if test.credential != "" {
				request.Header.Set("Authorization", "Bearer "+test.credential)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if response.Code == http.StatusUnauthorized && response.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("missing bearer challenge: %v", response.Header())
			}
			if test.want != "" && !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("response does not contain %s: %s", test.want, response.Body.String())
			}
			if strings.Contains(response.Body.String(), test.credential) && test.credential != "" {
				t.Fatal("token check echoed the credential")
			}
		})
	}
}
