package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
)

func TestACMERuntimeHTTPChallengeAndCertificateSelection(t *testing.T) {
	runtime := &acmeRuntime{
		cfg:        &config.Config{Server: config.ServerConfig{TLSMinVersion: "TLS1.2"}},
		httpTokens: map[string]string{"registry.example.com/one-time": "registry.example.com.one-time-key"},
		tlsCerts: map[string]tlsChallengeEntry{
			"registry.example.com": {token: "tls-token", certificate: &tls.Certificate{Leaf: nil}},
		},
	}
	request := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/one-time", nil)
	request.Host = "Registry.Example.com:80"
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("token", "one-time")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	runtime.ServeHTTPChallenge(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "registry.example.com.one-time-key" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HTTP challenge response status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	missing := httptest.NewRecorder()
	runtime.ServeHTTPChallenge(missing, httptest.NewRequest(http.MethodGet, "/", nil))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unknown HTTP challenge status=%d", missing.Code)
	}
	if _, err := runtime.getCertificate(&tls.ClientHelloInfo{ServerName: "registry.example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}}); err != nil {
		t.Fatalf("TLS-ALPN challenge certificate lookup: %v", err)
	}
	if _, err := runtime.getCertificate(&tls.ClientHelloInfo{ServerName: "registry.example.com"}); err != errNoServerCertificate {
		t.Fatalf("missing default certificate error=%v", err)
	}
	certificate := &tls.Certificate{}
	runtime.certificate = certificate
	if got, err := runtime.getCertificate(&tls.ClientHelloInfo{ServerName: "registry.example.com"}); err != nil || got != certificate {
		t.Fatalf("default certificate=%p error=%v", got, err)
	}
}

func TestACMERuntimeChallengeProviders(t *testing.T) {
	runtime := newACMERuntime(&config.Config{Server: config.ServerConfig{TLSMinVersion: "TLS1.3"}})
	httpProvider := &httpChallengeProvider{runtime: runtime}
	if err := httpProvider.Present(context.Background(), "Registry.Example.com.", "token", "authorization"); err != nil {
		t.Fatalf("present HTTP challenge: %v", err)
	}
	if got := runtime.httpTokens["registry.example.com/token"]; got != "authorization" {
		t.Fatalf("HTTP challenge key authorization = %q", got)
	}
	if err := httpProvider.CleanUp(context.Background(), "Registry.Example.com.", "token", "authorization"); err != nil {
		t.Fatalf("clean HTTP challenge: %v", err)
	}
	if len(runtime.httpTokens) != 0 {
		t.Fatalf("HTTP challenges after cleanup = %v", runtime.httpTokens)
	}

	tlsProvider := &tlsALPNChallengeProvider{runtime: runtime}
	keyAuthorization := "token." + strings.Repeat("A", 43)
	if err := tlsProvider.Present(context.Background(), "Registry.Example.com.", "token", keyAuthorization); err != nil {
		t.Fatalf("present TLS-ALPN challenge: %v", err)
	}
	if _, err := runtime.getCertificate(&tls.ClientHelloInfo{ServerName: "registry.example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}}); err != nil {
		t.Fatalf("TLS-ALPN challenge lookup: %v", err)
	}
	if err := tlsProvider.CleanUp(context.Background(), "registry.example.com", "other-token", ""); err != nil {
		t.Fatalf("clean mismatched TLS-ALPN challenge: %v", err)
	}
	if _, err := runtime.getCertificate(&tls.ClientHelloInfo{ServerName: "registry.example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}}); err != nil {
		t.Fatal("cleanup removed a challenge owned by another token")
	}
	if err := tlsProvider.CleanUp(context.Background(), "registry.example.com", "token", ""); err != nil {
		t.Fatalf("clean TLS-ALPN challenge: %v", err)
	}
	if _, err := runtime.getCertificate(&tls.ClientHelloInfo{ServerName: "registry.example.com", SupportedProtos: []string{tlsalpn01.ACMETLS1Protocol}}); err != errNoServerCertificate {
		t.Fatalf("TLS-ALPN certificate after cleanup = %v", err)
	}
	if runtime.TLSConfig().MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLS minimum version = %d", runtime.TLSConfig().MinVersion)
	}
}

func TestACMEAccountAndCertificateFiles(t *testing.T) {
	root := t.TempDir()
	runtime := &acmeRuntime{cfg: &config.Config{ConfigDir: root, Server: config.ServerConfig{LetsEncrypt: config.LetsEncryptConfig{Email: "ops@example.com"}}}}
	user, err := runtime.loadUser()
	if err != nil {
		t.Fatalf("generate ACME user: %v", err)
	}
	if user.GetEmail() != "ops@example.com" || user.GetPrivateKey() == nil || user.GetRegistration() != nil {
		t.Fatalf("generated ACME user fields: email=%q key=%T registration=%v", user.GetEmail(), user.GetPrivateKey(), user.GetRegistration())
	}
	for _, path := range []string{filepath.Join(runtime.accountDirectory(), "account.key"), runtime.accountDirectory()} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat private ACME path %q: %v", path, err)
		}
		if info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0o700 {
			t.Errorf("ACME path %q mode = %o", path, info.Mode().Perm())
		}
	}
	account := &acme.ExtendedAccount{Location: "https://acme.example.com/account/1"}
	if err := writeJSONPrivate(filepath.Join(runtime.accountDirectory(), "registration.json"), account); err != nil {
		t.Fatalf("write ACME registration fixture: %v", err)
	}
	loaded, err := runtime.loadUser()
	if err != nil || loaded.GetRegistration() == nil || loaded.GetRegistration().Location != account.Location {
		t.Fatalf("load ACME registration: account=%v error=%v", loaded.GetRegistration(), err)
	}
	registrationPath := filepath.Join(runtime.accountDirectory(), "registration.json")
	if err := os.WriteFile(registrationPath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.loadUser(); err == nil || !strings.Contains(err.Error(), "registration is invalid") {
		t.Fatalf("invalid registration error = %v", err)
	}
	if err := os.Remove(registrationPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", registrationPath); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.loadUser(); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlinked registration error = %v", err)
	}
	if err := os.Remove(registrationPath); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(runtime.accountDirectory(), "account.key")
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.loadUser(); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlinked account key error = %v", err)
	}

	if err := runtime.saveCertificate("registry.example.com", []byte("certificate"), []byte("private key")); err != nil {
		t.Fatalf("save ACME certificate: %v", err)
	}
	for name, expected := range map[string]string{"fullchain.pem": "certificate", "privkey.pem": "private key"} {
		path := filepath.Join(root, "ssl", "letsencrypt", "registry.example.com", name)
		contents, err := os.ReadFile(path)
		if err != nil || string(contents) != expected {
			t.Errorf("saved %s = %q, error=%v", name, contents, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("saved %s mode=%v error=%v", name, info.Mode().Perm(), err)
		}
	}
}

func TestValidACMEDomain(t *testing.T) {
	for host, expected := range map[string]bool{
		"registry.example.com": true, "sub.registry.example.com.co.uk": true,
		"": false, "localhost": false, "example.local": false, "example.test": false,
		"example.invalid": false, "example.internal": false, "example.onion": false,
		"example.i2p": false, "192.0.2.1": false, "*.example.com": false, "example": false,
	} {
		if got := validACMEDomain(host); got != expected {
			t.Errorf("validACMEDomain(%q) = %v, want %v", host, got, expected)
		}
	}
}

func TestACMERuntimeValidationAndStatus(t *testing.T) {
	disabled := newACMERuntime(&config.Config{})
	if err := disabled.EnsureCertificate(context.Background()); err != nil {
		t.Fatalf("disabled ACME runtime attempted issuance: %v", err)
	}
	if err := disabled.ValidateDNSProvider(); err != nil {
		t.Fatalf("disabled DNS provider validation: %v", err)
	}
	if err := (&acmeRuntime{cfg: &config.Config{Server: config.ServerConfig{LetsEncrypt: config.LetsEncryptConfig{Enabled: true, Challenge: "dns-01", DNSProvider: "unknown-provider"}}}}).ValidateDNSProvider(); err == nil {
		t.Fatal("invalid configured DNS provider was accepted")
	}
	if err := (*acmeRuntime)(nil).ValidateDNSProviderConfig("unknown", nil); err == nil {
		t.Fatal("unknown DNS provider was accepted")
	}
	secretName := "CASREG_ACME_TEST_SECRET"
	t.Setenv(secretName, "original")
	if _, err := newDNSChallengeProvider("unknown-provider", map[string]string{secretName: "replacement"}); err == nil {
		t.Fatal("unknown DNS provider was accepted")
	}
	if got := os.Getenv(secretName); got != "original" {
		t.Fatalf("DNS provider leaked environment value %q", got)
	}
	if _, err := newDNSChallengeProvider("unknown-provider", map[string]string{"": "value"}); err == nil {
		t.Fatal("invalid DNS credential name was accepted")
	}
	if _, err := newDNSChallengeProvider("unknown-provider", map[string]string{"CASREG_INVALID": "bad\x00value"}); err == nil {
		t.Fatal("invalid DNS credential value was accepted")
	}
	if got := redactACMEError(errors.New("provider rejected super-secret"), map[string]string{"TOKEN": "super-secret"}); got.Error() != "provider rejected xxxxx" {
		t.Fatalf("redacted DNS provider error = %q", got)
	}
	if redactACMEError(nil, nil) != nil {
		t.Fatal("nil ACME errors should remain nil")
	}

	active := newACMERuntime(&config.Config{ConfigDir: t.TempDir(), Server: config.ServerConfig{
		HTTPSPort:   443,
		LetsEncrypt: config.LetsEncryptConfig{Enabled: true, Challenge: "http-01", Domains: []string{"registry.example.com.local"}},
	}})
	if err := active.EnsureCertificate(context.Background()); err == nil || !strings.Contains(err.Error(), "publicly resolvable") {
		t.Fatalf("invalid configured domain issuance error = %v", err)
	}
	_, _, attempted, failure := active.CertificateStatus()
	if attempted.IsZero() || failure != "ACME_ERROR" {
		t.Fatalf("failed issuance status attempted=%v error=%q", attempted, failure)
	}

	active.certificate = &tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(40 * 24 * time.Hour)}}
	active.managed = true
	if err := active.EnsureCertificate(context.Background()); err != nil {
		t.Fatalf("current managed certificate should not renew: %v", err)
	}
	active.managed = false
	if err := active.EnsureCertificate(context.Background()); err != nil {
		t.Fatalf("system-managed certificate should not renew: %v", err)
	}
	if active.IsAppManaged() {
		t.Fatal("system-managed certificate was reported as app-managed")
	}
}

func TestACMEAccountRejectsMalformedKeyAndUnsafeCertificatePath(t *testing.T) {
	root := t.TempDir()
	runtime := &acmeRuntime{cfg: &config.Config{ConfigDir: root}}
	if _, err := runtime.loadUser(); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(runtime.accountDirectory(), "account.key")
	if err := os.WriteFile(keyPath, []byte("not a PEM key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.loadUser(); err == nil || !strings.Contains(err.Error(), "account key is invalid") {
		t.Fatalf("malformed account key error = %v", err)
	}
	if err := runtime.saveCertificate("../../../../outside", []byte("certificate"), []byte("key")); err == nil {
		t.Fatal("certificate path traversal was accepted")
	}
}

func TestACMEPrivateFileHelpersRejectUnsafePaths(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(file, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDirectory(root, filepath.Join(file, "nested")); err == nil {
		t.Fatal("private directory below a regular file was accepted")
	}
	if err := ensurePrivateDirectory(root, filepath.Join(root, "..", "outside")); err == nil {
		t.Fatal("private directory outside config root was accepted")
	}
	symlink := filepath.Join(root, "linked")
	if err := os.Symlink(root, symlink); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDirectory(root, filepath.Join(symlink, "nested")); err == nil {
		t.Fatal("symlinked private directory path was accepted")
	}
	if err := writeBytesPrivate(filepath.Join(file, "nested"), []byte("value")); err == nil {
		t.Fatal("private write below a regular file was accepted")
	}
	if err := writeJSONPrivate(filepath.Join(root, "unsupported.json"), make(chan int)); err == nil {
		t.Fatal("unmarshalable private JSON value was accepted")
	}
	t.Setenv("DOMAIN", "https://not-a-domain/path")
	if _, err := configuredACMEDomains(&config.Config{Server: config.ServerConfig{LetsEncrypt: config.LetsEncryptConfig{Challenge: "dns-01"}}}); err == nil {
		t.Fatal("invalid DOMAIN environment fallback was accepted")
	}
}

func TestACMERuntimeDisabledAndCertificateFallbackBranches(t *testing.T) {
	runtime := newACMERuntime(&config.Config{Server: config.ServerConfig{LetsEncrypt: config.LetsEncryptConfig{Enabled: true, Challenge: "http-01", Domains: []string{"registry.example.com.local"}}}})
	if err := runtime.EnsureCertificate(context.Background()); err != nil {
		t.Fatalf("ACME without an HTTPS listener should remain idle: %v", err)
	}
	if _, err := runtime.getCertificate(nil); err != errNoServerCertificate {
		t.Fatalf("nil ClientHello certificate lookup = %v", err)
	}
	certificate := &tls.Certificate{}
	runtime.certificate = certificate
	if got, err := runtime.getCertificate(nil); err != nil || got != certificate {
		t.Fatalf("nil ClientHello default certificate = %p error=%v", got, err)
	}
	runtime.certificate = nil
	runtime.cfg.Server.HTTPSPort = 443
	if err := runtime.EnsureCertificate(context.Background()); err == nil || !strings.Contains(err.Error(), "publicly resolvable") {
		t.Fatalf("missing domain issuance error = %v", err)
	}
	runtime.cfg.Server.LetsEncrypt.Enabled = false
	if err := runtime.EnsureCertificate(context.Background()); err != nil {
		t.Fatalf("disabled ACME with active HTTPS listener: %v", err)
	}
}

func TestACMERuntimeSkipsDisabledIssuanceAndRejectsInvalidInputs(t *testing.T) {
	if err := (*acmeRuntime)(nil).ValidateDNSProvider(); err != nil {
		t.Fatalf("nil DNS provider validation: %v", err)
	}
	if err := (*acmeRuntime)(nil).EnsureCertificate(context.Background()); err != nil {
		t.Fatalf("nil ACME runtime should be disabled: %v", err)
	}
	runtime := newACMERuntime(&config.Config{Server: config.ServerConfig{Port: 80, LetsEncrypt: config.LetsEncryptConfig{Enabled: true, Challenge: "http-01"}}})
	if err := runtime.EnsureCertificate(context.Background()); err != nil {
		t.Fatalf("ACME should remain idle without an HTTPS listener: %v", err)
	}
	if err := runtime.RenewCertificate(context.Background()); err == nil || !strings.Contains(err.Error(), "active HTTPS listener") {
		t.Fatalf("renewal without HTTPS listener error=%v", err)
	}
	for _, test := range []struct {
		name      string
		challenge string
		domains   []string
	}{
		{name: "wildcard requires DNS", challenge: "http-01", domains: []string{"*.example.com"}},
		{name: "invalid DNS hostname", challenge: "dns-01", domains: []string{"https://example.com/path"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerConfig{LetsEncrypt: config.LetsEncryptConfig{Enabled: true, Challenge: test.challenge, Domains: test.domains}}}
			if _, err := configuredACMEDomains(cfg); err == nil {
				t.Fatal("invalid certificate domain configuration was accepted")
			}
		})
	}
	if err := runtime.ValidateDNSProviderConfig("provider-that-does-not-exist", map[string]string{}); err == nil {
		t.Fatal("unknown DNS challenge provider was accepted")
	}
}

func TestACMERuntimeStatusAndManagedCertificateState(t *testing.T) {
	runtime := &acmeRuntime{certificateSource: "/etc/ssl/certificate.pem", managed: false, lastAttempt: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC), lastError: "ACME_ERROR"}
	if runtime.IsAppManaged() {
		t.Fatal("system certificate was reported as app-managed")
	}
	source, expires, attempted, failure := runtime.CertificateStatus()
	if source != "/etc/ssl/certificate.pem" || !expires.IsZero() || attempted.IsZero() || failure != "ACME_ERROR" {
		t.Fatalf("certificate status = %q %v %v %q", source, expires, attempted, failure)
	}
}
