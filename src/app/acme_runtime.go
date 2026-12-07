package app

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/providers/dns"
	"github.com/go-acme/lego/v5/registration"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const acmeOperationTimeout = 60 * time.Second

var dnsEnvironmentMu sync.Mutex

type acmeUser struct {
	email        string
	privateKey   crypto.Signer
	registration *acme.ExtendedAccount
}

func (u *acmeUser) GetEmail() string                       { return u.email }
func (u *acmeUser) GetRegistration() *acme.ExtendedAccount { return u.registration }
func (u *acmeUser) GetPrivateKey() crypto.Signer           { return u.privateKey }

type acmeRuntime struct {
	cfg               *config.Config
	db                *gorm.DB
	httpMu            sync.RWMutex
	httpTokens        map[string]string
	tlsMu             sync.RWMutex
	tlsCerts          map[string]tlsChallengeEntry
	certMu            sync.RWMutex
	certificate       *tls.Certificate
	managed           bool
	issueMu           sync.Mutex
	statusMu          sync.RWMutex
	lastAttempt       time.Time
	lastError         string
	certificateSource string
}

type tlsChallengeEntry struct {
	token       string
	certificate *tls.Certificate
}

func newACMERuntime(cfg *config.Config) *acmeRuntime {
	runtime := &acmeRuntime{
		cfg:        cfg,
		httpTokens: make(map[string]string),
		tlsCerts:   make(map[string]tlsChallengeEntry),
	}
	if httpsListenerActive(cfg) {
		loaded, err := loadServerCertificate(cfg, time.Now())
		if err == nil {
			runtime.certificate = &loaded.certificate
			runtime.certificateSource = loaded.source
			runtime.managed = strings.HasPrefix(loaded.source, filepath.Join(cfg.ConfigDir, "ssl", "letsencrypt")+string(filepath.Separator))
		}
	}
	return runtime
}

func httpsListenerActive(cfg *config.Config) bool {
	return cfg != nil && (cfg.Server.HTTPSPort != 0 || cfg.Server.SSLEnabled || cfg.Server.Port == 443)
}

func (a *acmeRuntime) IsAppManaged() bool { return a.isAppManaged() }

func (a *acmeRuntime) RenewCertificate(ctx context.Context) error {
	return a.issue(ctx)
}

func (a *acmeRuntime) CertificateStatus() (string, time.Time, time.Time, string) {
	a.certMu.RLock()
	source := a.certificateSource
	certificate := a.certificate
	a.certMu.RUnlock()
	var expires time.Time
	if certificate != nil && certificate.Leaf != nil {
		expires = certificate.Leaf.NotAfter.UTC()
	}
	a.statusMu.RLock()
	attempted, lastError := a.lastAttempt, a.lastError
	a.statusMu.RUnlock()
	return source, expires, attempted, lastError
}

func (a *acmeRuntime) isAppManaged() bool {
	a.certMu.RLock()
	defer a.certMu.RUnlock()
	return a.managed
}

func (a *acmeRuntime) ValidateDNSProvider() error {
	if a == nil || a.cfg == nil || !a.cfg.Server.LetsEncrypt.Enabled || a.cfg.Server.LetsEncrypt.Challenge != "dns-01" {
		return nil
	}
	_, err := newDNSChallengeProvider(a.cfg.Server.LetsEncrypt.DNSProvider, a.cfg.Server.LetsEncrypt.DNSCredentials)
	if err != nil {
		return redactACMEError(err, a.cfg.Server.LetsEncrypt.DNSCredentials)
	}
	return nil
}

func (a *acmeRuntime) ValidateDNSProviderConfig(name string, credentials map[string]string) error {
	_, err := newDNSChallengeProvider(name, credentials)
	if err != nil {
		return redactACMEError(err, credentials)
	}
	return nil
}

func (a *acmeRuntime) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tlsVersion(a.cfg.Server.TLSMinVersion),
		NextProtos:     []string{"h2", "http/1.1", tlsalpn01.ACMETLS1Protocol},
		GetCertificate: a.getCertificate,
	}
}

func (a *acmeRuntime) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello != nil && containsString(hello.SupportedProtos, tlsalpn01.ACMETLS1Protocol) {
		a.tlsMu.RLock()
		entry := a.tlsCerts[strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))]
		a.tlsMu.RUnlock()
		if entry.certificate != nil {
			return entry.certificate, nil
		}
	}
	a.certMu.RLock()
	certificate := a.certificate
	a.certMu.RUnlock()
	if certificate == nil {
		return nil, errNoServerCertificate
	}
	return certificate, nil
}

func (a *acmeRuntime) ServeHTTPChallenge(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	host := strings.ToLower(strings.TrimSuffix(r.Host, "."))
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	a.httpMu.RLock()
	keyAuthorization, ok := a.httpTokens[host+"/"+token]
	a.httpMu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(keyAuthorization))
}

func (a *acmeRuntime) EnsureCertificate(ctx context.Context) error {
	if a == nil || a.cfg == nil || !a.cfg.Server.LetsEncrypt.Enabled {
		return nil
	}
	if !httpsListenerActive(a.cfg) {
		return nil
	}
	a.certMu.RLock()
	current, managed := a.certificate, a.managed
	a.certMu.RUnlock()
	if current != nil && (!managed || current.Leaf == nil || time.Until(current.Leaf.NotAfter) > 30*24*time.Hour) {
		return nil
	}
	return a.issue(ctx)
}

func (a *acmeRuntime) issue(parent context.Context) (resultErr error) {
	a.issueMu.Lock()
	defer a.issueMu.Unlock()
	if !httpsListenerActive(a.cfg) {
		return fmt.Errorf("certificate issuance requires an active HTTPS listener")
	}
	a.statusMu.Lock()
	a.lastAttempt = time.Now().UTC()
	a.lastError = ""
	a.statusMu.Unlock()
	defer func() {
		if resultErr != nil {
			a.statusMu.Lock()
			a.lastError = "ACME_ERROR"
			a.statusMu.Unlock()
		}
	}()
	ctx, cancel := context.WithTimeout(parent, acmeOperationTimeout)
	defer cancel()
	domains, err := configuredACMEDomains(a.cfg)
	if err != nil {
		return err
	}
	user, err := a.loadUser()
	if err != nil {
		return err
	}
	legoConfig := lego.NewConfig(user)
	if a.cfg.Server.LetsEncrypt.Staging {
		legoConfig.CADirURL = lego.DirectoryURLLetsEncryptStaging
	}
	client, err := lego.NewClient(legoConfig)
	if err != nil {
		return fmt.Errorf("create ACME client: %w", redactACMEError(err, a.cfg.Server.LetsEncrypt.DNSCredentials))
	}
	if user.registration == nil {
		account, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return fmt.Errorf("register ACME account: %w", redactACMEError(err, a.cfg.Server.LetsEncrypt.DNSCredentials))
		}
		user.registration = account
		if err := writeJSONPrivate(filepath.Join(a.accountDirectory(), "registration.json"), account); err != nil {
			return fmt.Errorf("save ACME account registration: %w", err)
		}
	}
	switch a.cfg.Server.LetsEncrypt.Challenge {
	case "http-01":
		if err := client.Challenge.SetHTTP01Provider(&httpChallengeProvider{runtime: a}); err != nil {
			return fmt.Errorf("configure HTTP-01 challenge: %w", err)
		}
	case "tls-alpn-01":
		if err := client.Challenge.SetTLSALPN01Provider(&tlsALPNChallengeProvider{runtime: a}); err != nil {
			return fmt.Errorf("configure TLS-ALPN-01 challenge: %w", err)
		}
	case "dns-01":
		provider, err := newDNSChallengeProvider(a.cfg.Server.LetsEncrypt.DNSProvider, a.cfg.Server.LetsEncrypt.DNSCredentials)
		if err != nil {
			return fmt.Errorf("configure DNS-01 provider: %w", redactACMEError(err, a.cfg.Server.LetsEncrypt.DNSCredentials))
		}
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return fmt.Errorf("configure DNS-01 challenge: %w", redactACMEError(err, a.cfg.Server.LetsEncrypt.DNSCredentials))
		}
	default:
		return fmt.Errorf("unsupported ACME challenge type %q", a.cfg.Server.LetsEncrypt.Challenge)
	}
	resource, err := client.Certificate.Obtain(ctx, certificate.ObtainRequest{Domains: domains, Bundle: true})
	if err != nil {
		return fmt.Errorf("obtain ACME certificate: %w", redactACMEError(err, a.cfg.Server.LetsEncrypt.DNSCredentials))
	}
	loaded, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return fmt.Errorf("parse issued ACME certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(loaded.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse issued ACME certificate: %w", err)
	}
	for _, domain := range domains {
		if err := certificateMatchesHost(leaf, domain); err != nil {
			return fmt.Errorf("issued ACME certificate does not cover configured domain")
		}
	}
	loaded.Leaf = leaf
	if err := a.saveCertificate(domains[0], resource.Certificate, resource.PrivateKey); err != nil {
		return err
	}
	a.certMu.Lock()
	a.certificate = &loaded
	a.managed = true
	a.certificateSource = filepath.Join(a.cfg.ConfigDir, "ssl", "letsencrypt", domains[0], "fullchain.pem")
	a.certMu.Unlock()
	if a.cfg.Server.LetsEncrypt.Challenge == "dns-01" && a.db != nil {
		validatedAt := time.Now().UTC()
		if err := model.SetDNSCredentialsValidatedAt(a.db, &validatedAt); err != nil {
			return fmt.Errorf("store DNS credential validation time: %w", err)
		}
	}
	return nil
}

func configuredACMEDomains(cfg *config.Config) ([]string, error) {
	candidates := make([]string, 0)
	configured := cfg.Server.LetsEncrypt.Domains
	if len(configured) == 0 {
		configured = config.ValidDomainEntries(os.Getenv("DOMAIN"), config.IsDevelopmentMode(cfg.Server.Mode))
	}
	for _, raw := range configured {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		wildcard := strings.HasPrefix(name, "*.")
		if wildcard && cfg.Server.LetsEncrypt.Challenge != "dns-01" {
			return nil, fmt.Errorf("wildcard certificates require the DNS-01 challenge")
		}
		lookupName := strings.TrimPrefix(name, "*.")
		host, err := validateTLSHost(lookupName)
		if err != nil || !validACMEDomain(host) {
			return nil, fmt.Errorf("let's encrypt requires a publicly resolvable DNS hostname")
		}
		if strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
			continue
		}
		if wildcard {
			host = "*." + host
		}
		candidates = append(candidates, host)
	}
	if len(candidates) == 0 {
		host, err := configuredTLSHost(cfg)
		if err != nil || !validACMEDomain(host) {
			return nil, fmt.Errorf("configure a publicly resolvable DOMAIN before requesting a certificate")
		}
		candidates = append(candidates, host)
	}
	for _, host := range candidates {
		lookupHost := strings.TrimPrefix(host, "*.")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, lookupHost)
		cancel()
		if err != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("let's encrypt domain %q does not resolve publicly", host)
		}
		for _, address := range addresses {
			if address.IP == nil || !address.IP.IsGlobalUnicast() || address.IP.IsPrivate() || address.IP.IsLoopback() || address.IP.IsLinkLocalUnicast() {
				return nil, fmt.Errorf("let's encrypt domain %q does not resolve to public addresses", host)
			}
		}
	}
	seen := make(map[string]bool, len(candidates))
	unique := candidates[:0]
	for _, domain := range candidates {
		if !seen[domain] {
			seen[domain] = true
			unique = append(unique, domain)
		}
	}
	return unique, nil
}

func validACMEDomain(host string) bool {
	if host == "" || net.ParseIP(host) != nil || strings.Contains(host, "*") || !strings.Contains(host, ".") {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".test", ".invalid", ".example", ".internal", ".onion", ".i2p"} {
		if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

func (a *acmeRuntime) accountDirectory() string {
	return filepath.Join(a.cfg.ConfigDir, "ssl", "letsencrypt", "account")
}

func (a *acmeRuntime) loadUser() (*acmeUser, error) {
	if err := ensurePrivateDirectory(a.cfg.ConfigDir, a.accountDirectory()); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(a.accountDirectory(), "account.key")
	if info, err := os.Lstat(keyPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("ACME account key path is not a regular file")
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			return nil, fmt.Errorf("secure ACME account key: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect ACME account key: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	var signer crypto.Signer
	if errors.Is(err, os.ErrNotExist) {
		key, generateErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if generateErr != nil {
			return nil, generateErr
		}
		keyPEM, err = x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPEM})
		if err := writeBytesPrivate(keyPath, keyPEM); err != nil {
			return nil, fmt.Errorf("save ACME account key: %w", err)
		}
		signer = key
	} else if err != nil {
		return nil, fmt.Errorf("read ACME account key: %w", err)
	} else {
		block, _ := pem.Decode(keyPEM)
		if block == nil {
			return nil, fmt.Errorf("ACME account key is invalid")
		}
		parsed, parseErr := x509.ParsePKCS8PrivateKey(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("ACME account key is invalid")
		}
		var ok bool
		signer, ok = parsed.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("ACME account key is invalid")
		}
	}
	user := &acmeUser{email: a.cfg.Server.LetsEncrypt.Email, privateKey: signer}
	registrationPath := filepath.Join(a.accountDirectory(), "registration.json")
	info, statErr := os.Lstat(registrationPath)
	if statErr == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("ACME account registration path is not a regular file")
		}
		data, err := os.ReadFile(registrationPath)
		if err != nil {
			return nil, fmt.Errorf("read ACME account registration: %w", err)
		}
		if err := os.Chmod(registrationPath, 0o600); err != nil {
			return nil, fmt.Errorf("secure ACME account registration: %w", err)
		}
		var account acme.ExtendedAccount
		if err := json.Unmarshal(data, &account); err != nil {
			return nil, fmt.Errorf("ACME account registration is invalid")
		}
		user.registration = &account
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect ACME account registration: %w", statErr)
	}
	return user, nil
}

func (a *acmeRuntime) saveCertificate(domain string, certificatePEM, privateKeyPEM []byte) error {
	directory := filepath.Join(a.cfg.ConfigDir, "ssl", "letsencrypt", domain)
	if err := ensurePrivateDirectory(a.cfg.ConfigDir, directory); err != nil {
		return fmt.Errorf("prepare Let's Encrypt certificate directory: %w", err)
	}
	if err := writeBytesPrivate(filepath.Join(directory, "fullchain.pem"), certificatePEM); err != nil {
		return fmt.Errorf("save Let's Encrypt certificate: %w", err)
	}
	if err := writeBytesPrivate(filepath.Join(directory, "privkey.pem"), privateKeyPEM); err != nil {
		return fmt.Errorf("save Let's Encrypt private key: %w", err)
	}
	return nil
}

func ensurePrivateDirectory(configRoot, directory string) error {
	root, err := filepath.Abs(configRoot)
	if err != nil {
		return err
	}
	target, err := filepath.Abs(directory)
	if err != nil {
		return err
	}
	relative, err := filepath.Rel(root, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return fmt.Errorf("private directory is outside the configuration directory")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	for current := root; ; {
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("private directory path contains a non-directory or symlink")
		}
		if err := os.Chmod(current, 0o700); err != nil {
			return err
		}
		if current == target {
			break
		}
		next := strings.Split(relative, string(filepath.Separator))[0]
		relative = strings.TrimPrefix(relative, next)
		relative = strings.TrimLeft(relative, string(filepath.Separator))
		current = filepath.Join(current, next)
	}
	return nil
}

func writeBytesPrivate(filename string, contents []byte) error {
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(filename), ".acme-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, filename)
}

func writeJSONPrivate(filename string, value any) error {
	contents, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeBytesPrivate(filename, contents)
}

type httpChallengeProvider struct{ runtime *acmeRuntime }

func (p *httpChallengeProvider) Present(_ context.Context, domain, token, keyAuthorization string) error {
	p.runtime.httpMu.Lock()
	p.runtime.httpTokens[strings.ToLower(strings.TrimSuffix(domain, "."))+"/"+token] = keyAuthorization
	p.runtime.httpMu.Unlock()
	return nil
}

func (p *httpChallengeProvider) CleanUp(_ context.Context, domain, token, _ string) error {
	p.runtime.httpMu.Lock()
	delete(p.runtime.httpTokens, strings.ToLower(strings.TrimSuffix(domain, "."))+"/"+token)
	p.runtime.httpMu.Unlock()
	return nil
}

type tlsALPNChallengeProvider struct{ runtime *acmeRuntime }

func (p *tlsALPNChallengeProvider) Present(_ context.Context, domain, token, keyAuthorization string) error {
	certificate, err := tlsalpn01.ChallengeCert(domain, keyAuthorization)
	if err != nil {
		return err
	}
	p.runtime.tlsMu.Lock()
	host := strings.ToLower(strings.TrimSuffix(domain, "."))
	p.runtime.tlsCerts[host] = tlsChallengeEntry{token: token, certificate: certificate}
	p.runtime.tlsMu.Unlock()
	return nil
}

func (p *tlsALPNChallengeProvider) CleanUp(_ context.Context, domain, token, _ string) error {
	p.runtime.tlsMu.Lock()
	host := strings.ToLower(strings.TrimSuffix(domain, "."))
	if current := p.runtime.tlsCerts[host]; current.token == token {
		delete(p.runtime.tlsCerts, host)
	}
	p.runtime.tlsMu.Unlock()
	return nil
}

func newDNSChallengeProvider(name string, credentials map[string]string) (challenge.Provider, error) {
	dnsEnvironmentMu.Lock()
	defer dnsEnvironmentMu.Unlock()
	previous := make(map[string]*string, len(credentials))
	defer func() {
		for name, value := range previous {
			if value == nil {
				_ = os.Unsetenv(name)
			} else {
				_ = os.Setenv(name, *value)
			}
		}
	}()
	for name, value := range credentials {
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "=\x00") || strings.ContainsRune(value, '\x00') {
			return nil, fmt.Errorf("invalid DNS provider credential name or value")
		}
		if old, exists := os.LookupEnv(name); exists {
			previous[name] = &old
		} else {
			previous[name] = nil
		}
		if err := os.Setenv(name, value); err != nil {
			return nil, fmt.Errorf("set DNS provider environment variable %s", name)
		}
	}
	provider, err := dns.NewDNSChallengeProviderByName(name)
	if err != nil {
		return nil, err
	}
	return provider, nil
}

func redactACMEError(err error, secrets map[string]string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	for _, secret := range secrets {
		if secret != "" {
			message = strings.ReplaceAll(message, secret, "xxxxx")
		}
	}
	return errors.New(message)
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

var _ challenge.Provider = (*httpChallengeProvider)(nil)
var _ challenge.Provider = (*tlsALPNChallengeProvider)(nil)
var _ registration.User = (*acmeUser)(nil)
