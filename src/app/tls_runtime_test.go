package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func TestLoadServerCertificateUsesConfiguredLocalCertificate(t *testing.T) {
	configDir := t.TempDir()
	host := "registry.example.com"
	directory := filepath.Join(configDir, "ssl", "local", host)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestCertificate(t, directory, "cert.pem", "key.pem", host)

	loaded, err := loadServerCertificate(&config.Config{
		ConfigDir: configDir,
		Server:    config.ServerConfig{FQDN: host},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if loaded.source != filepath.Join(directory, "cert.pem") {
		t.Fatalf("certificate source = %q, want local certificate", loaded.source)
	}
	if loaded.certificate.Leaf == nil || loaded.certificate.Leaf.Subject.CommonName != host {
		t.Fatalf("loaded certificate leaf = %+v, want host %q", loaded.certificate.Leaf, host)
	}
}

func TestLoadServerCertificateFallsBackWhenManagedCertificateDoesNotMatch(t *testing.T) {
	configDir := t.TempDir()
	host := "fallback.example.com"
	managed := filepath.Join(configDir, "ssl", "letsencrypt", host)
	local := filepath.Join(configDir, "ssl", "local", host)
	for _, directory := range []string{managed, local} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeTestCertificate(t, managed, "fullchain.pem", "privkey.pem", "wrong.example.com")
	writeTestCertificate(t, local, "cert.pem", "key.pem", host)

	loaded, err := loadServerCertificate(&config.Config{
		ConfigDir: configDir,
		Server:    config.ServerConfig{PublicOrigin: "https://" + host},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if loaded.source != filepath.Join(local, "cert.pem") {
		t.Fatalf("certificate source = %q, want local fallback", loaded.source)
	}
}

func TestLoadServerCertificateRejectsExpiredAndMismatchedCertificates(t *testing.T) {
	configDir := t.TempDir()
	host := "invalid.example.com"
	directory := filepath.Join(configDir, "ssl", "local", host)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestCertificate(t, directory, "cert.pem", "key.pem", "other.example.com")

	_, err := loadServerCertificate(&config.Config{
		ConfigDir: configDir,
		Server:    config.ServerConfig{FQDN: host},
	}, time.Now())
	if err == nil {
		t.Fatal("mismatched certificate was accepted")
	}
	writeTestCertificateForTime(t, directory, "cert.pem", "key.pem", host, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	_, err = loadServerCertificate(&config.Config{
		ConfigDir: configDir,
		Server:    config.ServerConfig{FQDN: host},
	}, time.Now())
	if err == nil {
		t.Fatal("expired certificate was accepted")
	}
}

func TestLoadServerCertificateUsesExplicitManualOverride(t *testing.T) {
	configDir := t.TempDir()
	host := "manual.example.com"
	directory := filepath.Join(configDir, "manual")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestCertificate(t, directory, "custom.pem", "custom-key.pem", host)
	loaded, err := loadServerCertificate(&config.Config{
		ConfigDir: configDir,
		Server: config.ServerConfig{
			FQDN:        host,
			TLSCertPath: filepath.Join(directory, "custom.pem"),
			TLSKeyPath:  filepath.Join(directory, "custom-key.pem"),
		},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if loaded.source != filepath.Join(directory, "custom.pem") {
		t.Fatalf("manual certificate source = %q", loaded.source)
	}
}

func writeTestCertificate(t *testing.T, directory, certificateName, keyName, host string) {
	t.Helper()
	now := time.Now().UTC()
	writeTestCertificateForTime(t, directory, certificateName, keyName, host, now.Add(-time.Hour), now.Add(time.Hour))
}

func writeTestCertificateForTime(t *testing.T, directory, certificateName, keyName, host string, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(directory, certificateName)
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, keyName), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
}
