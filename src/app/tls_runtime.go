package app

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

var errNoServerCertificate = errors.New("no valid TLS certificate was found")

type serverCertificate struct {
	certificate tls.Certificate
	source      string
}

func loadServerCertificate(cfg *config.Config, now time.Time) (serverCertificate, error) {
	host, err := configuredTLSHost(cfg)
	if err != nil {
		return serverCertificate{}, err
	}
	if cfg.Server.TLSCertPath != "" {
		loaded, err := loadCertificatePair(cfg.Server.TLSCertPath, cfg.Server.TLSKeyPath, host, now)
		if err != nil {
			return serverCertificate{}, fmt.Errorf("load configured TLS certificate: %w", err)
		}
		return loaded, nil
	}

	letsencryptName := "fullchain.pem"
	localName := "cert.pem"
	letsencryptKey := "privkey.pem"
	localKey := "key.pem"
	candidates := []struct {
		certificate string
		key         string
	}{
		{filepath.Join("/etc/letsencrypt/live/domain", letsencryptName), filepath.Join("/etc/letsencrypt/live/domain", letsencryptKey)},
		{filepath.Join("/etc/letsencrypt/live", host, letsencryptName), filepath.Join("/etc/letsencrypt/live", host, letsencryptKey)},
		{filepath.Join(cfg.ConfigDir, "ssl", "letsencrypt", host, letsencryptName), filepath.Join(cfg.ConfigDir, "ssl", "letsencrypt", host, letsencryptKey)},
		{filepath.Join(cfg.ConfigDir, "ssl", "local", host, localName), filepath.Join(cfg.ConfigDir, "ssl", "local", host, localKey)},
	}
	var candidateErrors []error
	for _, candidate := range candidates {
		loaded, err := loadCertificatePair(candidate.certificate, candidate.key, host, now)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			candidateErrors = append(candidateErrors, err)
			continue
		}
		return loaded, nil
	}
	if len(candidateErrors) > 0 {
		return serverCertificate{}, errors.Join(append([]error{errNoServerCertificate}, candidateErrors...)...)
	}
	return serverCertificate{}, fmt.Errorf("%w for %q", errNoServerCertificate, host)
}

func loadCertificatePair(certificatePath, keyPath, host string, now time.Time) (serverCertificate, error) {
	certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
	if err != nil {
		return serverCertificate{}, fmt.Errorf("read certificate pair: %w", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return serverCertificate{}, fmt.Errorf("parse certificate: %w", err)
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return serverCertificate{}, fmt.Errorf("certificate is not currently valid")
	}
	if err := certificateMatchesHost(leaf, host); err != nil {
		return serverCertificate{}, err
	}
	certificate.Leaf = leaf
	return serverCertificate{certificate: certificate, source: certificatePath}, nil
}

func configuredTLSHost(cfg *config.Config) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("TLS configuration is unavailable")
	}
	if cfg.Server.PublicOrigin != "" {
		origin, err := url.Parse(cfg.Server.PublicOrigin)
		if err != nil || origin.Hostname() == "" {
			return "", fmt.Errorf("server.public_origin does not contain a valid certificate host")
		}
		return validateTLSHost(origin.Hostname())
	}
	if cfg.Server.FQDN != "" {
		return validateTLSHost(cfg.Server.FQDN)
	}
	if host := strings.TrimSpace(cfg.Server.Host); host != "" && host != "0.0.0.0" && host != "[::]" && host != "::" {
		if validated, err := validateTLSHost(host); err == nil {
			return validated, nil
		}
	}
	for _, candidate := range config.ValidDomainEntries(os.Getenv("DOMAIN"), config.IsDevelopmentMode(cfg.Server.Mode)) {
		if candidate == "" || strings.HasSuffix(strings.ToLower(candidate), ".onion") || strings.HasSuffix(strings.ToLower(candidate), ".i2p") {
			continue
		}
		return validateTLSHost(candidate)
	}
	return "", fmt.Errorf("configure server.public_origin, server.fqdn, or DOMAIN before enabling TLS")
}

func validateTLSHost(host string) (string, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if net.ParseIP(host) != nil {
		return host, nil
	}
	if len(host) == 0 || len(host) > 253 || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") {
		return "", fmt.Errorf("TLS certificate host is invalid")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("TLS certificate host is invalid")
		}
		for _, char := range label {
			isLetter := char >= 'a' && char <= 'z'
			isDigit := char >= '0' && char <= '9'
			if !isLetter && !isDigit && char != '-' {
				return "", fmt.Errorf("TLS certificate host is invalid")
			}
		}
	}
	return host, nil
}

func certificateMatchesHost(certificate *x509.Certificate, host string) error {
	if err := certificate.VerifyHostname(host); err == nil {
		return nil
	}
	if len(certificate.DNSNames) == 0 && len(certificate.IPAddresses) == 0 && strings.EqualFold(certificate.Subject.CommonName, host) {
		return nil
	}
	return fmt.Errorf("certificate does not match configured host")
}

func serverTLSConfig(cfg *config.Config) (*tls.Config, string, error) {
	loaded, err := loadServerCertificate(cfg, time.Now())
	if err != nil {
		return nil, "", err
	}
	return &tls.Config{
		MinVersion:   tlsVersion(cfg.Server.TLSMinVersion),
		Certificates: []tls.Certificate{loaded.certificate},
	}, loaded.source, nil
}

func tlsVersion(value string) uint16 {
	if value == "TLS1.3" || value == "TLS 1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}
