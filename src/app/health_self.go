package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

const healthSelfRequestTimeout = 5 * time.Second

type healthSelfResponse struct {
	Status string `json:"status"`
}

func checkLocalServerHealth(ctx context.Context, cfg *config.Config, listeners []net.Listener) error {
	if ctx == nil || cfg == nil || len(listeners) == 0 {
		return errors.New("health self-check requires a context, configuration, and listener")
	}
	checkCtx, cancel := context.WithTimeout(ctx, healthSelfRequestTimeout)
	defer cancel()

	transport := &http.Transport{Proxy: nil}
	if serverUsesHTTPS(cfg) {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if host, err := configuredTLSHost(cfg); err == nil {
			tlsConfig.ServerName = host
		}
		if serverConfig, _, err := serverTLSConfig(cfg); err == nil && len(serverConfig.Certificates) > 0 {
			roots := x509.NewCertPool()
			hasRoot := false
			for _, certificate := range serverConfig.Certificates {
				if len(certificate.Certificate) == 0 {
					continue
				}
				leaf, parseErr := x509.ParseCertificate(certificate.Certificate[0])
				if parseErr == nil {
					roots.AddCert(leaf)
					hasRoot = true
				}
			}
			if hasRoot {
				tlsConfig.RootCAs = roots
			}
		}
		transport.TLSClientConfig = tlsConfig
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   healthSelfRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var failures []string
	for index, listener := range listeners {
		if listener == nil {
			continue
		}
		endpoint, err := localHealthEndpoint(cfg, listener.Addr(), index, len(listeners))
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		request, err := http.NewRequestWithContext(checkCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			failures = append(failures, "build local health request")
			continue
		}
		request.Header.Set("Accept", "application/json")
		response, err := client.Do(request)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", listener.Addr(), err))
			continue
		}
		var health healthSelfResponse
		decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health)
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK && decodeErr == nil && health.Status == "healthy" {
			return nil
		}
		failures = append(failures, fmt.Sprintf("%s returned HTTP %d with health status %q", listener.Addr(), response.StatusCode, health.Status))
	}
	if len(failures) == 0 {
		return errors.New("no local server listener is available for the health self-check")
	}
	return fmt.Errorf("local health self-check failed: %s", strings.Join(failures, "; "))
}

func localHealthEndpoint(cfg *config.Config, address net.Addr, listenerIndex, listenerCount int) (string, error) {
	if cfg == nil || address == nil {
		return "", errors.New("health self-check listener address is unavailable")
	}
	host, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return "", fmt.Errorf("parse local listener address")
	}
	if parsed, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil && parsed.IsUnspecified() {
		if parsed.Is6() {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	scheme := "http"
	if serverUsesHTTPS(cfg) && (listenerCount == 1 || listenerIndex == 1) {
		scheme = "https"
	}
	apiVersion := strings.Trim(cfg.Server.APIVersion, "/")
	if apiVersion == "" {
		return "", errors.New("API version is unavailable for health self-check")
	}
	path := "/api/" + url.PathEscape(apiVersion) + "/server/healthz"
	if prefix := strings.Trim(cfg.Server.BaseURL, "/"); prefix != "" {
		path = "/" + prefix + path
	}
	return scheme + "://" + net.JoinHostPort(host, port) + path, nil
}

func serverUsesHTTPS(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return cfg.Server.HTTPSPort != 0 || cfg.Server.SSLEnabled || cfg.Server.Port == 443
}
