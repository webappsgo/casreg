package middleware

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/webappsgo/casreg/src/config"
)

// NewConfiguredRedisClient creates the configured Redis, Valkey, or cluster client.
func NewConfiguredRedisClient(cfg *config.Config) (redis.UniversalClient, error) {
	if cfg == nil {
		return nil, errors.New("cache configuration is unavailable")
	}
	cache := cfg.Redis
	network := cache.Network
	if network == "" {
		network = "tcp"
	}
	address := net.JoinHostPort(cache.Host, fmt.Sprint(cache.Port))
	if network == "unix" {
		address = cache.SocketPath
		if address == "" || !filepath.IsAbs(address) {
			return nil, errors.New("cache Unix socket path is invalid")
		}
		network = "unix"
	}
	if address == "" {
		return nil, errors.New("cache address is unavailable")
	}
	tlsConfig, err := configuredCacheTLS(cfg)
	if err != nil {
		return nil, err
	}
	if cache.Cluster {
		if cache.Database != 0 || network == "unix" {
			return nil, errors.New("redis cluster does not support a database index or Unix socket")
		}
		addresses := append([]string(nil), cache.ClusterNodes...)
		if len(addresses) == 0 {
			addresses = []string{address}
		}
		timeout := cache.Timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		return redis.NewClusterClient(&redis.ClusterOptions{
			Addrs: addresses, Username: cache.Username, Password: cache.Password,
			PoolSize: cache.PoolSize, MinIdleConns: cache.MinIdle,
			DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
			TLSConfig: tlsConfig,
		}), nil
	}
	timeout := cache.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return redis.NewClient(&redis.Options{
		Network: network, Addr: address, Username: cache.Username, Password: cache.Password,
		DB: cache.Database, PoolSize: cache.PoolSize, MinIdleConns: cache.MinIdle,
		DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout,
		TLSConfig: tlsConfig,
	}), nil
}

func configuredCacheTLS(cfg *config.Config) (*tls.Config, error) {
	cache := cfg.Redis
	if cache.Network == "unix" {
		if cache.SSL || cache.TLSCA != "" || cache.TLSCert != "" || cache.TLSKey != "" {
			return nil, errors.New("cache Unix sockets cannot use TLS")
		}
		return nil, nil
	}
	if !cache.SSL {
		if cache.TLSCA != "" || cache.TLSCert != "" || cache.TLSKey != "" {
			return nil, errors.New("cache TLS files require TLS to be enabled")
		}
		return nil, nil
	}
	result := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         cache.Host,
		InsecureSkipVerify: cache.TLSSkipVerify && cache.TLSCA == "",
	}
	if cache.TLSCA != "" {
		path, err := cacheTLSPath(cfg.ConfigDir, cache.TLSCA)
		if err != nil {
			return nil, err
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("cache TLS CA file is unavailable")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(contents) {
			return nil, errors.New("cache TLS CA file is invalid")
		}
		result.RootCAs = pool
	}
	if cache.TLSCert != "" || cache.TLSKey != "" {
		certPath, err := cacheTLSPath(cfg.ConfigDir, cache.TLSCert)
		if err != nil {
			return nil, err
		}
		keyPath, err := cacheTLSPath(cfg.ConfigDir, cache.TLSKey)
		if err != nil {
			return nil, err
		}
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, errors.New("cache TLS client certificate is invalid")
		}
		result.Certificates = []tls.Certificate{pair}
	}
	return result, nil
}

func cacheTLSPath(configDir, name string) (string, error) {
	if configDir == "" || strings.TrimSpace(name) == "" || strings.ContainsRune(name, '\x00') {
		return "", errors.New("cache TLS path is invalid")
	}
	sslDir := filepath.Join(configDir, "ssl")
	path := name
	if !filepath.IsAbs(path) {
		path = filepath.Join(sslDir, path)
	}
	cleanPath, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", errors.New("cache TLS path is invalid")
	}
	cleanSSLDir, err := filepath.Abs(sslDir)
	if err != nil {
		return "", errors.New("cache TLS path is invalid")
	}
	resolvedPath, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return "", errors.New("cache TLS file is unavailable")
	}
	resolvedSSLDir, err := filepath.EvalSymlinks(cleanSSLDir)
	if err != nil {
		return "", errors.New("cache TLS directory is unavailable")
	}
	relative, err := filepath.Rel(resolvedSSLDir, resolvedPath)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("cache TLS path must stay inside config_dir/ssl")
	}
	return cleanPath, nil
}
