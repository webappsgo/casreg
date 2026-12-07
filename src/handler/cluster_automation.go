package handler

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const automatedClusterJoinTimeout = 5 * time.Second

type automatedClusterIdentity struct {
	InstanceID string  `json:"instance_id"`
	NodeID     string  `json:"node_id"`
	ClusterID  *string `json:"cluster_id"`
	Role       string  `json:"role"`
	PrimaryURL string  `json:"primary_url"`
	JoinURL    string  `json:"join_url"`
}

// AutomatedClusterJoinRequired reports whether this process should try the configured target.
func AutomatedClusterJoinRequired(cfg *config.Config, db *gorm.DB) (bool, error) {
	if cfg == nil || db == nil || cfg.ClusterAPIServer == "" || cfg.ClusterAPIKey == "" {
		return false, nil
	}
	identity := nodeIdentity(cfg)
	if !model.ValidClusterNodeID(identity.ID) {
		return true, nil
	}
	var count int64
	if err := db.Model(&model.ClusterNode{}).Where("id = ?", identity.ID).Count(&count).Error; err != nil {
		return false, errors.New("local node registry is unavailable")
	}
	return count == 0, nil
}

// TryAutomatedClusterJoin performs one identity lookup and, when needed, one join.
// It returns complete when this node is already joined, initialized itself, or joined.
func TryAutomatedClusterJoin(ctx context.Context, cfg *config.Config, db *gorm.DB, applier ClusterBootstrapApplier) (bool, error) {
	if cfg == nil || db == nil {
		return false, errors.New("automated cluster join is unavailable")
	}
	if cfg.ClusterAPIServer == "" || cfg.ClusterAPIKey == "" {
		return true, nil
	}
	identity := nodeIdentity(cfg)
	if !model.ValidClusterNodeID(identity.ID) {
		return false, errors.New("node identity id is invalid")
	}
	var joined int64
	if err := db.Model(&model.ClusterNode{}).Where("id = ?", identity.ID).Count(&joined).Error; err != nil {
		return false, errors.New("local node registry is unavailable")
	}
	if joined > 0 {
		return true, nil
	}
	instanceID, err := getClusterInstanceID()
	if err != nil {
		return false, err
	}
	currentURL := cfg.ClusterAPIServer
	for hop := 0; hop <= 3; hop++ {
		response, err := fetchAutomatedClusterIdentity(ctx, cfg, currentURL)
		if err != nil {
			return false, err
		}
		if response.InstanceID == instanceID {
			clusterID, exists, err := model.ReadClusterStateString(db, "cluster.id")
			if err != nil {
				return false, errors.New("local cluster state cannot be read")
			}
			if exists && clusterID != "" {
				return true, nil
			}
			if err := initializeAutomatedClusterPrimary(ctx, cfg, db); err != nil {
				return false, err
			}
			return true, nil
		}
		switch response.Role {
		case "standalone":
			return false, errors.New("target has not initialized its cluster")
		case "primary":
			return false, performAutomatedClusterJoin(ctx, cfg, db, applier, response.JoinURL, identity)
		case "member":
			if hop == 3 {
				return false, errors.New("cluster primary discovery exceeded three hops")
			}
			if response.PrimaryURL == "" {
				return false, errors.New("cluster member did not report a primary URL")
			}
			currentURL = response.PrimaryURL
		default:
			return false, errors.New("cluster identity response has an invalid role")
		}
	}
	return false, errors.New("cluster primary discovery failed")
}

func fetchAutomatedClusterIdentity(ctx context.Context, cfg *config.Config, origin string) (automatedClusterIdentity, error) {
	var result automatedClusterIdentity
	client, err := automatedClusterHTTPClient(ctx, origin)
	if err != nil {
		return result, err
	}
	defer client.CloseIdleConnections()
	endpoint, err := url.Parse(origin)
	if err != nil {
		return result, errors.New("cluster identity URL is invalid")
	}
	endpoint.Path = "/api/" + cfg.Server.APIVersion + "/server/cluster/identity"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return result, errors.New("cluster identity request could not be created")
	}
	request.Header.Set("Authorization", "Bearer "+cfg.ClusterAPIKey)
	response, err := client.Do(request)
	if err != nil {
		return result, fmt.Errorf("cluster identity request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return result, fmt.Errorf("cluster identity returned HTTP %d", response.StatusCode)
	}
	var envelope struct {
		OK   bool                     `json:"ok"`
		Data automatedClusterIdentity `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&envelope); err != nil || !envelope.OK {
		return result, errors.New("cluster identity response is invalid")
	}
	if len(envelope.Data.InstanceID) != 32 {
		return result, errors.New("cluster identity instance id is invalid")
	}
	if _, err := hex.DecodeString(envelope.Data.InstanceID); err != nil {
		return result, errors.New("cluster identity instance id is invalid")
	}
	return envelope.Data, nil
}

func performAutomatedClusterJoin(ctx context.Context, cfg *config.Config, db *gorm.DB, applier ClusterBootstrapApplier, joinURL string, identity model.ClusterNodeIdentity) error {
	if applier == nil {
		return errors.New("cluster bootstrap applier is unavailable")
	}
	hostname, err := automatedNodeHostname(cfg)
	if err != nil {
		return err
	}
	if err := validateClusterPublicURL(ctx, identity.PublicURL); err != nil {
		return errors.New("node identity public_url is unresolved; save a valid Public URL in node settings")
	}
	if err := validateClusterJoinURL(joinURL, cfg.Server.APIVersion); err != nil {
		return err
	}
	if db == nil {
		return errors.New("local cluster database is unavailable")
	}
	var duplicate int64
	if err := db.Model(&model.ClusterNode{}).Where("id = ?", identity.ID).Count(&duplicate).Error; err != nil {
		return errors.New("local node registry is unavailable")
	}
	if duplicate > 0 {
		return errors.New("local node identity is already registered")
	}
	client, err := automatedClusterHTTPClient(ctx, originOf(joinURL))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(map[string]string{"version": cfg.Version, "hostname": hostname})
	if err != nil {
		return errors.New("cluster join request could not be created")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, joinURL, strings.NewReader(string(body)))
	if err != nil {
		return errors.New("cluster join request could not be created")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+cfg.ClusterAPIKey)
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("cluster join request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return errors.New("cluster bootstrap response could not be read")
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("cluster join returned HTTP %d (%s)", response.StatusCode, clusterErrorCode(responseBody))
	}
	bootstrap, err := decryptClusterBootstrap(responseBody, cfg.ClusterAPIKey, hostname)
	if err != nil {
		return errors.New("cluster bootstrap response could not be decrypted")
	}
	if err := applier.ApplyClusterBootstrap(ctx, cfg, bootstrap); err != nil {
		return fmt.Errorf("cluster bootstrap could not be applied: %w", err)
	}
	applier.RefuseRequests()
	if err := applier.Restart(); err != nil {
		return fmt.Errorf("server restart after cluster join failed: %w", err)
	}
	return errors.New("server restart after cluster join returned unexpectedly")
}

func initializeAutomatedClusterPrimary(ctx context.Context, cfg *config.Config, db *gorm.DB) error {
	identity := nodeIdentity(cfg)
	if !model.ValidClusterNodeID(identity.ID) || strings.TrimSpace(identity.DisplayName) == "" {
		return errors.New("node identity is invalid")
	}
	if err := validateClusterPublicURL(ctx, identity.PublicURL); err != nil {
		return errors.New("node identity public_url is unresolved; save a valid Public URL in node settings")
	}
	hostname, err := automatedNodeHostname(cfg)
	if err != nil {
		return err
	}
	node := model.ClusterNode{
		ID: identity.ID, DisplayName: identity.DisplayName, Hostname: hostname,
		PublicURL: identity.PublicURL, Version: cfg.Version, CommitHash: cfg.CommitID,
		Status: "healthy", JoinedAt: time.Now().UTC(), SystemInfo: "{}",
	}
	keyHash := sha256.Sum256([]byte(cfg.ClusterAPIKey))
	previousHash, err := model.GetClusterAPIKeyHash(db)
	if err != nil {
		return errors.New("cluster API key state is unavailable")
	}
	_, err = model.InitializeClusterPrimary(db, cfg.Application.Name, node, hex.EncodeToString(keyHash[:]))
	if err != nil {
		return fmt.Errorf("cluster primary could not be initialized: %w", err)
	}
	if previousHash == "" {
		storedHash, err := model.GetClusterAPIKeyHash(db)
		if err != nil {
			return errors.New("cluster API key state is unavailable")
		}
		if storedHash == hex.EncodeToString(keyHash[:]) {
			logrus.Warn("CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
		}
	}
	return nil
}

func automatedNodeHostname(cfg *config.Config) (string, error) {
	hostname := ""
	if cfg != nil {
		hostname = strings.TrimSpace(cfg.Server.FQDN)
	}
	if hostname == "" {
		var err error
		hostname, err = os.Hostname()
		if err != nil {
			return "", errors.New("node hostname is unavailable")
		}
	}
	normalized, err := model.NormalizeClusterHostname(hostname)
	if err != nil {
		return "", errors.New("node hostname is invalid; configure server.fqdn")
	}
	return normalized, nil
}

func validateClusterJoinURL(raw, apiVersion string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return errors.New("cluster primary join URL is invalid")
	}
	apiPath := "/api/" + apiVersion + "/server/"
	if !strings.Contains(parsed.Path, apiPath) || !strings.HasSuffix(parsed.Path, "/nodes/join") {
		return errors.New("cluster primary join URL has an invalid path")
	}
	return nil
}

func originOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	parsed.Path, parsed.RawPath, parsed.RawQuery, parsed.Fragment = "", "", "", ""
	return parsed.String()
}

func automatedClusterHTTPClient(ctx context.Context, origin string) (*http.Client, error) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, errors.New("cluster URL must be an HTTP or HTTPS origin")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return nil, errors.New("cluster URL port is invalid")
	}
	resolveCtx, cancel := context.WithTimeout(ctx, automatedClusterJoinTimeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil || len(addresses) == 0 {
		if address, parseErr := netip.ParseAddr(host); parseErr == nil {
			addresses = []net.IPAddr{{IP: net.ParseIP(address.String())}}
		} else {
			return nil, errors.New("cluster URL host could not be resolved")
		}
	}
	var chosen netip.Addr
	for _, item := range addresses {
		address, parseErr := netip.ParseAddr(item.IP.String())
		if parseErr != nil {
			return nil, errors.New("plain HTTP is allowed only for private cluster hosts")
		}
		if parsed.Scheme == "http" && !address.IsPrivate() && !address.IsLoopback() && strings.Contains(host, ".") {
			return nil, errors.New("plain HTTP is allowed only for private cluster hosts")
		}
		if !chosen.IsValid() {
			chosen = address
		}
	}
	transport := &http.Transport{DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: automatedClusterJoinTimeout}).DialContext(dialCtx, "tcp", net.JoinHostPort(chosen.String(), port))
	}}
	if parsed.Scheme == "https" {
		transport.TLSClientConfig = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport, Timeout: automatedClusterJoinTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
