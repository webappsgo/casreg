package handler

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

const clusterHealthTimeout = 5 * time.Second

// AdminNodesAPI handles the server cluster node and join-token API operations.
// Supported actions are list, detail, settings, tokens, join, and leave.
func AdminNodesAPI(cfg *config.Config, db *gorm.DB, action string, removers ...ClusterRemovalApplier) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if action != "join" && middleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if cfg == nil || db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_UNAVAILABLE", "Cluster services are unavailable", nil)
			return
		}
		switch action {
		case "list":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, r, "GET, HEAD")
				return
			}
			listClusterNodes(w, r, db)
		case "detail":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				methodNotAllowed(w, r, "GET, HEAD")
				return
			}
			getClusterNode(w, r, db, chi.URLParam(r, "node"))
		case "settings":
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				getClusterNodeSettings(w, r, cfg)
			case http.MethodPatch:
				patchClusterNodeSettings(w, r, cfg, db)
			default:
				methodNotAllowed(w, r, "GET, HEAD, PATCH")
			}
		case "tokens":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, "POST")
				return
			}
			createClusterJoinToken(w, r, cfg, db)
		case "join":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, "POST")
				return
			}
			joinCluster(w, r, cfg, db)
		case "leave":
			if r.Method != http.MethodPost {
				methodNotAllowed(w, r, "POST")
				return
			}
			var remover ClusterRemovalApplier
			if len(removers) > 0 {
				remover = removers[0]
			}
			leaveCluster(w, r, cfg, db, remover)
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Cluster operation not found", nil)
		}
	}
}

func createClusterJoinToken(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input struct {
		Hostname string  `json:"hostname"`
		Label    *string `json:"label"`
	}
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Join token request is invalid", nil)
		return
	}
	hostname, err := model.NormalizeClusterHostname(input.Hostname)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Hostname must be a valid RFC 1123 name", nil)
		return
	}
	label := ""
	if input.Label != nil {
		label = strings.TrimSpace(*input.Label)
	}
	if input.Label != nil && label == "" || !utf8.ValidString(label) || utf8.RuneCountInString(label) > 80 {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Label must be at most 80 characters", nil)
		return
	}
	if !clusterSetupReady(cfg, db) {
		writeError(w, r, http.StatusConflict, "cluster_not_ready", "A remote database and shared Valkey or Redis cache must be configured before generating a join token", nil)
		return
	}
	identity := nodeIdentity(cfg)
	if err := model.SeedClusterConfig(db, cfg.ConfigDir, cfg.DataDir, identity.ID); err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_CONFIG_UNAVAILABLE", "Shared cluster configuration could not be initialized", nil)
		return
	}
	admin := middleware.GetServerAdminFromContext(r.Context())
	row, token, err := model.CreateClusterJoinToken(db, hostname, label, admin.ID, identity.ID, time.Now().UTC())
	switch {
	case errors.Is(err, model.ErrClusterJoinTokenExists):
		writeError(w, r, http.StatusConflict, "JOIN_TOKEN_EXISTS", "An unused join token already exists for this hostname", nil)
	case err != nil:
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Join token could not be created", nil)
	default:
		clusterAudit(db, r, admin.ID, "cluster.join_token_created", hostname, "Cluster join token created for "+hostname)
		writeSuccess(w, r, http.StatusCreated, map[string]any{
			"token": token, "hostname": row.Hostname, "label": row.Label,
			"expires_at": row.ExpiresAt.UTC().Format(time.RFC3339),
		})
	}
}

func joinCluster(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB) {
	automated := middleware.IsClusterAPIKeyRequest(r.Context())
	if !middleware.IsTrustedHTTPS(r) && !automated {
		writeError(w, r, http.StatusUpgradeRequired, "HTTPS_REQUIRED", "Cluster enrollment requires HTTPS", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input struct {
		Token    string `json:"token,omitempty"`
		Version  string `json:"version"`
		Hostname string `json:"hostname"`
	}
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Join request is invalid", nil)
		return
	}
	if input.Version != cfg.Version {
		writeError(w, r, http.StatusConflict, "VERSION_MISMATCH", "Cluster nodes must run the same release", nil)
		return
	}
	if !clusterSetupReady(cfg, db) {
		writeError(w, r, http.StatusConflict, "cluster_not_ready", "This server is not ready to provide cluster bootstrap data", nil)
		return
	}
	credential := strings.TrimSpace(input.Token)
	var tokenID string
	if automated {
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			credential = parts[1]
		} else {
			credential = ""
		}
		if !validClusterAPIKey(credential) {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
	} else {
		token, err := model.InspectClusterJoinToken(db, input.Token, input.Hostname, time.Now().UTC())
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "INVALID_JOIN_TOKEN", "Join token is invalid or unavailable", nil)
			return
		}
		tokenID = token.ID
	}
	var count int64
	if err := db.Model(&model.ClusterNode{}).Where("LOWER(hostname) = ?", strings.ToLower(strings.TrimSpace(input.Hostname))).Count(&count).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Cluster node registry is unavailable", nil)
		return
	}
	if count > 0 {
		writeError(w, r, http.StatusConflict, "NODE_EXISTS", "A node with this hostname is already registered", nil)
		return
	}
	identity, err := model.GetOrCreateClusterIdentity(db, cfg.Application.Name)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "CLUSTER_UNAVAILABLE", "Cluster identity is unavailable", nil)
		return
	}
	bootstrap, err := buildClusterBootstrap(cfg, db, credential, input.Hostname, tokenID, identity)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_BOOTSTRAP_UNAVAILABLE", "Cluster bootstrap data could not be prepared", nil)
		return
	}
	if !automated {
		consumed, err := model.ConsumeClusterJoinToken(db, input.Token, input.Hostname, time.Now().UTC())
		if err != nil || consumed.ID != tokenID {
			writeError(w, r, http.StatusUnauthorized, "INVALID_JOIN_TOKEN", "Join token is invalid or unavailable", nil)
			return
		}
	}
	writeSuccess(w, r, http.StatusOK, bootstrap)
}

type clusterBootstrapData struct {
	Cluster struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"cluster"`
	Database   map[string]any `json:"database"`
	Cache      map[string]any `json:"cache"`
	Encryption struct {
		KeyEncrypted string `json:"key_encrypted"`
	} `json:"encryption"`
	Secrets struct {
		Encrypted string `json:"encrypted"`
	} `json:"secrets"`
	TLSFiles struct {
		Encrypted string `json:"encrypted"`
	} `json:"tls_files"`
	TokenID string `json:"token_id"`
}

func buildClusterBootstrap(cfg *config.Config, db *gorm.DB, token, hostname, tokenID string, identity model.ClusterIdentity) (clusterBootstrapData, error) {
	var result clusterBootstrapData
	cipher, err := model.NewClusterBootstrapCipher(token, identity.ID, hostname)
	if err != nil {
		return result, err
	}
	result.Cluster.ID, result.Cluster.Name, result.TokenID = identity.ID, identity.Name, tokenID
	tlsFilesMap := map[string]string{}
	if cfg.Database.URL != "" {
		value, err := cipher.EncryptField("database.url_encrypted", []byte(cfg.Database.URL))
		if err != nil {
			return result, err
		}
		result.Database = map[string]any{"driver": cfg.Database.Type, "url_encrypted": value}
	} else {
		value, err := cipher.EncryptField("database.password_encrypted", []byte(cfg.Database.Password))
		if err != nil {
			return result, err
		}
		ca, err := readClusterTLSFile(cfg.Database.SSLCA, "database-ca.pem", tlsFilesMap)
		if err != nil {
			return result, err
		}
		cert, err := readClusterTLSFile(cfg.Database.SSLCert, "database-client.pem", tlsFilesMap)
		if err != nil {
			return result, err
		}
		key, err := readClusterTLSFile(cfg.Database.SSLKey, "database-client-key.pem", tlsFilesMap)
		if err != nil {
			return result, err
		}
		result.Database = map[string]any{"driver": cfg.Database.Type, "host": cfg.Database.Host, "port": cfg.Database.Port, "name": cfg.Database.Name, "username": cfg.Database.User, "password_encrypted": value, "sslmode": cfg.Database.SSLMode, "ssl_ca": ca, "ssl_cert": cert, "ssl_key": key}
	}
	if cfg.Redis.URL != "" {
		value, err := cipher.EncryptField("cache.url_encrypted", []byte(cfg.Redis.URL))
		if err != nil {
			return result, err
		}
		result.Cache = map[string]any{"type": "valkey", "url_encrypted": value}
	} else {
		value, err := cipher.EncryptField("cache.password_encrypted", []byte(cfg.Redis.Password))
		if err != nil {
			return result, err
		}
		ca, err := readClusterTLSFile(cfg.Redis.TLSCA, "cache-ca.pem", tlsFilesMap)
		if err != nil {
			return result, err
		}
		cert, err := readClusterTLSFile(cfg.Redis.TLSCert, "cache-client.pem", tlsFilesMap)
		if err != nil {
			return result, err
		}
		key, err := readClusterTLSFile(cfg.Redis.TLSKey, "cache-client-key.pem", tlsFilesMap)
		if err != nil {
			return result, err
		}
		result.Cache = map[string]any{"type": "valkey", "host": cfg.Redis.Host, "port": cfg.Redis.Port, "db": cfg.Redis.Database, "username": cfg.Redis.Username, "password_encrypted": value, "tls": cfg.Redis.SSL, "tls_skip_verify": cfg.Redis.TLSSkipVerify, "tls_ca": ca, "tls_cert": cert, "tls_key": key}
	}
	if cfg.Security.EncryptionKey == "" {
		return result, errors.New("cluster encryption key is missing")
	}
	result.Encryption.KeyEncrypted, err = cipher.EncryptField("encryption.key_encrypted", []byte(cfg.Security.EncryptionKey))
	if err != nil {
		return result, err
	}
	secrets, err := clusterSharedSecrets(cfg, db)
	if err != nil {
		return result, err
	}
	encoded, err := json.Marshal(secrets)
	if err != nil {
		return result, err
	}
	result.Secrets.Encrypted, err = cipher.EncryptField("secrets.encrypted", encoded)
	if err != nil {
		return result, err
	}
	tlsFiles, err := json.Marshal(tlsFilesMap)
	if err != nil {
		return result, err
	}
	result.TLSFiles.Encrypted, err = cipher.EncryptField("tls_files.encrypted", tlsFiles)
	if err != nil {
		return result, err
	}
	return result, nil
}

func clusterSharedSecrets(cfg *config.Config, db *gorm.DB) (map[string]string, error) {
	secrets := make(map[string]string)
	contents, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "secrets.yml"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("cluster shared secrets are unavailable")
	}
	if err == nil {
		var root map[string]any
		if yaml.Unmarshal(contents, &root) != nil {
			return nil, errors.New("cluster shared secrets are invalid")
		}
		flattenClusterSecrets(root, nil, secrets)
	}
	var appSecrets []model.AppSecret
	if err := db.Order("name ASC").Find(&appSecrets).Error; err != nil {
		return nil, errors.New("cluster application secrets are unavailable")
	}
	for _, secret := range appSecrets {
		secrets["app_secrets."+secret.Name] = secret.Value
	}
	return secrets, nil
}

func flattenClusterSecrets(values map[string]any, prefix []string, output map[string]string) {
	for key, value := range values {
		path := append(append([]string(nil), prefix...), key)
		if nested, ok := value.(map[string]any); ok {
			flattenClusterSecrets(nested, path, output)
			continue
		}
		encoded, ok := value.(string)
		if !ok {
			continue
		}
		output[strings.Join(path, ".")] = encoded
	}
}

func readClusterTLSFile(source, destination string, files map[string]string) (string, error) {
	if source == "" {
		return "", nil
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return "", errors.New("cluster connection TLS file is unavailable")
	}
	contents, err := os.ReadFile(source)
	if err != nil {
		return "", errors.New("cluster connection TLS file is unavailable")
	}
	files[filepath.Join("ssl", destination)] = string(contents)
	return filepath.Join("ssl", destination), nil
}

func listClusterNodes(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	var nodes []model.ClusterNode
	if err := db.Order("joined_at ASC, id ASC").Find(&nodes).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Cluster nodes are unavailable", nil)
		return
	}
	result := make([]map[string]any, 0, len(nodes))
	now := time.Now().UTC()
	for _, node := range nodes {
		result = append(result, nodePublicSummary(node, now))
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{"nodes": result})
}

func getClusterNode(w http.ResponseWriter, r *http.Request, db *gorm.DB, id string) {
	var node model.ClusterNode
	if err := db.Where("id = ?", id).First(&node).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Cluster node not found", nil)
		return
	} else if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Cluster node is unavailable", nil)
		return
	}
	now := time.Now().UTC()
	data := nodePublicSummary(node, now)
	system := map[string]any{"cpu_percent": nil, "memory_used_bytes": nil, "memory_total_bytes": nil, "disk_used_bytes": nil, "disk_total_bytes": nil, "status": "degraded"}
	database := map[string]any{"status": "unavailable", "latency_ms": nil}
	tor := map[string]any{"status": "unavailable", "onion_address": nil}
	if node.LastHeartbeat != nil && now.Sub(node.LastHeartbeat.UTC()) < 90*time.Second {
		var heartbeat struct {
			System struct {
				CPUPercent       *float64 `json:"cpu_percent"`
				MemoryUsedBytes  *int64   `json:"memory_used_bytes"`
				MemoryTotalBytes *int64   `json:"memory_total_bytes"`
				DiskUsedBytes    *int64   `json:"disk_used_bytes"`
				DiskTotalBytes   *int64   `json:"disk_total_bytes"`
			} `json:"system"`
			Database struct {
				Status    string `json:"status"`
				LatencyMS *int64 `json:"latency_ms"`
			} `json:"database"`
			Tor struct {
				Status       string `json:"status"`
				OnionAddress string `json:"onion_address"`
			} `json:"tor"`
		}
		if json.Unmarshal([]byte(node.SystemInfo), &heartbeat) == nil {
			system = map[string]any{
				"cpu_percent": heartbeat.System.CPUPercent, "memory_used_bytes": heartbeat.System.MemoryUsedBytes,
				"memory_total_bytes": heartbeat.System.MemoryTotalBytes, "disk_used_bytes": heartbeat.System.DiskUsedBytes,
				"disk_total_bytes": heartbeat.System.DiskTotalBytes,
				"status":           heartbeatStatus(heartbeat.System.CPUPercent != nil || heartbeat.System.MemoryUsedBytes != nil || heartbeat.System.DiskUsedBytes != nil),
			}
			database = validDatabaseHeartbeat(heartbeat.Database.Status, heartbeat.Database.LatencyMS)
			tor = validTorHeartbeat(heartbeat.Tor.Status, heartbeat.Tor.OnionAddress)
		}
	}
	data["system"], data["database"], data["tor"] = system, database, tor
	writeSuccess(w, r, http.StatusOK, data)
}

func nodePublicSummary(node model.ClusterNode, now time.Time) map[string]any {
	status := node.Status
	if node.LastHeartbeat == nil || now.Sub(node.LastHeartbeat.UTC()) > 5*time.Minute {
		status = "offline"
	} else if now.Sub(node.LastHeartbeat.UTC()) >= 90*time.Second {
		status = "degraded"
	}
	return map[string]any{
		"id": node.ID, "display_name": node.DisplayName, "public_url": node.PublicURL,
		"hostname": node.Hostname, "version": node.Version, "commit_hash": node.CommitHash,
		"status": status, "last_heartbeat": node.LastHeartbeat, "joined_at": node.JoinedAt,
	}
}

func heartbeatStatus(hasData bool) string {
	if !hasData {
		return "degraded"
	}
	return "healthy"
}

func validDatabaseHeartbeat(status string, latency *int64) map[string]any {
	if status != "healthy" && status != "degraded" && status != "unavailable" {
		status, latency = "unavailable", nil
	}
	return map[string]any{"status": status, "latency_ms": latency}
}

func validTorHeartbeat(status, onionAddress string) map[string]any {
	if status != "enabled" && status != "disabled" && status != "unavailable" {
		status, onionAddress = "unavailable", ""
	}
	if status != "enabled" {
		onionAddress = ""
	}
	var value any
	if onionAddress != "" {
		value = onionAddress
	}
	return map[string]any{"status": status, "onion_address": value}
}

func getClusterNodeSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config) {
	writeSuccess(w, r, http.StatusOK, nodeIdentity(cfg))
}

func patchClusterNodeSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var patch struct {
		ID          *string `json:"id"`
		DisplayName *string `json:"display_name"`
		PublicURL   *string `json:"public_url"`
	}
	if decoder.Decode(&patch) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Node settings are invalid", nil)
		return
	}
	if patch.ID == nil && patch.DisplayName == nil && patch.PublicURL == nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one node setting is required", nil)
		return
	}
	identity := nodeIdentity(cfg)
	previous := identity
	if patch.ID != nil {
		if !model.ValidClusterNodeID(*patch.ID) {
			writeError(w, r, http.StatusBadRequest, "INVALID_INPUT", "Node ID is invalid", nil)
			return
		}
		var exists int64
		if err := db.Model(&model.ClusterNode{}).Where("id = ?", identity.ID).Count(&exists).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Node registry is unavailable", nil)
			return
		}
		if exists != 0 {
			writeError(w, r, http.StatusConflict, "IDENTITY_IMMUTABLE", "Node ID cannot change after joining a cluster", nil)
			return
		}
		var duplicate int64
		if err := db.Model(&model.ClusterNode{}).Where("id = ?", *patch.ID).Count(&duplicate).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Node registry is unavailable", nil)
			return
		}
		if duplicate != 0 {
			writeError(w, r, http.StatusConflict, "IDENTITY_EXISTS", "Node ID is already in use", nil)
			return
		}
		identity.ID = *patch.ID
	}
	if patch.DisplayName != nil {
		identity.DisplayName = strings.TrimSpace(*patch.DisplayName)
		if !utf8.ValidString(identity.DisplayName) || utf8.RuneCountInString(identity.DisplayName) < 1 || utf8.RuneCountInString(identity.DisplayName) > 80 {
			writeError(w, r, http.StatusBadRequest, "INVALID_INPUT", "Display name must contain 1 to 80 characters", nil)
			return
		}
	}
	if patch.PublicURL != nil {
		identity.PublicURL = strings.TrimSpace(*patch.PublicURL)
		if identity.PublicURL != "" {
			if err := validateClusterPublicURL(r.Context(), identity.PublicURL); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "INVALID_PUBLIC_URL", "Public URL failed HTTPS health validation", nil)
				return
			}
		}
	}
	if err := persistNodeIdentity(cfg, identity); err != nil {
		writeError(w, r, http.StatusInternalServerError, "PERSISTENCE_FAILED", "Node identity could not be saved", nil)
		return
	}
	if previous.ID != identity.ID {
		cfg.Scheduler.NodeID = identity.ID
	}
	if err := db.Model(&model.ClusterNode{}).Where("id = ?", previous.ID).Updates(map[string]any{"id": identity.ID, "display_name": identity.DisplayName, "public_url": identity.PublicURL}).Error; err != nil {
		_ = persistNodeIdentity(cfg, previous)
		cfg.Scheduler.NodeID = previous.ID
		writeError(w, r, http.StatusInternalServerError, "PERSISTENCE_FAILED", "Node registry could not be updated", nil)
		return
	}
	admin := middleware.GetServerAdminFromContext(r.Context())
	clusterAudit(db, r, admin.ID, "cluster.node_identity_updated", identity.ID, "Cluster node identity settings updated")
	writeSuccess(w, r, http.StatusOK, nodeIdentity(cfg))
}

func nodeIdentity(cfg *config.Config) model.ClusterNodeIdentity {
	hostname, _ := os.Hostname()
	hostname = strings.TrimSpace(hostname)
	fallbackID := cfg.Scheduler.NodeID
	if !model.ValidClusterNodeID(fallbackID) {
		fallbackID = "node-unknown"
	}
	if hostname == "" {
		hostname = fallbackID
	}
	publicURL := ""
	if startupURL, ok := (&PublicPages{cfg: cfg}).BuildStartupURL(""); ok {
		if parsed, err := url.Parse(startupURL); err == nil && parsed.Scheme == "https" && parsed.Host != "" {
			publicURL = parsed.Scheme + "://" + parsed.Host
		}
	}
	fallback := model.ClusterNodeIdentity{ID: fallbackID, DisplayName: hostname, PublicURL: publicURL}
	path := filepath.Join(cfg.ConfigDir, "server.yml")
	contents, err := os.ReadFile(path)
	if err != nil {
		return fallback
	}
	var root map[string]any
	if yaml.Unmarshal(contents, &root) != nil {
		return fallback
	}
	server := yamlMap(root["server"])
	cluster := yamlMap(server["cluster"])
	identity := yamlMap(cluster["identity"])
	if value, ok := identity["id"].(string); ok && model.ValidClusterNodeID(value) {
		fallback.ID = value
	}
	if value, ok := identity["display_name"].(string); ok && value != "" {
		fallback.DisplayName = value
	}
	if value, ok := identity["public_url"].(string); ok {
		fallback.PublicURL = value
	}
	return fallback
}

func yamlMap(value any) map[string]any {
	if object, ok := value.(map[string]any); ok {
		return object
	}
	if object, ok := value.(map[any]any); ok {
		result := make(map[string]any, len(object))
		for key, value := range object {
			if name, ok := key.(string); ok {
				result[name] = value
			}
		}
		return result
	}
	return map[string]any{}
}

func persistNodeIdentity(cfg *config.Config, identity model.ClusterNodeIdentity) error {
	return config.WriteSetupConfig(cfg.ConfigDir, map[string]any{"server": map[string]any{"cluster": map[string]any{
		"node_id": identity.ID, "identity": map[string]any{
			"id": identity.ID, "display_name": identity.DisplayName, "public_url": identity.PublicURL,
		},
	}}}, nil)
}

func validateClusterPublicURL(ctx context.Context, raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return errors.New("public URL must be an HTTPS origin")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if !validAdminFQDN(host) || strings.EqualFold(host, "localhost") {
		return errors.New("public URL host must be a public DNS name")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	resolveCtx, cancel := context.WithTimeout(ctx, clusterHealthTimeout)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("public URL host does not resolve")
	}
	for _, address := range addresses {
		if !globallyReachableIP(address.IP) {
			return errors.New("public URL resolves to a non-public address")
		}
	}
	requestURL := "https://" + net.JoinHostPort(host, port) + "/server/healthz"
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host},
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: clusterHealthTimeout}).DialContext(dialCtx, network, net.JoinHostPort(addresses[0].IP.String(), port))
		},
	}
	client := &http.Client{Transport: transport, Timeout: clusterHealthTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	joinMaintenanceHealth := response.StatusCode == http.StatusServiceUnavailable && response.Header.Get("X-Maintenance-Reason") == "cluster_join"
	if response.StatusCode != http.StatusOK && !joinMaintenanceHealth {
		return fmt.Errorf("health endpoint returned %d", response.StatusCode)
	}
	var health struct {
		Status string `json:"status"`
	}
	if json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&health) != nil || (!joinMaintenanceHealth && health.Status != "healthy") || (joinMaintenanceHealth && health.Status != "maintenance") {
		return errors.New("health endpoint response is not healthy")
	}
	return nil
}

func globallyReachableIP(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	reserved := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001::/23"),
	}
	for _, prefix := range reserved {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func clusterSetupReady(cfg *config.Config, db *gorm.DB) bool {
	if cfg == nil || db == nil || !cfg.Scheduler.ClusterMode || !cfg.Redis.Enabled {
		return false
	}
	switch strings.ToLower(cfg.Database.Type) {
	case "postgres", "postgresql", "mysql", "mariadb", "sqlserver":
		return true
	default:
		return false
	}
}

func leaveCluster(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, remover ClusterRemovalApplier) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input struct {
		Confirm string `json:"confirm"`
	}
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF || input.Confirm != "LEAVE" {
		writeError(w, r, http.StatusUnprocessableEntity, "CONFIRMATION_REQUIRED", "Type LEAVE to confirm node removal", nil)
		return
	}
	if cfg == nil || db == nil || !clusterSetupReady(cfg, db) || strings.TrimSpace(cfg.Scheduler.NodeID) == "" {
		writeError(w, r, http.StatusConflict, "CLUSTER_NOT_READY", "This server is not a joined cluster node", nil)
		return
	}
	if remover == nil {
		writeError(w, r, http.StatusServiceUnavailable, "CLUSTER_LEAVE_UNAVAILABLE", "Cluster removal services are unavailable", nil)
		return
	}
	admin := middleware.GetServerAdminFromContext(r.Context())
	if admin == nil {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
		return
	}
	nodeID := cfg.Scheduler.NodeID
	now := time.Now().UTC()
	err := db.Transaction(func(tx *gorm.DB) error {
		var node model.ClusterNode
		if err := tx.First(&node, "id = ?", nodeID).Error; err != nil {
			return err
		}
		for name, version := range map[string]int{
			"installation_secret": node.InstallationSecretVersion,
			"cookie_signing_key":  node.CookieSigningKeyVersion,
			"csrf_token_secret":   node.CSRFTokenSecretVersion,
		} {
			if version > 0 {
				if err := tx.Create(&model.AppSecretRevocation{Name: name, Version: version, NodeID: nodeID, CreatedAt: now}).Error; err != nil {
					return err
				}
			}
		}
		result := tx.Delete(&model.ClusterNode{}, "id = ?", nodeID)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return gorm.ErrRecordNotFound
		}
		metadata, err := json.Marshal(map[string]string{"node_id": nodeID, "removed_by": admin.Username})
		if err != nil {
			return err
		}
		return tx.Create(&model.AuditLog{
			ActorKind: "server_admin", ActorID: admin.ID, Action: model.AuditActionDelete,
			EntityType: model.AuditEntitySystem, EntityName: nodeID, Description: "cluster.node_removed",
			Severity: model.AuditSeverityWarning, Category: model.AuditCategorySystem, Source: "cluster",
			Metadata: string(metadata), IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path,
		}).Error
	})
	if errors.Is(err, gorm.ErrRecordNotFound) {
		writeError(w, r, http.StatusConflict, "CLUSTER_NOT_READY", "This node is not registered in the cluster", nil)
		return
	}
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "CLUSTER_REMOVE_FAILED", "The cluster node could not be removed", nil)
		return
	}
	if err := remover.RemoveClusterNode(cfg, db); err != nil {
		writeError(w, r, http.StatusInternalServerError, "CLUSTER_LOCAL_CLEANUP_FAILED", "Cluster membership was removed but local credential cleanup failed; the server remains in maintenance", nil)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]bool{"removed": true})
}

func clusterAudit(db *gorm.DB, r *http.Request, adminID uint, action, entityName, description string) {
	_ = db.Create(&model.AuditLog{
		ActorKind: "server_admin", ActorID: adminID, Action: action,
		EntityType: "system", EntityName: entityName, Description: description,
		IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path,
		Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration,
	}).Error
}
