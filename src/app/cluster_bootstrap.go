package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

type clusterBootstrapApplier struct {
	maintenance *MaintenanceState
}

func (applier *clusterBootstrapApplier) ApplyClusterBootstrap(_ context.Context, current *config.Config, payload map[string]any) error {
	if current == nil || current.ConfigDir == "" || payload == nil {
		return errors.New("cluster bootstrap is unavailable")
	}
	database, ok := payload["database"].(map[string]any)
	if !ok {
		return errors.New("cluster database settings are missing")
	}
	cache, ok := payload["cache"].(map[string]any)
	if !ok {
		return errors.New("cluster cache settings are missing")
	}
	cluster, ok := payload["cluster"].(map[string]any)
	if !ok {
		return errors.New("cluster identity is missing")
	}
	clusterID, _ := cluster["id"].(string)
	tokenID, _ := payload["token_id"].(string)
	if clusterID == "" {
		return errors.New("cluster bootstrap identity is invalid")
	}
	secrets := map[string]any{}
	if generated, ok := payload["secrets"].(map[string]any); ok {
		for key, value := range generated {
			if strings.HasPrefix(key, "app_secrets.") {
				continue
			}
			setClusterPath(secrets, key, value)
		}
	}
	databaseConfig, err := databaseBootstrapConfig(database, secrets)
	if err != nil {
		return err
	}
	if databaseConfig.Type == "" {
		return errors.New("cluster database driver is invalid")
	}
	cacheConfig, err := cacheBootstrapConfig(cache, secrets)
	if err != nil {
		return err
	}
	if !cacheConfig.Enabled {
		return errors.New("cluster cache settings are invalid")
	}
	encryption, ok := payload["encryption"].(map[string]any)
	if !ok {
		return errors.New("cluster encryption key is missing")
	}
	encryptionKey, _ := encryption["key_encrypted"].(string)
	if encryptionKey == "" {
		return errors.New("cluster encryption key is invalid")
	}
	setClusterPath(secrets, "server.security.encryption_key", encryptionKey)
	setClusterPath(secrets, "server.security.encryption_key_version", 1)
	identity := localBootstrapIdentity(current)
	if identity.ID == "" || identity.DisplayName == "" || identity.PublicURL == "" {
		return errors.New("local node identity is incomplete")
	}
	clusterSettings := map[string]any{"enabled": true, "node_id": identity.ID, "id": clusterID, "identity": map[string]any{
		"id": identity.ID, "display_name": identity.DisplayName, "public_url": identity.PublicURL,
	}}
	serverValues := map[string]any{"cluster": clusterSettings}
	if !hasPayloadString(database, "url_encrypted") {
		serverValues["database"] = databaseServerSettings(database)
	}
	if !hasPayloadString(cache, "url_encrypted") {
		serverValues["cache"] = cacheServerSettings(cache)
	}
	serverSettings := map[string]any{"server": serverValues}
	files := config.ClusterBootstrapFiles{
		ServerSettings: serverSettings,
		Secrets:        secrets,
		RemoveServer:   [][]string{{"server", "database", "url"}, {"server", "cache", "url"}},
		RemoveSecrets: [][]string{
			{"server", "database", "password"}, {"server", "database", "token"}, {"server", "database", "url"},
			{"server", "cache", "password"}, {"server", "cache", "url"},
		},
		AreaFiles: map[string][]byte{}, Assets: map[string][]byte{}, TLSFiles: map[string][]byte{},
	}
	if hasPayloadString(database, "url_encrypted") {
		setClusterPath(files.Secrets, "server.database.url", database["url_encrypted"])
		files.RemoveServer = append(files.RemoveServer, []string{"server", "database"})
	} else if hasPayloadString(database, "password_encrypted") {
		setClusterPath(files.Secrets, "server.database.password", database["password_encrypted"])
	}
	if hasPayloadString(cache, "url_encrypted") {
		setClusterPath(files.Secrets, "server.cache.url", cache["url_encrypted"])
		files.RemoveServer = append(files.RemoveServer, []string{"server", "cache"})
	} else if hasPayloadString(cache, "password_encrypted") && cache["password_encrypted"] != "" {
		setClusterPath(files.Secrets, "server.cache.password", cache["password_encrypted"])
	}
	if tlsFiles, ok := payload["tls_files"].(map[string]any); ok {
		for name, value := range tlsFiles {
			contents, ok := value.(string)
			if !ok || !strings.HasPrefix(filepath.Clean(name), "ssl"+string(filepath.Separator)) {
				return errors.New("cluster TLS file is invalid")
			}
			files.TLSFiles[name] = []byte(contents)
		}
	}
	remoteConfig := *current
	remoteConfig.Database = databaseConfig
	remoteConfig.Redis = cacheConfig
	remoteConfig.Security.EncryptionKey = encryptionKey
	remoteConfig.Scheduler.ClusterMode = true
	remoteDB, err := model.InitDatabase(&remoteConfig)
	if err != nil {
		return fmt.Errorf("connect to cluster database: %w", err)
	}
	defer closeDatabase(remoteDB)
	if !remoteDB.Migrator().HasTable(&model.ClusterConfig{}) || !remoteDB.Migrator().HasTable(&model.ClusterJoinToken{}) {
		return errors.New("cluster database schema is unavailable")
	}
	appSecrets := make(map[string]string)
	if generated, ok := payload["secrets"].(map[string]any); ok {
		for key, value := range generated {
			if !strings.HasPrefix(key, "app_secrets.") {
				continue
			}
			secretValue, ok := value.(string)
			if !ok {
				return errors.New("cluster application secret is invalid")
			}
			appSecrets[strings.TrimPrefix(key, "app_secrets.")] = secretValue
		}
	}
	if err := model.ImportLegacyAppSecrets(remoteDB, appSecrets); err != nil {
		return fmt.Errorf("apply cluster application secrets: %w", err)
	}
	rows, _, err := model.ReadClusterConfig(remoteDB)
	if err != nil {
		return fmt.Errorf("read shared cluster configuration: %w", err)
	}
	sharedSecrets, _, err := model.ReadClusterSecrets(remoteDB)
	if err != nil {
		return fmt.Errorf("read shared cluster secrets: %w", err)
	}
	for key, encodedValue := range sharedSecrets {
		if encodedValue == "" {
			parts := strings.Split(key, ".")
			files.RemoveSecrets = append(files.RemoveSecrets, parts)
			continue
		}
		var value any
		if err := yaml.Unmarshal([]byte(encodedValue), &value); err != nil {
			return fmt.Errorf("decode shared cluster secret %s", key)
		}
		setClusterPath(files.Secrets, key, value)
	}
	for _, row := range rows {
		if strings.HasPrefix(row.Key, "assets.") {
			name := strings.TrimPrefix(row.Key, "assets.")
			var encoded string
			if err := json.Unmarshal([]byte(row.Value), &encoded); err != nil {
				return errors.New("shared cluster asset is invalid")
			}
			if encoded == "" {
				continue
			}
			contents, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return errors.New("shared cluster asset is invalid")
			}
			files.Assets[name] = contents
			continue
		}
		area := config.ClusterAreaForConfigPath(row.Key)
		if area == "" {
			return errors.New("shared cluster configuration contains a node-local key")
		}
		var value any
		if err := json.Unmarshal([]byte(row.Value), &value); err != nil {
			return errors.New("shared cluster configuration value is invalid")
		}
		var root map[string]any
		if existing := files.AreaFiles[area+".yml"]; len(existing) != 0 {
			_ = yaml.Unmarshal(existing, &root)
		}
		if root == nil {
			root = map[string]any{}
		}
		setClusterPath(root, row.Key, value)
		encoded, err := yaml.Marshal(root)
		if err != nil {
			return err
		}
		files.AreaFiles[area+".yml"] = encoded
	}
	if len(rows) == 0 {
		return errors.New("shared cluster configuration is empty")
	}
	if err := config.ApplyClusterBootstrapFiles(current.ConfigDir, current.DataDir, files); err != nil {
		return fmt.Errorf("apply cluster configuration: %w", err)
	}
	node := model.ClusterNode{
		ID: identity.ID, DisplayName: identity.DisplayName, Hostname: localNodeHostname(current),
		PublicURL: identity.PublicURL, Version: current.Version, CommitHash: current.CommitID,
		Status: "healthy", JoinedAt: time.Now().UTC(), SystemInfo: "{}",
	}
	if tokenID == "" {
		if err := model.RegisterAutomatedClusterNode(remoteDB, node); err != nil {
			return fmt.Errorf("register automated cluster node: %w", err)
		}
	} else if err := model.CompleteClusterNodeJoin(remoteDB, tokenID, node); err != nil {
		return fmt.Errorf("register joined cluster node: %w", err)
	}
	return nil
}

func (applier *clusterBootstrapApplier) RefuseRequests() {
	if applier != nil && applier.maintenance != nil {
		applier.maintenance.Enter("cluster_bootstrap", "Cluster configuration has changed and the server is restarting.", time.Now().UTC(), 30*time.Second)
	}
}

func (applier *clusterBootstrapApplier) RemoveClusterNode(cfg *config.Config, db *gorm.DB) error {
	if applier == nil {
		return errors.New("cluster removal service is unavailable")
	}
	return cleanupRemovedClusterNode(cfg, db, applier.maintenance)
}

func (applier *clusterBootstrapApplier) Restart() error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if err := restartUpdatedProcess(executable, os.Args[1:]); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		process, err := os.FindProcess(os.Getpid())
		if err != nil {
			return err
		}
		return process.Signal(os.Interrupt)
	}
	return nil
}

func databaseBootstrapConfig(values map[string]any, secrets map[string]any) (config.DatabaseConfig, error) {
	result := config.DatabaseConfig{}
	result.Type, _ = values["driver"].(string)
	if result.Type != "postgres" && result.Type != "mysql" && result.Type != "sqlserver" {
		return config.DatabaseConfig{}, errors.New("cluster database driver is unsupported")
	}
	if encoded, ok := values["url_encrypted"].(string); ok {
		var err error
		result.URL, err = urlWithoutCredentialsPlaceholder(encoded)
		if err != nil {
			return config.DatabaseConfig{}, err
		}
		setClusterPath(secrets, "server.database.url", encoded)
		result.URLInvalid = result.URL == ""
		return result, nil
	}
	result.URL, result.URLInvalid = "", false
	result.Host, _ = values["host"].(string)
	result.Name, _ = values["name"].(string)
	result.User, _ = values["username"].(string)
	result.Port = int(numberValue(values["port"]))
	result.SSLMode, _ = values["sslmode"].(string)
	result.SSLCA, _ = values["ssl_ca"].(string)
	result.SSLCert, _ = values["ssl_cert"].(string)
	result.SSLKey, _ = values["ssl_key"].(string)
	result.Password, _ = values["password_encrypted"].(string)
	result.Token = ""
	setClusterPath(secrets, "server.database.password", result.Password)
	if result.Host == "" || result.Name == "" || result.User == "" || result.Port < 1 || result.Port > 65535 {
		return config.DatabaseConfig{}, errors.New("cluster database settings are incomplete")
	}
	return result, nil
}

func urlWithoutCredentialsPlaceholder(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return "", errors.New("cluster connection URL is invalid")
	}
	return value, nil
}

func cacheBootstrapConfig(values map[string]any, secrets map[string]any) (config.RedisConfig, error) {
	result := config.RedisConfig{Enabled: true}
	result.URL, _ = values["url_encrypted"].(string)
	if result.URL != "" {
		parsed, err := url.Parse(result.URL)
		if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
			return config.RedisConfig{}, errors.New("cluster cache URL is invalid")
		}
	}
	result.Host, _ = values["host"].(string)
	result.Port = int(numberValue(values["port"]))
	result.Username, _ = values["username"].(string)
	result.Database = int(numberValue(values["db"]))
	result.Password, _ = values["password_encrypted"].(string)
	result.SSL, _ = values["tls"].(bool)
	result.TLSSkipVerify, _ = values["tls_skip_verify"].(bool)
	result.TLSCA, _ = values["tls_ca"].(string)
	result.TLSCert, _ = values["tls_cert"].(string)
	result.TLSKey, _ = values["tls_key"].(string)
	if result.URL != "" {
		setClusterPath(secrets, "server.cache.url", result.URL)
	} else {
		if result.Host == "" || result.Port < 1 || result.Port > 65535 {
			return config.RedisConfig{}, errors.New("cluster cache settings are incomplete")
		}
		setClusterPath(secrets, "server.cache.password", result.Password)
	}
	return result, nil
}

func databaseServerSettings(values map[string]any) map[string]any {
	result := map[string]any{}
	for _, key := range []string{"driver", "host", "port", "name", "username", "sslmode", "ssl_ca", "ssl_cert", "ssl_key"} {
		if value, ok := values[key]; ok {
			result[key] = value
		}
	}
	return result
}

func cacheServerSettings(values map[string]any) map[string]any {
	result := map[string]any{}
	for _, key := range []string{"type", "host", "port", "db", "username", "tls", "tls_skip_verify", "tls_ca", "tls_cert", "tls_key"} {
		if value, ok := values[key]; ok {
			result[key] = value
		}
	}
	return result
}

func hasPayloadString(values map[string]any, key string) bool {
	value, ok := values[key].(string)
	return ok && value != ""
}

func numberValue(value any) float64 { number, _ := value.(float64); return number }

func setClusterPath(values map[string]any, key string, value any) {
	parts := strings.Split(key, ".")
	for len(parts) > 1 {
		name := parts[0]
		nested, ok := values[name].(map[string]any)
		if !ok {
			nested = map[string]any{}
			values[name] = nested
		}
		values, parts = nested, parts[1:]
	}
	if len(parts) == 1 {
		values[parts[0]] = value
	}
}

func localBootstrapIdentity(cfg *config.Config) model.ClusterNodeIdentity {
	identity := model.ClusterNodeIdentity{ID: cfg.Scheduler.NodeID, DisplayName: localNodeHostname(cfg)}
	if origin, err := url.Parse(strings.TrimSpace(cfg.Server.PublicOrigin)); err == nil && origin.Scheme == "https" && origin.Host != "" && origin.User == nil && origin.Path == "" && origin.RawQuery == "" && origin.Fragment == "" {
		identity.PublicURL = origin.Scheme + "://" + origin.Host
	}
	contents, err := os.ReadFile(filepath.Join(cfg.ConfigDir, "server.yml"))
	if err != nil {
		return identity
	}
	var root map[string]any
	if yaml.Unmarshal(contents, &root) != nil {
		return identity
	}
	server, _ := root["server"].(map[string]any)
	cluster, _ := server["cluster"].(map[string]any)
	configured, _ := cluster["identity"].(map[string]any)
	if value, ok := configured["id"].(string); ok && value != "" {
		identity.ID = value
	}
	if value, ok := configured["display_name"].(string); ok && value != "" {
		identity.DisplayName = value
	}
	if value, ok := configured["public_url"].(string); ok {
		identity.PublicURL = value
	}
	return identity
}

func localNodeHostname(cfg *config.Config) string {
	if value := strings.TrimSpace(cfg.Server.FQDN); value != "" {
		return strings.TrimSuffix(value, ".")
	}
	value, _ := os.Hostname()
	return strings.TrimSpace(value)
}
