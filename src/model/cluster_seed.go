package model

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SeedClusterConfig imports shared area-file settings and assets once into an empty cluster.
func SeedClusterConfig(db *gorm.DB, configDir, dataDir, nodeID string) error {
	if db == nil || configDir == "" || dataDir == "" || nodeID == "" {
		return errors.New("cluster configuration seed is unavailable")
	}
	if err := MigrateClusterConfig(db); err != nil {
		return err
	}
	values := make(map[string]json.RawMessage)
	for _, filename := range clusterConfigFiles(configDir) {
		contents, err := os.ReadFile(filename)
		if err != nil {
			return err
		}
		var document map[string]any
		if err := yaml.Unmarshal(contents, &document); err != nil {
			return errors.New("shared configuration file is invalid")
		}
		collectClusterConfig(document, nil, values)
	}
	assetDir := filepath.Join(dataDir, "assets")
	if entries, err := os.ReadDir(assetDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !entry.Type().IsRegular() || entry.Name() == "" || strings.Contains(entry.Name(), "..") {
				continue
			}
			contents, err := os.ReadFile(filepath.Join(assetDir, entry.Name()))
			if err != nil {
				return err
			}
			encoded, err := json.Marshal(base64.StdEncoding.EncodeToString(contents))
			if err != nil {
				return err
			}
			values["assets."+entry.Name()] = encoded
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	now := time.Now().UTC()
	return db.Transaction(func(tx *gorm.DB) error {
		var meta ClusterConfigMeta
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", 1).First(&meta).Error; err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&ClusterConfig{}).Count(&count).Error; err != nil {
			return err
		}
		if count != 0 {
			return nil
		}
		for _, key := range keys {
			if err := tx.Create(&ClusterConfig{Key: key, Value: string(values[key]), Revision: 1, UpdatedBy: "node:" + nodeID, UpdatedAt: now}).Error; err != nil {
				return err
			}
		}
		if len(keys) == 0 {
			return nil
		}
		return tx.Model(&ClusterConfigMeta{}).Where("id = ?", 1).Updates(map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}).Error
	})
}

func clusterConfigFiles(configDir string) []string {
	files := []string{filepath.Join(configDir, "server.yml")}
	entries, err := os.ReadDir(filepath.Join(configDir, "server.d"))
	if err != nil {
		return files
	}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name()[0] == '.' || (filepath.Ext(entry.Name()) != ".yml" && filepath.Ext(entry.Name()) != ".yaml") || !entry.Type().IsRegular() {
			continue
		}
		files = append(files, filepath.Join(configDir, "server.d", entry.Name()))
	}
	return files
}

func collectClusterConfig(values map[string]any, prefix []string, output map[string]json.RawMessage) {
	for key, value := range values {
		path := append(append([]string(nil), prefix...), key)
		if nested, ok := value.(map[string]any); ok {
			collectClusterConfig(nested, path, output)
			continue
		}
		canonical := strings.Join(path, ".")
		if config.ClusterAreaForConfigPath(canonical) == "" {
			continue
		}
		encoded, err := json.Marshal(value)
		if err == nil {
			output[canonical] = encoded
		}
	}
}
