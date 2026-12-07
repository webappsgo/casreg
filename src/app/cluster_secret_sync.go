package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type clusterSecretSync struct {
	configDir   string
	database    *gorm.DB
	nodeID      string
	mu          sync.Mutex
	local       map[string]string
	fingerprint string
	version     int64
}

func startClusterSecretSync(ctx context.Context, cfg *config.Config, database *gorm.DB) error {
	if cfg == nil || !cfg.Scheduler.ClusterMode || database == nil {
		return nil
	}
	if cfg.ConfigDir == "" || cfg.Scheduler.NodeID == "" {
		return errors.New("cluster secret synchronization identity is unavailable")
	}
	values, err := config.ReadClusterSecretValues(cfg.ConfigDir)
	if err != nil {
		return err
	}
	if err := model.SeedClusterSecrets(database, values, cfg.Scheduler.NodeID, time.Now().UTC()); err != nil {
		return fmt.Errorf("seed cluster secrets: %w", err)
	}
	syncer := &clusterSecretSync{configDir: cfg.ConfigDir, database: database, nodeID: cfg.Scheduler.NodeID}
	if err := syncer.applyDatabaseSnapshot(); err != nil {
		return fmt.Errorf("apply cluster secret snapshot: %w", err)
	}
	go syncer.run(ctx)
	return nil
}

func (syncer *clusterSecretSync) run(ctx context.Context) {
	watcher, err := fsnotify.NewWatcher()
	if err == nil {
		err = watcher.Add(syncer.configDir)
	}
	if err != nil {
		logrus.WithError(err).Warn("Cluster secrets file watcher is unavailable; polling remains active")
		if watcher != nil {
			_ = watcher.Close()
			watcher = nil
		}
	}
	if watcher != nil {
		defer func() {
			if err := watcher.Close(); err != nil {
				logrus.WithError(err).Warn("Unable to close cluster secrets file watcher")
			}
		}()
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case event, open := <-watcherEvents(watcher):
			if !open {
				watcher = nil
				continue
			}
			if filepath.Base(event.Name) == "secrets.yml" && event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
				syncer.sync()
			}
		case watchErr, open := <-watcherErrors(watcher):
			if open && watchErr != nil {
				logrus.WithError(watchErr).Warn("Cluster secrets file watcher reported an error")
			}
		case <-ticker.C:
			syncer.sync()
		}
	}
}

func watcherEvents(watcher *fsnotify.Watcher) <-chan fsnotify.Event {
	if watcher == nil {
		return nil
	}
	return watcher.Events
}

func watcherErrors(watcher *fsnotify.Watcher) <-chan error {
	if watcher == nil {
		return nil
	}
	return watcher.Errors
}

func (syncer *clusterSecretSync) sync() {
	syncer.mu.Lock()
	defer syncer.mu.Unlock()
	current, err := config.ReadClusterSecretValues(syncer.configDir)
	if err != nil {
		logrus.WithError(err).Warn("Cannot read local cluster secrets")
		return
	}
	currentFingerprint := clusterSecretFingerprint(current)
	if syncer.fingerprint != "" && currentFingerprint != syncer.fingerprint {
		for _, key := range changedClusterSecretKeys(syncer.local, current) {
			if _, err := model.WriteClusterSecret(syncer.database, key, current[key], syncer.nodeID, time.Now().UTC()); err != nil {
				logrus.WithError(err).WithField("key", key).Warn("Cannot publish local cluster secret change")
				return
			}
		}
		syncer.local = current
		syncer.fingerprint = currentFingerprint
	}
	version, err := model.ClusterSecretsVersion(syncer.database)
	if err != nil {
		logrus.WithError(err).Warn("Cannot read cluster secret version")
		return
	}
	if version != syncer.version {
		if err := syncer.applyDatabaseSnapshotLocked(); err != nil {
			logrus.WithError(err).Warn("Cannot apply cluster secret changes")
		}
	}
}

func (syncer *clusterSecretSync) applyDatabaseSnapshot() error {
	syncer.mu.Lock()
	defer syncer.mu.Unlock()
	return syncer.applyDatabaseSnapshotLocked()
}

func (syncer *clusterSecretSync) applyDatabaseSnapshotLocked() error {
	values, version, err := model.ReadClusterSecrets(syncer.database)
	if err != nil {
		return err
	}
	for key, value := range values {
		if value == "" {
			delete(values, key)
		}
	}
	current, err := config.ReadClusterSecretValues(syncer.configDir)
	if err != nil {
		return err
	}
	if !equalClusterSecretValues(current, values) {
		if err := config.WriteClusterSecretValues(syncer.configDir, values); err != nil {
			return err
		}
		current = values
	}
	syncer.local = current
	syncer.fingerprint = clusterSecretFingerprint(current)
	syncer.version = version
	return nil
}

func changedClusterSecretKeys(previous, current map[string]string) []string {
	set := make(map[string]struct{}, len(previous)+len(current))
	for key := range previous {
		set[key] = struct{}{}
	}
	for key := range current {
		set[key] = struct{}{}
	}
	keys := make([]string, 0, len(set))
	for key := range set {
		if previous[key] != current[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

func clusterSecretFingerprint(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		_, _ = fmt.Fprintf(hash, "%d:%s%d:%s", len(key), key, len(values[key]), values[key])
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func equalClusterSecretValues(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}
