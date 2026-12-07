package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/webappsgo/casreg/src/model"
)

type clusterSystemInfo struct {
	CPUPercent       *float64 `json:"cpu_percent"`
	MemoryUsedBytes  *uint64  `json:"memory_used_bytes"`
	MemoryTotalBytes *uint64  `json:"memory_total_bytes"`
	DiskUsedBytes    *uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   *uint64  `json:"disk_total_bytes"`
}

func (s *Scheduler) writeClusterHeartbeat(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.clusterMode || s.cfg == nil || s.db == nil {
		return fmt.Errorf("cluster heartbeat is unavailable outside cluster mode")
	}
	secrets, err := model.ReadAppSecretSnapshot(s.db)
	if err != nil {
		return fmt.Errorf("refresh cluster application secrets: %w", err)
	}
	secretVersions := make(map[string]int, len(secrets))
	for _, secret := range secrets {
		secretVersions[secret.Name] = secret.Version
	}
	learnedOriginsVersion, err := model.ReadLearnedOriginsVersion(s.db)
	if err != nil {
		return fmt.Errorf("read learned origins version: %w", err)
	}
	info := readClusterSystemInfo(ctx, s.cfg.DataDir)
	encodedInfo, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("encode cluster system information: %w", err)
	}
	previousPrimary, _ := model.ClusterPrimaryNodeID(s.db)
	primary, err := model.RecordClusterHeartbeat(s.db, s.nodeID, model.ClusterHeartbeat{
		Version:                    s.cfg.Version,
		CommitHash:                 s.cfg.CommitID,
		InstallationSecretVersion:  secretVersions["installation_secret"],
		ServerEncryptionKeyVersion: s.cfg.Security.EncryptionKeyVersion,
		CookieSigningKeyVersion:    secretVersions["cookie_signing_key"],
		CSRFTokenSecretVersion:     secretVersions["csrf_token_secret"],
		LearnedOriginsVersion:      learnedOriginsVersion,
		SystemInfo:                 string(encodedInfo),
	}, time.Now().UTC())
	if err != nil {
		if errors.Is(err, model.ErrClusterNodeRemoved) {
			s.mu.Lock()
			handler := s.clusterRemoved
			s.mu.Unlock()
			if handler == nil {
				return fmt.Errorf("removed cluster node cleanup is unavailable")
			}
			if cleanupErr := handler(); cleanupErr != nil {
				return fmt.Errorf("clean up removed cluster node: %w", cleanupErr)
			}
			return model.ErrClusterNodeRemoved
		}
		return fmt.Errorf("record cluster heartbeat: %w", err)
	}
	if primary != "" && primary != previousPrimary {
		s.logger.Info("cluster primary elected", "node_id", primary)
	}
	return nil
}

func readClusterSystemInfo(ctx context.Context, dataDir string) clusterSystemInfo {
	var result clusterSystemInfo
	if values, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(values) > 0 {
		result.CPUPercent = &values[0]
	}
	if memory, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		used, total := memory.Used, memory.Total
		result.MemoryUsedBytes, result.MemoryTotalBytes = &used, &total
	}
	if dataDir != "" {
		if usage, err := disk.UsageWithContext(ctx, dataDir); err == nil {
			used, total := usage.Used, usage.Total
			result.DiskUsedBytes, result.DiskTotalBytes = &used, &total
		}
	}
	return result
}
