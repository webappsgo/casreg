package scheduler

import (
	"context"
	"fmt"
	"time"

	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/securitykey"
)

func (s *Scheduler) registerSecurityCleanupTask() error {
	return s.Register("security_cleanup", "Security data retention cleanup", "30 3 * * *", "local", true, func(context.Context) error {
		reportRetention := 365
		ipBlockRetention := 90
		configDir := ""
		if s.cfg != nil {
			if s.cfg.Security.Reports.RetentionDays > 0 {
				reportRetention = s.cfg.Security.Reports.RetentionDays
			}
			if s.cfg.Security.IPBlock.HistoryRetentionDays > 0 {
				ipBlockRetention = s.cfg.Security.IPBlock.HistoryRetentionDays
			}
			configDir = s.cfg.ConfigDir
		}
		now := time.Now().UTC()
		if err := model.CleanupSecurityHistory(s.db, now, reportRetention, ipBlockRetention); err != nil {
			return fmt.Errorf("clean security history: %w", err)
		}
		if err := model.PruneLearnedOrigins(s.db, now); err != nil {
			return fmt.Errorf("clean learned origins: %w", err)
		}
		if configDir == "" {
			return nil
		}
		keys, err := securitykey.NewManager(s.cfg, s.db)
		if err != nil {
			return fmt.Errorf("initialize security key manager: %w", err)
		}
		if err := keys.CleanupRetired(now); err != nil {
			return fmt.Errorf("remove expired retired security key: %w", err)
		}
		return nil
	})
}
