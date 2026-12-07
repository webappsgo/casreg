package scheduler

import (
	"context"
	"fmt"

	"github.com/webappsgo/casreg/src/securitydata"
)

// RegisterSecurityDataTasks adds the scheduled blocklist and GeoIP refreshes.
func (s *Scheduler) RegisterSecurityDataTasks(blocklists *securitydata.BlocklistManager, geoip *securitydata.GeoIPManager) error {
	if blocklists != nil {
		if err := s.Register("blocklist_update", "Network blocklist update", "0 4 * * *", "global", true, func(ctx context.Context) error {
			if s.cfg != nil && !s.cfg.Security.Blocklists.AutoUpdate {
				return nil
			}
			return reportDatasetUpdateFailures(blocklists.UpdateAll(ctx, false))
		}); err != nil {
			return err
		}
	}
	if geoip != nil {
		if err := s.Register("geoip_update", "GeoIP database update", "0 3 * * 0", "global", true, func(ctx context.Context) error {
			return reportDatasetUpdateFailures(geoip.UpdateAll(ctx))
		}); err != nil {
			return err
		}
	}
	return nil
}

func reportDatasetUpdateFailures(results []securitydata.BlocklistUpdateResult) error {
	for _, result := range results {
		if result.Status == "error" {
			return fmt.Errorf("dataset update failed for %s (%s)", result.ID, result.ErrorCode)
		}
	}
	return nil
}
