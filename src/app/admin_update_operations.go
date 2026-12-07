package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/handler"
)

type processAction uint8

const (
	processActionRestart processAction = iota + 1
	processActionApplyUpdate
)

type adminUpdateActions struct {
	check   handler.UpdateCheckOperation
	apply   handler.UpdateApplyOperation
	restart handler.UpdateRestartOperation
}

var errRestartServer = errors.New("server restart requested")

func newAdminUpdateActions(cfg *config.Config, startedElevated bool, processActions chan<- processAction) adminUpdateActions {
	check := func(ctx context.Context, channel string) (handler.UpdateCheckResult, error) {
		buildEpoch, err := strconv.ParseInt(cfg.BuildEpoch, 10, 64)
		if err != nil || buildEpoch < 0 {
			return handler.UpdateCheckResult{}, errors.New("build epoch is invalid")
		}
		candidate, err := checkForUpdate(ctx, http.DefaultClient, "https://api.github.com", updateRepository, cfg.Version, channel, buildEpoch, cfg.Server.Update.DeferDays, false, time.Now().UTC())
		if err != nil {
			return handler.UpdateCheckResult{}, err
		}
		if candidate == nil {
			return handler.UpdateCheckResult{LatestVersion: cfg.Version}, nil
		}
		return handler.UpdateCheckResult{LatestVersion: candidate.Version, UpdateAvailable: true}, nil
	}
	apply := func(ctx context.Context, version string) error {
		if !startedElevated {
			return handler.UpdateActionError{Status: http.StatusConflict, Code: "NOT_ELEVATED", Message: "Run the manual update command with the required installation privileges."}
		}
		buildEpoch, err := strconv.ParseInt(cfg.BuildEpoch, 10, 64)
		if err != nil || buildEpoch < 0 {
			return errors.New("build epoch is invalid")
		}
		channel := strings.TrimSpace(cfg.Server.Update.Branch)
		if channel == "" {
			channel = "stable"
		}
		candidate, err := checkForUpdate(ctx, http.DefaultClient, "https://api.github.com", updateRepository, cfg.Version, channel, buildEpoch, cfg.Server.Update.DeferDays, false, time.Now().UTC())
		if err != nil {
			return err
		}
		if candidate == nil || candidate.Version != version {
			return handler.UpdateActionError{Status: http.StatusConflict, Code: "NO_UPDATE_AVAILABLE", Message: "The selected update is no longer available."}
		}
		if err := stageServerUpdate(ctx, cfg, candidate, http.DefaultClient, currentEffectiveUID()); err != nil {
			return err
		}
		select {
		case processActions <- processActionApplyUpdate:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	restart := func(ctx context.Context) error {
		select {
		case processActions <- processActionRestart:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return adminUpdateActions{check: check, apply: apply, restart: restart}
}

func currentEffectiveUID() int {
	return os.Geteuid()
}
