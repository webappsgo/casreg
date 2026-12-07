package app

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/webappsgo/casreg/src/config"
)

func runMaintenanceModeCommand(cfg *config.Config, out io.Writer) error {
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" {
		return errors.New("configuration directory is required")
	}
	if len(cfg.Arguments) != 1 {
		return commandExitError{code: 2, err: errors.New("--maintenance mode requires production, development, or debug")}
	}
	mode := strings.TrimSpace(cfg.Arguments[0])
	if mode != "production" && mode != "development" && mode != "debug" {
		return commandExitError{code: 2, err: errors.New("mode must be production, development, or debug")}
	}
	if err := config.WriteSetupConfig(cfg.ConfigDir, map[string]any{"server": map[string]any{"mode": mode}}, nil); err != nil {
		return fmt.Errorf("write server mode: %w", err)
	}
	if _, err := fmt.Fprintf(out, "Server mode set to %s. Restart the server to apply it.\n", mode); err != nil {
		return fmt.Errorf("write maintenance result: %w", err)
	}
	return nil
}
