//go:build !windows

package app

import (
	"context"
	"errors"
	"io"

	"github.com/webappsgo/casreg/src/config"
)

type windowsServiceRunFunc func(context.Context, *config.Config) error

func RunWindowsService(context.Context, *config.Config, windowsServiceRunFunc) (bool, error) {
	return false, nil
}

func runWindowsServiceCommand(*config.Config, io.Writer, io.Writer) error {
	return errors.New("windows service commands are unavailable on this platform")
}

func queryWindowsServiceStatus() windowsServiceStatus {
	return windowsServiceStatus{state: "unknown", failure: "not applicable"}
}
