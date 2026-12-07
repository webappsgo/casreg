package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/webappsgo/casreg/src/app"
	"github.com/webappsgo/casreg/src/config"
)

func main() {
	startedElevated, err := app.PrepareCommandPrivileges(os.Args[1:])
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		os.Exit(2)
	}
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		os.Exit(2)
	}
	cfg.StartedElevated = startedElevated
	cfg.Version = Version
	cfg.CommitID = CommitID
	cfg.BuildEpoch = BuildEpoch
	cfg.OfficialSite = OfficialSite
	if err := app.Run(context.Background(), cfg); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		os.Exit(app.ExitStatus(err))
	}
}
