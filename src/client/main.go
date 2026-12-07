package main

import (
	"strconv"
	"time"

	"github.com/webappsgo/casreg/src/cli"
)

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
	BuildDate    = "N/A"
)

func main() {
	if epoch, err := strconv.ParseInt(BuildEpoch, 10, 64); err == nil && epoch > 0 {
		BuildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
	cli.Version = Version
	cli.CommitID = CommitID
	cli.BuildDate = BuildDate
	cli.OfficialSite = OfficialSite
	cli.Execute()
}
