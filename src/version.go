package main

import (
	"strconv"
	"time"
)

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildDate    = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
)

func init() {
	epoch, err := strconv.ParseInt(BuildEpoch, 10, 64)
	if err != nil || epoch <= 0 {
		return
	}
	BuildDate = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}
