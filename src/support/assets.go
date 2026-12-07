package support

import "embed"

// Assets contains the embedded support documentation.
//
//go:embed docs/*
var Assets embed.FS
