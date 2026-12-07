package server

import (
	"embed"
	"io/fs"
	"strings"
	"sync"
)

//go:embed template static/css/*.css static/js/*.js static/img/*.svg static/icons/*.png static/icons/*.svg static/splash/*.png static/vendor
var embeddedAssets embed.FS

// Assets exposes server resources using the paths expected by handlers.
var Assets fs.FS = assetFS{embeddedAssets}

var buildInfo struct {
	sync.RWMutex
	version string
	commit  string
}

// SetBuildInfo configures the public version values used for cache stamps.
func SetBuildInfo(version, commit string) {
	version = strings.TrimSpace(version)
	commit = strings.TrimSpace(commit)
	if version == "" || version == "devel" {
		if commit != "" && commit != "N/A" {
			version = commit
		} else {
			version = "devel"
		}
	}
	if commit == "" || commit == "N/A" {
		commit = "local"
	} else if len(commit) > 7 {
		commit = commit[:7]
	}
	buildInfo.Lock()
	buildInfo.version, buildInfo.commit = version, commit
	buildInfo.Unlock()
}

// AssetStamp returns the version and short commit used in stamped asset URLs.
func AssetStamp() string {
	buildInfo.RLock()
	version, commit := buildInfo.version, buildInfo.commit
	buildInfo.RUnlock()
	if version == "" {
		version = "devel"
	}
	if commit == "" {
		commit = "local"
	}
	return version + "-" + commit
}

type assetFS struct{ embedded embed.FS }

func (a assetFS) Open(name string) (fs.File, error) {
	if strings.HasPrefix(name, "server/template/") {
		name = strings.TrimPrefix(name, "server/")
	} else if strings.HasPrefix(name, "server/static/") || name == "server/static" {
		name = strings.TrimPrefix(name, "server/")
	} else if name == "server" {
		return a.embedded.Open(".")
	}
	return a.embedded.Open(name)
}
