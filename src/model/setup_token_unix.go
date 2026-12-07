//go:build !windows

package model

import "os"

func replaceSetupTokenFile(sourcePath, destinationPath string) error {
	return os.Rename(sourcePath, destinationPath)
}
