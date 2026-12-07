//go:build !windows

package app

func syncStagedUpdateDirectory(path string) error {
	return syncDirectory(path)
}
