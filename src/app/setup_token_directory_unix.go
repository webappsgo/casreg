//go:build !windows

package app

func ensureSetupTokenDirectoryPrivate(directory string) error {
	return ensurePrivateDirectory(directory, directory)
}
