//go:build !windows

package app

import "os"

func isElevatedUser() bool {
	return os.Geteuid() == 0
}
