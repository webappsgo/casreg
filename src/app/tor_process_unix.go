//go:build !windows

package app

import (
	"os"
	"syscall"
)

func signalTorProcess(process *os.Process) error {
	return process.Signal(syscall.SIGTERM)
}
