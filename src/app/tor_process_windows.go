//go:build windows

package app

import "os"

func signalTorProcess(process *os.Process) error {
	return process.Kill()
}
