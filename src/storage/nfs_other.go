//go:build !linux

package storage

import "fmt"

func verifyNFSExport(_, _ string) error {
	return fmt.Errorf("NFS mount verification is supported only on Linux")
}
