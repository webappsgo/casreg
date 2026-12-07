package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func newMountedNFSStore(server, mountPath string) (Storage, error) {
	if strings.ContainsAny(server, "\x00\n\r") || strings.ContainsAny(mountPath, "\x00\n\r") {
		return nil, fmt.Errorf("invalid NFS configuration")
	}
	if !filepath.IsAbs(mountPath) {
		return nil, fmt.Errorf("NFS mount path must be absolute")
	}
	root, err := filepath.Abs(filepath.Clean(mountPath))
	if err != nil {
		return nil, fmt.Errorf("resolve NFS mount path: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("inspect NFS mount path: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("NFS mount path is not a directory")
	}
	if err := verifyNFSExport(server, root); err != nil {
		return nil, err
	}
	return &localStore{base: root}, nil
}
