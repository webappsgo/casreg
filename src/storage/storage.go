package storage

import (
	"errors"
	"io"

	"github.com/webappsgo/casreg/src/config"
)

// Storage is the backend-agnostic interface for blob and manifest persistence.
type Storage interface {
	// Get retrieves a blob by digest, returning a ReadCloser.
	Get(registry, repository, digest string) (io.ReadCloser, error)

	// Put stores a blob and returns its content-addressed digest.
	Put(registry, repository string, r io.Reader, size int64) (digest string, err error)

	// Delete removes a blob by digest.
	Delete(registry, repository, digest string) error

	// Exists reports whether a blob with the given digest is present.
	Exists(registry, repository, digest string) (bool, error)

	// List returns all digests stored under the given repository.
	List(registry, repository string) ([]string, error)
}

// NewLocalStorage returns a local-filesystem storage backend.
func NewLocalStorage(cfg *config.Config) (Storage, error) {
	return &localStore{base: cfg.Storage.Path}, nil
}

// NewS3Storage creates an S3-compatible object storage backend.
func NewS3Storage(cfg *config.Config) (Storage, error) {
	return newS3Store(cfg)
}

// NewNFSStorage creates a local backend rooted at the configured NFS mount.
func NewNFSStorage(cfg *config.Config) (Storage, error) {
	if cfg.Storage.NFSServer == "" || cfg.Storage.NFSPath == "" {
		return nil, errors.New("NFS server and mount path are required")
	}
	return newMountedNFSStore(cfg.Storage.NFSServer, cfg.Storage.NFSPath)
}
