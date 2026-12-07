package storage

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type localStore struct {
	base string
}

func (s *localStore) objectName(registry, repository, digest string) (string, error) {
	if !validPathSegment(registry) || !validDigest(digest) {
		return "", fmt.Errorf("invalid storage key")
	}
	parts := strings.Split(repository, "/")
	for _, part := range parts {
		if !validPathSegment(part) {
			return "", fmt.Errorf("invalid storage key")
		}
	}
	return filepath.Join(append([]string{registry}, append(parts, strings.Replace(digest, ":", "-", 1))...)...), nil
}

func (s *localStore) repositoryName(registry, repository string) (string, error) {
	if !validPathSegment(registry) {
		return "", fmt.Errorf("invalid storage key")
	}
	parts := strings.Split(repository, "/")
	for _, part := range parts {
		if !validPathSegment(part) {
			return "", fmt.Errorf("invalid storage key")
		}
	}
	return filepath.Join(append([]string{registry}, parts...)...), nil
}

func (s *localStore) openRoot() (*os.Root, error) {
	base, err := filepath.Abs(s.base)
	if err != nil {
		return nil, fmt.Errorf("resolve storage root: %w", err)
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return nil, fmt.Errorf("create storage root: %w", err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, fmt.Errorf("open storage root: %w", err)
	}
	return root, nil
}

func validPathSegment(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, "\\:\x00")
}

func validDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+64 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil
}

func (s *localStore) Get(registry, repository, digest string) (io.ReadCloser, error) {
	name, err := s.objectName(registry, repository, digest)
	if err != nil {
		return nil, err
	}
	root, err := s.openRoot()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("storage get: %w", err)
	}
	return file, nil
}

func (s *localStore) Put(registry, repository string, r io.Reader, _ int64) (string, error) {
	dir, err := s.repositoryName(registry, repository)
	if err != nil {
		return "", err
	}
	root, err := s.openRoot()
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("storage put mkdir: %w", err)
	}
	tmpName, file, err := createRootTemp(root, dir)
	if err != nil {
		return "", fmt.Errorf("storage put temp: %w", err)
	}
	defer func() { _ = root.Remove(tmpName) }()
	digest, err := writeAndDigest(file, r)
	if err != nil {
		_ = file.Close()
		return "", fmt.Errorf("storage put write: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("storage put close: %w", err)
	}
	dest, err := s.objectName(registry, repository, digest)
	if err != nil {
		return "", err
	}
	if err := root.Rename(tmpName, dest); err != nil {
		return "", fmt.Errorf("storage put rename: %w", err)
	}
	return digest, nil
}

func createRootTemp(root *os.Root, directory string) (string, *os.File, error) {
	for attempt := 0; attempt < 10; attempt++ {
		random := make([]byte, 12)
		if _, err := rand.Read(random); err != nil {
			return "", nil, fmt.Errorf("generate temporary name: %w", err)
		}
		name := filepath.Join(directory, ".upload-"+hex.EncodeToString(random))
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return name, file, nil
		}
		if !os.IsExist(err) {
			return "", nil, err
		}
	}
	return "", nil, fmt.Errorf("could not allocate a unique temporary object")
}

func (s *localStore) Delete(registry, repository, digest string) error {
	name, err := s.objectName(registry, repository, digest)
	if err != nil {
		return err
	}
	root, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.Remove(name); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("storage delete: %w", err)
	}
	return nil
}

func (s *localStore) Exists(registry, repository, digest string) (bool, error) {
	name, err := s.objectName(registry, repository, digest)
	if err != nil {
		return false, err
	}
	root, err := s.openRoot()
	if err != nil {
		return false, err
	}
	defer func() { _ = root.Close() }()
	_, err = root.Stat(name)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("storage exists: %w", err)
	}
	return true, nil
}

func (s *localStore) List(registry, repository string) ([]string, error) {
	dir, err := s.repositoryName(registry, repository)
	if err != nil {
		return nil, err
	}
	root, err := s.openRoot()
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	entry, err := root.Open(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage list open: %w", err)
	}
	defer func() { _ = entry.Close() }()
	entries, err := entry.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("storage list: %w", err)
	}
	out := make([]string, 0, len(entries))
	for _, item := range entries {
		if !strings.HasPrefix(item.Name(), "sha256-") {
			continue
		}
		digest := strings.Replace(item.Name(), "sha256-", "sha256:", 1)
		if !validDigest(digest) {
			continue
		}
		info, err := item.Info()
		if err != nil {
			return nil, fmt.Errorf("storage list stat: %w", err)
		}
		if info.Mode().IsRegular() {
			out = append(out, digest)
		}
	}
	return out, nil
}
