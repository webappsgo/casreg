package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ClusterBootstrapFiles describes the complete local file set applied during enrollment.
type ClusterBootstrapFiles struct {
	ServerSettings map[string]any
	Secrets        map[string]any
	RemoveServer   [][]string
	RemoveSecrets  [][]string
	AreaFiles      map[string][]byte
	Assets         map[string][]byte
	TLSFiles       map[string][]byte
}

// ApplyClusterBootstrapFiles stages every file before replacing any destination and
// restores prior contents if a rename fails. Callers must only activate after success.
func ApplyClusterBootstrapFiles(configDir, dataDir string, files ClusterBootstrapFiles) error {
	if configDir == "" || dataDir == "" || len(files.ServerSettings) == 0 {
		return errors.New("cluster bootstrap file set is incomplete")
	}
	serverPath := filepath.Join(configDir, "server.yml")
	server, err := readYAMLMap(serverPath)
	if err != nil {
		return err
	}
	for _, path := range files.RemoveServer {
		deletePath(server, path)
	}
	deepMergeMap(server, files.ServerSettings)
	serverBytes, err := yaml.Marshal(server)
	if err != nil {
		return err
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	secrets, err := readYAMLMap(secretsPath)
	if err != nil {
		return err
	}
	for _, path := range files.RemoveSecrets {
		deletePath(secrets, path)
	}
	deepMergeMap(secrets, files.Secrets)
	secretsBytes, err := yaml.Marshal(secrets)
	if err != nil {
		return err
	}
	contents := map[string]fileContents{
		serverPath:  {data: serverBytes, mode: 0o600},
		secretsPath: {data: secretsBytes, mode: 0o600},
	}
	for name, data := range files.AreaFiles {
		if !validBootstrapAreaName(name) || len(data) == 0 {
			return errors.New("cluster bootstrap area file is invalid")
		}
		contents[filepath.Join(configDir, "server.d", name)] = fileContents{data: data, mode: 0o600}
	}
	for name, data := range files.Assets {
		if !validBootstrapAssetName(name) || len(data) == 0 {
			return errors.New("cluster bootstrap asset is invalid")
		}
		contents[filepath.Join(dataDir, "assets", name)] = fileContents{data: data, mode: 0o600}
	}
	for name, data := range files.TLSFiles {
		clean := filepath.Clean(name)
		if !strings.HasPrefix(clean, "ssl"+string(filepath.Separator)) || clean != name || strings.Contains(name, "..") || len(data) == 0 {
			return errors.New("cluster bootstrap TLS file is invalid")
		}
		contents[filepath.Join(configDir, clean)] = fileContents{data: data, mode: 0o600}
	}
	return replaceFileSet(contents)
}

// ClearRemovedClusterNode removes credentials and membership settings from a removed node.
func ClearRemovedClusterNode(configDir, dataDir string) error {
	if configDir == "" || dataDir == "" {
		return errors.New("removed cluster node paths are unavailable")
	}
	if err := ApplyClusterBootstrapFiles(configDir, dataDir, ClusterBootstrapFiles{
		ServerSettings: map[string]any{"server": map[string]any{}},
		RemoveServer:   [][]string{{"server", "cluster"}},
		RemoveSecrets:  [][]string{{"server"}},
	}); err != nil {
		return err
	}
	pgpKey := filepath.Join(configDir, "security", "pgp.priv.asc.enc")
	if err := os.Remove(pgpKey); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove removed-node PGP key: %w", err)
	}
	clusterConfig := filepath.Join(configDir, "server.d", "cluster.yml")
	if err := os.Remove(clusterConfig); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove removed-node cluster configuration: %w", err)
	}
	return nil
}

func deletePath(values map[string]any, path []string) {
	if len(path) == 0 {
		return
	}
	if len(path) == 1 {
		delete(values, path[0])
		return
	}
	nested, ok := values[path[0]].(map[string]any)
	if !ok {
		return
	}
	deletePath(nested, path[1:])
	if len(nested) == 0 {
		delete(values, path[0])
	}
}

type fileContents struct {
	data []byte
	mode os.FileMode
}

type stagedFile struct {
	target string
	temp   string
	old    []byte
	hadOld bool
	mode   os.FileMode
}

func replaceFileSet(contents map[string]fileContents) error {
	staged := make([]stagedFile, 0, len(contents))
	cleanup := func() {
		for _, file := range staged {
			_ = os.Remove(file.temp)
		}
	}
	for target, item := range contents {
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			cleanup()
			return err
		}
		if err := os.Chmod(filepath.Dir(target), 0o700); err != nil {
			cleanup()
			return err
		}
		old, err := os.ReadFile(target)
		hadOld := err == nil
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanup()
			return err
		}
		temp, err := os.CreateTemp(filepath.Dir(target), ".cluster-bootstrap-*")
		if err != nil {
			cleanup()
			return err
		}
		if err = temp.Chmod(item.mode); err == nil {
			_, err = temp.Write(item.data)
		}
		if err == nil {
			err = temp.Sync()
		}
		closeErr := temp.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(temp.Name())
			cleanup()
			return err
		}
		staged = append(staged, stagedFile{target: target, temp: temp.Name(), old: old, hadOld: hadOld, mode: item.mode})
	}
	for index, file := range staged {
		if err := os.Rename(file.temp, file.target); err != nil {
			for rollback := index - 1; rollback >= 0; rollback-- {
				previous := staged[rollback]
				if previous.hadOld {
					_ = writeBytesAtomic(previous.target, previous.old)
				} else {
					_ = os.Remove(previous.target)
				}
			}
			cleanup()
			return fmt.Errorf("replace cluster bootstrap file: %w", err)
		}
	}
	return nil
}

func readYAMLMap(path string) (map[string]any, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := yaml.Unmarshal(contents, &result); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	if result == nil {
		result = map[string]any{}
	}
	return result, nil
}

func deepMergeMap(destination, source map[string]any) {
	for key, value := range source {
		incoming, incomingOK := value.(map[string]any)
		current, currentOK := destination[key].(map[string]any)
		if incomingOK && currentOK {
			deepMergeMap(current, incoming)
			continue
		}
		if incomingOK {
			copied := map[string]any{}
			deepMergeMap(copied, incoming)
			destination[key] = copied
			continue
		}
		destination[key] = value
	}
}

func validBootstrapAreaName(name string) bool {
	return name != "" && filepath.Base(name) == name && strings.HasSuffix(name, ".yml") && !strings.Contains(name, "..")
}

func validBootstrapAssetName(name string) bool {
	return name != "" && filepath.Base(name) == name && !strings.Contains(name, "..") && name != "." && name != ".."
}
