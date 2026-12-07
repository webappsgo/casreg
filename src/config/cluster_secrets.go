package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var clusterSecretFileMu sync.Mutex

// ReadClusterSecretValues returns a flattened YAML representation suitable for
// encrypted storage in the cluster database.
func ReadClusterSecretValues(configDir string) (map[string]string, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, errors.New("configuration directory is required")
	}
	path := filepath.Join(configDir, "secrets.yml")
	values, valid := readConfigMap(path)
	if !valid {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, errors.New("secrets.yml is invalid or unavailable")
	}
	flat := flattenConfigMap(values)
	result := make(map[string]string, len(flat))
	for key, value := range flat {
		if key == "server.security.encryption_key" {
			continue
		}
		encoded, err := yaml.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("encode secret %s: %w", key, err)
		}
		result[key] = strings.TrimSuffix(string(encoded), "\n")
	}
	return result, nil
}

// WriteClusterSecretValues atomically applies a database snapshot while
// preserving YAML comments and the private file mode.
func WriteClusterSecretValues(configDir string, values map[string]string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	clusterSecretFileMu.Lock()
	defer clusterSecretFileMu.Unlock()
	path := filepath.Join(configDir, "secrets.yml")
	contents, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	document := &yaml.Node{Kind: yaml.DocumentNode}
	if len(bytes.TrimSpace(contents)) == 0 {
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	} else if err := yaml.Unmarshal(contents, document); err != nil {
		return errors.New("secrets.yml is invalid")
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets.yml root must be a mapping")
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		if strings.TrimSpace(key) == "" || key == "server.security.encryption_key" || strings.Contains(key, "..") || strings.HasPrefix(key, ".") || strings.HasSuffix(key, ".") {
			return errors.New("cluster secret key is invalid")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		parts := strings.Split(key, ".")
		if values[key] == "" {
			deleteYAMLNodePath(document.Content[0], parts)
			continue
		}
		value := &yaml.Node{}
		if err := yaml.Unmarshal([]byte(values[key]), value); err != nil || len(value.Content) != 1 {
			return fmt.Errorf("cluster secret %s is invalid", key)
		}
		if err := setYAMLNodePath(document.Content[0], parts, value.Content[0]); err != nil {
			return fmt.Errorf("write cluster secret %s: %w", key, err)
		}
	}
	encoded, err := yaml.Marshal(document)
	if err != nil {
		return err
	}
	return writeBytesAtomic(path, encoded)
}

func deleteYAMLNodePath(mapping *yaml.Node, path []string) {
	if mapping == nil || mapping.Kind != yaml.MappingNode || len(path) == 0 {
		return
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
		deleteYAMLNodePath(mapping.Content[index+1], path[1:])
		return
	}
}
