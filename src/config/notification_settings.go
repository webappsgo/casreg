package config

import (
	"errors"
	"path/filepath"
	"strings"
)

// WriteNotificationSettings stores the server notification policy in its owning area file.
func WriteNotificationSettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("configuration directory and notification settings are required")
	}
	return mergeAndWriteConfigMap(filepath.Join(configDir, "server.d", "notifications.yml"), map[string]any{
		"server": map[string]any{"notifications": settings},
	})
}
