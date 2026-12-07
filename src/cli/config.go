package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	globalconfig "github.com/webappsgo/casreg/src/config"
	"gopkg.in/yaml.v3"
)

type clientConfig struct {
	Debug  bool `yaml:"debug"`
	Server struct {
		Primary    string   `yaml:"primary"`
		Cluster    []string `yaml:"cluster"`
		APIVersion string   `yaml:"api_version"`
		Timeout    string   `yaml:"timeout"`
	} `yaml:"server"`
	Auth struct {
		Token     string `yaml:"token"`
		TokenFile string `yaml:"token_file"`
	} `yaml:"auth"`
	Output struct {
		Format   string `yaml:"format"`
		Color    any    `yaml:"color"`
		ColorSet bool   `yaml:"-"`
		Emoji    *bool  `yaml:"emoji,omitempty"`
	} `yaml:"output"`
	TUI struct {
		Enabled bool   `yaml:"enabled"`
		Theme   string `yaml:"theme"`
	} `yaml:"tui"`
	Defaults struct {
		Limit int    `yaml:"limit"`
		Lang  string `yaml:"lang"`
	} `yaml:"defaults"`
}

type clientPaths struct {
	ConfigDir string
	Config    string
	Token     string
	DataDir   string
	CacheDir  string
	LogDir    string
}

func defaultClientPaths() (clientPaths, error) {
	configRoot, err := os.UserConfigDir()
	if err != nil {
		return clientPaths{}, fmt.Errorf("resolve user config directory: %w", err)
	}
	paths := clientPaths{ConfigDir: filepath.Join(configRoot, projectOrg, projectName)}
	paths.Config = filepath.Join(paths.ConfigDir, "cli.yml")
	paths.Token = filepath.Join(paths.ConfigDir, "token")
	if runtime.GOOS == "windows" {
		localRoot, err := os.UserCacheDir()
		if err != nil {
			return clientPaths{}, fmt.Errorf("resolve user data directory: %w", err)
		}
		paths.DataDir = filepath.Join(localRoot, projectOrg, projectName, "data")
		paths.CacheDir = filepath.Join(localRoot, projectOrg, projectName, "cache")
		paths.LogDir = filepath.Join(localRoot, projectOrg, projectName, "log")
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return clientPaths{}, fmt.Errorf("resolve user home directory: %w", err)
		}
		paths.DataDir = filepath.Join(home, ".local", "share", projectOrg, projectName)
		paths.CacheDir = filepath.Join(home, ".cache", projectOrg, projectName)
		paths.LogDir = filepath.Join(home, ".local", "log", projectOrg, projectName)
	}
	return paths, nil
}

func resolveConfigPath(value string, paths clientPaths) (string, error) {
	if value == "" {
		return paths.Config, nil
	}
	if strings.HasPrefix(value, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		value = filepath.Join(home, value[2:])
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(paths.ConfigDir, value)
	}
	extension := filepath.Ext(value)
	if extension == "" {
		if _, err := os.Stat(value + ".yml"); err == nil {
			return value + ".yml", nil
		}
		if _, err := os.Stat(value + ".yaml"); err == nil {
			return value + ".yaml", nil
		}
		return value + ".yml", nil
	}
	return value, nil
}

func ensureClientDirectories(paths clientPaths) error {
	for _, directory := range []string{paths.ConfigDir, paths.DataDir, paths.CacheDir, paths.LogDir} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return fmt.Errorf("create client directory: %w", err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(directory, 0o700); err != nil {
				return fmt.Errorf("secure client directory: %w", err)
			}
		}
	}
	return nil
}

func loadClientConfig(path string) (clientConfig, error) {
	config := defaultClientConfig()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := saveClientConfig(path, config); err != nil {
			return clientConfig{}, err
		}
		return config, nil
	} else if err != nil {
		return clientConfig{}, fmt.Errorf("inspect client config: %w", err)
	}
	if err := checkPrivateFile(path); err != nil {
		return clientConfig{}, err
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return clientConfig{}, fmt.Errorf("read client config: %w", err)
	}
	if err := yaml.Unmarshal(contents, &config); err != nil {
		return clientConfig{}, fmt.Errorf("parse client config: %w", err)
	}
	if config.Server.APIVersion == "" {
		config.Server.APIVersion = "v1"
	}
	if config.Server.Timeout == "" {
		config.Server.Timeout = "30s"
	}
	if config.Output.Format == "" {
		config.Output.Format = "table"
	}
	if config.Output.Color == "" {
		config.Output.Color = "auto"
	}
	if config.Output.Color != nil {
		color, explicit, colorErr := globalconfig.ParseOutputColor(config.Output.Color)
		if colorErr != nil {
			fmt.Fprintln(os.Stderr, "Warning: invalid output.color; using automatic color detection")
			config.Output.Color = "auto"
			config.Output.ColorSet = false
		} else {
			config.Output.Color = color
			config.Output.ColorSet = explicit
		}
	}
	if config.Defaults.Limit == 0 {
		config.Defaults.Limit = 20
	}
	return config, nil
}

func defaultClientConfig() clientConfig {
	var config clientConfig
	config.Server.APIVersion = "v1"
	config.Server.Timeout = "30s"
	config.Output.Format = "table"
	config.Output.Color = "auto"
	config.TUI.Enabled = true
	config.TUI.Theme = "dark"
	config.Defaults.Limit = 20
	return config
}

func saveClientConfig(path string, config clientConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create client config directory: %w", err)
	}
	contents, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("encode client config: %w", err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		return fmt.Errorf("write client config: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("secure client config: %w", err)
		}
	}
	return nil
}

func checkPrivateFile(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect client config: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("client config permissions are too loose; set mode 0600")
	}
	return nil
}
