package config

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateTrackingProviderContracts(t *testing.T) {
	credentialURL := (&url.URL{Scheme: "https", Host: "metrics.example.com", User: url.UserPassword("user", "password")}).String()
	cases := []struct {
		name    string
		config  TrackingConfig
		invalid bool
	}{
		{name: "disabled", config: TrackingConfig{}},
		{name: "google", config: TrackingConfig{Type: "google", ID: "G-ABC123"}},
		{name: "matomo", config: TrackingConfig{Type: "matomo", ID: "1", URL: "https://metrics.example.com"}},
		{name: "self-hosted fathom", config: TrackingConfig{Type: "fathom", ID: "ABCDEFGH", URL: "https://metrics.example.com"}},
		{name: "cloud plausible", config: TrackingConfig{Type: "plausible", ID: "images.example.com"}},
		{name: "umami", config: TrackingConfig{Type: "umami", ID: "d9428888-122b-4c7b-8f39-2e9e4c1259ee", URL: "https://metrics.example.com"}},
		{name: "cloudflare", config: TrackingConfig{Type: "cloudflare", ID: "beacon-123"}},
		{name: "unknown provider", config: TrackingConfig{Type: "unknown"}, invalid: true},
		{name: "google invalid id", config: TrackingConfig{Type: "google", ID: "not-an-id"}, invalid: true},
		{name: "matomo missing url", config: TrackingConfig{Type: "matomo", ID: "1"}, invalid: true},
		{name: "url with credentials", config: TrackingConfig{Type: "umami", ID: "d9428888-122b-4c7b-8f39-2e9e4c1259ee", URL: credentialURL}, invalid: true},
		{name: "http url", config: TrackingConfig{Type: "owa", ID: "site", URL: "http://metrics.example.com"}, invalid: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTracking(tc.config)
			if (err != nil) != tc.invalid {
				t.Fatalf("ValidateTracking(%+v) error=%v, invalid=%v", tc.config, err, tc.invalid)
			}
		})
	}
}

func TestWriteTrackingSettingsPersistsProviderValues(t *testing.T) {
	configDir := t.TempDir()
	settings := TrackingConfig{Type: "matomo", ID: "7", URL: "https://analytics.example.com"}
	if err := WriteTrackingSettings(configDir, settings); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	values, valid := readConfigMap(filepath.Join(configDir, "server.yml"))
	if !valid || getPath(values, "server", "tracking", "type") != "matomo" || getPath(values, "server", "tracking", "id") != "7" || getPath(values, "server", "tracking", "url") != "https://analytics.example.com" {
		t.Fatalf("tracking settings were not persisted: %s", data)
	}
}
