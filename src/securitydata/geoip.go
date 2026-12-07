package securitydata

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
	"github.com/webappsgo/casreg/src/config"
)

const maxGeoIPDatabaseSize = 512 << 20

type GeoIPDatabase struct {
	File         string `json:"file"`
	DatabaseType string `json:"database_type"`
	BuildEpoch   uint64 `json:"build_epoch"`
	Size         int64  `json:"size"`
	Status       string `json:"status"`
	LastUpdated  string `json:"last_updated,omitempty"`
}

type geoIPSource struct {
	id, file, databaseType, url string
	knownIP                     netip.Addr
}

type GeoIPManager struct {
	mu                 sync.RWMutex
	directory          string
	client             *http.Client
	config             config.GeoIPConfig
	healthCheckRefresh func()
}

var geoIPSources = []geoIPSource{
	{id: "asn", file: "origin-asn.mmdb", databaseType: "ASN (compat=GeoLite2-ASN)", url: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb", knownIP: netip.MustParseAddr("8.8.8.8")},
	{id: "country", file: "user-country.mmdb", databaseType: "Country (compat=GeoLite2-Country)", url: "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb", knownIP: netip.MustParseAddr("8.8.8.8")},
	{id: "city_ipv4", file: "dbip-city-ipv4.mmdb", databaseType: "city ipv4", url: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb", knownIP: netip.MustParseAddr("8.8.8.8")},
	{id: "city_ipv6", file: "dbip-city-ipv6.mmdb", databaseType: "city ipv6", url: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb", knownIP: netip.MustParseAddr("2001:4860:4860::8888")},
}

// UnavailableGeoIPDatabases describes the expected files when the manager
// cannot be initialized, keeping health and admin responses explicit.
func UnavailableGeoIPDatabases() []GeoIPDatabase {
	result := make([]GeoIPDatabase, 0, len(geoIPSources))
	for _, source := range geoIPSources {
		result = append(result, GeoIPDatabase{File: source.file, DatabaseType: source.databaseType, Status: "degraded"})
	}
	return result
}

func NewGeoIPManager(dataDir string, settings config.GeoIPConfig) (*GeoIPManager, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("GeoIP data directory is required")
	}
	directory := filepath.Join(dataDir, "security", "geoip")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("prepare GeoIP data directory: %w", err)
	}
	return &GeoIPManager{directory: directory, client: (&BlocklistManager{}).safeHTTPClient(), config: settings}, nil
}

func (m *GeoIPManager) ReplaceConfig(settings config.GeoIPConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = settings
}

func (m *GeoIPManager) SetHealthCheckRefresh(refresh func()) {
	m.mu.Lock()
	m.healthCheckRefresh = refresh
	m.mu.Unlock()
}

func (m *GeoIPManager) refreshHealthChecks() {
	m.mu.RLock()
	refresh := m.healthCheckRefresh
	m.mu.RUnlock()
	if refresh != nil {
		refresh()
	}
}

func (m *GeoIPManager) Policy() config.GeoIPConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneGeoIPConfig(m.config)
}

// AllowsIP evaluates country and Tor deny rules. It fails open for lookup
// errors and private/internal addresses as required by the GeoIP policy.
func (m *GeoIPManager) AllowsIP(value string, tor bool) bool {
	policy := m.Policy()
	if tor {
		return policy.TorBehavior != "block"
	}
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return policy.UnknownBehavior != "block"
	}
	address = address.Unmap()
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() {
		return true
	}
	country, err := m.Country(address)
	if err != nil {
		return true
	}
	if country == "" {
		return policy.UnknownBehavior != "block"
	}
	if len(policy.AllowCountries) > 0 {
		for _, allowed := range policy.AllowCountries {
			if country == allowed {
				return true
			}
		}
		return false
	}
	for _, denied := range policy.DenyCountries {
		if country == denied {
			return false
		}
	}
	return true
}

// AllowsContent reports whether a public resource may be shown at a location.
func (m *GeoIPManager) AllowsContent(value, resourceID string, tor bool) bool {
	policy := m.Policy()
	country := "UNKNOWN"
	if tor {
		country = "TOR"
	} else if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && publicIP(address.Unmap()) {
		if lookup, err := m.Country(address.Unmap()); err == nil && lookup != "" {
			country = lookup
		}
	}
	for _, restricted := range policy.ContentRestrictions[country] {
		if restricted == resourceID {
			return false
		}
	}
	return true
}

func cloneGeoIPConfig(value config.GeoIPConfig) config.GeoIPConfig {
	value.DenyCountries = append([]string(nil), value.DenyCountries...)
	value.AllowCountries = append([]string(nil), value.AllowCountries...)
	value.ContentRestrictions = cloneStringSliceMap(value.ContentRestrictions)
	value.Presets = cloneStringSliceMap(value.Presets)
	return value
}

func cloneStringSliceMap(value map[string][]string) map[string][]string {
	if value == nil {
		return nil
	}
	clone := make(map[string][]string, len(value))
	for key, items := range value {
		clone[key] = append([]string(nil), items...)
	}
	return clone
}

func (m *GeoIPManager) Databases() []GeoIPDatabase {
	databases := make([]GeoIPDatabase, 0, len(geoIPSources))
	for _, source := range geoIPSources {
		path := filepath.Join(m.directory, source.file)
		entry := GeoIPDatabase{File: source.file, Status: "degraded"}
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() {
			if reader, openErr := maxminddb.Open(path); openErr == nil {
				metadata := reader.Metadata
				entry.DatabaseType, entry.BuildEpoch, entry.Size = metadata.DatabaseType, uint64(metadata.BuildEpoch), info.Size()
				var probe map[string]any
				lookupErr := reader.Lookup(source.knownIP.AsSlice(), &probe)
				if metadata.DatabaseType == source.databaseType && metadata.BuildEpoch > 0 && metadata.NodeCount > 0 && metadata.RecordSize > 0 && lookupErr == nil {
					entry.Status = "active"
					if stamp := readTimestamp(filepath.Join(m.directory, source.id+".last_updated")); stamp != nil {
						entry.LastUpdated = stamp.Format(time.RFC3339)
						if time.Since(*stamp) > 21*24*time.Hour {
							entry.Status = "degraded"
						}
					} else {
						entry.Status = "degraded"
					}
				}
				_ = reader.Close()
			}
		}
		databases = append(databases, entry)
	}
	return databases
}

func (m *GeoIPManager) UpdateAll(ctx context.Context) []BlocklistUpdateResult {
	results := make([]BlocklistUpdateResult, 0, len(geoIPSources))
	for _, source := range geoIPSources {
		results = append(results, m.updateOne(ctx, source))
	}
	m.refreshHealthChecks()
	return results
}

func (m *GeoIPManager) updateOne(ctx context.Context, source geoIPSource) BlocklistUpdateResult {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.url, nil)
	if err != nil {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "invalid_source", Message: "GeoIP source is unavailable"}
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := m.client.Do(request)
	if err != nil {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "fetch_failed", Message: "GeoIP database could not be downloaded"}
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "fetch_failed", Message: "GeoIP database could not be downloaded"}
	}
	contents, err := io.ReadAll(io.LimitReader(response.Body, maxGeoIPDatabaseSize+1))
	if err != nil || len(contents) == 0 || len(contents) > maxGeoIPDatabaseSize {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "invalid_size", Message: "GeoIP database size is invalid"}
	}
	temporary, err := os.CreateTemp(m.directory, ".geoip-*.mmdb")
	if err != nil {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "write_failed", Message: "GeoIP database could not be saved"}
	}
	temporaryName := temporary.Name()
	defer func() { _ = os.Remove(temporaryName) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "write_failed", Message: "GeoIP database could not be saved"}
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "write_failed", Message: "GeoIP database could not be saved"}
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "write_failed", Message: "GeoIP database could not be saved"}
	}
	if err := temporary.Close(); err != nil {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "write_failed", Message: "GeoIP database could not be saved"}
	}
	reader, err := maxminddb.Open(temporaryName)
	if err != nil {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "invalid_database", Message: "GeoIP database validation failed"}
	}
	metadata := reader.Metadata
	var probe map[string]any
	lookupErr := reader.Lookup(source.knownIP.AsSlice(), &probe)
	valid := metadata.DatabaseType == source.databaseType && metadata.BuildEpoch > 0 && metadata.NodeCount > 0 && metadata.RecordSize > 0 && lookupErr == nil
	_ = reader.Close()
	if !valid {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "invalid_database", Message: "GeoIP database validation failed"}
	}
	if err := os.Rename(temporaryName, filepath.Join(m.directory, source.file)); err != nil {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "write_failed", Message: "GeoIP database could not be activated"}
	}
	now := time.Now().UTC()
	if err := writeAtomic(filepath.Join(m.directory, source.id+".last_updated"), []byte(now.Format(time.RFC3339)+"\n")); err != nil {
		return BlocklistUpdateResult{ID: source.id, Status: "error", ErrorCode: "marker_failed", Message: "GeoIP database freshness could not be recorded"}
	}
	return BlocklistUpdateResult{ID: source.id, Status: "updated"}
}

func (m *GeoIPManager) Country(ip netip.Addr) (string, error) {
	if !ip.IsValid() || !publicIP(ip) {
		return "", fmt.Errorf("GeoIP lookup requires a public IP address")
	}
	reader, err := maxminddb.Open(filepath.Join(m.directory, "user-country.mmdb"))
	if err != nil {
		return "", err
	}
	defer func() { _ = reader.Close() }()
	var result struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := reader.Lookup(ip.Unmap().AsSlice(), &result); err != nil {
		return "", err
	}
	return strings.ToUpper(result.Country.ISOCode), nil
}
