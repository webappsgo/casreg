package securitydata

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestGeoIPDatabaseLookupFailureFailsOpen(t *testing.T) {
	manager := &GeoIPManager{config: config.GeoIPConfig{UnknownBehavior: "block"}}
	if !manager.AllowsIP("8.8.8.8", false) {
		t.Fatal("missing GeoIP database blocked a request instead of failing open")
	}
}

func TestGeoIPPolicyAndUnknownAddressBehavior(t *testing.T) {
	manager := &GeoIPManager{config: config.GeoIPConfig{UnknownBehavior: "block", TorBehavior: "block"}}
	if manager.AllowsIP("not-an-ip", false) {
		t.Fatal("invalid address was allowed with unknown_behavior=block")
	}
	if manager.AllowsIP("8.8.8.8", true) {
		t.Fatal("Tor request was allowed with tor_behavior=block")
	}
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "169.254.0.1", "::"} {
		if !manager.AllowsIP(address, false) {
			t.Errorf("private or unspecified address %q was blocked", address)
		}
	}
	manager.ReplaceConfig(config.GeoIPConfig{UnknownBehavior: "allow", TorBehavior: "allow"})
	if !manager.AllowsIP("not-an-ip", false) || !manager.AllowsIP("8.8.8.8", true) {
		t.Fatal("allow policy did not permit unknown or Tor requests")
	}
}

func TestGeoIPContentRestrictionsApplyToTorAndUnknownLocations(t *testing.T) {
	manager := &GeoIPManager{config: config.GeoIPConfig{ContentRestrictions: map[string][]string{
		"TOR":     {"restricted"},
		"UNKNOWN": {"restricted"},
	}}}
	if manager.AllowsContent("", "restricted", true) {
		t.Fatal("Tor content restriction was ignored")
	}
	if manager.AllowsContent("bad-address", "restricted", false) {
		t.Fatal("unknown-location content restriction was ignored")
	}
	if !manager.AllowsContent("bad-address", "public", false) {
		t.Fatal("unrestricted content was denied")
	}
}

func TestGeoIPPolicyReturnsDeepCopies(t *testing.T) {
	manager := &GeoIPManager{config: config.GeoIPConfig{
		DenyCountries: []string{"AA"}, AllowCountries: []string{"BB"},
		ContentRestrictions: map[string][]string{"AA": {"one"}},
		Presets:             map[string][]string{"region": {"AA"}},
	}}
	policy := manager.Policy()
	policy.DenyCountries[0] = "CC"
	policy.AllowCountries[0] = "DD"
	policy.ContentRestrictions["AA"][0] = "two"
	policy.Presets["region"][0] = "EE"
	got := manager.Policy()
	if got.DenyCountries[0] != "AA" || got.AllowCountries[0] != "BB" || got.ContentRestrictions["AA"][0] != "one" || got.Presets["region"][0] != "AA" {
		t.Fatalf("policy leaked mutable values: %+v", got)
	}
}

func TestGeoIPManagerInitializationAndDatabaseStatus(t *testing.T) {
	if _, err := NewGeoIPManager(" ", config.GeoIPConfig{}); err == nil {
		t.Fatal("empty data directory was accepted")
	}
	manager, err := NewGeoIPManager(t.TempDir(), config.GeoIPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(manager.directory); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("GeoIP directory=%v err=%v, want mode 0700", info, err)
	}
	databases := manager.Databases()
	if len(databases) != len(geoIPSources) {
		t.Fatalf("database count=%d, want %d", len(databases), len(geoIPSources))
	}
	for _, database := range databases {
		if database.Status != "degraded" {
			t.Errorf("missing database %q status=%q, want degraded", database.File, database.Status)
		}
	}
	if got := UnavailableGeoIPDatabases(); len(got) != len(geoIPSources) || got[0].Status != "degraded" {
		t.Fatalf("unavailable GeoIP databases=%+v", got)
	}
}

func TestGeoIPUpdateRejectsHTTPFailuresAndInvalidDatabase(t *testing.T) {
	manager, err := NewGeoIPManager(t.TempDir(), config.GeoIPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	manager.client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("Accept-Encoding=%q, want identity", request.Header.Get("Accept-Encoding"))
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("not an MMDB")), Header: make(http.Header), Request: request}, nil
	})}
	result := manager.updateOne(context.Background(), geoIPSources[0])
	if result.ErrorCode != "invalid_database" {
		t.Fatalf("invalid database result=%+v", result)
	}
	entries, err := os.ReadDir(manager.directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("invalid update left files behind: entries=%v err=%v", entries, err)
	}
	manager.client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header), Request: request}, nil
	})}
	result = manager.updateOne(context.Background(), geoIPSources[1])
	if result.ErrorCode != "fetch_failed" {
		t.Fatalf("HTTP failure result=%+v", result)
	}
}

func TestGeoIPCountryRejectsNonPublicAndMissingDatabase(t *testing.T) {
	manager, err := NewGeoIPManager(t.TempDir(), config.GeoIPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []netip.Addr{netip.Addr{}, netip.MustParseAddr("127.0.0.1")} {
		if _, err := manager.Country(address); err == nil {
			t.Errorf("Country(%v) accepted a non-public address", address)
		}
	}
	if _, err := manager.Country(netip.MustParseAddr("8.8.8.8")); err == nil {
		t.Fatal("Country succeeded without a database")
	}
	if _, err := os.Stat(filepath.Join(manager.directory, "user-country.mmdb")); !os.IsNotExist(err) {
		t.Fatalf("unexpected database state: %v", err)
	}
}

func TestGeoIPUpdateRefreshesHealthAfterDatasetAttempts(t *testing.T) {
	manager, err := NewGeoIPManager(t.TempDir(), config.GeoIPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	manager.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline")
	})}
	refreshes := 0
	manager.SetHealthCheckRefresh(func() { refreshes++ })
	results := manager.UpdateAll(context.Background())
	if len(results) != len(geoIPSources) {
		t.Fatalf("update results = %d, want %d", len(results), len(geoIPSources))
	}
	if refreshes != 1 {
		t.Fatalf("health refresh count = %d, want 1 after dataset attempts", refreshes)
	}
}
