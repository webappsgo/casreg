package securitydata

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func TestBlocklistManagerRetainsRemovedRules(t *testing.T) {
	dataDir := t.TempDir()
	settings := config.BlocklistsConfig{Enabled: true, ExtraSources: []config.BlocklistSourceConfig{{ID: "test", Type: "ip", Format: "cidr", Enabled: true}}}
	manager, err := NewBlocklistManager(dataDir, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules, _ := parseBlocklist([]byte("203.0.113.7\n"), "ip", "plain", nil)
	manager.mu.Lock()
	manager.sources["test"].rules = rules
	manager.sources["test"].state.RuleCount = len(rules)
	manager.mu.Unlock()

	manager.ReplaceConfig(config.BlocklistsConfig{Enabled: true})
	blocked, matched, _, err := manager.CheckIP("203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if !blocked || len(matched) != 1 || matched[0] != "test" {
		t.Fatalf("removed source rules were not retained: blocked=%v matched=%v", blocked, matched)
	}
}

func TestBlocklistManagerChecksDomainsAndRecordsMatches(t *testing.T) {
	manager, err := NewBlocklistManager(t.TempDir(), config.BlocklistsConfig{
		Enabled: true,
		ExtraSources: []config.BlocklistSourceConfig{{
			ID: "domains", Type: "domain", Format: "plain", Enabled: true,
		}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules, skipped := parseBlocklist([]byte("example.com\n*.blocked.test\n"), "domain", "plain", nil)
	if skipped != 0 || len(rules) != 2 {
		t.Fatalf("parsed rules=%v skipped=%d", rules, skipped)
	}
	manager.mu.Lock()
	manager.sources["domains"].rules = rules
	manager.sources["domains"].state.RuleCount = 2
	manager.mu.Unlock()

	for _, domain := range []string{"example.com", "child.blocked.test", "https://example.com/path"} {
		blocked, matches, err := manager.CheckDomain(domain)
		if err != nil || !blocked || len(matches) != 1 || matches[0] != "domains" {
			t.Errorf("CheckDomain(%q) = %v, %v, %v", domain, blocked, matches, err)
		}
	}
	if blocked, _, err := manager.CheckDomain("blocked.test"); err != nil || blocked {
		t.Errorf("wildcard blocked its apex: blocked=%v err=%v", blocked, err)
	}
	if _, _, err := manager.CheckDomain("127.0.0.1"); err == nil {
		t.Fatal("IP address was accepted as a domain")
	}
	if total, blocked := manager.Summary(); total != 2 || blocked != 3 {
		t.Fatalf("summary=%d rules, %d blocked; want 2, 3", total, blocked)
	}
}

func TestBlocklistUpdateSourcePersistsSafeContentAndThrottles(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "gzip" {
			t.Errorf("Accept-Encoding=%q, want gzip", got)
		}
		_, _ = io.WriteString(w, "8.8.8.8\n10.0.0.1\n")
	}))
	defer server.Close()
	dataDir := t.TempDir()
	manager, err := NewBlocklistManager(dataDir, config.BlocklistsConfig{
		Enabled: true,
		ExtraSources: []config.BlocklistSourceConfig{{
			ID: "source", Type: "ip", URL: server.URL, Format: "plain", Enabled: true,
		}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.client = server.Client()
	refreshes := 0
	manager.SetHealthCheckRefresh(func() { refreshes++ })
	result := manager.UpdateSource(context.Background(), "source", false)
	if result.Status != "updated" {
		t.Fatalf("update result=%+v", result)
	}
	if refreshes != 1 {
		t.Fatalf("health refresh count = %d, want 1 after dataset update", refreshes)
	}
	path := filepath.Join(manager.dataDir, "source.txt")
	contents, err := os.ReadFile(path)
	if err != nil || string(contents) != "8.8.8.8\n10.0.0.1\n" {
		t.Fatalf("saved blocklist=%q err=%v", contents, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("blocklist permissions=%v err=%v, want 0600", info.Mode().Perm(), err)
	}
	if result := manager.UpdateSource(context.Background(), "source", false); result.ErrorCode != "throttled" {
		t.Fatalf("second update result=%+v, want throttled", result)
	}
	blocked, matches, _, err := manager.CheckIP("8.8.8.8")
	if err != nil || !blocked || len(matches) != 1 || matches[0] != "source" {
		t.Fatalf("updated source is not active: blocked=%v matches=%v err=%v", blocked, matches, err)
	}
	if result := manager.UpdateSource(context.Background(), "missing", true); result.ErrorCode != "not_found" {
		t.Fatalf("missing source result=%+v", result)
	}
}

func TestBlocklistFetchSupportsGzipAndRejectsUnsafeURLs(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		writer := gzip.NewWriter(w)
		_, _ = io.WriteString(writer, "8.8.4.4\n")
		if err := writer.Close(); err != nil {
			t.Errorf("close gzip response: %v", err)
		}
	}))
	defer server.Close()
	manager := &BlocklistManager{client: server.Client()}
	contents, err := manager.fetch(context.Background(), server.URL+"/rules")
	if err != nil || string(contents) != "8.8.4.4\n" {
		t.Fatalf("fetch=%q err=%v", contents, err)
	}
	for _, sourceURL := range []string{"http://example.com/rules", "https://user:pass@example.com/rules", "https://example.com/rules#fragment", "://invalid"} {
		if _, err := manager.fetch(context.Background(), sourceURL); err == nil {
			t.Errorf("fetch accepted unsafe source URL %q", sourceURL)
		}
	}
}

func TestNormalizeBlocklistDomainsCanonicalizesIDNAAndRejectsSuffixes(t *testing.T) {
	for value, want := range map[string]string{
		" EXAMPLE.COM. ":    "example.com",
		"*.sub.example.com": "*.sub.example.com",
		"bücher.de":         "xn--bcher-kva.de",
	} {
		got, err := normalizeDomain(value)
		if err != nil || got != want {
			t.Errorf("normalizeDomain(%q)=%q, %v; want %q", value, got, err, want)
		}
	}
	for _, value := range []string{"*.", "*.com", strings.Repeat("a", 254), "bad domain"} {
		if _, err := normalizeDomain(value); err == nil {
			t.Errorf("normalizeDomain(%q) accepted invalid domain", value)
		}
	}
}

func TestBlocklistTimestampAndAtomicWriter(t *testing.T) {
	directory := t.TempDir()
	filename := filepath.Join(directory, "source.last_updated")
	if got := readTimestamp(filename); got != nil {
		t.Fatalf("missing timestamp=%v", got)
	}
	if err := os.WriteFile(filename, []byte("not a timestamp"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readTimestamp(filename); got != nil {
		t.Fatalf("invalid timestamp=%v", got)
	}
	stamp := "2025-01-02T03:04:05+02:00"
	if err := os.WriteFile(filename, []byte(stamp), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readTimestamp(filename)
	if got == nil || got.Location() != time.UTC || got.Format(time.RFC3339) != "2025-01-02T01:04:05Z" {
		t.Fatalf("parsed timestamp=%v", got)
	}
	target := filepath.Join(directory, "nested", "source.txt")
	if err := os.Mkdir(target[:strings.LastIndex(target, string(os.PathSeparator))], 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(target, []byte("data")); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(target)
	if err != nil || string(contents) != "data" {
		t.Fatalf("atomic write=%q err=%v", contents, err)
	}
}

func TestDisabledBlocklistsAreNotReported(t *testing.T) {
	manager, err := NewBlocklistManager(t.TempDir(), config.BlocklistsConfig{
		Enabled:      true,
		ExtraSources: []config.BlocklistSourceConfig{{ID: "test", Type: "ip", Format: "cidr", Enabled: true}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.ReplaceConfig(config.BlocklistsConfig{
		Enabled:      false,
		ExtraSources: []config.BlocklistSourceConfig{{ID: "test", Type: "ip", Format: "cidr", Enabled: true}},
	})
	if got := manager.Sources(); len(got) != 0 {
		t.Fatalf("disabled feature reported sources: %#v", got)
	}
	if total, blocked := manager.Summary(); total != 0 || blocked != 0 {
		t.Fatalf("disabled feature reported activity: total=%d blocked=%d", total, blocked)
	}
}

func TestParseBlocklistFiltersNonPublicAndTrustedRanges(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	rules, skipped := parseBlocklist([]byte("8.8.8.8\n10.0.0.1\n203.0.113.0/24\n"), "ip", "plain", trusted)
	if len(rules) != 1 || skipped != 2 || rules[0].prefix.String() != "8.8.8.8/32" {
		t.Fatalf("expected only the public untrusted entry retained: rules=%v skipped=%d", rules, skipped)
	}
}
