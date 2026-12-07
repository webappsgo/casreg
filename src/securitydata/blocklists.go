package securitydata

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	maxBlocklistTransfer = 64 << 20
	maxBlocklistContent  = 256 << 20
	blocklistMaxAge      = 72 * time.Hour
	blocklistInterval    = time.Hour
	builtinBlocklistURL  = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
)

type BlocklistSourceState struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	URL         string     `json:"url"`
	Format      string     `json:"format"`
	Enabled     bool       `json:"enabled"`
	RuleCount   int        `json:"rule_count"`
	LastUpdated *time.Time `json:"last_updated"`
	LastError   string     `json:"last_error"`
	FileSize    int64      `json:"file_size"`
	Builtin     bool       `json:"builtin,omitempty"`
	Status      string     `json:"status"`
}

type BlocklistUpdateResult struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	ErrorCode string `json:"error_code,omitempty"`
	Message   string `json:"message,omitempty"`
}

type blockRule struct {
	prefix netip.Prefix
	domain string
}

type loadedBlocklist struct {
	state       BlocklistSourceState
	rules       []blockRule
	lastAttempt time.Time
	updating    bool
}

type BlocklistManager struct {
	mu                 sync.RWMutex
	dataDir            string
	config             config.BlocklistsConfig
	trusted            []netip.Prefix
	sources            map[string]*loadedBlocklist
	retained           map[string]*loadedBlocklist
	blocked            uint64
	blockedDay         string
	version            uint64
	client             *http.Client
	healthCheckRefresh func()
}

func NewBlocklistManager(dataDir string, settings config.BlocklistsConfig, trusted []string) (*BlocklistManager, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("blocklist data directory is required")
	}
	manager := &BlocklistManager{dataDir: filepath.Join(dataDir, "security", "blocklists"), config: settings, sources: map[string]*loadedBlocklist{}, retained: map[string]*loadedBlocklist{}, blockedDay: time.Now().UTC().Format("2006-01-02")}
	for _, value := range trusted {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err == nil {
			manager.trusted = append(manager.trusted, prefix.Masked())
		}
	}
	manager.client = manager.safeHTTPClient()
	if err := os.MkdirAll(manager.dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("prepare blocklist data directory: %w", err)
	}
	if err := manager.loadDisk(); err != nil {
		return nil, err
	}
	return manager, nil
}

func (m *BlocklistManager) safeHTTPClient() *http.Client {
	transport := &http.Transport{DisableCompression: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("source host could not be resolved")
		}
		for _, item := range ips {
			if !publicIP(netip.MustParseAddr(item.IP.String())) {
				return nil, fmt.Errorf("source host resolves to a non-public address")
			}
		}
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		var lastError error
		for _, item := range ips {
			connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(item.IP.String(), port))
			if dialErr == nil {
				return connection, nil
			}
			lastError = dialErr
		}
		return nil, lastError
	}}
	return &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: func(request *http.Request, previous []*http.Request) error {
		if len(previous) >= 10 || request.URL.Scheme != "https" || request.URL.User != nil {
			return fmt.Errorf("unsafe blocklist redirect")
		}
		return nil
	}}
}

func publicIP(address netip.Addr) bool {
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	if address.Is4() {
		prefix := netip.MustParsePrefix("100.64.0.0/10")
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func (m *BlocklistManager) ReplaceConfig(settings config.BlocklistsConfig) {
	m.mu.Lock()
	m.version++
	m.config = settings
	old := m.sources
	updated := make(map[string]*loadedBlocklist, len(settings.ExtraSources)+1)
	sources := append([]config.BlocklistSourceConfig{{ID: "firehol_level1", Type: "ip", URL: builtinBlocklistURL, Format: "cidr", Enabled: true}}, settings.ExtraSources...)
	for _, source := range sources {
		delete(m.retained, source.ID)
		if current := old[source.ID]; current != nil {
			format := source.Format
			if format == "" {
				format = "auto"
			}
			if current.state.Type != source.Type || current.state.Format != format {
				contents, err := os.ReadFile(filepath.Join(m.dataDir, source.ID+".txt"))
				if err == nil {
					current.rules, _ = parseBlocklist(contents, source.Type, format, m.trusted)
					current.state.RuleCount, current.state.FileSize = len(current.rules), int64(len(contents))
					if len(current.rules) == 0 {
						current.state.Status, current.state.LastError = "degraded", "invalid_data"
					} else {
						current.state.Status, current.state.LastError = "active", ""
						if current.state.LastUpdated == nil || time.Since(*current.state.LastUpdated) > blocklistMaxAge {
							current.state.Status = "degraded"
						}
					}
				} else {
					current.rules = nil
					current.state.RuleCount, current.state.Status, current.state.LastError = 0, "degraded", "file_unreadable"
				}
			}
			current.state.Type, current.state.URL, current.state.Format, current.state.Enabled = source.Type, source.URL, format, source.Enabled
			updated[source.ID] = current
			continue
		}
		state := BlocklistSourceState{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled, Status: "degraded", Builtin: source.ID == "firehol_level1"}
		if state.Format == "" {
			state.Format = "auto"
		}
		contents, err := os.ReadFile(filepath.Join(m.dataDir, source.ID+".txt"))
		if err == nil {
			rules, skipped := parseBlocklist(contents, source.Type, state.Format, m.trusted)
			if len(rules) > 0 {
				state.RuleCount, state.FileSize, state.Status, state.LastUpdated = len(rules), int64(len(contents)), "active", readTimestamp(filepath.Join(m.dataDir, source.ID+".last_updated"))
				if state.LastUpdated == nil || time.Since(*state.LastUpdated) > blocklistMaxAge {
					state.Status = "degraded"
				}
				if skipped > 0 {
					state.LastError = "invalid_entries_skipped"
				}
				updated[source.ID] = &loadedBlocklist{state: state, rules: rules}
				continue
			}
		}
		updated[source.ID] = &loadedBlocklist{state: state}
	}
	for id, current := range old {
		if _, exists := updated[id]; !exists && current.state.RuleCount > 0 {
			m.retained[id] = current
		}
	}
	m.sources = updated
	m.mu.Unlock()
	m.refreshHealthChecks()
}

func (m *BlocklistManager) SetHealthCheckRefresh(refresh func()) {
	m.mu.Lock()
	m.healthCheckRefresh = refresh
	m.mu.Unlock()
}

func (m *BlocklistManager) refreshHealthChecks() {
	m.mu.RLock()
	refresh := m.healthCheckRefresh
	m.mu.RUnlock()
	if refresh != nil {
		refresh()
	}
}

// Enabled reports whether blocklist enforcement is active.
func (m *BlocklistManager) Enabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config.Enabled
}

// ValidateReclassification confirms retained bytes still contain valid rules
// before a source is changed to a different parser or rule type.
func (m *BlocklistManager) ValidateReclassification(id, sourceType, format string) error {
	contents, err := os.ReadFile(filepath.Join(m.dataDir, id+".txt"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read stored source data: %w", err)
	}
	rules, _ := parseBlocklist(contents, sourceType, format, m.trusted)
	if len(rules) == 0 {
		return fmt.Errorf("stored source data has no valid rules")
	}
	return nil
}

func (m *BlocklistManager) loadDisk() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sources := append([]config.BlocklistSourceConfig{{ID: "firehol_level1", Type: "ip", URL: builtinBlocklistURL, Format: "cidr", Enabled: true}}, m.config.ExtraSources...)
	for _, source := range sources {
		state := BlocklistSourceState{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: source.Enabled, LastError: "", Status: "degraded", Builtin: source.ID == "firehol_level1"}
		if state.Format == "" {
			state.Format = "auto"
		}
		path := filepath.Join(m.dataDir, source.ID+".txt")
		contents, err := os.ReadFile(path)
		if err == nil {
			parsed, skipped := parseBlocklist(contents, source.Type, state.Format, m.trusted)
			if len(parsed) > 0 {
				state.RuleCount, state.FileSize, state.Status = len(parsed), int64(len(contents)), "active"
				if skipped > 0 {
					state.LastError = "invalid_entries_skipped"
				}
				state.LastUpdated = readTimestamp(filepath.Join(m.dataDir, source.ID+".last_updated"))
				if state.LastUpdated == nil || time.Since(*state.LastUpdated) > blocklistMaxAge {
					state.Status = "degraded"
				}
				m.sources[source.ID] = &loadedBlocklist{state: state, rules: parsed}
				continue
			}
		}
		if err != nil && !os.IsNotExist(err) {
			state.LastError = "file_unreadable"
		}
		m.sources[source.ID] = &loadedBlocklist{state: state}
	}
	return nil
}

func (m *BlocklistManager) Sources() []BlocklistSourceState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.config.Enabled {
		return []BlocklistSourceState{}
	}
	items := make([]BlocklistSourceState, 0, len(m.sources))
	for _, source := range m.sources {
		state := source.state
		items = append(items, state)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Builtin != items[j].Builtin {
			return items[i].Builtin
		}
		return items[i].ID < items[j].ID
	})
	return items
}

func (m *BlocklistManager) CheckIP(value string) (bool, []string, string, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return false, nil, "", err
	}
	address = address.Unmap()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.config.Enabled || !publicIP(address) {
		return false, []string{}, "", nil
	}
	matched := []string{}
	matchedRange := ""
	for id, source := range m.sources {
		if !source.state.Enabled || source.state.Status == "disabled" {
			continue
		}
		for _, rule := range source.rules {
			if rule.prefix.IsValid() && rule.prefix.Contains(address) {
				matched = append(matched, id)
				matchedRange = rule.prefix.String()
				break
			}
		}
	}
	for id, source := range m.retained {
		for _, rule := range source.rules {
			if rule.prefix.IsValid() && rule.prefix.Contains(address) {
				matched = append(matched, id)
				matchedRange = rule.prefix.String()
				break
			}
		}
	}
	sort.Strings(matched)
	if len(matched) > 0 {
		m.recordBlocked()
	}
	return len(matched) > 0, matched, matchedRange, nil
}

func (m *BlocklistManager) CheckDomain(value string) (bool, []string, error) {
	domain, err := normalizeRequestDomain(value)
	if err != nil || domain == "" {
		return false, []string{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.config.Enabled {
		return false, []string{}, nil
	}
	matched := []string{}
	for id, source := range m.sources {
		if !source.state.Enabled {
			continue
		}
		for _, rule := range source.rules {
			if rule.domain == domain || strings.HasPrefix(rule.domain, "*.") && strings.HasSuffix(domain, rule.domain[1:]) && domain != strings.TrimPrefix(rule.domain, "*.") {
				matched = append(matched, id)
				break
			}
		}
	}
	for id, source := range m.retained {
		for _, rule := range source.rules {
			if rule.domain == domain || strings.HasPrefix(rule.domain, "*.") && strings.HasSuffix(domain, rule.domain[1:]) && domain != strings.TrimPrefix(rule.domain, "*.") {
				matched = append(matched, id)
				break
			}
		}
	}
	sort.Strings(matched)
	if len(matched) > 0 {
		m.recordBlocked()
	}
	return len(matched) > 0, matched, nil
}

func normalizeRequestDomain(value string) (string, error) {
	value = strings.TrimSpace(value)
	if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
		value = parsed.Hostname()
	} else {
		value = strings.Trim(value, "[]")
		if host, _, err := net.SplitHostPort(value); err == nil {
			value = host
		}
	}
	if address, err := netip.ParseAddr(value); err == nil {
		return "", fmt.Errorf("IP addresses are not domain targets: %s", address.String())
	}
	return normalizeDomain(value)
}

func (m *BlocklistManager) Summary() (int, uint64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	total := 0
	if m.config.Enabled {
		for _, source := range m.sources {
			if source.state.Enabled {
				total += len(source.rules)
			}
		}
	}
	blocked := m.blocked
	if m.blockedDay != time.Now().UTC().Format("2006-01-02") {
		blocked = 0
	}
	return total, blocked
}

func (m *BlocklistManager) recordBlocked() {
	today := time.Now().UTC().Format("2006-01-02")
	if m.blockedDay != today {
		m.blockedDay, m.blocked = today, 0
	}
	m.blocked++
}

func (m *BlocklistManager) UpdateAll(ctx context.Context, force bool) []BlocklistUpdateResult {
	m.mu.RLock()
	if !m.config.Enabled {
		m.mu.RUnlock()
		return []BlocklistUpdateResult{}
	}
	ids := make([]string, 0, len(m.sources))
	for id, source := range m.sources {
		if source.state.Enabled {
			ids = append(ids, id)
		}
	}
	m.mu.RUnlock()
	sort.Strings(ids)
	results := make([]BlocklistUpdateResult, 0, len(ids))
	for _, id := range ids {
		results = append(results, m.UpdateSource(ctx, id, force))
	}
	return results
}

func (m *BlocklistManager) UpdateSource(ctx context.Context, id string, force bool) BlocklistUpdateResult {
	m.mu.Lock()
	source := m.sources[id]
	if source == nil {
		m.mu.Unlock()
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "not_found", Message: "Blocklist source not found"}
	}
	if source.state.Builtin && !m.config.Enabled {
		m.mu.Unlock()
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "disabled", Message: "Blocklists are disabled"}
	}
	if source.updating {
		m.mu.Unlock()
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "update_conflict", Message: "A source update is already in progress"}
	}
	if !force && !source.lastAttempt.IsZero() && time.Since(source.lastAttempt) < blocklistInterval {
		m.mu.Unlock()
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "throttled", Message: "A recent update was already attempted"}
	}
	source.lastAttempt = time.Now()
	source.updating = true
	version := m.version
	state := source.state
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		source.updating = false
		m.mu.Unlock()
	}()
	response, err := m.fetch(ctx, state.URL)
	if err != nil {
		m.setSourceError(id, "fetch_failed")
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "fetch_failed", Message: "The blocklist could not be downloaded"}
	}
	rules, skipped := parseBlocklist(response, state.Type, state.Format, m.trusted)
	if len(rules) == 0 {
		m.setSourceError(id, "invalid_data")
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "invalid_data", Message: "The blocklist contains no valid entries"}
	}
	now := time.Now().UTC()
	m.mu.Lock()
	if m.version != version || m.sources[id] != source {
		m.mu.Unlock()
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "update_conflict", Message: "The source changed during its update"}
	}
	if err := writeAtomic(filepath.Join(m.dataDir, id+".txt"), response); err != nil {
		m.mu.Unlock()
		m.setSourceError(id, "write_failed")
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "write_failed", Message: "The blocklist could not be saved"}
	}
	if err := writeAtomic(filepath.Join(m.dataDir, id+".last_updated"), []byte(now.Format(time.RFC3339)+"\n")); err != nil {
		m.mu.Unlock()
		m.setSourceError(id, "marker_failed")
		return BlocklistUpdateResult{ID: id, Status: "error", ErrorCode: "marker_failed", Message: "The blocklist update marker could not be saved"}
	}
	source.rules = rules
	source.state.RuleCount, source.state.FileSize, source.state.LastUpdated = len(rules), int64(len(response)), &now
	source.state.LastError, source.state.Status = "", "active"
	if skipped > 0 {
		source.state.LastError = "invalid_entries_skipped"
	}
	m.mu.Unlock()
	m.refreshHealthChecks()
	return BlocklistUpdateResult{ID: id, Status: "updated"}
}

func (m *BlocklistManager) fetch(ctx context.Context, sourceURL string) ([]byte, error) {
	parsed, err := url.Parse(sourceURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("invalid source URL")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept-Encoding", "gzip")
	response, err := m.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream status %d", response.StatusCode)
	}
	transfer, err := io.ReadAll(io.LimitReader(response.Body, maxBlocklistTransfer+1))
	if err != nil || len(transfer) > maxBlocklistTransfer {
		return nil, fmt.Errorf("transfer size limit exceeded")
	}
	if strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip") || strings.HasSuffix(strings.ToLower(parsed.Path), ".gz") {
		reader, err := gzip.NewReader(bytes.NewReader(transfer))
		if err != nil {
			return nil, err
		}
		defer func() { _ = reader.Close() }()
		content, err := io.ReadAll(io.LimitReader(reader, maxBlocklistContent+1))
		if err != nil || len(content) > maxBlocklistContent {
			return nil, fmt.Errorf("decompressed size limit exceeded")
		}
		return content, nil
	}
	if len(transfer) > maxBlocklistContent {
		return nil, fmt.Errorf("content size limit exceeded")
	}
	return transfer, nil
}

func (m *BlocklistManager) setSourceError(id, code string) {
	m.mu.Lock()
	if source := m.sources[id]; source != nil {
		source.state.LastError, source.state.Status = code, "degraded"
	}
	m.mu.Unlock()
	m.refreshHealthChecks()
}

func parseBlocklist(contents []byte, kind, format string, trusted []netip.Prefix) ([]blockRule, int) {
	rules := []blockRule{}
	skipped := 0
	for _, line := range strings.Split(string(contents), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		line, _, _ = strings.Cut(line, "#")
		line, _, _ = strings.Cut(line, ";")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if kind == "domain" {
			domain, err := normalizeDomain(fields[0])
			if err != nil {
				skipped++
				continue
			}
			rules = append(rules, blockRule{domain: domain})
			continue
		}
		if format == "hosts" && len(fields) < 1 {
			skipped++
			continue
		}
		prefix, err := parsePrefix(fields[0], format == "hosts")
		if err != nil || unsafePrefix(prefix, trusted) {
			skipped++
			continue
		}
		rules = append(rules, blockRule{prefix: prefix})
	}
	return rules, skipped
}

func parsePrefix(value string, hosts bool) (netip.Prefix, error) {
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	if hosts {
		return netip.Prefix{}, fmt.Errorf("invalid hosts address")
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	address := prefix.Addr().Unmap()
	bits := prefix.Bits()
	if prefix.Addr().Is4In6() {
		bits -= 96
	}
	if bits < 0 || bits > address.BitLen() {
		return netip.Prefix{}, fmt.Errorf("invalid prefix")
	}
	return netip.PrefixFrom(address, bits).Masked(), nil
}

func unsafePrefix(prefix netip.Prefix, trusted []netip.Prefix) bool {
	address := prefix.Addr()
	for _, reserved := range []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
	} {
		if reserved.Contains(address) || prefix.Contains(reserved.Addr()) || (reserved.Addr().Is4() == address.Is4() && rangesOverlap(prefix, reserved)) {
			return true
		}
	}
	for _, trustedPrefix := range trusted {
		if rangesOverlap(prefix, trustedPrefix) {
			return true
		}
	}
	return false
}

func rangesOverlap(left, right netip.Prefix) bool {
	return left.Addr().Is4() == right.Addr().Is4() && (left.Contains(right.Addr()) || right.Contains(left.Addr()))
}

func normalizeDomain(value string) (string, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*.")
	}
	value = strings.TrimSuffix(value, ".")
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil || ascii == "" || len(ascii) > 253 {
		return "", fmt.Errorf("invalid domain")
	}
	if wildcard {
		if _, err := publicsuffix.EffectiveTLDPlusOne(ascii); err != nil {
			return "", fmt.Errorf("wildcard cannot target a public suffix")
		}
		ascii = "*." + ascii
	}
	return ascii, nil
}

func readTimestamp(filename string) *time.Time {
	contents, err := os.ReadFile(filename)
	if err != nil {
		return nil
	}
	value, err := time.Parse(time.RFC3339, strings.TrimSpace(string(contents)))
	if err != nil {
		return nil
	}
	value = value.UTC()
	return &value
}

func writeAtomic(filename string, contents []byte) error {
	file, err := os.CreateTemp(filepath.Dir(filename), ".blocklist-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(contents); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), filename)
}
