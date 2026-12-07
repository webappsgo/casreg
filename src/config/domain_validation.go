package config

import (
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
	"golang.org/x/net/publicsuffix"
)

var devOnlyDomainSuffixes = map[string]struct{}{
	"localhost": {}, "test": {}, "example": {}, "invalid": {}, "local": {},
	"lan": {}, "internal": {}, "home": {}, "localdomain": {}, "home.arpa": {},
	"intranet": {}, "corp": {}, "private": {},
}

var invalidDomainWarnings sync.Map

// IsDevelopmentMode reports whether a configured mode uses relaxed host rules.
func IsDevelopmentMode(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "dev", "devel", "development", "debug":
		return true
	default:
		return false
	}
}

// IsValidHost validates a hostname under the production or development rules.
func IsValidHost(host string, devMode bool, projectName string) bool {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "" || net.ParseIP(lower) != nil {
		return false
	}
	if lower == "localhost" {
		return devMode
	}
	if devMode && projectName != "" && lower == strings.ToLower(projectName) {
		return true
	}
	if !strings.Contains(lower, ".") {
		return false
	}
	if strings.HasSuffix(lower, ".onion") || strings.HasSuffix(lower, ".i2p") || strings.HasSuffix(lower, ".exit") {
		return true
	}
	projectName = strings.ToLower(strings.TrimSpace(projectName))
	if projectName != "" && strings.HasSuffix(lower, "."+projectName) {
		return devMode
	}
	for suffix := range devOnlyDomainSuffixes {
		if lower == suffix || strings.HasSuffix(lower, "."+suffix) {
			return devMode
		}
	}
	_, icann := publicsuffix.PublicSuffix(lower)
	if !devMode && !icann {
		return false
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(lower)
	return err == nil
}

// ValidDomainEntries returns normalized DOMAIN hosts that are valid in the selected mode.
func ValidDomainEntries(value string, devMode bool) []string {
	var domains []string
	for _, candidate := range DomainEntries(value) {
		overlay := strings.HasSuffix(candidate, ".onion") || strings.HasSuffix(candidate, ".i2p") || strings.HasSuffix(candidate, ".exit")
		if IsValidHost(candidate, devMode, InternalName) && !overlay {
			domains = append(domains, candidate)
			continue
		}
		key := strconv.FormatBool(devMode) + ":" + strings.ToLower(strings.TrimSpace(candidate))
		if _, loaded := invalidDomainWarnings.LoadOrStore(key, struct{}{}); !loaded {
			logrus.WithField("domain", candidate).Warn("Ignoring DOMAIN entry invalid for application mode")
		}
	}
	return domains
}
