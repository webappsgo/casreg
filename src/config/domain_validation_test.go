package config

import "testing"

func TestIsValidHostModeAndSuffixRules(t *testing.T) {
	for _, host := range []string{"api.example.com", "my.server.domain.co.uk", "app.company.com.au"} {
		if !IsValidHost(host, false, InternalName) {
			t.Errorf("IsValidHost(%q, production) = false", host)
		}
	}
	for _, host := range []string{"localhost", "dev.local", "app.test", "staging.internal", InternalName} {
		if IsValidHost(host, false, InternalName) {
			t.Errorf("IsValidHost(%q, production) = true", host)
		}
		if !IsValidHost(host, true, InternalName) {
			t.Errorf("IsValidHost(%q, development) = false", host)
		}
	}
	for _, host := range []string{"192.168.1.1", "203.0.113.4", "myhost", ""} {
		if IsValidHost(host, true, InternalName) {
			t.Errorf("IsValidHost(%q, development) = true", host)
		}
	}
	for _, host := range []string{"service.onion", "service.i2p", "node.exit"} {
		if !IsValidHost(host, false, InternalName) {
			t.Errorf("IsValidHost(%q, overlay) = false", host)
		}
	}
}

func TestNormalizePublicOriginAppliesHostRulesAndDevelopmentMode(t *testing.T) {
	for _, value := range []string{
		"https://registry.example",
		"https://203.0.113.10",
		"http://registry.example.com",
	} {
		if normalized, err := NormalizePublicOrigin(value); err == nil {
			t.Errorf("NormalizePublicOrigin(%q) = %q, want error", value, normalized)
		}
	}
	for _, value := range []string{"https://registry.example.com", "http://127.0.0.1:8080", "http://[::1]:8080", "http://registry.onion"} {
		if normalized, err := NormalizePublicOrigin(value); err != nil {
			t.Errorf("NormalizePublicOrigin(%q) error = %v", value, err)
		} else if normalized == "" {
			t.Errorf("NormalizePublicOrigin(%q) returned an empty origin", value)
		}
	}
	if normalized, err := NormalizePublicOrigin("https://app.test", true); err != nil || normalized != "https://app.test" {
		t.Errorf("development origin = %q, %v; want https://app.test", normalized, err)
	}
}
