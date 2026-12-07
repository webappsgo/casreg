package banner

import (
	"strings"
	"testing"
)

func TestServerBannerMapsResolvedLinesAndDisclosureOrder(t *testing.T) {
	banner := serverBanner(ServerBannerInfo{
		AppName: "casreg", Version: "1.2.3", AppMode: "production",
		StartupDatetime: "December 05, 2026 at 07:00:00 EST",
		URLs:            []string{"https://registry.example.com", "https://mirror.example.com"},
		OnionURL:        "http://example.onion", I2PURL: "http://example.b32.i2p",
		AdminToken: "adm_" + strings.Repeat("a", 32), SetupURL: "https://registry.example.com/setup", Lang: "en",
	})
	if len(banner.Groups) != 4 || len(banner.Groups[0]) != 1 || len(banner.Groups[1]) != 1 || len(banner.Groups[2]) != 2 || len(banner.Groups[3]) != 3 {
		t.Fatalf("banner groups = %#v", banner.Groups)
	}
	if banner.Groups[0][0].Plain != "casreg · 1.2.3" || !strings.Contains(banner.Groups[1][0].Plain, "production") {
		t.Fatalf("banner header groups = %#v", banner.Groups[:2])
	}
	if !strings.Contains(banner.Groups[2][0].Plain, "example.onion") || !strings.Contains(banner.Groups[2][1].Plain, "example.b32.i2p") {
		t.Fatalf("overlay group = %#v", banner.Groups[2])
	}
	if len(banner.After) != 2 || !strings.HasPrefix(banner.After[0], "Admin token (shown once): adm_") || banner.After[1] != "Setup URL: https://registry.example.com/setup" {
		t.Fatalf("after-banner lines = %#v", banner.After)
	}
}

func TestServerBannerOmitsAbsentOverlaysAndCredentials(t *testing.T) {
	banner := serverBanner(ServerBannerInfo{AppName: "casreg", Version: "devel", AppMode: "development", URLs: []string{"http://registry.example.com"}})
	if len(banner.Groups) != 3 || len(banner.After) != 0 {
		t.Fatalf("banner groups/after = %#v / %#v", banner.Groups, banner.After)
	}
	if banner.Micro != "casreg http://registry.example.com" {
		t.Fatalf("micro layout = %q", banner.Micro)
	}
}

func TestServerBannerUsesDebugModeIcon(t *testing.T) {
	banner := serverBanner(ServerBannerInfo{AppName: "casreg", Version: "devel", AppMode: "debug [debugging]"})
	if len(banner.Groups) < 2 || banner.Groups[1][0].Icon != "🐛" {
		t.Fatalf("debug mode line = %#v", banner.Groups)
	}
}
