package middleware

import (
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestGeoIPUnavailableFailsOpenEvenWhenUnknownBehaviorBlocks(t *testing.T) {
	cfg := &config.Config{GeoIP: config.GeoIPConfig{UnknownBehavior: "block"}}
	request := httptest.NewRequest("GET", "https://registry.example.com/server/about", nil)
	request.RemoteAddr = "203.0.113.45:41000"
	if !geoIPAllowsRequest(cfg, nil, request, nil) {
		t.Fatal("unavailable GeoIP service blocked a request instead of failing open")
	}
}
