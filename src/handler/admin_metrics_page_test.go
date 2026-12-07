package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server/metrics"
)

func TestAdminMetricsPageShowsEndpointStateWithoutExposingTokens(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	cfg.Server.Metrics.Enabled = true
	cfg.Server.Metrics.RootEnabled = true
	cfg.Server.Metrics.PrometheusToken = "prometheus-secret-value"
	cfg.Server.Metrics.GrafanaToken = "grafana-secret-value"
	cfg.Server.Metrics.LokiToken = "loki-secret-value"
	page := protectedAdminPage(cfg, db, AdminMetricsPage(cfg, db, os.DirFS(".."), metrics.NewStats()))
	request := httptest.NewRequest(http.MethodGet, "/server/administration/metrics", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics page status=%d body=%s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Prometheus", "Grafana", "Loki", "/server/metrics", "/server/metrics/grafana", "/server/metrics/loki", "server.metrics.auth.allow_unauthenticated", "Enable metrics", "Save metrics settings", "configured"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("metrics page missing %q", expected)
		}
	}
	for _, secret := range []string{"prometheus-secret-value", "grafana-secret-value", "loki-secret-value"} {
		if strings.Contains(response.Body.String(), secret) {
			t.Errorf("metrics page exposed a scrape token")
		}
	}
}
