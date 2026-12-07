package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/server/metrics"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestMetricsServicesRequireIndependentBearerTokens(t *testing.T) {
	prometheusToken := testutil.Credential(t, "prom-")
	grafanaToken := testutil.Credential(t, "grafana-")
	lokiToken := testutil.Credential(t, "loki-")
	cfg := &config.Config{Server: config.ServerConfig{Metrics: config.MetricsConfig{
		Enabled: true, RootEnabled: true, PrometheusToken: prometheusToken, GrafanaToken: grafanaToken, LokiToken: lokiToken,
	}}}
	exporter := metrics.NewExporter("1.2.3", "abc1234", "2026-12-01", time.Now(), nil)
	for _, test := range []struct {
		name        string
		service     string
		authority   string
		query       string
		wantStatus  int
		contentType string
		contains    string
	}{
		{name: "missing token", service: "prometheus", wantStatus: http.StatusUnauthorized},
		{name: "wrong service token", service: "grafana", authority: "Bearer " + prometheusToken, wantStatus: http.StatusUnauthorized},
		{name: "query token rejected", service: "prometheus", query: "?token=" + prometheusToken, wantStatus: http.StatusBadRequest},
		{name: "prometheus", service: "prometheus", authority: "Bearer " + prometheusToken, wantStatus: http.StatusOK, contentType: "text/plain; version=0.0.4", contains: "casreg_app_info"},
		{name: "grafana", service: "grafana", authority: "Bearer " + grafanaToken, wantStatus: http.StatusOK, contentType: "application/json", contains: `"schemaVersion":42`},
		{name: "loki disabled status", service: "loki", authority: "Bearer " + lokiToken, wantStatus: http.StatusOK, contentType: "application/json", contains: `"state":"disabled"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/metrics/"+test.service+test.query, nil)
			request.Header.Set("Authorization", test.authority)
			response := httptest.NewRecorder()
			MetricsHandler(cfg, exporter, test.service).ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
			}
			if test.contentType != "" && !strings.Contains(response.Header().Get("Content-Type"), test.contentType) {
				t.Fatalf("Content-Type = %q", response.Header().Get("Content-Type"))
			}
			if test.contains != "" && !strings.Contains(response.Body.String(), test.contains) {
				t.Fatalf("response missing %q: %s", test.contains, response.Body.String())
			}
			if test.service == "loki" && response.Code == http.StatusOK {
				var body map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body) != 5 {
					t.Fatalf("Loki status fields = %#v, err = %v", body, err)
				}
			}
		})
	}
}

func TestMetricsUnauthenticatedOverrideAndDisabledService(t *testing.T) {
	exporter := metrics.NewExporter("1", "abc", "date", time.Now(), nil)
	cfg := &config.Config{Server: config.ServerConfig{Metrics: config.MetricsConfig{Enabled: true, AllowUnauthenticated: true}}}
	response := httptest.NewRecorder()
	MetricsHandler(cfg, exporter, "prometheus").ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "casreg_app_info") {
		t.Fatalf("unauthenticated override response = %d %s", response.Code, response.Body.String())
	}
	cfg.Server.Metrics.Enabled = false
	response = httptest.NewRecorder()
	MetricsHandler(cfg, exporter, "prometheus").ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled metrics status = %d", response.Code)
	}
}

func TestGrafanaDashboardCoversExportedMetricCategories(t *testing.T) {
	encoded, err := json.Marshal(grafanaDashboard)
	if err != nil {
		t.Fatalf("marshal dashboard: %v", err)
	}
	var dashboard struct {
		SchemaVersion int `json:"schemaVersion"`
		Templating    struct {
			List []struct {
				Name  string `json:"name"`
				Type  string `json:"type"`
				Query string `json:"query"`
			} `json:"list"`
		} `json:"templating"`
		Panels []struct {
			ID         int    `json:"id"`
			Type       string `json:"type"`
			Datasource struct {
				Type string `json:"type"`
				UID  string `json:"uid"`
			} `json:"datasource"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(encoded, &dashboard); err != nil {
		t.Fatalf("decode dashboard: %v", err)
	}
	if dashboard.SchemaVersion != 42 {
		t.Fatalf("schemaVersion = %d, want 42", dashboard.SchemaVersion)
	}
	if len(dashboard.Templating.List) != 1 || dashboard.Templating.List[0].Name != "datasource" || dashboard.Templating.List[0].Type != "datasource" || dashboard.Templating.List[0].Query != "prometheus" {
		t.Fatalf("dashboard datasource template = %#v", dashboard.Templating.List)
	}

	ids := make(map[int]bool, len(dashboard.Panels))
	panelTypes := make(map[string]bool)
	queries := make(map[string]bool)
	for _, panel := range dashboard.Panels {
		if panel.ID < 1 || ids[panel.ID] {
			t.Errorf("invalid or duplicate panel id %d", panel.ID)
		}
		ids[panel.ID] = true
		panelTypes[panel.Type] = true
		if panel.Datasource.Type != "prometheus" || panel.Datasource.UID != "${datasource}" {
			t.Errorf("panel %d datasource = %#v", panel.ID, panel.Datasource)
		}
		for _, target := range panel.Targets {
			for _, metric := range []string{
				"casreg_http_", "casreg_db_", "casreg_cache_", "casreg_scheduler_", "casreg_system_",
				"casreg_users_", "casreg_api_tokens_", "casreg_auth_", "casreg_go_", "casreg_app_", "casreg_ratelimit_",
			} {
				if strings.Contains(target.Expr, metric) {
					queries[metric] = true
				}
			}
		}
	}
	for _, panelType := range []string{"timeseries", "stat", "gauge"} {
		if !panelTypes[panelType] {
			t.Errorf("dashboard has no %q panel", panelType)
		}
	}
	for _, metricFamily := range []string{
		"casreg_http_", "casreg_db_", "casreg_cache_", "casreg_scheduler_", "casreg_system_",
		"casreg_users_", "casreg_api_tokens_", "casreg_auth_", "casreg_go_", "casreg_app_", "casreg_ratelimit_",
	} {
		if !queries[metricFamily] {
			t.Errorf("dashboard does not reference metric family %s", metricFamily)
		}
	}
}
