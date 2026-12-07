package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestClusterAPIKeySettingsPageIsWriteOnlyAndLocalized(t *testing.T) {
	db, cfg, sessionToken, _ := newAdminPageFlow(t)
	if err := model.MigrateClusterNodes(db); err != nil {
		t.Fatal(err)
	}
	secret := strings.Repeat("api-key-test-", 6)
	secret = secret[:64]
	digest := model.HashToken(secret)
	if err := model.SetClusterAPIKeyHash(db, digest); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/{admin_path}/nodes/settings", AdminNodesPage(cfg, db, server.Assets, "settings"))
	page := protectedAdminPage(cfg, db, router)
	request := httptest.NewRequest(http.MethodGet, "/server/administration/nodes/settings", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, i18n.Translate("en", "admin.cluster_nodes.api_key.configured")) || !strings.Contains(body, "CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.") {
		t.Fatalf("configured settings page status=%d body=%s", response.Code, body)
	}
	if strings.Contains(body, secret) || strings.Contains(body, digest) || !strings.Contains(body, `type="password" name="api_key"`) {
		t.Fatalf("settings page exposed key material or omitted write-only input")
	}
	if strings.Contains(body, `name="api_key" value=`) || !strings.Contains(body, `name="current_password"`) || !strings.Contains(body, `name="totp_code"`) || !strings.Contains(body, `name="recovery_key"`) || !strings.Contains(body, `name="api_key_confirm"`) || !strings.Contains(body, `name="reason"`) {
		t.Fatalf("settings page omitted write-only sensitive-operation controls")
	}
	if err := model.RemoveClusterAPIKeyHash(db); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/administration/nodes/settings", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: sessionToken})
	response = httptest.NewRecorder()
	page.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), i18n.Translate("en", "admin.cluster_nodes.api_key.not_configured")) || strings.Contains(response.Body.String(), "CLUSTER_API_KEY is enabled:") {
		t.Fatalf("unconfigured settings page status=%d body=%s", response.Code, response.Body.String())
	}
	for _, language := range []string{"en", "de", "es", "fr", "it", "ar"} {
		for _, key := range []string{
			"admin.cluster_nodes.api_key.title", "admin.cluster_nodes.api_key.configured",
			"admin.cluster_nodes.api_key.not_configured", "admin.cluster_nodes.api_key.warning",
			"admin.cluster_nodes.api_key.new_key", "admin.cluster_nodes.api_key.current_password",
			"admin.cluster_nodes.api_key.totp_code", "admin.cluster_nodes.api_key.recovery_key",
			"admin.cluster_nodes.api_key.type_confirmation", "admin.cluster_nodes.api_key.reason",
		} {
			if translated := i18n.Translate(language, key); translated == "" || translated == key {
				t.Errorf("locale %s is missing %s", language, key)
			}
		}
	}
}

func TestClusterNodePageShowsFreshHeartbeatAndHidesStaleMeasurements(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	cpu := 12.5
	memory := int64(1024)
	latency := int64(8)
	info, err := json.Marshal(map[string]any{
		"system":   map[string]any{"cpu_percent": cpu, "memory_used_bytes": memory, "memory_total_bytes": int64(2048)},
		"database": map[string]any{"status": "healthy", "latency_ms": latency},
		"tor":      map[string]any{"status": "enabled", "onion_address": "nodeexample.onion"},
	})
	if err != nil {
		t.Fatal(err)
	}
	lastHeartbeat := now.Add(-time.Minute)
	node := model.ClusterNode{ID: "node-one", DisplayName: "Node One", Hostname: "node.example.com", SystemInfo: string(info), LastHeartbeat: &lastHeartbeat, JoinedAt: now.Add(-time.Hour), Status: "healthy"}
	req := httptest.NewRequest("GET", "/", nil)
	cfg := &config.Config{Server: config.ServerConfig{Timezone: "UTC"}}
	fresh := clusterNodePageRowFromModel(req, cfg, node, now, true)
	if fresh.Status != "healthy" || fresh.CPUPercent != "12.5%" || fresh.MemoryUsed != "1.0 KiB" || fresh.DatabaseStatus != "healthy" || fresh.DatabaseLatency != "8 ms" || fresh.TorStatus != "enabled" || fresh.OnionAddress != "nodeexample.onion" {
		t.Fatalf("fresh heartbeat was not rendered from its values: %+v", fresh)
	}
	lastHeartbeat = now.Add(-2 * time.Minute)
	node.LastHeartbeat = &lastHeartbeat
	stale := clusterNodePageRowFromModel(req, cfg, node, now, true)
	if stale.CPUPercent != "" || stale.MemoryUsed != "" || stale.DatabaseStatus != "unavailable" || stale.TorStatus != "unavailable" || stale.OnionAddress != "" {
		t.Fatalf("stale heartbeat values were exposed: %+v", stale)
	}
}

func TestClusterErrorCodeReadsCanonicalEnvelope(t *testing.T) {
	if got := clusterErrorCode([]byte(`{"ok":false,"error":"CLUSTER_BOOTSTRAP_UNAVAILABLE"}`)); got != "cluster-bootstrap-unavailable" {
		t.Fatalf("clusterErrorCode() = %q", got)
	}
	if got := clusterErrorCode([]byte(`not json`)); got != "failed" {
		t.Fatalf("clusterErrorCode() on malformed input = %q", got)
	}
}
