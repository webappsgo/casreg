package handler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestTryAutomatedClusterJoinRetriesStandaloneTarget(t *testing.T) {
	db, _, _, _ := clusterAPIHarness(t)
	key := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/cluster/identity" || r.Header.Get("Authorization") != "Bearer "+key {
			http.Error(w, "unexpected request", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":{"instance_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","node_id":"primary","cluster_id":null,"role":"standalone","primary_url":"","join_url":""}}`)
	}))
	defer server.Close()
	cfg := &config.Config{
		ClusterAPIServer: server.URL,
		ClusterAPIKey:    key,
		Server:           config.ServerConfig{APIVersion: "v1", FQDN: "joining.example.com"},
		Scheduler:        config.SchedulerConfig{NodeID: "joining"},
	}
	complete, err := TryAutomatedClusterJoin(context.Background(), cfg, db, nil)
	if complete || err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("automated join complete=%t error=%v", complete, err)
	}
}
