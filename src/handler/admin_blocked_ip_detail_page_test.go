package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
)

func TestAdminBlockedIPDetailPageRendersBlockAndRelatedAudit(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	block := model.IPBlock{Network: "192.0.2.19/32", Type: model.IPBlockTemporary, Reason: "abuse report", BlockedAt: time.Now().UTC(), ExpiresAt: &expires, OffenseCount: 3}
	if err := db.Create(&block).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "security.ip_blocked", EntityType: "ip_security", EntityID: block.ID, EntityName: block.Network, Description: "private audit detail"}).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/security/blocked-ips/{ip}", AdminBlockedIPDetailPage(cfg, db, server.Assets, ""))
	page := protectedAdminPage(cfg, db, router)
	req := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips/192.0.2.19_32", nil)
	req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
	response := httptest.NewRecorder()
	page.ServeHTTP(response, req)
	body := response.Body.String()
	for _, expected := range []string{"192.0.2.19/32", "abuse report", "Temporary", "3", "private audit detail"} {
		if expected == "private audit detail" {
			if strings.Contains(body, expected) {
				t.Fatalf("detail page exposed audit description: %s", body)
			}
			continue
		}
		if !strings.Contains(body, expected) {
			t.Fatalf("detail page omitted %q: %s", expected, body)
		}
	}
	if response.Code != http.StatusOK || !strings.Contains(body, "/logs/audit?q=192.0.2.19%2F32") {
		t.Fatalf("detail page status=%d or audit link missing: %s", response.Code, body)
	}
	for _, action := range []string{"delete", "extend", "permanent"} {
		if !strings.Contains(body, "/192.0.2.19_32/"+action) {
			t.Errorf("detail page omitted %s form action", action)
		}
	}
}
