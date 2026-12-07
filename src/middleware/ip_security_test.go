package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestIPSecurityBlocksAndAllowlistTakesPrecedence(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := db.Create(&model.IPBlock{Network: "192.0.2.8/32", Type: model.IPBlockPermanent, Reason: "test", BlockedAt: now}).Error; err != nil {
		t.Fatal(err)
	}
	baseRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		return request.WithContext(context.WithValue(request.Context(), clientIPContextKey{}, "192.0.2.8"))
	}
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	wrapped := IPSecurity(db)(endpoint)
	blocked := httptest.NewRecorder()
	wrapped.ServeHTTP(blocked, baseRequest())
	if blocked.Code != http.StatusForbidden {
		t.Fatalf("blocked address status = %d, body = %s", blocked.Code, blocked.Body.String())
	}

	if err := db.Create(&model.IPAllowlistEntry{CIDR: "192.0.2.0/24", Description: "trusted test", AddedAt: now, AddedBy: "test"}).Error; err != nil {
		t.Fatal(err)
	}
	allowed := httptest.NewRecorder()
	wrapped.ServeHTTP(allowed, baseRequest())
	if allowed.Code != http.StatusNoContent {
		t.Fatalf("allowlisted address status = %d, body = %s", allowed.Code, allowed.Body.String())
	}
}
