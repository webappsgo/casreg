package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

func TestGlobalPrivacyControlWellKnown(t *testing.T) {
	handler := GlobalPrivacyControlWellKnown("2026-12-05T12:34:56Z")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/gpc.json", nil))
	var body struct {
		GPC        bool   `json:"gpc"`
		LastUpdate string `json:"lastUpdate"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json; charset=utf-8" || !body.GPC || body.LastUpdate != "2026-12-05" {
		t.Fatalf("GPC response: status=%d headers=%v body=%+v", response.Code, response.Header(), body)
	}
	head := httptest.NewRecorder()
	handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/.well-known/gpc.json", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("GPC HEAD response: status=%d body=%q", head.Code, head.Body.String())
	}
}

func TestPrivacySignalMiddlewareHonorsOptedInDNTWithoutCCPAOptOut(t *testing.T) {
	db := consentTestDB(t)
	cfg := &config.Config{}
	cfg.Web.Headers.HonorDNT = true
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !guestDNTOptOut(r) || guestCCPAOptOut(r) {
			t.Error("DNT signal was not honored independently of CCPA opt-out")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.Header.Set("DNT", "1")
	response := httptest.NewRecorder()
	PrivacySignalMiddleware(cfg, db)(next).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("DNT middleware status=%d", response.Code)
	}
	var event model.AuditLog
	if err := db.Where("action = ?", "compliance.dnt_honored").First(&event).Error; err != nil {
		t.Fatal(err)
	}
	metadata, err := event.GetMetadata()
	if err != nil {
		t.Fatal(err)
	}
	if event.EntityName != "dnt" || event.Category != model.AuditCategoryCompliance || metadata["signal"] != "dnt" {
		t.Fatalf("DNT audit event=%+v", event)
	}
}

func TestPrivacySignalMiddlewareIgnoresDNTByDefault(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guestDNTOptOut(r) {
			t.Error("DNT signal was honored without opt-in")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.Header.Set("DNT", "1")
	response := httptest.NewRecorder()
	PrivacySignalMiddleware(&config.Config{}, nil)(next).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("DNT middleware status=%d", response.Code)
	}
}

func TestPrivacySignalMiddlewareMarksAndAuditsGPC(t *testing.T) {
	db := consentTestDB(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !guestGPCOptOut(r) {
			t.Error("GPC signal did not survive request middleware")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.Header.Set("Sec-GPC", "1")
	response := httptest.NewRecorder()
	PrivacySignalMiddleware(nil, db)(next).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("GPC middleware status=%d", response.Code)
	}
	var event model.AuditLog
	if err := db.Where("action = ?", "compliance.gpc_honored").First(&event).Error; err != nil {
		t.Fatal(err)
	}
	metadata, err := event.GetMetadata()
	if err != nil {
		t.Fatal(err)
	}
	if event.EntityName != "gpc" || event.Category != model.AuditCategoryCompliance || event.ActorKind != "anonymous" || metadata["signal"] != "gpc" {
		t.Fatalf("GPC audit event=%+v", event)
	}
}
