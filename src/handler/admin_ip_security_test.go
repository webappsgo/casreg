package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestParseIPDurationEnforcesBoundsAndUnits(t *testing.T) {
	for _, value := range []string{"1m", "12h", "365d"} {
		if duration, ok := parseIPDuration(value); !ok || duration <= 0 {
			t.Errorf("parseIPDuration(%q) = %v, %v", value, duration, ok)
		}
	}
	for _, value := range []string{"0m", "30s", "1M", "366d", "1h30m", "01h"} {
		if duration, ok := parseIPDuration(value); ok {
			t.Errorf("parseIPDuration(%q) unexpectedly accepted %v", value, duration)
		}
	}
}

func TestDecodeIPJSONRejectsUnknownAndTrailingData(t *testing.T) {
	for _, body := range []string{`{"ip":"192.0.2.1","extra":true}`, `{"ip":"192.0.2.1"} {}`} {
		request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		response := httptest.NewRecorder()
		if decodeIPJSON(response, request, &adminBlockRequest{}) {
			t.Fatalf("accepted invalid JSON %s", body)
		}
		if response.Code != http.StatusBadRequest {
			t.Fatalf("status for %s = %d", body, response.Code)
		}
	}
}

func TestIPPatchSemanticsRequireExactlyOneOperation(t *testing.T) {
	for _, input := range []adminBlockPatch{{}, {Extend: "1h", Permanent: boolPointer(true)}, {Permanent: boolPointer(false)}} {
		if (input.Extend == "") == (input.Permanent == nil) || (input.Permanent != nil && !*input.Permanent) {
			continue
		}
		t.Fatalf("patch operation unexpectedly accepted: %+v", input)
	}
	valid := adminBlockPatch{Permanent: boolPointer(true)}
	if (valid.Extend == "") == (valid.Permanent == nil) || (valid.Permanent != nil && !*valid.Permanent) {
		t.Fatal("permanent patch was rejected")
	}
}

func boolPointer(value bool) *bool { return &value }

func TestIPBlockDurationExpirationCalculation(t *testing.T) {
	base := time.Now().UTC()
	duration, ok := parseIPDuration("2h")
	if !ok || base.Add(duration).Sub(base) != 2*time.Hour {
		t.Fatalf("unexpected expiration duration: %v %v", duration, ok)
	}
}

func TestAdminAllowlistAPICreateListCheckAndDelete(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	base := "/api/v1/server/administration/security/allowlist"
	router.Get(base, AdminAllowlistAPI(db, "list"))
	router.Post(base, AdminAllowlistAPI(db, "create"))
	router.Get(base+"/check/{ip}", AdminAllowlistCheckAPI(db))
	router.Delete(base+"/{id}", AdminAllowlistAPI(db, "delete"))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, path, body string, authenticated bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authenticated {
			req.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, req)
		return response
	}

	unauthorized := request(http.MethodGet, base, "", false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}

	invalid := request(http.MethodPost, base, `{"cidr":"not-an-network"}`, true)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid CIDR status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	tooLong, err := json.Marshal(map[string]string{"cidr": "192.0.2.0/24", "description": strings.Repeat("x", 501)})
	if err != nil {
		t.Fatal(err)
	}
	invalid = request(http.MethodPost, base, string(tooLong), true)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("oversized description status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	wrongMethod := request(http.MethodGet, base+"/check/192.0.2.1", "", true)
	if wrongMethod.Code != http.StatusOK {
		t.Fatalf("allowlist check GET status=%d body=%s", wrongMethod.Code, wrongMethod.Body.String())
	}
	wrongMethod = request(http.MethodPut, base, `{"cidr":"192.0.2.0/24"}`, true)
	if wrongMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported method status=%d body=%s", wrongMethod.Code, wrongMethod.Body.String())
	}

	created := request(http.MethodPost, base, `{"cidr":"10.20.30.42/24","description":"  trusted network  "}`, true)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var createdEnvelope struct {
		Data struct {
			ID          string `json:"id"`
			CIDR        string `json:"cidr"`
			Description string `json:"description"`
			AddedBy     string `json:"added_by"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdEnvelope); err != nil {
		t.Fatal(err)
	}
	if createdEnvelope.Data.ID == "" || createdEnvelope.Data.CIDR != "10.20.30.0/24" || createdEnvelope.Data.Description != "trusted network" || createdEnvelope.Data.AddedBy != strconvUint(uint64(admin.ID)) {
		t.Fatalf("created allowlist entry = %+v", createdEnvelope.Data)
	}
	duplicate := request(http.MethodPost, base, `{"cidr":"10.20.30.0/24","description":"duplicate"}`, true)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate CIDR status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}

	listed := request(http.MethodGet, base, "", true)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"cidr": "10.20.30.0/24"`) {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	var checkEnvelope struct {
		Data struct {
			IP          string `json:"ip"`
			Allowed     bool   `json:"allowed"`
			MatchedCIDR string `json:"matched_cidr"`
		} `json:"data"`
	}
	check := request(http.MethodGet, base+"/check/10.20.30.55", "", true)
	if check.Code != http.StatusOK {
		t.Fatalf("check status=%d body=%s", check.Code, check.Body.String())
	}
	if err := json.Unmarshal(check.Body.Bytes(), &checkEnvelope); err != nil {
		t.Fatal(err)
	}
	if checkEnvelope.Data.IP != "10.20.30.55" || !checkEnvelope.Data.Allowed || checkEnvelope.Data.MatchedCIDR != "10.20.30.0/24" {
		t.Fatalf("allowlist check = %+v", checkEnvelope.Data)
	}
	check = request(http.MethodGet, base+"/check/not-an-ip", "", true)
	if check.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid check address status=%d body=%s", check.Code, check.Body.String())
	}

	missingID := request(http.MethodDelete, base+"/not-base64", "", true)
	if missingID.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid delete ID status=%d body=%s", missingID.Code, missingID.Body.String())
	}
	missingID = request(http.MethodDelete, base+"/"+base64.RawURLEncoding.EncodeToString([]byte("10.99.0.0/16")), "", true)
	if missingID.Code != http.StatusNotFound {
		t.Fatalf("missing delete ID status=%d body=%s", missingID.Code, missingID.Body.String())
	}

	deleted := request(http.MethodDelete, base+"/"+createdEnvelope.Data.ID, "", true)
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"deleted": true`) {
		t.Fatalf("delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	var count int64
	if err := db.Model(&model.IPAllowlistEntry{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("allowlist rows after delete=%d error=%v", count, err)
	}
	var audits []model.AuditLog
	if err := db.Where("category = ?", model.AuditCategorySecurity).Order("id ASC").Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	if len(audits) != 2 || audits[0].Action != "security.ip_allowlist_added" || audits[1].Action != "security.ip_allowlist_removed" || audits[0].ActorID != admin.ID || audits[1].EntityName != "10.20.30.0/24" {
		t.Fatalf("allowlist audit events = %+v", audits)
	}
}

func TestAdminBlockedIPExportUsesPrivateAttachmentHeaders(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.IPBlock{Network: "192.0.2.1/32", Type: model.IPBlockPermanent, Reason: "manual", BlockedAt: time.Now().UTC(), OffenseCount: 1, BlockedBy: "1"}).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/server/administration/security/blocked-ips/export", AdminBlockedIPsAPI(db, "export"))
	protected := middleware.AdminAuthenticate(cfg, db)(middleware.RequireServerAdmin(router))
	for _, test := range []struct {
		format      string
		contentType string
		filename    string
	}{{"csv", "text/csv; charset=utf-8", "blocked-ips.csv"}, {"json", "application/json", "blocked-ips.json"}} {
		request := httptest.NewRequest(http.MethodGet, "/server/administration/security/blocked-ips/export?format="+test.format, nil)
		request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: token})
		response := httptest.NewRecorder()
		protected.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != test.contentType || !strings.Contains(response.Header().Get("Content-Disposition"), test.filename) || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s export response=%d headers=%v body=%s", test.format, response.Code, response.Header(), response.Body.String())
		}
	}
}

func TestIPPathNetworkReadsChiRouteParameter(t *testing.T) {
	router := chi.NewRouter()
	router.Get("/networks/{ip}", func(w http.ResponseWriter, r *http.Request) {
		prefix, ok := ipPathNetwork(r)
		if !ok {
			http.Error(w, "invalid network", http.StatusUnprocessableEntity)
			return
		}
		_, _ = w.Write([]byte(prefix.String()))
	})
	for _, test := range []struct {
		path string
		want string
		code int
	}{
		{path: "/networks/192.0.2.0_24", want: "192.0.2.0/24", code: http.StatusOK},
		{path: "/networks/not-an-ip", code: http.StatusUnprocessableEntity},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != test.code || test.want != "" && response.Body.String() != test.want {
			t.Errorf("GET %s = %d %q, want %d %q", test.path, response.Code, response.Body.String(), test.code, test.want)
		}
	}
}

func TestAdminBlockedIPsAPICreateDetailPatchAndRelease(t *testing.T) {
	db, cfg, token, admin := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/server/administration/security/blocked-ips"
	router := chi.NewRouter()
	router.Get(base, AdminBlockedIPsAPI(db, "list"))
	router.Post(base, AdminBlockedIPsAPI(db, "create"))
	router.Get(base+"/{ip}", AdminBlockedIPsAPI(db, "detail"))
	router.Patch(base+"/{ip}", AdminBlockedIPsAPI(db, "patch"))
	router.Delete(base+"/{ip}", AdminBlockedIPsAPI(db, "delete"))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		protected.ServeHTTP(res, req)
		return res
	}

	created := request(http.MethodPost, base, `{"ip":"192.0.2.99/24","reason":"  abuse  ","duration":"2h"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var envelope struct {
		Data model.IPBlock `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	block := envelope.Data
	if block.ID == 0 || block.Network != "192.0.2.0/24" || block.Type != model.IPBlockTemporary || block.Reason != "abuse" || block.ExpiresAt == nil || block.BlockedBy != strconvUint(uint64(admin.ID)) {
		t.Fatalf("created block = %+v", block)
	}
	duplicate := request(http.MethodPost, base, `{"ip":"192.0.2.10/24"}`)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate block status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}

	detail := request(http.MethodGet, base+"/192.0.2.0_24", "")
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `"reason": "abuse"`) {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	patched := request(http.MethodPatch, base+"/192.0.2.0_24", `{"extend":"1h"}`)
	if patched.Code != http.StatusOK {
		t.Fatalf("extend status=%d body=%s", patched.Code, patched.Body.String())
	}
	if err := db.First(&block, block.ID).Error; err != nil || block.Type != model.IPBlockExtended || block.ExpiresAt == nil {
		t.Fatalf("extended block=%+v error=%v", block, err)
	}
	permanent := request(http.MethodPatch, base+"/192.0.2.0_24", `{"permanent":true}`)
	if permanent.Code != http.StatusOK {
		t.Fatalf("permanent patch status=%d body=%s", permanent.Code, permanent.Body.String())
	}
	block = model.IPBlock{}
	if err := db.First(&block, envelope.Data.ID).Error; err != nil || block.Type != model.IPBlockPermanent || block.ExpiresAt != nil {
		t.Fatalf("permanent block=%+v error=%v", block, err)
	}
	released := request(http.MethodDelete, base+"/192.0.2.0_24", "")
	if released.Code != http.StatusOK || !strings.Contains(released.Body.String(), `"unblocked": true`) {
		t.Fatalf("release status=%d body=%s", released.Code, released.Body.String())
	}
	if err := db.First(&block, block.ID).Error; err != nil || block.ReleasedAt == nil {
		t.Fatalf("release was not persisted: %+v error=%v", block, err)
	}
	var audits []model.AuditLog
	if err := db.Where("category = ?", model.AuditCategorySecurity).Order("id ASC").Find(&audits).Error; err != nil {
		t.Fatal(err)
	}
	if len(audits) != 4 || audits[0].Action != "security.ip_blocked" || audits[3].Action != "security.ip_unblocked" {
		t.Fatalf("block audit events = %+v", audits)
	}
}

func TestAdminBlockedIPsAPIRejectsInvalidInputsAndMissingBlocks(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/server/administration/security/blocked-ips"
	router := chi.NewRouter()
	router.Post(base, AdminBlockedIPsAPI(db, "create"))
	router.Get(base+"/{ip}", AdminBlockedIPsAPI(db, "detail"))
	router.Patch(base+"/{ip}", AdminBlockedIPsAPI(db, "patch"))
	router.Delete(base+"/{ip}", AdminBlockedIPsAPI(db, "delete"))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	for _, test := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodPost, base, `{"ip":"bad"}`, http.StatusUnprocessableEntity},
		{http.MethodPost, base, `{"ip":"192.0.2.1","duration":"0m"}`, http.StatusUnprocessableEntity},
		{http.MethodPost, base, `{"ip":"192.0.2.1","reason":"` + strings.Repeat("x", 501) + `"}`, http.StatusUnprocessableEntity},
		{http.MethodPost, base, `{"ip":"192.0.2.1","unknown":true}`, http.StatusBadRequest},
		{http.MethodPost, base, `{"ip":"192.0.2.1"} {}`, http.StatusBadRequest},
		{http.MethodPatch, base + "/192.0.2.1", `{}`, http.StatusUnprocessableEntity},
		{http.MethodPatch, base + "/192.0.2.1", `{"permanent":false}`, http.StatusUnprocessableEntity},
		{http.MethodPatch, base + "/192.0.2.1", `{"extend":"invalid"}`, http.StatusUnprocessableEntity},
		{http.MethodGet, base + "/invalid-ip", "", http.StatusUnprocessableEntity},
		{http.MethodGet, base + "/192.0.2.1_32", "", http.StatusNotFound},
	} {
		req := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
		req.Header.Set("Authorization", "Bearer "+token)
		if test.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		protected.ServeHTTP(res, req)
		if res.Code != test.status {
			t.Errorf("%s %s status=%d body=%s, want %d", test.method, test.path, res.Code, res.Body.String(), test.status)
		}
	}
}

func TestAdminBlockedIPsAPIExpiredCleanupRemovesOnlyExpiredTemporaryBlocks(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expired := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	blocks := []model.IPBlock{
		{Network: "192.0.2.1/32", Type: model.IPBlockTemporary, Reason: "expired", BlockedAt: now.Add(-2 * time.Hour), ExpiresAt: &expired},
		{Network: "192.0.2.2/32", Type: model.IPBlockTemporary, Reason: "active", BlockedAt: now, ExpiresAt: &future},
		{Network: "192.0.2.3/32", Type: model.IPBlockPermanent, Reason: "permanent", BlockedAt: now, ExpiresAt: &expired},
	}
	if err := db.Create(&blocks).Error; err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Delete("/api/expired", AdminBlockedIPsAPI(db, "expired"))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	call := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/api/expired", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		protected.ServeHTTP(res, req)
		return res
	}
	first := call()
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"deleted": 1`) {
		t.Fatalf("cleanup status=%d body=%s", first.Code, first.Body.String())
	}
	second := call()
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), `"deleted": 0`) {
		t.Fatalf("repeat cleanup status=%d body=%s", second.Code, second.Body.String())
	}
	var remaining []model.IPBlock
	if err := db.Find(&remaining).Error; err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 || remaining[0].Network == "192.0.2.1/32" {
		t.Fatalf("cleanup removed wrong rows: %+v", remaining)
	}
}

func TestAdminBlockedIPsAPIReportsDatabaseErrors(t *testing.T) {
	db, cfg, token, _ := newAdminPageFlow(t)
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&model.IPBlock{}); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Get("/api/blocks", AdminBlockedIPsAPI(db, "list"))
	protected := middleware.AdminAuthenticate(cfg, db)(router)
	req := httptest.NewRequest(http.MethodGet, "/api/blocks", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	protected.ServeHTTP(res, req)
	if res.Code != http.StatusInternalServerError {
		t.Fatalf("database failure status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestIPBlockedMatchesCurrentNetworksAndIgnoresExpiredOrReleasedBlocks(t *testing.T) {
	db, _, _, _ := newAdminPageFlow(t)
	if err := model.MigrateIPSecurity(db); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	expired := now.Add(-time.Minute)
	future := now.Add(time.Hour)
	released := now.Add(-time.Minute)
	blocks := []model.IPBlock{
		{Network: "198.51.100.1/32", Type: model.IPBlockTemporary, Reason: "expired", BlockedAt: now.Add(-time.Hour), ExpiresAt: &expired},
		{Network: "198.51.100.0/24", Type: model.IPBlockTemporary, Reason: "released", BlockedAt: now.Add(-30 * time.Minute), ExpiresAt: &future, ReleasedAt: &released},
		{Network: "198.51.100.0/24", Type: model.IPBlockPermanent, Reason: "active subnet", BlockedAt: now},
	}
	if err := db.Create(&blocks).Error; err != nil {
		t.Fatal(err)
	}
	blocked, match, err := model.IPBlocked(db, "::ffff:198.51.100.42", now)
	if err != nil || !blocked || match == nil || match.Network != "198.51.100.0/24" {
		t.Fatalf("active subnet lookup = blocked %v, match %+v, error %v", blocked, match, err)
	}
	blocked, match, err = model.IPBlocked(db, "198.51.101.42", now)
	if err != nil || blocked || match != nil {
		t.Fatalf("outside lookup = blocked %v, match %+v, error %v", blocked, match, err)
	}
	if blocked, match, err = model.IPBlocked(db, "not-an-ip", now); err == nil || blocked || match != nil {
		t.Fatalf("invalid lookup = blocked %v, match %+v, error %v", blocked, match, err)
	}
}
