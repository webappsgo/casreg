package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminWebPreviewsMatchPublicResponsesWithoutMutation(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:admin-web-preview?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.WebAdminSetting{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.WebAdminSetting{Key: "web/robots", Value: `{"allow":["/custom"]}`}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	pages := NewPublicPages(cfg, db, emptyPublicAssets{})
	cases := []struct {
		name    string
		preview http.HandlerFunc
		public  http.HandlerFunc
	}{
		{name: "robots", preview: AdminRobotsPreviewAPI(cfg, db), public: pages.Robots()},
		{name: "security", preview: AdminSecurityTxtPreviewAPI(cfg, db), public: pages.SecurityTxt()},
	}
	var before []model.WebAdminSetting
	if err := db.Order("key").Find(&before).Error; err != nil {
		t.Fatal(err)
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/preview", nil)
			want := httptest.NewRecorder()
			test.public.ServeHTTP(want, request)
			got := httptest.NewRecorder()
			test.preview.ServeHTTP(got, request)
			var envelope struct {
				OK   bool `json:"ok"`
				Data struct {
					Preview     string `json:"preview"`
					ContentType string `json:"content_type"`
				} `json:"data"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("preview response is not JSON: %v", err)
			}
			if got.Code != want.Code || !envelope.OK || envelope.Data.ContentType != want.Header().Get("Content-Type") || normalizeSecurityExpiry(envelope.Data.Preview) != normalizeSecurityExpiry(want.Body.String()) {
				t.Fatalf("preview differs from public response: got %d %+v, want %d %q", got.Code, envelope.Data, want.Code, want.Body.String())
			}
		})
	}
	var after []model.WebAdminSetting
	if err := db.Order("key").Find(&after).Error; err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) || after[0].Key != before[0].Key || after[0].Value != before[0].Value {
		t.Fatalf("preview changed stored web settings: before=%+v after=%+v", before, after)
	}
}

func TestAdminWellKnownPreviewAPIAllowsOnlySupportedEntries(t *testing.T) {
	cfg := &config.Config{}
	pages := NewPublicPages(cfg, nil, emptyPublicAssets{})
	router := chi.NewRouter()
	router.Get("/preview/{name}", AdminWellKnownPreviewAPI(cfg, nil))
	for _, test := range []struct {
		name   string
		render http.HandlerFunc
	}{
		{name: "security.txt", render: pages.SecurityTxt()},
		{name: "llms.txt", render: pages.LLmsTxt()},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/preview/"+test.name, nil)
			want := httptest.NewRecorder()
			test.render.ServeHTTP(want, request)
			got := httptest.NewRecorder()
			router.ServeHTTP(got, request)
			var envelope struct {
				OK   bool `json:"ok"`
				Data struct {
					Preview     string `json:"preview"`
					ContentType string `json:"content_type"`
				} `json:"data"`
			}
			if err := json.Unmarshal(got.Body.Bytes(), &envelope); err != nil {
				t.Fatalf("preview response is not JSON: %v", err)
			}
			if got.Code != want.Code || !envelope.OK || envelope.Data.ContentType != want.Header().Get("Content-Type") || normalizeSecurityExpiry(envelope.Data.Preview) != normalizeSecurityExpiry(want.Body.String()) {
				t.Fatalf("preview differs from public response: got %d %+v, want %d %q", got.Code, envelope.Data, want.Code, want.Body.String())
			}
		})
	}
	unknown := httptest.NewRecorder()
	router.ServeHTTP(unknown, httptest.NewRequest(http.MethodGet, "/preview/unknown.txt", nil))
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unsupported well-known preview status=%d, want 404", unknown.Code)
	}
}

func TestAdminWellKnownPreviewUsesOperatorOverride(t *testing.T) {
	dataDir := t.TempDir()
	directory := filepath.Join(dataDir, "web", ".well-known")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	const content = "Contact: https://security.example.com/report\nExpires: 2030-01-01T00:00:00Z\nPolicy: https://security.example.com/policy\n"
	if err := os.WriteFile(filepath.Join(directory, "security.txt"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.DataDir = dataDir
	pages := NewPublicPages(cfg, nil, emptyPublicAssets{})
	public := httptest.NewRecorder()
	pages.SecurityTxt().ServeHTTP(public, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if public.Body.String() != content {
		t.Fatalf("public security.txt override=%q, want %q", public.Body.String(), content)
	}
	router := chi.NewRouter()
	router.Get("/preview/{name}", AdminWellKnownPreviewAPI(cfg, nil))
	preview := httptest.NewRecorder()
	router.ServeHTTP(preview, httptest.NewRequest(http.MethodGet, "/preview/security.txt", nil))
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Preview string `json:"preview"`
		} `json:"data"`
	}
	if err := json.Unmarshal(preview.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if preview.Code != http.StatusOK || !envelope.OK || envelope.Data.Preview != content {
		t.Fatalf("preview override status=%d body=%+v", preview.Code, envelope)
	}
}

func normalizeSecurityExpiry(value string) string {
	lines := strings.Split(value, "\n")
	for index, line := range lines {
		if strings.HasPrefix(line, "Expires: ") {
			lines[index] = "Expires: <dynamic>"
		}
	}
	return strings.Join(lines, "\n")
}
