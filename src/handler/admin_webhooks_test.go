package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestAdminWebhookAPIManagesSecretsAndSettings(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.ServerAdmin{}, &model.AdminSession{}, &model.ServerAdminAPIToken{}, &model.Webhook{}); err != nil {
		t.Fatal(err)
	}
	admin := model.ServerAdmin{Username: "operator", IsPrimary: true, IsActive: true}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	const credential = "adm_webhook_test_token"
	if err := db.Create(&model.ServerAdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: model.HashToken(credential), Scopes: model.ScopeGlobal, IsActive: true}).Error; err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	router := chi.NewRouter()
	router.Use(middleware.AdminAuthenticate(cfg, db))
	const apiPath = "/api/v1/server/administration/webhooks"
	router.Get(apiPath, AdminWebhooksAPI(db, "list"))
	router.Post(apiPath, AdminWebhooksAPI(db, "create"))
	router.Patch(apiPath+"/{id}", AdminWebhooksAPI(db, "update"))
	router.Delete(apiPath+"/{id}", AdminWebhooksAPI(db, "delete"))
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+credential)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	created := request(http.MethodPost, apiPath, `{"name":"release events","url":"https://hooks.example.com.net/casreg","events":[" push ","pull","push"]}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var createBody struct {
		Data struct {
			Webhook adminWebhookResponse `json:"webhook"`
			Secret  string               `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createBody); err != nil {
		t.Fatal(err)
	}
	if createBody.Data.Webhook.ID == 0 || len(createBody.Data.Webhook.Events) != 2 || createBody.Data.Secret == "" {
		t.Fatalf("create response omitted normalized metadata or one-time secret: %+v", createBody.Data)
	}
	if strings.Contains(created.Body.String(), `"secret":""`) {
		t.Fatal("create response disclosed an empty secret")
	}
	id := createBody.Data.Webhook.ID
	path := apiPath + "/" + adminTokenIDString(id)

	listed := request(http.MethodGet, apiPath, "")
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), createBody.Data.Secret) {
		t.Fatalf("list status=%d leaked secret or failed: %s", listed.Code, listed.Body.String())
	}
	updated := request(http.MethodPatch, path, `{"events":["pull"],"enabled":false}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"enabled": false`) || !strings.Contains(updated.Body.String(), `"pull"`) {
		t.Fatalf("update status=%d body=%s", updated.Code, updated.Body.String())
	}
	invalid := request(http.MethodPatch, path, `{"url":"https://127.0.0.1/internal"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("private URL update status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	deleted := request(http.MethodDelete, path, "")
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"deleted": true`) {
		t.Fatalf("delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	listed = request(http.MethodGet, apiPath, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"data": []`) {
		t.Fatalf("list after delete status=%d body=%s", listed.Code, listed.Body.String())
	}
}

func TestAdminWebhookValidationRejectsUnsafeURLsAndUnknownEvents(t *testing.T) {
	credentialURL := (&url.URL{Scheme: "https", Host: "hooks.example.com.net", Path: "/path", User: url.UserPassword("user", "password")}).String()
	for _, value := range []string{
		"http://hooks.example.com.net/path",
		credentialURL,
		"https://localhost/path",
		"https://admin.localhost/path",
		"https://hooks.local/path",
		"https://127.0.0.1/path",
		"https://10.1.2.3/path",
		"https://[::1]/path",
		"https://hooks.example.com.net/path#fragment",
	} {
		if validAdminWebhookURL(value) {
			t.Errorf("unsafe webhook URL %q was accepted", value)
		}
	}
	if !validAdminWebhookURL("https://hooks.example.com.net/path") {
		t.Fatal("valid HTTPS webhook URL was rejected")
	}
	if validAdminWebhookEvents(nil) || validAdminWebhookEvents([]string{"unknown:event"}) || !validAdminWebhookEvents([]string{model.WebhookEventPush}) {
		t.Fatal("webhook event validation accepted missing or unknown events")
	}
	if got := normalizeWebhookEvents([]string{" pull ", "", "push", "pull"}); len(got) != 2 || got[0] != "pull" || got[1] != "push" {
		t.Fatalf("event normalization = %#v", got)
	}
}
