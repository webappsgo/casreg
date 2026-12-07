package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/server"
	"github.com/webappsgo/casreg/src/support"
)

func TestDocumentationAPIRestrictsIDsAndReturnsEmbeddedFiles(t *testing.T) {
	docs := fstest.MapFS{
		"docs/index.md":    &fstest.MapFile{Data: []byte("# Overview\nWelcome.")},
		"docs/unsafe.html": &fstest.MapFile{Data: []byte("not markdown")},
	}
	router := chi.NewRouter()
	router.Get("/docs", ListDocs(docs))
	router.Get("/docs/{id}", GetDoc(docs))

	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/docs", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"title": "Overview"`) {
		t.Fatalf("unexpected list response: %d %s", list.Code, list.Body.String())
	}

	get := httptest.NewRecorder()
	router.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/docs/index", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Welcome.") {
		t.Fatalf("unexpected document response: %d %s", get.Code, get.Body.String())
	}

	invalid := httptest.NewRecorder()
	router.ServeHTTP(invalid, httptest.NewRequest(http.MethodGet, "/docs/%2e%2e", nil))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid ID status = %d", invalid.Code)
	}
}

func TestDocumentationPageEscapesEmbeddedContent(t *testing.T) {
	docs := fstest.MapFS{
		"docs/index.md": &fstest.MapFile{Data: []byte("# Overview\n<script>alert(1)</script>")},
	}
	router := chi.NewRouter()
	router.Get("/server/docs", DocumentationPage(docs, server.Assets))
	router.Get("/server/docs/{id}", DocumentationPage(docs, server.Assets))

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/docs/index", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "<script>alert(1)</script>") || !strings.Contains(response.Body.String(), "&lt;script&gt;") || !strings.Contains(response.Body.String(), `class="site-header"`) || !strings.Contains(response.Body.String(), `class="page-title"`) {
		t.Fatalf("embedded document content was not escaped: %s", response.Body.String())
	}
}

func TestEmbeddedSupportDocumentationIsDiscoverable(t *testing.T) {
	entries, err := listDocumentation(support.Assets)
	if err != nil {
		t.Fatalf("list embedded support documents: %v", err)
	}
	if len(entries) == 0 || entries[0].ID != "index" {
		t.Fatalf("embedded support documents = %+v, want index.md", entries)
	}
}

func TestSupportDocumentationPageUsesSupportRouteLinks(t *testing.T) {
	router := chi.NewRouter()
	page := DocumentationPage(support.Assets, server.Assets)
	router.Get("/support/docs", page)
	router.Get("/support/docs/{id}", page)
	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/support/docs", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `href="/support/docs/index"`) {
		t.Fatalf("support documentation list status=%d body=%s", list.Code, list.Body.String())
	}
	detail := httptest.NewRecorder()
	router.ServeHTTP(detail, httptest.NewRequest(http.MethodGet, "/support/docs/index", nil))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Support guide") {
		t.Fatalf("support documentation detail status=%d body=%s", detail.Code, detail.Body.String())
	}
}
