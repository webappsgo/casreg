package handler

import (
	"io/fs"
	"net/http"
	"net/http/httptest"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"gorm.io/gorm"
)

// AdminRobotsPreviewAPI renders the same robots.txt response as the public route.
func AdminRobotsPreviewAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return adminPublicTextPreview(func(pages *PublicPages) http.HandlerFunc { return pages.Robots() }, cfg, db)
}

// AdminSecurityTxtPreviewAPI renders the same security.txt response as the public route.
func AdminSecurityTxtPreviewAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return adminPublicTextPreview(func(pages *PublicPages) http.HandlerFunc { return pages.SecurityTxt() }, cfg, db)
}

// AdminWellKnownPreviewAPI renders one supported generated well-known entry.
func AdminWellKnownPreviewAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			adminAPIWrongMethod(w, r, http.MethodGet)
			return
		}
		pages := NewPublicPages(cfg, db, emptyPublicAssets{})
		var render http.HandlerFunc
		switch chi.URLParam(r, "name") {
		case "security.txt":
			render = pages.SecurityTxt()
		case "llms.txt":
			render = pages.LLmsTxt()
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Well-known entry is not implemented", nil)
			return
		}
		writePublicPreview(w, r, render)
	}
}

func adminPublicTextPreview(render func(*PublicPages) http.HandlerFunc, cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			adminAPIWrongMethod(w, r, http.MethodGet)
			return
		}
		writePublicPreview(w, r, render(NewPublicPages(cfg, db, emptyPublicAssets{})))
	}
}

func writePublicPreview(w http.ResponseWriter, r *http.Request, render http.HandlerFunc) {
	response := httptest.NewRecorder()
	render.ServeHTTP(response, r)
	for name, values := range response.Header() {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	if response.Code >= http.StatusBadRequest {
		writeError(w, r, response.Code, "PREVIEW_UNAVAILABLE", "The public response could not be previewed", nil)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]string{
		"preview":      response.Body.String(),
		"content_type": response.Header().Get("Content-Type"),
	})
}

type emptyPublicAssets struct{}

func (emptyPublicAssets) Open(string) (fs.File, error) { return nil, fs.ErrNotExist }
