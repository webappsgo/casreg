package handler

import (
	"io"
	"net/http"

	"github.com/webappsgo/casreg/src/swagger"
)

// SwaggerThemeCSSHandler serves styles generated from the shared Go palette.
func SwaggerThemeCSSHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, swagger.ThemeCSS())
		}
	}
}
