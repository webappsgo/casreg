package handler

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	appmiddleware "github.com/webappsgo/casreg/src/middleware"
)

type redirectFlashContextKey struct{}

type redirectFlash struct {
	typeName string
	message  string
}

// RedirectFlash carries a one-use, server-rendered message across form redirects.
func RedirectFlash(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cookie, err := r.Cookie("casreg_flash"); err == nil {
			value := cookie.Value
			if value == "success" || value == "error" {
				message := "common.flash_success"
				if value == "error" {
					message = "common.flash_error"
				}
				ctx := context.WithValue(r.Context(), redirectFlashContextKey{}, redirectFlash{typeName: value, message: message})
				r = r.WithContext(ctx)
			}
			clearRedirectFlash(w, cfg, r)
		}
		next.ServeHTTP(&redirectFlashWriter{ResponseWriter: w, request: r, cfg: cfg}, r)
	})
}

func clearRedirectFlash(w http.ResponseWriter, cfg *config.Config, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "casreg_flash", Value: "", Path: redirectFlashPath(cfg), MaxAge: -1, HttpOnly: true, Secure: appmiddleware.CookieSecure(r), SameSite: http.SameSiteLaxMode})
}

func redirectFlashPath(cfg *config.Config) string {
	if cfg != nil && strings.HasPrefix(cfg.Server.BaseURL, "/") && !strings.HasPrefix(cfg.Server.BaseURL, "//") && !strings.ContainsAny(cfg.Server.BaseURL, "\\?#%\r\n\t ") {
		for _, segment := range strings.Split(cfg.Server.BaseURL, "/") {
			if segment == "." || segment == ".." {
				return "/"
			}
		}
		return strings.TrimSuffix(cfg.Server.BaseURL, "/") + "/"
	}
	return "/"
}

func addRedirectFlash(data map[string]any, r *http.Request, language string) {
	flash, ok := r.Context().Value(redirectFlashContextKey{}).(redirectFlash)
	if !ok {
		return
	}
	data["FlashType"] = flash.typeName
	data["FlashMessage"] = i18n.Translate(language, flash.message)
}

type redirectFlashWriter struct {
	http.ResponseWriter
	request *http.Request
	cfg     *config.Config
	wrote   bool
}

func (w *redirectFlashWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if w.request.Method == http.MethodPost && status >= 300 && status < 400 {
		if target, err := url.Parse(w.Header().Get("Location")); err == nil && (target.Query().Get("notice") != "" || target.Query().Get("error") != "") {
			value := "success"
			if target.Query().Get("error") != "" || strings.Contains(strings.ToLower(target.Query().Get("notice")), "error") || strings.Contains(strings.ToLower(target.Query().Get("notice")), "failed") || strings.Contains(strings.ToLower(target.Query().Get("notice")), "invalid") {
				value = "error"
			}
			http.SetCookie(w.ResponseWriter, &http.Cookie{Name: "casreg_flash", Value: value, Path: redirectFlashPath(w.cfg), MaxAge: 60, HttpOnly: true, Secure: appmiddleware.CookieSecure(w.request), SameSite: http.SameSiteLaxMode})
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *redirectFlashWriter) Write(value []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(value)
}

func (w *redirectFlashWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *redirectFlashWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *redirectFlashWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *redirectFlashWriter) ReadFrom(reader io.Reader) (int64, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return io.Copy(w.ResponseWriter, reader)
}
