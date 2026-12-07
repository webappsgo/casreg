package handler

import (
	"context"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

type resolvedLanguageContextKey struct{}

func LanguageResolver(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			language := accountLanguage(cfg, r)
			ctx := context.WithValue(r.Context(), resolvedLanguageContextKey{}, language)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func requestLanguage(r *http.Request) string {
	if r != nil {
		if language, ok := r.Context().Value(resolvedLanguageContextKey{}).(string); ok && i18n.IsSupported(language) {
			return language
		}
	}
	return i18n.LangFromRequest(r)
}

// LanguagePreferenceCookie persists a supported query language after consent.
func LanguagePreferenceCookie(cfg *config.Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if cfg != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.Path != "/api" && !strings.HasPrefix(r.URL.Path, "/api/") {
				if language, ok := canonicalLanguage(preferenceLanguages(cfg), r.URL.Query().Get("lang")); ok && readGuestConsent(r).Preferences {
					secure := middleware.CookieSecure(r)
					http.SetCookie(w, &http.Cookie{Name: "lang", Value: language, Path: "/", MaxAge: 31536000, Secure: secure, SameSite: http.SameSiteLaxMode})
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
