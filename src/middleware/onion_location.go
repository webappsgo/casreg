package middleware

import (
	"bufio"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/casreg/src/config"
)

func OnionLocation(cfg *config.Config, onionAddress func() string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			address := ""
			if cfg != nil && cfg.Server.Tor.Expose && !IsTorRequest(r) && !IsI2PRequest(r) && r.Method == http.MethodGet && acceptsHTMLDocument(r) && onionAddress != nil {
				address = onionAddress()
			}
			next.ServeHTTP(&onionLocationWriter{ResponseWriter: w, request: r, address: address}, r)
		})
	}
}

func acceptsHTMLDocument(r *http.Request) bool {
	if destination := r.Header.Get("Sec-Fetch-Dest"); destination != "" && destination != "document" {
		return false
	}
	wildcard := false
	for _, value := range strings.Split(r.Header.Get("Accept"), ",") {
		mediaType := strings.TrimSpace(strings.SplitN(value, ";", 2)[0])
		if mediaType == "text/html" || mediaType == "application/xhtml+xml" {
			return true
		}
		wildcard = wildcard || mediaType == "*/*"
	}
	return wildcard && r.Header.Get("Sec-Fetch-Dest") == "document"
}

type onionLocationWriter struct {
	http.ResponseWriter
	request *http.Request
	address string
	wrote   bool
}

func (w *onionLocationWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	contentType := strings.ToLower(w.Header().Get("Content-Type"))
	if status >= http.StatusOK && status < http.StatusMultipleChoices && w.address != "" && (strings.Contains(contentType, "text/html") || strings.Contains(contentType, "application/xhtml+xml")) {
		location := url.URL{Scheme: "http", Host: w.address, Path: w.request.URL.Path, RawPath: w.request.URL.RawPath, RawQuery: w.request.URL.RawQuery}
		w.Header().Set("Onion-Location", location.String())
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *onionLocationWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", http.DetectContentType(body))
		}
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *onionLocationWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *onionLocationWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *onionLocationWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
