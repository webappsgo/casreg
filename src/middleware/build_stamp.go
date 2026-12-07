package middleware

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"strings"

	"github.com/webappsgo/casreg/src/server"
)

func BuildStamp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Build", server.AssetStamp())
		next.ServeHTTP(&buildStampWriter{ResponseWriter: w, request: r}, r)
	})
}

type buildStampWriter struct {
	http.ResponseWriter
	request *http.Request
	wrote   bool
	status  int
}

func (w *buildStampWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	if strings.Contains(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		pathHash := sha256.Sum256([]byte(w.request.URL.EscapedPath()))
		etag := `"` + server.AssetStamp() + `-` + hex.EncodeToString(pathHash[:8]) + `"`
		w.Header().Set("ETag", etag)
		if strings.Contains(w.Header().Get("Cache-Control"), "private") {
			w.Header().Set("Cache-Control", "private, no-store")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		if status == http.StatusOK && (w.request.Header.Get("If-None-Match") == etag || w.request.Header.Get("If-None-Match") == "*") {
			status = http.StatusNotModified
		}
	}
	w.wrote = true
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *buildStampWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", http.DetectContentType(body))
		}
		w.WriteHeader(http.StatusOK)
	}
	if w.status == http.StatusNotModified {
		return len(body), nil
	}
	return w.ResponseWriter.Write(body)
}

func (w *buildStampWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *buildStampWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *buildStampWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
