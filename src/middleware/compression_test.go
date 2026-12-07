package middleware

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCompressionEncodesTextAndPreservesBody(t *testing.T) {
	handler := Compression(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", "7")
		_, _ = io.WriteString(w, "payload")
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept-Encoding", "gzip")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Encoding") != "gzip" || response.Header().Get("Content-Length") != "" {
		t.Fatalf("compression headers incorrect: %v", response.Header())
	}
	reader, err := gzip.NewReader(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Errorf("close gzip reader: %v", err)
		}
	}()
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "payload" {
		t.Fatalf("decompressed body = %q", body)
	}
	if !strings.Contains(response.Header().Get("Vary"), "Accept-Encoding") {
		t.Fatal("Vary header missing")
	}
}

func TestCompressionSkipsUnsupportedResponses(t *testing.T) {
	cases := []struct {
		name     string
		path     string
		typeName string
		accept   string
	}{
		{name: "image", path: "/page", typeName: "image/png"},
		{name: "blob", path: "/v2/library/alpine/blobs/sha256:abc", typeName: ""},
		{name: "client does not accept gzip", path: "/page", typeName: "text/plain", accept: "identity"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			handler := Compression(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "plain")
			}))
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept-Encoding", "gzip")
			if test.accept != "" {
				request.Header.Set("Accept-Encoding", test.accept)
			}
			response := httptest.NewRecorder()
			if test.typeName != "" {
				response.Header().Set("Content-Type", test.typeName)
			}
			handler.ServeHTTP(response, request)
			if response.Header().Get("Content-Encoding") != "" || response.Body.String() != "plain" {
				t.Fatalf("response was compressed unexpectedly: %v %q", response.Header(), response.Body.String())
			}
		})
	}
}

func TestShouldSkipCompression(t *testing.T) {
	for _, contentType := range []string{"image/png", "video/mp4", "audio/ogg", "application/zip", "application/gzip", "application/x-gzip", "application/x-compress", "application/x-compressed", "application/octet-stream"} {
		if !shouldSkipCompression(contentType) {
			t.Errorf("%q was not skipped", contentType)
		}
	}
	if shouldSkipCompression("text/html") {
		t.Fatal("text/html should be compressed")
	}
}

func TestCompressionDoesNotWrapWebSocketUpgrade(t *testing.T) {
	handler := Compression(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "upgrade")
	}))
	request := httptest.NewRequest(http.MethodGet, "/support/chat/ws", nil)
	request.Header.Set("Accept-Encoding", "gzip")
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Encoding") != "" || response.Body.String() != "upgrade" {
		t.Fatalf("websocket upgrade response was altered: %v %q", response.Header(), response.Body.String())
	}
}
