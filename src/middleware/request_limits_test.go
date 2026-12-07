package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func TestRequestLimitsRejectsOversizedContentLengthBeforeHandler(t *testing.T) {
	called := false
	handler := RequestLimits(&config.Config{Server: config.ServerConfig{Limits: config.ServerLimitsConfig{MaxBodySize: 4, MaxActiveRequests: 1}}})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/items", strings.NewReader("12345"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || called || !strings.Contains(response.Body.String(), "REQUEST_TOO_LARGE") {
		t.Fatalf("oversized request status=%d called=%t body=%q", response.Code, called, response.Body.String())
	}
}

func TestRequestLimitsRejectsOversizedStreamingBody(t *testing.T) {
	handler := RequestLimits(&config.Config{Server: config.ServerConfig{Limits: config.ServerLimitsConfig{MaxBodySize: 4, MaxActiveRequests: 1}}})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			writeRequestLimitError(w, r, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "Request body exceeds the configured size limit")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/items", strings.NewReader("12345"))
	request.ContentLength = -1
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("streaming request status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestRequestLimitsRejectsAtActiveRequestLimitWithoutQueue(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	handler := RequestLimits(&config.Config{Server: config.ServerConfig{Limits: config.ServerLimitsConfig{MaxBodySize: 1024, MaxActiveRequests: 1}}})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	firstResponse := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		handler.ServeHTTP(firstResponse, httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first request did not enter the handler")
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "/api/v1/items", nil))
	if second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") != "1" || !strings.Contains(second.Body.String(), "SERVER_BUSY") {
		t.Fatalf("request at capacity status=%d headers=%v body=%q", second.Code, second.Header(), second.Body.String())
	}
	close(release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first request did not finish")
	}
	if firstResponse.Code != http.StatusNoContent {
		t.Fatalf("first request status=%d", firstResponse.Code)
	}
}
