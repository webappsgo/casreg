package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

func TestInFlightSubmissionsWaitsAndReplaysIdenticalResponse(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	handler := newInFlightSubmissions(1024, time.Second)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if string(body) != "name=demo" {
			t.Errorf("request body = %q", body)
		}
		w.Header().Set("X-Result", "created")
		w.WriteHeader(http.StatusSeeOther)
		close(started)
		<-release
		_, _ = w.Write([]byte("redirect:/created/1"))
	}))

	first := httptest.NewRecorder()
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(first, httptest.NewRequest(http.MethodPost, "/images", strings.NewReader("name=demo")))
		close(firstDone)
	}()
	<-started

	second := httptest.NewRecorder()
	secondDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(second, httptest.NewRequest(http.MethodPost, "/images", strings.NewReader("name=demo")))
		close(secondDone)
	}()
	select {
	case <-secondDone:
		t.Fatal("duplicate completed before the original response")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	<-firstDone
	<-secondDone

	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("X-Result") != "created" || response.Body.String() != "redirect:/created/1" {
			t.Errorf("response = status %d headers %v body %q", response.Code, response.Header(), response.Body.String())
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("handler calls = %d, want one", got)
	}

	late := httptest.NewRecorder()
	handler.ServeHTTP(late, httptest.NewRequest(http.MethodPost, "/images", strings.NewReader("name=demo")))
	if late.Code != http.StatusSeeOther || late.Body.String() != "redirect:/created/1" || calls.Load() != 1 {
		t.Fatalf("late duplicate was not replayed: status=%d body=%q calls=%d", late.Code, late.Body.String(), calls.Load())
	}
}

func TestInFlightSubmissionsSeparatesIdentityAndBody(t *testing.T) {
	var calls atomic.Int32
	handler := newInFlightSubmissions(1024, time.Second)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	requests := []struct {
		body  string
		owner string
	}{
		{body: "name=demo", owner: "owner-a"},
		{body: "name=demo", owner: "owner-b"},
		{body: "name=other", owner: "owner-a"},
	}
	for _, test := range requests {
		request := httptest.NewRequest(http.MethodPost, "/images", strings.NewReader(test.body))
		request.AddCookie(&http.Cookie{Name: "owner_token", Value: test.owner})
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if got := calls.Load(); got != int32(len(requests)) {
		t.Fatalf("handler calls = %d, want %d", got, len(requests))
	}
}

func TestInFlightSubmissionsUsesValidatedClientIP(t *testing.T) {
	var calls atomic.Int32
	guard := newInFlightSubmissions(1024, time.Second)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	handler := ProxyHeaders(&config.Config{})(guard)
	for _, address := range []string{"198.51.100.10", "198.51.100.11"} {
		request := httptest.NewRequest(http.MethodPost, "/images", strings.NewReader("name=demo"))
		request.RemoteAddr = "127.0.0.1:4312"
		request.Header.Set("X-Forwarded-For", address)
		handler.ServeHTTP(httptest.NewRecorder(), request)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("handler calls for distinct validated client IPs = %d, want two", got)
	}
}

func TestInFlightSubmissionsKeepsOwnerCookieAliasForAnonymousCreation(t *testing.T) {
	var calls atomic.Int32
	handler := newInFlightSubmissions(1024, time.Second)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.SetCookie(w, &http.Cookie{Name: "owner_token", Value: "created-owner", Path: "/", HttpOnly: true})
		_, _ = w.Write([]byte("created"))
	}))
	first := httptest.NewRequest(http.MethodPost, "/images", strings.NewReader("name=demo"))
	first.RemoteAddr = "198.51.100.10:4312"
	firstResponse := httptest.NewRecorder()
	handler.ServeHTTP(firstResponse, first)

	duplicate := httptest.NewRequest(http.MethodPost, "/images", strings.NewReader("name=demo"))
	duplicate.RemoteAddr = first.RemoteAddr
	duplicate.AddCookie(&http.Cookie{Name: "owner_token", Value: "created-owner"})
	duplicateResponse := httptest.NewRecorder()
	handler.ServeHTTP(duplicateResponse, duplicate)
	if duplicateResponse.Code != firstResponse.Code || duplicateResponse.Body.String() != "created" || calls.Load() != 1 {
		t.Fatalf("owner-cookie duplicate response status=%d body=%q calls=%d", duplicateResponse.Code, duplicateResponse.Body.String(), calls.Load())
	}
}

func TestSubmissionClientAddressPreservesTorCircuitID(t *testing.T) {
	first := httptest.NewRequest(http.MethodPost, "/images", nil)
	first.RemoteAddr = "tor:1234"
	second := httptest.NewRequest(http.MethodPost, "/images", nil)
	second.RemoteAddr = "tor:5678"
	if submissionClientAddress(first) == submissionClientAddress(second) {
		t.Fatal("distinct Tor circuit IDs share an anonymous submission identity")
	}
}

func TestSubmissionKeyDoesNotExposeCookieOrBody(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/images", strings.NewReader("private=value"))
	request.AddCookie(&http.Cookie{Name: UserSessionCookie, Value: "session-secret"})
	key := submissionKey(request, []byte("private=value"))
	if strings.Contains(key, "session-secret") || strings.Contains(key, "private=value") {
		t.Fatalf("submission key exposes request data: %q", key)
	}
}

func TestInFlightSubmissionsLeavesOtherMethodsAlone(t *testing.T) {
	var calls atomic.Int32
	handler := newInFlightSubmissions(1024, time.Second)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	for index := 0; index < 2; index++ {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/images", nil))
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("GET handler calls = %d, want two", got)
	}
}
