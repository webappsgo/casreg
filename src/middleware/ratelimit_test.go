package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
)

func TestInMemoryRateLimiterExhaustsAndRefillsWindow(t *testing.T) {
	limiter := &InMemoryRateLimiter{buckets: make(map[string]*bucket)}
	allowed, remaining, _, err := limiter.Allow("client", 1, time.Minute)
	if err != nil || !allowed || remaining != 0 {
		t.Fatalf("first request denied: allowed=%t remaining=%d err=%v", allowed, remaining, err)
	}
	allowed, remaining, _, err = limiter.Allow("client", 1, time.Minute)
	if err != nil || allowed || remaining != 0 {
		t.Fatalf("limit was not enforced: allowed=%t remaining=%d err=%v", allowed, remaining, err)
	}
	limiter.mu.Lock()
	limiter.buckets["client"].lastRefill = time.Now().Add(-time.Minute)
	limiter.mu.Unlock()
	allowed, remaining, _, err = limiter.Allow("client", 1, time.Minute)
	if err != nil || !allowed || remaining != 0 {
		t.Fatalf("expired window was not refilled: allowed=%t remaining=%d err=%v", allowed, remaining, err)
	}
}

func TestInMemoryRateLimiterSlidingWindowExpiresOldRequests(t *testing.T) {
	limiter := &InMemoryRateLimiter{buckets: make(map[string]*bucket)}
	if allowed, _, _, err := limiter.AllowSliding("sliding-client", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("first request was denied: allowed=%t err=%v", allowed, err)
	}
	if allowed, _, reset, err := limiter.AllowSliding("sliding-client", 1, time.Minute); err != nil || allowed || reset.IsZero() {
		t.Fatalf("second request did not hit the sliding limit: allowed=%t reset=%v err=%v", allowed, reset, err)
	}
	limiter.mu.Lock()
	limiter.buckets["sliding-client"].events[0] = time.Now().Add(-time.Minute)
	limiter.mu.Unlock()
	if allowed, _, _, err := limiter.AllowSliding("sliding-client", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("request was denied after the window expired: allowed=%t err=%v", allowed, err)
	}
}

func TestConfiguredRateLimitClassesAndCanonicalResponse(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{APIVersion: "v1"}, RateLimit: config.RateLimitConfig{
		Read:        config.RateLimitClassConfig{Requests: 1, Window: time.Minute},
		Write:       config.RateLimitClassConfig{Requests: 2, Window: time.Minute},
		Health:      config.RateLimitClassConfig{Requests: 3, Window: time.Minute},
		GlobalBurst: 10,
		Auth: config.AuthRateLimitConfig{
			Login: config.RateLimitClassConfig{Requests: 5, Window: 15 * time.Minute},
		},
	}}
	if name, got := configuredRateLimit(cfg, httptest.NewRequest(http.MethodGet, "/api/v1/images", nil)); name != "read" || got.Requests != 1 {
		t.Fatalf("read class = %q %+v", name, got)
	}
	if name, got := configuredRateLimit(cfg, httptest.NewRequest(http.MethodGet, "/server/healthz", nil)); name != "health" || got.Requests != 3 {
		t.Fatalf("health class = %q %+v", name, got)
	}
	if name, got := configuredRateLimit(cfg, httptest.NewRequest(http.MethodPost, "/api/v1/images", nil)); name != "write" || got.Requests != 2 {
		t.Fatalf("write class = %q %+v", name, got)
	}
	if name, got := configuredRateLimit(cfg, httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)); name != "read" || got.Requests != 1 {
		t.Fatalf("login page class = %q %+v", name, got)
	}
	if name, got := configuredRateLimit(cfg, httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)); name != "auth_login" || got.Requests != 5 {
		t.Fatalf("login submission class = %q %+v", name, got)
	}
	previous := globalLimiter
	globalLimiter = &InMemoryRateLimiter{buckets: make(map[string]*bucket)}
	t.Cleanup(func() { globalLimiter = previous })
	handler := RateLimit(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ratelimit-test", nil)
		req.RemoteAddr = "192.0.2.91:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if response := request(); response.Code != http.StatusNoContent {
		t.Fatalf("first request status=%d body=%s", response.Code, response.Body.String())
	}
	limited := request()
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") == "" || !strings.Contains(limited.Body.String(), `"error":"RATE_LIMITED"`) || !strings.Contains(limited.Body.String(), `"message":"Too many requests"`) {
		t.Fatalf("limited response status=%d headers=%v body=%s", limited.Code, limited.Header(), limited.Body.String())
	}
}

func TestRateLimitIdentitySeparatesAuthenticatedTokensAndFailedCredentials(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/images", nil)
	request.RemoteAddr = "192.0.2.15:43120"
	request.Header.Set("Authorization", "Bearer shared-egress-token")
	request = request.WithContext(context.WithValue(request.Context(), UserContextKey, &model.User{Base: model.Base{ID: 42}}))
	tokenIdentity, tokenType := rateLimitIdentity(request)
	digest := sha256.Sum256([]byte("shared-egress-token"))
	if tokenType != "token" || tokenIdentity != "token:"+hex.EncodeToString(digest[:]) {
		t.Fatalf("authenticated token identity = %q (%q)", tokenIdentity, tokenType)
	}

	failed := httptest.NewRequest(http.MethodGet, "/api/v1/images", nil)
	failed.RemoteAddr = "192.0.2.15:53120"
	failed.Header.Set("Authorization", "Bearer invalid-token")
	failedIdentity, failedType := rateLimitIdentity(failed)
	if failedType != "ip" || failedIdentity != "ip:192.0.2.15" {
		t.Fatalf("failed credential identity = %q (%q)", failedIdentity, failedType)
	}
}

func TestInMemoryRateLimiterBoundsClientStateWithLRUEviction(t *testing.T) {
	limiter := &InMemoryRateLimiter{maxBuckets: 2}
	for _, key := range []string{"first", "second"} {
		if allowed, _, _, err := limiter.Allow(key, 1, time.Minute); err != nil || !allowed {
			t.Fatalf("initial request for %q: allowed=%t err=%v", key, allowed, err)
		}
	}
	if allowed, _, _, err := limiter.Allow("first", 1, time.Minute); err != nil || allowed {
		t.Fatalf("exhausted first bucket result: allowed=%t err=%v", allowed, err)
	}
	if allowed, _, _, err := limiter.Allow("third", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("new client request: allowed=%t err=%v", allowed, err)
	}
	if len(limiter.buckets) != 2 {
		t.Fatalf("tracked client buckets = %d, want 2", len(limiter.buckets))
	}
	if _, exists := limiter.buckets["first"]; !exists {
		t.Fatal("least recently used bucket was retained instead of the refreshed bucket")
	}
	if _, exists := limiter.buckets["second"]; exists {
		t.Fatal("least recently used bucket was not evicted")
	}
}

func TestInMemoryRateLimiterRecordsCacheMetrics(t *testing.T) {
	recorder := &cacheMetricsRecorder{}
	limiter := &InMemoryRateLimiter{maxBuckets: 1, cacheMetrics: recorder}
	for _, key := range []string{"first", "first", "second"} {
		if _, _, _, err := limiter.Allow(key, 1, time.Minute); err != nil {
			t.Fatalf("allow %q: %v", key, err)
		}
	}
	if recorder.hits != 1 || recorder.misses != 2 || recorder.evictions != 1 || recorder.size != 1 {
		t.Fatalf("cache metrics = %+v", recorder)
	}
}

func TestInMemoryRateLimiterExpiresWindowState(t *testing.T) {
	limiter := &InMemoryRateLimiter{maxBuckets: 2}
	if allowed, _, _, err := limiter.Allow("client", 1, time.Minute); err != nil || !allowed {
		t.Fatalf("initial request: allowed=%t err=%v", allowed, err)
	}
	limiter.cleanupExpired(time.Now().Add(time.Minute))
	if len(limiter.buckets) != 0 {
		t.Fatalf("expired client buckets = %d, want 0", len(limiter.buckets))
	}
}

func TestRateLimitMiddlewareBlocksAnonymousAndKeysUsers(t *testing.T) {
	previous := globalLimiter
	limiter := &InMemoryRateLimiter{buckets: make(map[string]*bucket)}
	globalLimiter = limiter
	t.Cleanup(func() { globalLimiter = previous })
	cfg := &config.Config{RateLimit: config.RateLimitConfig{Requests: 2, AnonymousLimit: 1, Window: time.Minute}}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	observer := &rateLimitRecorder{}
	handler := RateLimit(cfg, observer)(next)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.1:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("X-RateLimit-Limit") != "1" || response.Header().Get("X-RateLimit-Remaining") != "0" {
		t.Fatalf("first anonymous request headers incorrect: %d %v", response.Code, response.Header())
	}
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "192.0.2.1:1234"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("exhausted anonymous limit was not rejected: %d %v", response.Code, response.Header())
	}

	userRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	userRequest = userRequest.WithContext(context.WithValue(userRequest.Context(), UserContextKey, &model.User{Base: model.Base{ID: 42}}))
	userResponse := httptest.NewRecorder()
	handler.ServeHTTP(userResponse, userRequest)
	if userResponse.Code != http.StatusNoContent || userResponse.Header().Get("X-RateLimit-Limit") != "2" {
		t.Fatalf("user limit was not applied: %d %v", userResponse.Code, userResponse.Header())
	}
	if observer.allowed != 2 || observer.limited != 1 || observer.perIP != 2 || observer.perUser != 1 {
		t.Fatalf("unexpected bounded decision observations: %+v", observer)
	}
	if observer.cacheHits != 1 || observer.cacheMisses != 2 || observer.cacheSize != 2 {
		t.Fatalf("unexpected rate-limit cache observations: %+v", observer)
	}
}

type rateLimitRecorder struct {
	allowed      int
	limited      int
	perIP        int
	perUser      int
	cacheHits    int
	cacheMisses  int
	cacheEvicted int
	cacheSize    int
}

type cacheMetricsRecorder struct {
	hits      int
	misses    int
	evictions int
	size      int
}

func (r *cacheMetricsRecorder) RecordCacheHit(string)      { r.hits++ }
func (r *cacheMetricsRecorder) RecordCacheMiss(string)     { r.misses++ }
func (r *cacheMetricsRecorder) RecordCacheEviction(string) { r.evictions++ }
func (r *cacheMetricsRecorder) SetCacheSize(_ string, size int) {
	r.size = size
}

func (r *rateLimitRecorder) RecordRateLimit(limitType, result string) {
	if limitType == "per_ip" {
		r.perIP++
	}
	if limitType == "per_user" {
		r.perUser++
	}
	if result == "allowed" {
		r.allowed++
	}
	if result == "limited" {
		r.limited++
	}
}

func (r *rateLimitRecorder) RecordCacheHit(string)      { r.cacheHits++ }
func (r *rateLimitRecorder) RecordCacheMiss(string)     { r.cacheMisses++ }
func (r *rateLimitRecorder) RecordCacheEviction(string) { r.cacheEvicted++ }
func (r *rateLimitRecorder) SetCacheSize(_ string, size int) {
	r.cacheSize = size
}
