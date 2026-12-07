package middleware

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
)

// RateLimiter interface for different rate limiting backends
type RateLimiter interface {
	Allow(key string, limit int, window time.Duration) (bool, int, time.Time, error)
}

// RateLimitObserver records decisions without exposing client identifiers.
type RateLimitObserver interface {
	RecordRateLimit(clientType, result string)
}

type CacheMetricsObserver interface {
	RecordCacheHit(cacheName string)
	RecordCacheMiss(cacheName string)
	RecordCacheEviction(cacheName string)
	SetCacheSize(cacheName string, size int)
}

// InMemoryRateLimiter implements rate limiting using in-memory storage
type InMemoryRateLimiter struct {
	mu           sync.Mutex
	buckets      map[string]*bucket
	lru          *list.List
	maxBuckets   int
	cacheMetrics CacheMetricsObserver
}

type bucket struct {
	tokens     int
	lastRefill time.Time
	limit      int
	window     time.Duration
	element    *list.Element
	events     []time.Time
}

const maxInMemoryRateLimitBuckets = 10000

var rateLimitSequence atomic.Uint64

func NewInMemoryRateLimiter() *InMemoryRateLimiter {
	limiter := &InMemoryRateLimiter{
		buckets:    make(map[string]*bucket),
		lru:        list.New(),
		maxBuckets: maxInMemoryRateLimitBuckets,
	}

	// Start cleanup goroutine to remove old buckets
	go limiter.cleanup()

	return limiter
}

func (rl *InMemoryRateLimiter) SetCacheMetricsObserver(observer CacheMetricsObserver) {
	rl.mu.Lock()
	rl.cacheMetrics = observer
	if observer != nil {
		observer.SetCacheSize("rate_limit", len(rl.buckets))
	}
	rl.mu.Unlock()
}

func (rl *InMemoryRateLimiter) Allow(key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	rl.initialize()

	// Get or create bucket
	b, exists := rl.buckets[key]
	if !exists {
		if rl.cacheMetrics != nil {
			rl.cacheMetrics.RecordCacheMiss("rate_limit")
		}
		for len(rl.buckets) >= rl.maxBuckets {
			rl.evictOldest()
		}
		b = &bucket{
			tokens:     limit,
			lastRefill: now,
			limit:      limit,
			window:     window,
		}
		b.element = rl.lru.PushFront(key)
		rl.buckets[key] = b
		if rl.cacheMetrics != nil {
			rl.cacheMetrics.SetCacheSize("rate_limit", len(rl.buckets))
		}
	} else {
		if rl.cacheMetrics != nil {
			rl.cacheMetrics.RecordCacheHit("rate_limit")
		}
		rl.lru.MoveToFront(b.element)
	}

	// Refill tokens if window has passed
	if now.Sub(b.lastRefill) >= b.window {
		b.tokens = b.limit
		b.lastRefill = now
	}

	// Check if request is allowed
	if b.tokens > 0 {
		b.tokens--
		resetAt := b.lastRefill.Add(b.window)
		return true, b.tokens, resetAt, nil
	}

	resetAt := b.lastRefill.Add(b.window)
	return false, 0, resetAt, nil
}

// AllowSliding applies a bounded sliding-window request budget.
func (rl *InMemoryRateLimiter) AllowSliding(key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.initialize()
	now := time.Now()
	entry, exists := rl.buckets[key]
	if !exists {
		if rl.cacheMetrics != nil {
			rl.cacheMetrics.RecordCacheMiss("rate_limit")
		}
		for len(rl.buckets) >= rl.maxBuckets {
			rl.evictOldest()
		}
		entry = &bucket{limit: limit, window: window, lastRefill: now}
		entry.element = rl.lru.PushFront(key)
		rl.buckets[key] = entry
		if rl.cacheMetrics != nil {
			rl.cacheMetrics.SetCacheSize("rate_limit", len(rl.buckets))
		}
	} else {
		if rl.cacheMetrics != nil {
			rl.cacheMetrics.RecordCacheHit("rate_limit")
		}
		rl.lru.MoveToFront(entry.element)
	}
	entry.limit, entry.window = limit, window
	cutoff := now.Add(-window)
	first := 0
	for first < len(entry.events) && !entry.events[first].After(cutoff) {
		first++
	}
	if first > 0 {
		entry.events = append([]time.Time(nil), entry.events[first:]...)
	}
	if len(entry.events) >= limit {
		resetAt := entry.events[0].Add(window)
		return false, 0, resetAt, nil
	}
	entry.events = append(entry.events, now)
	entry.lastRefill = now
	return true, limit - len(entry.events), entry.events[0].Add(window), nil
}

func (rl *InMemoryRateLimiter) cleanup() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		rl.cleanupExpired(time.Now())
	}
}

func (rl *InMemoryRateLimiter) cleanupExpired(now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	removed := false
	for key, b := range rl.buckets {
		if !now.Before(b.lastRefill.Add(b.window)) {
			delete(rl.buckets, key)
			rl.lru.Remove(b.element)
			removed = true
		}
	}
	if removed && rl.cacheMetrics != nil {
		rl.cacheMetrics.SetCacheSize("rate_limit", len(rl.buckets))
	}
}

func (rl *InMemoryRateLimiter) initialize() {
	if rl.buckets == nil {
		rl.buckets = make(map[string]*bucket)
	}
	if rl.lru == nil {
		rl.lru = list.New()
		for key, b := range rl.buckets {
			b.element = rl.lru.PushBack(key)
		}
	}
	if rl.maxBuckets <= 0 {
		rl.maxBuckets = maxInMemoryRateLimitBuckets
	}
}

func (rl *InMemoryRateLimiter) evictOldest() {
	oldest := rl.lru.Back()
	if oldest == nil {
		return
	}
	key, ok := oldest.Value.(string)
	if !ok {
		rl.lru.Remove(oldest)
		return
	}
	delete(rl.buckets, key)
	rl.lru.Remove(oldest)
	if rl.cacheMetrics != nil {
		rl.cacheMetrics.RecordCacheEviction("rate_limit")
	}
}

// RedisRateLimiter implements rate limiting using Redis
type RedisRateLimiter struct {
	client       redis.UniversalClient
	prefix       string
	metricsMu    sync.RWMutex
	cacheMetrics CacheMetricsObserver
}

func (rl *RedisRateLimiter) SetCacheMetricsObserver(observer CacheMetricsObserver) {
	rl.metricsMu.Lock()
	rl.cacheMetrics = observer
	rl.metricsMu.Unlock()
}

func (rl *RedisRateLimiter) recordCacheEvent(hit bool) {
	rl.metricsMu.RLock()
	observer := rl.cacheMetrics
	rl.metricsMu.RUnlock()
	if observer == nil {
		return
	}
	if hit {
		observer.RecordCacheHit("rate_limit_redis")
	} else {
		observer.RecordCacheMiss("rate_limit_redis")
	}
}

func NewRedisRateLimiter(cfg *config.Config) (*RedisRateLimiter, error) {
	client, err := NewConfiguredRedisClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("redis configuration failed: %w", err)
	}

	// Test connection
	timeout := cfg.Redis.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redis connection failed: %w", err)
	}

	return &RedisRateLimiter{client: client, prefix: cfg.Redis.Prefix}, nil
}

func (rl *RedisRateLimiter) key(key string) string {
	return rl.prefix + "ratelimit:" + key
}

func (rl *RedisRateLimiter) Allow(key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	ctx := context.Background()
	rateLimitKey := rl.key(key)

	// Use Redis transaction to atomically check and decrement
	pipe := rl.client.Pipeline()

	// Get current count
	countCmd := pipe.Get(ctx, rateLimitKey)

	// Set expiry
	pipe.Expire(ctx, rateLimitKey, window)

	_, err := pipe.Exec(ctx)

	var count int
	if err == redis.Nil {
		rl.recordCacheEvent(false)
		// Key doesn't exist, initialize it
		count = 0
	} else if err != nil {
		return false, 0, time.Time{}, fmt.Errorf("redis error: %w", err)
	} else {
		rl.recordCacheEvent(true)
		count, err = strconv.Atoi(countCmd.Val())
		if err != nil {
			count = 0
		}
	}

	// Check if limit exceeded
	if count >= limit {
		ttl := rl.client.TTL(ctx, rateLimitKey).Val()
		resetAt := time.Now().Add(ttl)
		return false, 0, resetAt, nil
	}

	// Increment counter
	newCount := rl.client.Incr(ctx, rateLimitKey).Val()

	// Set expiry if this is the first request
	if newCount == 1 {
		rl.client.Expire(ctx, rateLimitKey, window)
	}

	ttl := rl.client.TTL(ctx, rateLimitKey).Val()
	resetAt := time.Now().Add(ttl)
	remaining := limit - int(newCount)

	return true, remaining, resetAt, nil
}

// AllowSliding atomically applies a sorted-set sliding window in Redis.
func (rl *RedisRateLimiter) AllowSliding(key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	now := time.Now().UnixMilli()
	cutoff := now - window.Milliseconds()
	member := strconv.FormatInt(now, 10) + ":" + strconv.FormatUint(rateLimitSequence.Add(1), 10)
	script := redis.NewScript(`
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
local count = redis.call('ZCARD', KEYS[1])
if count >= tonumber(ARGV[2]) then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
  return {0, count, oldest[2]}
end
redis.call('ZADD', KEYS[1], ARGV[3], ARGV[4])
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return {1, count + 1, ARGV[3]}
`)
	result, err := script.Run(context.Background(), rl.client, []string{rl.key(key)}, cutoff, limit, now, member, window.Milliseconds()).Result()
	if err != nil {
		return false, 0, time.Time{}, fmt.Errorf("redis sliding rate limit: %w", err)
	}
	values, ok := result.([]any)
	if !ok || len(values) != 3 {
		return false, 0, time.Time{}, errors.New("redis sliding rate limit returned an invalid result")
	}
	allowed, _ := strconv.ParseInt(fmt.Sprint(values[0]), 10, 64)
	count, _ := strconv.ParseInt(fmt.Sprint(values[1]), 10, 64)
	first, _ := strconv.ParseInt(fmt.Sprint(values[2]), 10, 64)
	resetAt := time.UnixMilli(first).Add(window)
	remaining := limit - int(count)
	if remaining < 0 {
		remaining = 0
	}
	return allowed == 1, remaining, resetAt, nil
}

// Global rate limiter instance
var globalLimiter RateLimiter
var fallbackRateLimiterOnce sync.Once
var fallbackRateLimiter RateLimiter

// RateLimit middleware applies rate limiting to requests
func RateLimit(cfg *config.Config, observers ...RateLimitObserver) func(http.Handler) http.Handler {
	var observer RateLimitObserver
	if len(observers) > 0 {
		observer = observers[0]
	}
	// Initialize rate limiter on first use
	if globalLimiter == nil {
		if cfg.Redis.Enabled {
			limiter, err := NewRedisRateLimiter(cfg)
			if err != nil {
				logrus.WithError(err).Warn("Failed to initialize Redis rate limiter, falling back to in-memory")
				globalLimiter = NewInMemoryRateLimiter()
			} else {
				globalLimiter = limiter
				logrus.Info("Redis rate limiter initialized")
			}
		} else {
			globalLimiter = NewInMemoryRateLimiter()
			logrus.Info("In-memory rate limiter initialized")
		}
	}
	if cacheObserver, ok := observer.(CacheMetricsObserver); ok {
		if limiter, ok := globalLimiter.(interface {
			SetCacheMetricsObserver(CacheMetricsObserver)
		}); ok {
			limiter.SetCacheMetricsObserver(cacheObserver)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if IsAllowlisted(r.Context()) {
				next.ServeHTTP(w, r)
				return
			}
			identity, identityType := rateLimitIdentity(r)
			className, class := configuredRateLimit(cfg, r)
			metricLimitType := "global"
			switch identityType {
			case "ip":
				metricLimitType = "per_ip"
			case "user", "admin", "token":
				metricLimitType = "per_user"
			}
			if class.Requests <= 0 || class.Window <= 0 {
				class = config.RateLimitClassConfig{Requests: cfg.RateLimit.AnonymousLimit, Window: cfg.RateLimit.Window}
				if cfg.RateLimit.Requests > 0 && identityType != "ip" {
					class.Requests = cfg.RateLimit.Requests
				}
			}
			allowed, remaining, resetAt, err := allowConfiguredRate(globalLimiter, identity+":"+className, class.Requests, class.Window)
			if err != nil {
				logrus.WithError(err).Error("Rate limiter unavailable")
				if observer != nil {
					observer.RecordRateLimit(metricLimitType, "limited")
				}
				rateLimitUnavailable(w)
				return
			}
			limit, finalReset := class.Requests, resetAt
			if cfg.RateLimit.GlobalBurst > 0 {
				burstAllowed, burstRemaining, burstReset, burstErr := allowConfiguredRate(globalLimiter, identity+":global-burst", cfg.RateLimit.GlobalBurst, time.Minute)
				if burstErr != nil {
					logrus.WithError(burstErr).Error("Global rate limiter unavailable")
					rateLimitUnavailable(w)
					return
				}
				if !burstAllowed {
					allowed, remaining, finalReset, limit = false, burstRemaining, burstReset, cfg.RateLimit.GlobalBurst
				}
			}
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(finalReset.Unix(), 10))
			if !allowed {
				if observer != nil {
					observer.RecordRateLimit(metricLimitType, "limited")
				}
				retryAfter := int(time.Until(finalReset).Seconds())
				if retryAfter < 1 {
					retryAfter = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				writeRateLimitError(w)
				return
			}
			if observer != nil {
				observer.RecordRateLimit(metricLimitType, "allowed")
			}
			next.ServeHTTP(w, r)
		})
	}
}

func configuredRateLimit(cfg *config.Config, r *http.Request) (string, config.RateLimitClassConfig) {
	path := strings.TrimPrefix(r.URL.Path, "/api/"+cfg.Server.APIVersion)
	if path == "/healthz" || path == "/server/healthz" || strings.HasSuffix(path, "/healthz") {
		return "health", cfg.RateLimit.Health
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return "read", cfg.RateLimit.Read
	}
	if strings.Contains(path, "/auth/login") {
		return "auth_login", cfg.RateLimit.Auth.Login
	}
	if strings.Contains(path, "/auth/password-reset") || strings.Contains(path, "/auth/reset") {
		return "auth_password_reset", cfg.RateLimit.Auth.PasswordReset
	}
	if strings.Contains(path, "/auth/register") || strings.Contains(path, "/users/register") {
		return "auth_registration", cfg.RateLimit.Auth.Registration
	}
	if strings.Contains(path, "/upload") || strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		return "file_upload", cfg.RateLimit.FileUpload
	}
	if strings.Contains(path, "/tokens") && (r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodDelete) || strings.HasSuffix(path, "/restore") {
		return "strict", cfg.RateLimit.Strict
	}
	return "write", cfg.RateLimit.Write
}

func rateLimitIdentity(r *http.Request) (string, string) {
	user := GetUserFromContext(r.Context())
	admin := GetServerAdminFromContext(r.Context())
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		// Only a credential that has already authenticated receives a token
		// bucket. Invalid, expired, or revoked credentials stay per-IP.
		if user != nil || admin != nil {
			digest := sha256.Sum256([]byte(parts[1]))
			return "token:" + hex.EncodeToString(digest[:]), "token"
		}
		return clientIPIdentity(r), "ip"
	}
	if user != nil {
		return fmt.Sprintf("user:%d", user.ID), "user"
	}
	if admin != nil {
		return fmt.Sprintf("admin:%d", admin.ID), "admin"
	}
	return clientIPIdentity(r), "ip"
}

func clientIPIdentity(r *http.Request) string {
	if realIP := r.Context().Value(clientIPContextKey{}); realIP != nil {
		if ip, ok := realIP.(string); ok && ip != "" {
			return "ip:" + ip
		}
	}
	ip := r.RemoteAddr
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	return "ip:" + ip
}

func allowConfiguredRate(limiter RateLimiter, key string, limit int, window time.Duration) (bool, int, time.Time, error) {
	if sliding, ok := limiter.(interface {
		AllowSliding(string, int, time.Duration) (bool, int, time.Time, error)
	}); ok {
		allowed, remaining, reset, err := sliding.AllowSliding(key, limit, window)
		if err == nil {
			return allowed, remaining, reset, nil
		}
		fallbackRateLimiterOnce.Do(func() { fallbackRateLimiter = NewInMemoryRateLimiter() })
		if fallback, ok := fallbackRateLimiter.(interface {
			AllowSliding(string, int, time.Duration) (bool, int, time.Time, error)
		}); ok {
			return fallback.AllowSliding(key, limit, window)
		}
		return false, 0, time.Time{}, err
	}
	return limiter.Allow(key, limit, window)
}

func rateLimitUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "RATE_LIMITER_UNAVAILABLE", "message": "Rate limiter is unavailable"})
}

func writeRateLimitError(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "RATE_LIMITED", "message": "Too many requests"})
}
