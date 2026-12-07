package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

func TestSupportRateLimitUsesPeerAndUserIdentityAndHonorsDisabledLimits(t *testing.T) {
	resetSupportRateWindows(t)
	makeRequest := func(remote string, user *model.User) *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/support", nil)
		request.RemoteAddr = remote
		if user != nil {
			request = request.WithContext(context.WithValue(request.Context(), middleware.UserContextKey, user))
		}
		return request
	}
	if supportRateLimited(nil, makeRequest("192.0.2.1:1000", nil), "guest", 0, time.Minute) {
		t.Fatal("zero limit rejected a request")
	}
	if supportRateLimited(nil, makeRequest("192.0.2.1:1000", nil), "guest", 1, 0) {
		t.Fatal("zero window rejected a request")
	}
	if supportRateLimited(nil, makeRequest("192.0.2.1:1000", nil), "guest", 1, time.Minute) {
		t.Fatal("first guest request was rate limited")
	}
	if !supportRateLimited(nil, makeRequest("192.0.2.1:2000", nil), "guest", 1, time.Minute) {
		t.Fatal("same peer was not rate limited across source ports")
	}
	if supportRateLimited(nil, makeRequest("192.0.2.2:1000", nil), "guest", 1, time.Minute) {
		t.Fatal("different peer shared the guest rate bucket")
	}
	user := &model.User{Base: model.Base{ID: 27}, Role: model.RoleUser}
	if supportRateLimited(nil, makeRequest("192.0.2.3:1000", user), "user", 1, time.Minute) {
		t.Fatal("first user request was rate limited")
	}
	if !supportRateLimited(nil, makeRequest("192.0.2.4:1000", user), "user", 1, time.Minute) {
		t.Fatal("same account did not share its rate bucket across IPs")
	}
}

func TestSupportRateLimitBoundsStoredBuckets(t *testing.T) {
	resetSupportRateWindows(t)
	now := time.Now().UTC()
	supportRateWindows.Lock()
	for index := 0; index < 10000; index++ {
		supportRateWindows.values[strings.Repeat("x", index%32+1)+string(rune(index+1))] = supportRateWindow{started: now, count: 1}
	}
	supportRateWindows.Unlock()
	request := httptest.NewRequest(http.MethodPost, "/support", nil)
	request.RemoteAddr = "192.0.2.30:1234"
	if supportRateLimited(nil, request, "bounded", 2, time.Minute) {
		t.Fatal("request was unexpectedly rate limited")
	}
	supportRateWindows.Lock()
	defer supportRateWindows.Unlock()
	if len(supportRateWindows.values) != 1 {
		t.Fatalf("rate-limit buckets = %d, want bounded reset to 1", len(supportRateWindows.values))
	}
}

func TestSupportAttachmentAllowlistAndSizeLimits(t *testing.T) {
	if !supportAttachmentAllowed(nil, "application/x-test", "file.bin") {
		t.Fatal("unset attachment policy should retain the default allow behavior")
	}
	cfg := &config.Config{Support: config.SupportConfig{
		AllowedAttachmentTypes: []string{" image/png ", "text/*", ".zip"},
		MaxAttachmentMB:        40,
		RateLimit: config.SupportRateLimitConfig{
			GuestFileUploadMB: 4,
			UserFileUploadMB:  8,
		},
	}}
	for _, test := range []struct {
		mediaType string
		name      string
		want      bool
	}{
		{"IMAGE/PNG; charset=binary", "image.bin", true},
		{"text/plain", "notes.txt", true},
		{"application/zip", "bundle.ZIP", true},
		{"image/jpeg", "photo.jpg", false},
		{"application/zip", "bundle.tar", false},
	} {
		if got := supportAttachmentAllowed(cfg, test.mediaType, test.name); got != test.want {
			t.Errorf("supportAttachmentAllowed(%q, %q) = %t, want %t", test.mediaType, test.name, got, test.want)
		}
	}
	if got := supportAttachmentSizeLimit(nil, nil); got != 25<<20 {
		t.Fatalf("nil configuration limit = %d, want 25 MiB", got)
	}
	if got := supportAttachmentSizeLimit(cfg, nil); got != 4<<20 {
		t.Fatalf("guest limit = %d, want 4 MiB", got)
	}
	if got := supportAttachmentSizeLimit(cfg, &model.User{Role: model.RoleUser}); got != 8<<20 {
		t.Fatalf("user limit = %d, want 8 MiB", got)
	}
	if got := supportAttachmentSizeLimit(cfg, &model.User{Role: model.RoleSupport}); got != 40<<20 {
		t.Fatalf("support agent limit = %d, want 40 MiB", got)
	}
	cfg.Support.MaxAttachmentMB = 1500
	if got := supportAttachmentSizeLimit(cfg, &model.User{Role: model.RoleAdmin}); got != 1024<<20 {
		t.Fatalf("maximum limit = %d, want 1024 MiB", got)
	}
	cfg.Support.MaxAttachmentMB = 0
	cfg.Support.RateLimit.GuestFileUploadMB = 0
	if got := supportAttachmentSizeLimit(cfg, nil); got != 25<<20 {
		t.Fatalf("non-positive limit fallback = %d, want 25 MiB", got)
	}
}

func TestSupportBusinessHoursTimezoneAndBoundaries(t *testing.T) {
	hours := config.SupportBusinessHoursConfig{Timezone: "UTC", WeekdayStart: "09:00", WeekdayEnd: "17:00"}
	for _, test := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"opening boundary", time.Date(2026, time.January, 7, 9, 0, 0, 0, time.UTC), true},
		{"before opening", time.Date(2026, time.January, 7, 8, 59, 0, 0, time.UTC), false},
		{"closing boundary", time.Date(2026, time.January, 7, 17, 0, 0, 0, time.UTC), false},
		{"weekend", time.Date(2026, time.January, 10, 15, 0, 0, 0, time.UTC), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := supportWithinBusinessHours(hours, test.now); got != test.want {
				t.Fatalf("supportWithinBusinessHours() = %t, want %t", got, test.want)
			}
		})
	}
	hours.Weekend = true
	if !supportWithinBusinessHours(hours, time.Date(2026, time.January, 10, 15, 0, 0, 0, time.UTC)) {
		t.Fatal("weekend-enabled business hours rejected an in-range Saturday")
	}
	if _, err := time.LoadLocation("America/New_York"); err == nil {
		hours.Weekend = false
		hours.Timezone = "America/New_York"
		if !supportWithinBusinessHours(hours, time.Date(2026, time.January, 7, 14, 0, 0, 0, time.UTC)) {
			t.Fatal("business hours did not convert the request time into the configured timezone")
		}
	}
	hours.Timezone, hours.WeekdayStart, hours.WeekdayEnd = "invalid/timezone", "bad", "also-bad"
	if supportWithinBusinessHours(hours, time.Date(2026, time.January, 7, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("invalid business-hour boundaries were accepted")
	}
}

func resetSupportRateWindows(t *testing.T) {
	t.Helper()
	supportRateWindows.Lock()
	previous := supportRateWindows.values
	supportRateWindows.values = make(map[string]supportRateWindow)
	supportRateWindows.Unlock()
	t.Cleanup(func() {
		supportRateWindows.Lock()
		supportRateWindows.values = previous
		supportRateWindows.Unlock()
	})
}
