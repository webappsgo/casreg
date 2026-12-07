package handler

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestOrganizationInviteExpiration(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if got, ok := organizationInviteExpiration(nil, now, 7); !ok || !got.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("default expiration = %v, %v; want seven days", got, ok)
	}
	for _, days := range []int{1, 4, 7, 14, 30} {
		requested := now.Add(time.Duration(days)*24*time.Hour - time.Minute)
		if got, ok := organizationInviteExpiration(&requested, now, 7); !ok || !got.Equal(requested) {
			t.Errorf("%d-day expiration = %v, %v", days, got, ok)
		}
	}
	for _, requested := range []time.Time{now, now.Add(31 * 24 * time.Hour)} {
		if _, ok := organizationInviteExpiration(&requested, now, 7); ok {
			t.Errorf("expiration %v should be rejected", requested)
		}
	}
}

func TestOrganizationSessionPagination(t *testing.T) {
	for _, test := range []struct {
		query         string
		page, perPage int
		valid         bool
	}{
		{query: "", page: 1, perPage: 25, valid: true},
		{query: "page=3&per_page=100", page: 3, perPage: 100, valid: true},
		{query: "page=0", valid: false},
		{query: "per_page=101", valid: false},
	} {
		r := httptest.NewRequest("GET", "/?"+test.query, nil)
		page, perPage, valid := organizationSessionPagination(r)
		if valid != test.valid || (valid && (page != test.page || perPage != test.perPage)) {
			t.Errorf("pagination for %q = (%d, %d, %t)", test.query, page, perPage, valid)
		}
	}
}

func TestOrganizationTokenExpiration(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	for _, expiration := range []string{"", "7d", "1m", "6m", "1y"} {
		if _, ok := organizationTokenExpiration(nil, organizationTokenRequest{ExpiresIn: expiration}, now); !ok {
			t.Errorf("preset %q should be accepted", expiration)
		}
	}
	if _, ok := organizationTokenExpiration(nil, organizationTokenRequest{ExpiresIn: "never"}, now); ok {
		t.Error("unbounded token expiration should be rejected by the configured maximum")
	}
	tooLate := now.AddDate(1, 0, 1)
	if _, ok := organizationTokenExpiration(nil, organizationTokenRequest{ExpiresIn: "custom", ExpiresAt: &tooLate}, now); ok {
		t.Error("custom expiration beyond one year should be rejected")
	}
	custom := now.Add(24 * time.Hour)
	if got, ok := organizationTokenExpiration(nil, organizationTokenRequest{ExpiresIn: "custom", ExpiresAt: &custom}, now); !ok || got == nil || !got.Equal(custom) {
		t.Error("valid custom expiration should be accepted")
	}
}
