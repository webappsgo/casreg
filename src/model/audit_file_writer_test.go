package model

import (
	"strings"
	"testing"
	"time"
)

func TestNewAuditIDUsesCrockfordULID(t *testing.T) {
	id, err := newAuditID(time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 26 || strings.Trim(id, auditCrockford) != "" || id != strings.ToUpper(id) {
		t.Fatalf("newAuditID() = %q, want 26-character Crockford ULID", id)
	}
}
