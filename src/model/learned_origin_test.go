package model

import (
	"fmt"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestNormalizeLearnedOriginHost(t *testing.T) {
	for input, want := range map[string]string{
		" EXAMPLE.COM. ":   "example.com",
		"Example.com:443":  "example.com",
		"Example.com:8443": "example.com:8443",
		"www.example.com":  "www.example.com",
	} {
		got, err := NormalizeLearnedOriginHost(input)
		if err != nil || got != want {
			t.Errorf("NormalizeLearnedOriginHost(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"", "127.0.0.1", "[::1]", "user@example.com", "example.com/path", "example.com:0", "example.com:65536", "bad..example.com"} {
		if got, err := NormalizeLearnedOriginHost(input); err == nil {
			t.Errorf("NormalizeLearnedOriginHost(%q) = %q, want error", input, got)
		}
	}
}

func TestLearnedOriginRecordThrottleRetentionAndLimit(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:learned-origin-test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&LearnedOrigin{}); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	created, err := RecordLearnedOrigin(db, "WWW.Example.com.", base, "https")
	if err != nil || !created {
		t.Fatalf("initial record created=%t error=%v", created, err)
	}
	created, err = RecordLearnedOrigin(db, "www.example.com", base.Add(30*time.Second), "https")
	if err != nil || created {
		t.Fatalf("throttled record created=%t error=%v", created, err)
	}
	created, err = RecordLearnedOrigin(db, "www.example.com", base.Add(90*time.Second), "https")
	if err != nil || created {
		t.Fatalf("refreshed record created=%t error=%v", created, err)
	}
	var origin LearnedOrigin
	if err := db.First(&origin, "host = ?", "www.example.com").Error; err != nil {
		t.Fatal(err)
	}
	if origin.FirstSeen != base.Unix() || origin.ObservedAt != base.Add(90*time.Second).Unix() || origin.Source != "trusted_proxy" || origin.Scheme != "https" {
		t.Fatalf("stored learned origin = %+v", origin)
	}
	if created, err := RecordLearnedOrigin(db, "www.example.com", base.Add(91*time.Second), "http"); err != nil || created {
		t.Fatalf("scheme refresh created=%t error=%v", created, err)
	}
	if err := db.First(&origin, "host = ?", "www.example.com").Error; err != nil {
		t.Fatal(err)
	}
	if origin.Scheme != "http" || origin.ObservedAt != base.Add(91*time.Second).Unix() {
		t.Fatalf("updated learned origin scheme = %+v", origin)
	}
	if created, err := RecordLearnedOrigin(db, "192.0.2.4", base); err == nil || created {
		t.Fatalf("IP origin created=%t error=%v", created, err)
	}
	if err := db.Create(&LearnedOrigin{Host: "old.example.com", FirstSeen: base.Add(-31 * 24 * time.Hour).Unix(), ObservedAt: base.Add(-31 * 24 * time.Hour).Unix(), Source: "trusted_proxy"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := PruneLearnedOrigins(db, base); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Model(&LearnedOrigin{}).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("retention cleanup count=%d error=%v", count, err)
	}
	for i := 0; i < learnedOriginLimit+1; i++ {
		host := fmt.Sprintf("node-%d.example.com", i)
		stamp := base.Add(time.Duration(i+1) * time.Second).Unix()
		if err := db.Create(&LearnedOrigin{Host: host, FirstSeen: stamp, ObservedAt: stamp, Source: "trusted_proxy"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := PruneLearnedOrigins(db, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var origins []LearnedOrigin
	if err := db.Find(&origins).Error; err != nil || len(origins) != learnedOriginLimit {
		t.Fatalf("bounded origin count=%d error=%v", len(origins), err)
	}
}
