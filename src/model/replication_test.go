package model

import (
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestReplicationRuleValidationAndPersistence(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&ReplicationRule{}); err != nil {
		t.Fatal(err)
	}
	rule := ReplicationRule{Name: "nightly", Source: "local:library", Destination: "https://registry.example.com", Trigger: "schedule", Enabled: true}
	if err := SaveReplicationRule(db, &rule); err != nil {
		t.Fatal(err)
	}
	if rule.ID == 0 || rule.FilterPattern != ".*" || rule.LastRunState != "never" {
		t.Fatalf("unexpected created rule: %+v", rule)
	}
	rule.Enabled = false
	rule.FilterPattern = "team/.+"
	if err := SaveReplicationRule(db, &rule); err != nil {
		t.Fatal(err)
	}
	var saved ReplicationRule
	if err := db.First(&saved, rule.ID).Error; err != nil || saved.Enabled || saved.FilterPattern != "team/.+" || saved.LastRunState != "never" {
		t.Fatalf("updated rule=%+v error=%v", saved, err)
	}
	for _, invalid := range []ReplicationRule{
		{Name: "bad", Source: "http://registry.example.com", Destination: "local:archive", Trigger: "push"},
		{Name: "bad", Source: "local:library", Destination: "local:archive", FilterPattern: "[", Trigger: "push"},
		{Name: "bad", Source: "local:library", Destination: "local:archive", Trigger: "manual"},
	} {
		if err := SaveReplicationRule(db, &invalid); err == nil {
			t.Errorf("invalid replication rule was persisted: %+v", invalid)
		}
	}
}
