package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func TestCleanupRemovedClusterNodeClearsLocalCredentialsAndAudits(t *testing.T) {
	configDir, dataDir := t.TempDir(), t.TempDir()
	databaseURL := strings.Join([]string{"postgres", ":", "/", "/", "user", ":", "password", "@", "example", "/db"}, "")
	redisURL := strings.Join([]string{"redis", ":", "/", "/", "user", ":", "password", "@", "example"}, "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  cluster:\n    enabled: true\n  port: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretsYAML := strings.Join([]string{"server:\n  token: adm_example\n  security:\n    encryption_key: key\n  database:\n    password: password\n    url: ", databaseURL, "\n  metrics:\n    auth:\n      tokens:\n        prometheus: metrics-secret\n  webhooks:\n    signing_secret: webhook-secret\n"}, "")
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte(secretsYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&model.AuditLog{}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		ConfigDir: configDir, DataDir: dataDir,
		Scheduler: config.SchedulerConfig{NodeID: "node-removed"},
		Security:  config.SecurityConfig{JWTSecret: "jwt", OperatorToken: "adm_example", EncryptionKey: "key", CSRFSecret: "csrf"},
		Database:  config.DatabaseConfig{URL: databaseURL, Password: "password", Token: "token"},
		Redis:     config.RedisConfig{URL: redisURL, Password: "password"},
		Storage:   config.StorageConfig{S3AccessKey: "s3-access", S3SecretKey: "s3-secret"},
		SMTP:      config.SMTPConfig{Password: "smtp-secret"},
		Server: config.ServerConfig{
			Metrics:     config.MetricsConfig{PrometheusToken: "metrics-secret"},
			LetsEncrypt: config.LetsEncryptConfig{DNSCredentials: map[string]string{"CF_DNS_API_TOKEN": "dns-secret"}},
		},
		Auth: config.AuthConfig{
			OIDC: config.OIDCProviderFamilyConfig{Providers: []config.OIDCProviderConfig{{ClientSecret: "oidc-secret"}}},
			LDAP: config.LDAPProviderFamilyConfig{Providers: []config.LDAPProviderConfig{{BindPassword: "ldap-secret"}}},
		},
		Contact: config.ContactConfig{General: config.ContactPointConfig{Webhooks: map[string]string{"audit": "webhook-secret"}}},
	}
	state := &MaintenanceState{}
	if err := cleanupRemovedClusterNode(cfg, db, state); err != nil {
		t.Fatal(err)
	}
	if cfg.Security.JWTSecret != "" || cfg.Security.OperatorToken != "" || cfg.Security.EncryptionKey != "" || cfg.Security.CSRFSecret != "" || cfg.Database.URL != "" || cfg.Database.Password != "" || cfg.Database.Token != "" || cfg.Redis.URL != "" || cfg.Redis.Password != "" {
		t.Fatal("removed-node credentials remain in active configuration")
	}
	if cfg.Storage.S3AccessKey != "" || cfg.Storage.S3SecretKey != "" || cfg.SMTP.Password != "" || cfg.Server.Metrics.PrometheusToken != "" || cfg.Server.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != "" || cfg.Auth.OIDC.Providers[0].ClientSecret != "" || cfg.Auth.LDAP.Providers[0].BindPassword != "" || cfg.Contact.General.Webhooks["audit"] != "" {
		t.Fatal("secondary shared credentials remain in active configuration")
	}
	snapshot := state.Snapshot()
	if snapshot.Reason != "cluster_join" {
		t.Fatalf("maintenance state reason = %q", snapshot.Reason)
	}
	var audit model.AuditLog
	if err := db.Where("entity_name = ?", "node-removed").First(&audit).Error; err != nil {
		t.Fatal(err)
	}
	if audit.Description != "cluster.removed_self_cleanup" {
		t.Fatalf("removal audit = %+v", audit)
	}
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"adm_example", "password", "metrics-secret", "webhook-secret"} {
		if strings.Contains(string(secrets), secret) {
			t.Fatalf("local secret file was not rewritten: %q", secrets)
		}
	}
}

func TestCleanupRemovedClusterNodeRejectsMissingContext(t *testing.T) {
	if err := cleanupRemovedClusterNode(nil, nil, nil); err == nil {
		t.Fatal("missing cleanup context was accepted")
	}
	if err := cleanupRemovedClusterNode(&config.Config{}, &gorm.DB{}, nil); err == nil {
		t.Fatal("missing cleanup paths were accepted")
	}
}

func TestClusterBootstrapApplierMaintenanceAndRemovalGuards(t *testing.T) {
	var nilApplier *clusterBootstrapApplier
	if err := nilApplier.RemoveClusterNode(nil, nil); err == nil {
		t.Fatal("nil cluster applier accepted node removal")
	}
	nilApplier.RefuseRequests()
	state := &MaintenanceState{}
	applier := &clusterBootstrapApplier{maintenance: state}
	applier.RefuseRequests()
	if got := state.Snapshot().Reason; got != "cluster_bootstrap" {
		t.Fatalf("bootstrap maintenance reason = %q", got)
	}
	if err := applier.RemoveClusterNode(nil, nil); err == nil {
		t.Fatal("cluster removal without configuration/database was accepted")
	}
}
