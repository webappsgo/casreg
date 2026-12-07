package app

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

func cleanupRemovedClusterNode(cfg *config.Config, db *gorm.DB, state *MaintenanceState) error {
	if cfg == nil || db == nil {
		return errors.New("removed cluster node context is unavailable")
	}
	if state != nil {
		state.Enter("cluster_join", "This node was removed from its cluster and is waiting to rejoin.", time.Now().UTC(), 5*time.Second)
	}
	if err := config.ClearRemovedClusterNode(cfg.ConfigDir, cfg.DataDir); err != nil {
		return err
	}
	clearRemovedNodeSecrets(cfg)
	cfg.Security.JWTSecret = ""
	cfg.Security.OperatorToken = ""
	cfg.Security.EncryptionKey = ""
	cfg.Security.EncryptionKeyVersion = 0
	cfg.Security.CSRFSecret = ""
	cfg.Database.URL = ""
	cfg.Database.Password = ""
	cfg.Database.Token = ""
	cfg.Redis.URL = ""
	cfg.Redis.Password = ""
	metadata, err := json.Marshal(map[string]string{"node_id": cfg.Scheduler.NodeID})
	if err != nil {
		return err
	}
	if err := db.Create(&model.AuditLog{
		Action: model.AuditActionDelete, EntityType: model.AuditEntitySystem,
		EntityName: cfg.Scheduler.NodeID, Description: "cluster.removed_self_cleanup",
		Severity: model.AuditSeverityWarning, Category: model.AuditCategorySystem,
		Source: "cluster", Metadata: string(metadata),
	}).Error; err != nil {
		return err
	}
	logrus.WithField("node_id", cfg.Scheduler.NodeID).Warn("Removed cluster node credentials were cleared; waiting to rejoin")
	return nil
}

func clearRemovedNodeSecrets(cfg *config.Config) {
	if cfg == nil {
		return
	}
	cfg.ClusterAPIKey = ""
	cfg.Database.URL = ""
	cfg.Database.Password = ""
	cfg.Database.Token = ""
	cfg.Redis.URL = ""
	cfg.Redis.Password = ""
	cfg.Server.Metrics.PrometheusToken = ""
	cfg.Server.Metrics.GrafanaToken = ""
	cfg.Server.Metrics.LokiToken = ""
	cfg.Storage.S3AccessKey = ""
	cfg.Storage.S3SecretKey = ""
	cfg.SMTP.Password = ""
	cfg.Backup.EncryptionPassword = ""
	cfg.Data.CVE.APIKey = ""
	cfg.Logs.Remote.Loki.Auth.BearerToken = ""
	cfg.Logs.Remote.Loki.Auth.Username = ""
	cfg.Logs.Remote.Loki.Auth.Password = ""
	cfg.Pages.Contact.CaptchaSecretKey = ""
	cfg.Server.LetsEncrypt.DNSCredentials = map[string]string{}
	for index := range cfg.Auth.OIDC.Providers {
		cfg.Auth.OIDC.Providers[index].ClientSecret = ""
	}
	for index := range cfg.Auth.LDAP.Providers {
		cfg.Auth.LDAP.Providers[index].BindPassword = ""
	}
	for index := range cfg.Auth.SAML.Providers {
		cfg.Auth.SAML.Providers[index].SPPrivateKeyPEM = ""
	}
	for _, point := range []*config.ContactPointConfig{
		&cfg.Contact.Admin, &cfg.Contact.Security, &cfg.Contact.Abuse, &cfg.Contact.General, &cfg.Contact.DPO,
	} {
		point.Webhooks = map[string]string{}
	}
}
