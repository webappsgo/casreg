package model

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	driverMySQL "github.com/go-sql-driver/mysql"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	appconfig "github.com/webappsgo/casreg/src/config"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlserver"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

// InitDatabase initializes the database connection
func InitDatabase(cfg *appconfig.Config) (*gorm.DB, error) {
	var dialector gorm.Dialector
	var remoteSQL *sql.DB

	switch cfg.Database.Type {
	case "sqlite":
		databasePath := strings.TrimSpace(cfg.Database.URL)
		if databasePath == "" {
			if cfg.DatabaseDir == "" {
				return nil, fmt.Errorf("database directory is not configured")
			}
			databasePath = filepath.Join(cfg.DatabaseDir, "server.db")
		}
		resolvedPath, err := resolveSQLitePath(databasePath, cfg.DatabaseDir)
		if err != nil {
			return nil, fmt.Errorf("invalid server.database.url: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(resolvedPath), 0o700); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
		dialector = sqlite.Open(resolvedPath)

	case "libsql", "turso":
		if cfg.Scheduler.ClusterMode {
			return nil, fmt.Errorf("libSQL is supported only for a single server instance")
		}
		if strings.TrimSpace(cfg.Database.URL) == "" {
			return nil, fmt.Errorf("libsql driver requires url: use libsql://host or https://host with the token field")
		}
		var err error
		remoteSQL, err = openLibSQL(cfg.Database.URL, cfg.Database.Token)
		if err != nil {
			return nil, err
		}
		dialector = &sqlite.Dialector{Conn: remoteSQL}

	case "postgres":
		dsn := cfg.Database.URL
		if dsn == "" {
			dsn = fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
				cfg.Database.Host,
				cfg.Database.Port,
				cfg.Database.User,
				cfg.Database.Password,
				cfg.Database.Name,
				cfg.Database.SSLMode,
			)
		}
		dialector = postgres.Open(dsn)

	case "mysql":
		dsn := cfg.Database.URL
		if strings.HasPrefix(strings.ToLower(dsn), "mysql://") || strings.HasPrefix(strings.ToLower(dsn), "mariadb://") {
			var err error
			dsn, err = mysqlDSNFromURL(dsn)
			if err != nil {
				return nil, fmt.Errorf("invalid server.database.url; use the URL form")
			}
		}
		if dsn == "" {
			dsn = fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=True&loc=Local",
				cfg.Database.User,
				cfg.Database.Password,
				cfg.Database.Host,
				cfg.Database.Port,
				cfg.Database.Name,
			)
		}
		dialector = mysql.Open(dsn)

	case "sqlserver":
		dsn := cfg.Database.URL
		if strings.HasPrefix(strings.ToLower(dsn), "mssql://") {
			dsn = "sqlserver://" + dsn[len("mssql://"):]
		}
		if dsn == "" {
			dsn = fmt.Sprintf("sqlserver://%s:%s@%s:%d?database=%s",
				cfg.Database.User,
				cfg.Database.Password,
				cfg.Database.Host,
				cfg.Database.Port,
				cfg.Database.Name,
			)
		}
		dialector = sqlserver.Open(dsn)

	default:
		return nil, fmt.Errorf("unsupported database type: %s", cfg.Database.Type)
	}

	gormConfig := &gorm.Config{Logger: newDatabaseLogger(cfg.Server.Debug, os.Stderr)}

	db, err := gorm.Open(dialector, gormConfig)
	if err != nil {
		if remoteSQL != nil {
			_ = remoteSQL.Close()
		}
		return nil, fmt.Errorf("failed to connect to database: %w", err)
	}

	// Configure connection pool
	sqlDB, err := db.DB()
	if err != nil {
		if remoteSQL != nil {
			_ = remoteSQL.Close()
		}
		return nil, fmt.Errorf("failed to get database instance: %w", err)
	}

	sqlDB.SetMaxOpenConns(cfg.Database.PoolSize)
	sqlDB.SetMaxIdleConns(cfg.Database.PoolSize)

	return db.Set("casreg:encryption_key", cfg.Security.EncryptionKey).Session(&gorm.Session{}), nil
}

func newDatabaseLogger(debug bool, output io.Writer) logger.Interface {
	level := logger.Silent
	if debug {
		level = logger.Info
	}
	return logger.New(log.New(output, "\r\n", log.LstdFlags), logger.Config{
		SlowThreshold:             200 * time.Millisecond,
		LogLevel:                  level,
		IgnoreRecordNotFoundError: true,
		ParameterizedQueries:      true,
		Colorful:                  false,
	})
}

func resolveSQLitePath(configuredPath, databaseDir string) (string, error) {
	configuredPath = strings.TrimSpace(configuredPath)
	if configuredPath == "" {
		return "", fmt.Errorf("path is empty")
	}
	if strings.Contains(configuredPath, "://") && !strings.HasPrefix(strings.ToLower(configuredPath), "file://") {
		return "", fmt.Errorf("SQLite requires a filesystem path or file URL")
	}
	if strings.HasPrefix(strings.ToLower(configuredPath), "file:") {
		parsed, err := url.Parse(configuredPath)
		if err != nil {
			return "", fmt.Errorf("invalid file URL")
		}
		if parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(configuredPath, "#") || parsed.User != nil || parsed.Host != "" && parsed.Host != "localhost" {
			return "", fmt.Errorf("file URLs must not include a query, fragment, credentials, or remote host")
		}
		configuredPath = parsed.Path
		if configuredPath == "" {
			return "", fmt.Errorf("file URL path is empty")
		}
	}
	if !filepath.IsAbs(configuredPath) {
		if databaseDir == "" {
			return "", fmt.Errorf("relative paths require a database directory")
		}
		configuredPath = filepath.Join(databaseDir, configuredPath)
	}
	return filepath.Clean(configuredPath), nil
}

func mysqlDSNFromURL(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" {
		return "", errors.New("invalid MySQL connection URL")
	}
	if parsed.Scheme != "mysql" && parsed.Scheme != "mariadb" {
		return "", errors.New("unsupported MySQL connection URL scheme")
	}
	port := "3306"
	if parsed.Port() != "" {
		port = parsed.Port()
	}
	config := driverMySQL.NewConfig()
	config.Net = "tcp"
	config.Addr = net.JoinHostPort(parsed.Hostname(), port)
	config.DBName = strings.TrimPrefix(parsed.Path, "/")
	config.ParseTime = true
	config.Loc = time.UTC
	if parsed.User != nil {
		config.User = parsed.User.Username()
		config.Passwd, _ = parsed.User.Password()
	}
	query := parsed.Query()
	for _, key := range []string{"tls", "encrypt"} {
		if value := query.Get(key); value != "" {
			enabled, err := appconfig.ParseBool(value, false)
			if err != nil {
				return "", errors.New("invalid MySQL TLS option")
			}
			if enabled {
				config.TLSConfig = "true"
			}
		}
	}
	if value := query.Get("parseTime"); value != "" {
		parsedValue, err := appconfig.ParseBool(value, true)
		if err != nil {
			return "", errors.New("invalid MySQL parseTime option")
		}
		config.ParseTime = parsedValue
	}
	if value := query.Get("loc"); value != "" {
		location, err := time.LoadLocation(value)
		if err != nil {
			return "", errors.New("invalid MySQL loc option")
		}
		config.Loc = location
	}
	config.Params = make(map[string]string)
	for key, values := range query {
		if key == "tls" || key == "encrypt" || key == "parseTime" || key == "loc" {
			continue
		}
		if len(values) > 0 {
			config.Params[key] = values[len(values)-1]
		}
	}
	return config.FormatDSN(), nil
}

// RunMigrations runs database migrations
func RunMigrations(db *gorm.DB) error {
	userRoleIDExisted := db.Migrator().HasColumn(&User{}, "RoleID")
	adminLastActiveExisted := db.Migrator().HasColumn(&AdminSession{}, "LastActive")
	if err := prepareLearnedOriginSchemeMigration(db); err != nil {
		return fmt.Errorf("prepare learned-origin scheme migration: %w", err)
	}
	if err := db.AutoMigrate(
		&AppSecret{},
		&RequestCounter{},
		&CaptchaChallenge{},
		&SecurityReport{},
		&SecurityThanks{},
		&SecurityKeypair{},
		&ServerAdmin{},
		&AdminSession{},
		&PasswordHistory{},
		&ServerSetupProgress{},
		&ServerAdminAPIToken{},
		&ServerRole{},
		&User{},
		&UserPreference{},
		&UserConsent{},
		&PrivacyDataRequest{},
		&PrivacySubject{},
		&PrivacyDeletionOutbox{},
		&UserActivation{},
		&Invite{},
		&EmailVerification{},
		&PasswordReset{},
		&UserActivity{},
		&UserSession{},
		&UserDeletion{},
		&TOTPSecret{},
		&TOTPEnrollment{},
		&TOTPRecoveryKey{},
		&RecoveryKey{},
		&RecoveryAcknowledgement{},
		&Passkey{},
		&WebAuthnChallenge{},
		&ReauthProof{},
		&PasskeyChallenge{},
		&PasskeyAssertionChallenge{},
		&PasskeyReauthProof{},
		&PendingPasskey{},
		&PartialSession{},
		&ExternalAuthTransaction{},
		&ExternalIdentity{},
		&SAMLServiceProviderKey{},
		&SAMLAssertionReplay{},
		&Token{},
		&Organization{},
		&OrganizationMember{},
		&OrganizationInvite{},
		&OrganizationPreference{},
		&OrganizationEmailState{},
		&OrganizationModerationState{},
		&OrganizationCreationCode{},
		&OrganizationSessionReference{},
		&OrganizationToken{},
		&OrganizationAuditEvent{},
		&OrganizationAuditRetention{},
		&OrganizationAuditExport{},
		&Star{},
		&Registry{},
		&ReplicationRule{},
		&IncusImage{},
		&IncusAlias{},
		&IncusOperation{},
		&Repository{},
		&Tag{},
		&PullStat{},
		&Manifest{},
		&Blob{},
		&BlobUpload{},
		&Layer{},
		&StorageGarbageCollection{},
		&Ticket{},
		&TicketComment{},
		&SupportArticle{},
		&SupportAgentProfile{},
		&SupportCannedResponse{},
		&SupportChatSession{},
		&SupportChatMessage{},
		&TicketAttachment{},
		&GuestSupportTicket{},
		&Notification{},
		&AdminNotification{},
		&UpdateCheckState{},
		&Issue{},
		&IssueComment{},
		&IssueLabel{},
		&Quota{},
		&AuditLog{},
		&Breach{},
		&BreachNotification{},
		&ComplianceReport{},
		&BackupRecord{},
		&ScanResult{},
		&Vulnerability{},
		&SignatureVerification{},
		&Webhook{},
		&WebhookDelivery{},
		&ExternalAuthTransaction{},
		&WebAdminSetting{},
		&SchedulerTask{},
		&SchedulerHistory{},
		&LearnedOrigin{},
	); err != nil {
		return err
	}
	if err := migrateLearnedOriginSchemes(db); err != nil {
		return fmt.Errorf("migrate learned-origin schemes: %w", err)
	}
	if err := migrateLegacyPrivacyDataRequests(db); err != nil {
		return fmt.Errorf("migrate legacy privacy requests: %w", err)
	}
	if err := migratePrivacySubjectMappings(db); err != nil {
		return fmt.Errorf("migrate privacy subject mappings: %w", err)
	}
	if err := dropRegistryOwnerForeignKeys(db); err != nil {
		return fmt.Errorf("remove polymorphic registry owner constraints: %w", err)
	}
	if !adminLastActiveExisted {
		if err := db.Model(&AdminSession{}).Where("1 = 1").UpdateColumn("last_active", gorm.Expr("created_at")).Error; err != nil {
			return fmt.Errorf("backfill administrator session activity time: %w", err)
		}
	}
	if err := migrateLegacyTOTPSecrets(db); err != nil {
		return fmt.Errorf("migrate legacy TOTP secrets: %w", err)
	}
	if err := migrateLegacyRecoveryKeys(db); err != nil {
		return fmt.Errorf("migrate legacy recovery keys: %w", err)
	}
	if err := migrateLegacyWebAuthnState(db); err != nil {
		return fmt.Errorf("migrate legacy WebAuthn state: %w", err)
	}
	if err := SeedBuiltInServerRoles(db); err != nil {
		return fmt.Errorf("seed built-in user roles: %w", err)
	}
	if !userRoleIDExisted {
		if err := migrateUserRoleIDs(db); err != nil {
			return err
		}
	}
	if err := MigrateIPSecurity(db); err != nil {
		return err
	}
	if err := MigrateClusterNodes(db); err != nil {
		return err
	}
	if err := MigrateClusterSecrets(db); err != nil {
		return err
	}
	if err := migrateLegacyUserNotifications(db); err != nil {
		return err
	}
	if err := db.Model(&Token{}).Where("prefix = '' OR prefix IS NULL").Update("prefix", "unknown_").Error; err != nil {
		return err
	}
	if err := migrateIncusAliasScope(db); err != nil {
		return err
	}
	return seedGlobalRegistries(db)
}

func dropRegistryOwnerForeignKeys(db *gorm.DB) error {
	for _, constraint := range []string{"fk_users_registries", "fk_organizations_registries"} {
		if db.Migrator().HasConstraint(&Registry{}, constraint) {
			if err := db.Migrator().DropConstraint(&Registry{}, constraint); err != nil {
				return fmt.Errorf("drop %s: %w", constraint, err)
			}
		}
	}
	return nil
}

func migrateLearnedOriginSchemes(db *gorm.DB) error {
	if err := db.Model(&LearnedOrigin{}).Where("scheme IS NULL OR scheme = ''").Update("scheme", "https").Error; err != nil {
		return err
	}
	if !db.Migrator().HasConstraint(&LearnedOrigin{}, "chk_learned_origins_scheme") {
		return db.Migrator().CreateConstraint(&LearnedOrigin{}, "Scheme")
	}
	return nil
}

func prepareLearnedOriginSchemeMigration(db *gorm.DB) error {
	if !db.Migrator().HasTable(&LearnedOrigin{}) || !db.Migrator().HasColumn(&LearnedOrigin{}, "Scheme") {
		return nil
	}
	return db.Model(&LearnedOrigin{}).Where("scheme IS NULL OR scheme = ''").Update("scheme", "https").Error
}

func migratePrivacySubjectMappings(db *gorm.DB) error {
	var requests []PrivacyDataRequest
	if err := db.Where("user_id > ? AND subject_ref <> ''", 0).Order("created_at ASC, id ASC").Find(&requests).Error; err != nil {
		return err
	}
	seen := make(map[uint]struct{}, len(requests))
	for _, request := range requests {
		if _, ok := seen[request.UserID]; !ok {
			seen[request.UserID] = struct{}{}
			subject := PrivacySubject{SubjectRef: request.SubjectID, UserID: request.UserID, CreatedAt: request.CreatedAt.UTC().Unix()}
			if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&subject).Error; err != nil {
				return err
			}
			if err := db.Where("user_id = ?", request.UserID).First(&subject).Error; err != nil {
				return err
			}
		}
		var subject PrivacySubject
		if err := db.Where("user_id = ?", request.UserID).First(&subject).Error; err != nil {
			return err
		}
		activeKey := privacyRequestActiveKey(subject.SubjectRef, request.Kind)
		if privacyRequestKeyIsTerminal(request.Status) {
			activeKey = privacyRequestTerminalKey(subject.SubjectRef, request.Kind, request.ID)
		}
		if err := db.Model(&PrivacyDataRequest{}).Where("id = ?", request.ID).Updates(map[string]any{"subject_ref": subject.SubjectRef, "active_key": activeKey}).Error; err != nil {
			return err
		}
	}
	return nil
}

type legacyPrivacyDataRequest struct {
	ID                  string
	UserID              uint
	SubjectID           string
	Kind                string
	Status              string
	CreatedAt           time.Time
	NotBefore           *time.Time
	ClaimedAt           *time.Time
	ClaimedBy           string
	Attempts            int
	CompletedAt         *time.Time
	TerminalAt          *time.Time
	ExportReadyAt       *time.Time
	ExportExpiresAt     *time.Time
	ExportPath          string
	ExportSize          int64
	ErrorCode           string
	CapabilityHash      string
	CapabilityExpiresAt *time.Time
	CapabilityUsedAt    *time.Time
	ActiveKey           *string
}

func (legacyPrivacyDataRequest) TableName() string { return "privacy_data_requests" }

func migrateLegacyPrivacyDataRequests(db *gorm.DB) error {
	if !db.Migrator().HasTable("privacy_data_requests") {
		return nil
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var legacy []legacyPrivacyDataRequest
		if err := tx.Order("created_at ASC, id ASC").Find(&legacy).Error; err != nil {
			return err
		}
		for _, old := range legacy {
			var current PrivacyDataRequest
			if err := tx.Where("id = ?", old.ID).First(&current).Error; err == nil {
				continue
			} else if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			subjectRef := old.SubjectID
			if subjectRef == "" && old.UserID != 0 {
				var err error
				subjectRef, err = privacySubjectForUser(tx, old.UserID, old.CreatedAt)
				if err != nil {
					return err
				}
			}
			if subjectRef == "" {
				subjectRef = uuid.NewString()
			}
			runAfter := old.CreatedAt
			if old.NotBefore != nil {
				runAfter = *old.NotBefore
			}
			finishedAt := old.CompletedAt
			if finishedAt == nil {
				finishedAt = old.TerminalAt
			}
			updatedAt := old.CreatedAt
			if old.ExportReadyAt != nil {
				updatedAt = *old.ExportReadyAt
			}
			activeKey := privacyRequestActiveKey(subjectRef, old.Kind)
			if privacyRequestKeyIsTerminal(old.Status) {
				activeKey = privacyRequestTerminalKey(subjectRef, old.Kind, old.ID)
			}
			var statusHash *string
			if old.CapabilityHash != "" {
				statusHash = &old.CapabilityHash
			}
			request := PrivacyDataRequest{
				ID: old.ID, UserID: old.UserID, SubjectID: subjectRef, Kind: old.Kind, Status: old.Status,
				ActiveKey: &activeKey, Attempts: old.Attempts, ClaimedAt: old.ClaimedAt, ClaimedBy: old.ClaimedBy,
				ErrorCode: old.ErrorCode, ExportPath: old.ExportPath, ExportSize: old.ExportSize,
				NotBefore: &runAfter, CreatedAt: old.CreatedAt, UpdatedAt: updatedAt.Unix(), CompletedAt: finishedAt,
				CapabilityHash: statusHash, CapabilityExpiresAt: old.CapabilityExpiresAt, CapabilityUsedAt: old.CapabilityUsedAt,
			}
			if err := tx.Create(&request).Error; err != nil {
				return err
			}
		}
		return tx.Migrator().DropTable("privacy_data_requests")
	})
}

func migrateLegacyTOTPSecrets(db *gorm.DB) error {
	if !db.Migrator().HasColumn(&TOTPSecret{}, "encrypted_secret") || !db.Migrator().HasColumn(&TOTPSecret{}, "enabled") {
		return nil
	}
	type legacySecret struct {
		ID              uint
		UserType        string
		UserID          uint
		EncryptedSecret string
		Enabled         bool
		CreatedAt       time.Time
		Secret          string
	}
	var rows []legacySecret
	if err := db.Table("totp_secrets").Select("id, user_type, user_id, encrypted_secret, enabled, created_at, secret").Find(&rows).Error; err != nil {
		return err
	}
	for _, row := range rows {
		if row.Secret != "" || row.EncryptedSecret == "" {
			continue
		}
		plaintext, err := decryptTOTPSecret(db, row.EncryptedSecret)
		if err != nil {
			return fmt.Errorf("decrypt legacy TOTP credential %d: %w", row.ID, err)
		}
		encrypted, err := encryptTOTPSecret(db, plaintext)
		if err != nil {
			return fmt.Errorf("encrypt legacy TOTP credential %d: %w", row.ID, err)
		}
		var recoveryRows []TOTPRecoveryKey
		if err := db.Where("user_type = ? AND user_id = ? AND used_at IS NULL", row.UserType, row.UserID).Find(&recoveryRows).Error; err != nil {
			return err
		}
		hashes := make([]string, 0, len(recoveryRows))
		for _, recovery := range recoveryRows {
			hashes = append(hashes, recovery.KeyHash)
		}
		encodedHashes, err := json.Marshal(hashes)
		if err != nil {
			return err
		}
		state := "pending_setup"
		if row.Enabled {
			state = "active"
		}
		if err := db.Model(&TOTPSecret{}).Where("id = ? AND secret = ?", row.ID, "").Updates(map[string]any{"secret": encrypted, "state": state, "backup_codes": string(encodedHashes)}).Error; err != nil {
			return err
		}
	}
	return nil
}

func migrateLegacyWebAuthnState(db *gorm.DB) error {
	now := time.Now().UTC()
	var registrationRows []PasskeyChallenge
	if err := db.Where("expires_at > ?", now).Find(&registrationRows).Error; err != nil {
		return err
	}
	for _, legacy := range registrationRows {
		var session webauthn.SessionData
		if json.Unmarshal([]byte(legacy.SessionData), &session) != nil || session.Challenge == "" || legacy.ChallengeID == "" {
			continue
		}
		ownerType, ownerID := legacy.UserType, legacy.UserID
		row := WebAuthnChallenge{ID: legacy.ChallengeID, Purpose: "register", UserType: &ownerType, UserID: &ownerID, Challenge: session.Challenge, RPID: legacy.RPID, Origin: legacy.Origin, ExpiresAt: legacy.ExpiresAt.UTC().Unix()}
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			return err
		}
	}
	var assertionRows []PasskeyAssertionChallenge
	if err := db.Where("expires_at > ?", now).Find(&assertionRows).Error; err != nil {
		return err
	}
	for _, legacy := range assertionRows {
		var session webauthn.SessionData
		if json.Unmarshal([]byte(legacy.SessionData), &session) != nil || session.Challenge == "" || legacy.ChallengeID == "" || legacy.Purpose != "login" && legacy.Purpose != "reauth" {
			continue
		}
		var ownerType *string
		var ownerID *uint
		if legacy.UserType != "" {
			ownerTypeValue, ownerIDValue := legacy.UserType, legacy.UserID
			ownerType, ownerID = &ownerTypeValue, &ownerIDValue
		}
		row := WebAuthnChallenge{ID: legacy.ChallengeID, Purpose: legacy.Purpose, UserType: ownerType, UserID: ownerID, Challenge: session.Challenge, RPID: legacy.RPID, Origin: legacy.Origin, ExpiresAt: legacy.ExpiresAt.UTC().Unix()}
		if legacy.BindingHash != "" {
			binding := legacy.BindingHash
			row.Binding = &binding
		}
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			return err
		}
	}
	var proofs []PasskeyReauthProof
	if err := db.Where("expires_at > ? AND consumed_at IS NULL", now).Find(&proofs).Error; err != nil {
		return err
	}
	for _, proof := range proofs {
		row := ReauthProof{ID: proof.ID, UserID: proof.UserID, Binding: proof.BindingHash, ExpiresAt: proof.ExpiresAt.UTC().Unix()}
		if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
			return err
		}
	}
	return nil
}

func migrateUserRoleIDs(db *gorm.DB) error {
	if !db.Migrator().HasColumn(&User{}, "RoleID") {
		return errors.New("user role ID column was not created")
	}
	var users []User
	if err := db.Select("id, role, role_id").Find(&users).Error; err != nil {
		return fmt.Errorf("load users for role migration: %w", err)
	}
	for _, user := range users {
		var role ServerRole
		if err := db.Where("name = ?", user.Role).First(&role).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("user %d has unrecognized role %q; refusing to alter its permissions", user.ID, user.Role)
			}
			return fmt.Errorf("resolve role for user %d: %w", user.ID, err)
		}
		if user.RoleID == role.ID {
			continue
		}
		if err := db.Model(&User{}).Where("id = ?", user.ID).Update("role_id", role.ID).Error; err != nil {
			return fmt.Errorf("assign role %q to user %d: %w", user.Role, user.ID, err)
		}
	}
	return nil
}

func migrateLegacyUserNotifications(db *gorm.DB) error {
	if !db.Migrator().HasTable("notifications") {
		return nil
	}
	var notifications []Notification
	if err := db.Table("notifications").Select("id, created_at, updated_at, deleted_at, user_id, type, title, message, severity, category, is_read, read_at, link, metadata, expires_at, delivery_channels").Where("user_id > ?", 0).Scan(&notifications).Error; err != nil {
		return fmt.Errorf("read legacy user notifications: %w", err)
	}
	if len(notifications) == 0 {
		return nil
	}
	if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoNothing: true}).Create(&notifications).Error; err != nil {
		return fmt.Errorf("copy legacy user notifications: %w", err)
	}
	return nil
}

func migrateIncusAliasScope(db *gorm.DB) error {
	var aliases []IncusAlias
	if err := db.Where("registry_id = 0").Find(&aliases).Error; err != nil {
		return fmt.Errorf("load unscoped Incus aliases: %w", err)
	}
	for _, alias := range aliases {
		var image IncusImage
		if err := db.Select("registry_id").First(&image, alias.IncusImageID).Error; err != nil {
			return fmt.Errorf("resolve registry for Incus alias %d: %w", alias.ID, err)
		}
		if err := db.Model(&alias).Update("registry_id", image.RegistryID).Error; err != nil {
			return fmt.Errorf("scope Incus alias %d to its registry: %w", alias.ID, err)
		}
	}
	if db.Migrator().HasIndex(&IncusAlias{}, "idx_incus_aliases_name") {
		if err := db.Migrator().DropIndex(&IncusAlias{}, "idx_incus_aliases_name"); err != nil {
			return fmt.Errorf("remove global Incus alias index: %w", err)
		}
	}
	return nil
}

func seedGlobalRegistries(db *gorm.DB) error {
	for _, registry := range []Registry{
		{Name: "library", ImageType: ImageTypeOCI, IsGlobal: true, IsPublic: true, Visibility: VisibilityPublic, OwnerType: "system"},
		{Name: "incus", ImageType: ImageTypeIncus, IsGlobal: true, IsPublic: true, Visibility: VisibilityPublic, OwnerType: "system"},
	} {
		var existing Registry
		err := db.Where("name = ?", registry.Name).First(&existing).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			if err := db.Create(&registry).Error; err != nil {
				return fmt.Errorf("create global %s registry: %w", registry.ImageType, err)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("read global %s registry: %w", registry.ImageType, err)
		}
		if !existing.IsGlobal || existing.ImageType != registry.ImageType || existing.OwnerType != "system" || existing.OwnerID != 0 {
			return fmt.Errorf("registry name %q is reserved for the global %s registry", registry.Name, registry.ImageType)
		}
		if !existing.IsPublic || existing.Visibility != VisibilityPublic {
			if err := db.Model(&existing).Updates(map[string]any{"is_public": true, "visibility": VisibilityPublic}).Error; err != nil {
				return fmt.Errorf("make global %s registry public: %w", registry.ImageType, err)
			}
		}
	}
	return nil
}
