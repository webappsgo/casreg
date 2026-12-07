package model

import (
	"bytes"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebarez/sqlite"
	driverMySQL "github.com/go-sql-driver/mysql"
	appconfig "github.com/webappsgo/casreg/src/config"
	"gorm.io/gorm"
)

func TestDatabaseDebugLoggerUsesPlainParameterizedQueries(t *testing.T) {
	var output bytes.Buffer
	database, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: newDatabaseLogger(true, &output)})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("SELECT ?", "private-query-value").Error; err != nil {
		t.Fatal(err)
	}
	if err := database.Exec("SELECT 1").Error; err != nil {
		t.Fatal(err)
	}
	logOutput := output.String()
	if strings.Contains(logOutput, "\x1b[") {
		t.Fatal("database debug log contains ANSI color sequences")
	}
	if strings.Contains(logOutput, "private-query-value") {
		t.Fatal("database debug log exposed a query parameter")
	}
	if !strings.Contains(logOutput, "SELECT ?") || !strings.Contains(logOutput, "SELECT 1") {
		t.Fatalf("database debug log omitted executed queries: %q", logOutput)
	}
}

func TestInitDatabaseResolvesSQLiteFileURLAndAbsolutePathToSameFile(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "server database.db")
	first, err := InitDatabase(&appconfig.Config{DatabaseDir: filepath.Dir(databasePath), Database: appconfig.DatabaseConfig{Type: "sqlite", URL: databasePath, PoolSize: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Exec("CREATE TABLE path_test (value TEXT NOT NULL)").Error; err != nil {
		t.Fatal(err)
	}
	if err := first.Exec("INSERT INTO path_test (value) VALUES (?)", "same file").Error; err != nil {
		t.Fatal(err)
	}
	firstSQL, err := first.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := firstSQL.Close(); err != nil {
		t.Fatal(err)
	}

	fileURL := (&url.URL{Scheme: "file", Path: databasePath}).String()
	second, err := InitDatabase(&appconfig.Config{DatabaseDir: filepath.Dir(databasePath), Database: appconfig.DatabaseConfig{Type: "sqlite", URL: fileURL, PoolSize: 1}})
	if err != nil {
		t.Fatal(err)
	}
	secondSQL, err := second.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := secondSQL.Close(); err != nil {
			t.Errorf("close second database: %v", err)
		}
	})
	var value string
	if err := second.Raw("SELECT value FROM path_test").Scan(&value).Error; err != nil {
		t.Fatalf("file URL did not open the absolute-path database: %v", err)
	}
	if value != "same file" {
		t.Fatalf("value = %q, want same file", value)
	}
}

func TestSQLiteRejectsURLQueriesAndRequiresAbsoluteResolvedPath(t *testing.T) {
	for _, configured := range []string{"file:///tmp/server.db?mode=ro", "file:///tmp/server.db?_pragma=busy_timeout(1)", "file:///tmp/server.db#"} {
		if _, err := resolveSQLitePath(configured, "/var/lib/casreg"); err == nil {
			t.Errorf("resolveSQLitePath(%q) accepted a query", configured)
		}
	}
	resolved, err := resolveSQLitePath("server.db", "/var/lib/casreg/db")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != "/var/lib/casreg/db/server.db" {
		t.Fatalf("relative path resolved to %q", resolved)
	}
}

func TestLegacyNotificationsMigrateIdempotentlyToUserOwnership(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&Notification{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE notifications (id INTEGER PRIMARY KEY, created_at DATETIME, updated_at DATETIME, deleted_at DATETIME, user_id INTEGER, type TEXT, title TEXT, message TEXT, severity TEXT, category TEXT, is_read BOOLEAN, read_at DATETIME, link TEXT, metadata TEXT, expires_at DATETIME, delivery_channels TEXT)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO notifications (id, user_id, type, title, message, severity, is_read) VALUES (?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?)", 31, 7, NotificationTypeSystem, "User notice", "Message", NotificationSeverityInfo, false, 32, 0, NotificationTypeSystem, "Ownerless notice", "Message", NotificationSeverityInfo, false).Error; err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyUserNotifications(db); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyUserNotifications(db); err != nil {
		t.Fatal(err)
	}
	var records []Notification
	if err := db.Where("user_id = ?", 7).Find(&records).Error; err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].ID != 31 || records[0].Title != "User notice" {
		t.Fatalf("legacy user row was not copied exactly once: %+v", records)
	}
	var ownerless int64
	if err := db.Model(&Notification{}).Where("user_id = ?", 0).Count(&ownerless).Error; err != nil {
		t.Fatal(err)
	}
	if ownerless != 0 {
		t.Fatalf("ownerless legacy row was exposed to user centers: %d", ownerless)
	}
}

func TestMySQLConnectionURLConvertsToDriverDSN(t *testing.T) {
	dsn, err := mysqlDSNFromURL("mariadb://registry:pass@[2001:db8::1]:3307/images?charset=utf8mb4&tls=true")
	if err != nil {
		t.Fatal("valid MariaDB URL was rejected")
	}
	parsed, err := driverMySQL.ParseDSN(dsn)
	if err != nil {
		t.Fatal("converted MySQL DSN was rejected")
	}
	if parsed.User != "registry" || parsed.Passwd != "pass" || parsed.Addr != "[2001:db8::1]:3307" || parsed.DBName != "images" || parsed.TLSConfig != "true" || parsed.Params["charset"] != "utf8mb4" {
		t.Fatal("converted MySQL URL did not preserve its connection settings")
	}
}

func TestMySQLConnectionURLRejectsInvalidSchemeAndHost(t *testing.T) {
	for _, value := range []string{"postgres://db.example.com/images", "mysql:///images"} {
		if _, err := mysqlDSNFromURL(value); err == nil {
			t.Fatal("accepted invalid MySQL connection URL")
		}
	}
}

func TestSeedGlobalRegistriesIsIdempotent(t *testing.T) {
	db := behaviorDB(t, &Registry{})
	if err := seedGlobalRegistries(db); err != nil {
		t.Fatalf("seed global registries: %v", err)
	}
	if err := seedGlobalRegistries(db); err != nil {
		t.Fatalf("repeat global registry seed: %v", err)
	}
	for name, imageType := range map[string]string{"library": ImageTypeOCI, "incus": ImageTypeIncus} {
		var registry Registry
		if err := db.Where("name = ?", name).First(&registry).Error; err != nil {
			t.Fatalf("read global registry %q: %v", name, err)
		}
		if !registry.IsGlobal || !registry.IsPublic || registry.Visibility != VisibilityPublic || registry.ImageType != imageType || registry.OwnerType != "system" || registry.OwnerID != 0 {
			t.Errorf("global registry %q has unexpected metadata: %+v", name, registry)
		}
	}
}

func TestRegistryOwnerRelationsAllowSystemOwnedGlobalRegistries(t *testing.T) {
	db := behaviorDB(t, &User{}, &Organization{}, &Registry{})
	for _, constraint := range []string{"fk_users_registries", "fk_organizations_registries"} {
		if db.Migrator().HasConstraint(&Registry{}, constraint) {
			t.Errorf("polymorphic registry owner created foreign key %q", constraint)
		}
	}
	if err := seedGlobalRegistries(db); err != nil {
		t.Fatalf("seed system-owned global registries: %v", err)
	}
}

func TestSeedGlobalRegistriesRejectsReservedNameCollision(t *testing.T) {
	db := behaviorDB(t, &Registry{})
	if err := db.Create(&Registry{Name: "library", ImageType: ImageTypeOCI, OwnerType: "user", OwnerID: 1}).Error; err != nil {
		t.Fatal(err)
	}
	if err := seedGlobalRegistries(db); err == nil {
		t.Fatal("global registry seeding accepted a user-owned reserved name")
	}
}
