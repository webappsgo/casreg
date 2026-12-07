package model

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlserver"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestRemoteMigrationsRoundTripYear2038EpochAndTimestampValues(t *testing.T) {
	drivers := []struct {
		name      string
		env       string
		dialector func(string) gorm.Dialector
	}{
		{name: "postgres", env: "CASREG_TEST_POSTGRES_DSN", dialector: postgres.Open},
		{name: "mysql", env: "CASREG_TEST_MYSQL_DSN", dialector: mysql.Open},
		{name: "sqlserver", env: "CASREG_TEST_SQLSERVER_DSN", dialector: sqlserver.Open},
	}
	for _, driver := range drivers {
		t.Run(driver.name, func(t *testing.T) {
			dsn := strings.TrimSpace(os.Getenv(driver.env))
			if dsn == "" {
				t.Skipf("%s is not configured for migration integration tests", driver.name)
			}
			db, err := gorm.Open(driver.dialector(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
			if err != nil {
				t.Fatalf("connect to configured %s test database", driver.name)
			}
			sqlDB, err := db.DB()
			if err != nil {
				t.Fatalf("open configured %s test database connection", driver.name)
			}
			t.Cleanup(func() {
				if err := sqlDB.Close(); err != nil {
					t.Errorf("close %s test database connection", driver.name)
				}
			})

			table := "year_2038_" + strings.ReplaceAll(uuid.NewString(), "-", "")
			if err := db.Table(table).AutoMigrate(&year2038RoundTrip{}); err != nil {
				t.Fatalf("migrate %s year-2038 test table", driver.name)
			}
			t.Cleanup(func() {
				if err := db.Migrator().DropTable(table); err != nil {
					t.Errorf("drop %s year-2038 test table", driver.name)
				}
			})

			for _, instant := range []time.Time{
				time.Date(2040, time.January, 1, 0, 0, 0, 0, time.UTC),
				time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
			} {
				row := year2038RoundTrip{EpochSeconds: instant.Unix(), OccurredAt: instant}
				if err := db.Table(table).Create(&row).Error; err != nil {
					t.Fatalf("write %s timestamp value on %s", instant.Format(time.RFC3339), driver.name)
				}
				var loaded year2038RoundTrip
				if err := db.Table(table).Where("id = ?", row.ID).Take(&loaded).Error; err != nil {
					t.Fatalf("read %s timestamp value on %s: %v", instant.Format(time.RFC3339), driver.name, err)
				}
				if loaded.EpochSeconds != instant.Unix() || !loaded.OccurredAt.Equal(instant) {
					t.Errorf("%s migration changed the %s epoch or timestamp value", driver.name, instant.Format(time.RFC3339))
				}
			}
		})
	}
}
