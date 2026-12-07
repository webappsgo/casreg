package model

import (
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestRecordOCIPullAggregatesRepositoryAndTagByUTCDate(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&Registry{}, &Repository{}, &Manifest{}, &Tag{}, &PullStat{}); err != nil {
		t.Fatal(err)
	}
	registry := Registry{Name: "public", OwnerType: "user", OwnerID: 1, Visibility: VisibilityPublic, IsPublic: true}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	repository := Repository{RegistryID: registry.ID, Name: "image", Visibility: VisibilityPublic, IsPublic: true}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{RepositoryID: repository.ID, Digest: "sha256:manifest"}
	if err := db.Create(&manifest).Error; err != nil {
		t.Fatal(err)
	}
	tag := Tag{RepositoryID: repository.ID, ManifestID: manifest.ID, Name: "latest"}
	if err := db.Create(&tag).Error; err != nil {
		t.Fatal(err)
	}
	firstDay := time.Date(2026, time.January, 2, 23, 30, 0, 0, time.FixedZone("west", -5*60*60))
	for range 2 {
		if err := RecordOCIPull(db, repository.ID, tag.ID, firstDay); err != nil {
			t.Fatal(err)
		}
	}
	if err := RecordOCIPull(db, repository.ID, 0, firstDay.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var repositoryStats []PullStat
	if err := db.Where("resource_type = ?", PullResourceOCIRepository).Order("date ASC").Find(&repositoryStats).Error; err != nil {
		t.Fatal(err)
	}
	if len(repositoryStats) != 1 || repositoryStats[0].PullCount != 3 || !repositoryStats[0].Date.Equal(time.Date(2026, time.January, 3, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("repository daily stats = %+v", repositoryStats)
	}
	var tagStat PullStat
	if err := db.Where("resource_type = ? AND resource_id = ?", PullResourceOCITag, tag.ID).First(&tagStat).Error; err != nil {
		t.Fatal(err)
	}
	if tagStat.PullCount != 2 || repository.PullCount != 0 {
		t.Fatalf("tag stats = %+v; stale repository value = %d", tagStat, repository.PullCount)
	}
	if err := db.First(&repository, repository.ID).Error; err != nil || repository.PullCount != 3 {
		t.Fatalf("repository pull count = %d, err=%v", repository.PullCount, err)
	}
}
