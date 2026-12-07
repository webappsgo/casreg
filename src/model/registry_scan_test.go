package model

import (
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/webappsgo/casreg/tests/testutil"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func registryScanDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&Registry{}, &Repository{}, &Manifest{}, &Tag{}, &PullStat{}, &Blob{}, &ScanResult{}, &Vulnerability{}, &SignatureVerification{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		raw, err := db.DB()
		if err == nil {
			_ = raw.Close()
		}
	})
	return db
}

func TestTokenScopesLifecycle(t *testing.T) {
	userToken, err := GenerateToken()
	if err != nil || len(userToken) != 36 || userToken[:4] != "usr_" {
		t.Fatalf("invalid user token %q: %v", userToken, err)
	}
	adminToken, err := GenerateTokenForRole(RoleAdmin)
	if err != nil || adminToken[:4] != "adm_" {
		t.Fatalf("invalid admin token %q: %v", adminToken, err)
	}
	token := Token{}
	token.SetScopes([]string{ScopeRegistryRead, ScopeOrgWrite})
	if got := token.GetScopesArray(); len(got) != 2 || !token.HasScope(ScopeRegistryRead) || token.HasScope(ScopeGlobal) {
		t.Fatalf("scope parsing failed: %#v", got)
	}
	if err := ValidateTokenScopes([]string{ScopeRegistryRead, "invalid"}); err == nil {
		t.Fatal("invalid token scope accepted")
	}
	db := behaviorDB(t, &Token{})
	token = Token{Name: "deploy", TokenHash: HashToken(testutil.Credential(t, "")), Scopes: ScopeRegistryWrite, IsActive: true}
	if err := db.Create(&token).Error; err != nil {
		t.Fatal(err)
	}
	if err := token.RecordUsage(db); err != nil || token.UsageCount != 1 || token.LastUsed == nil {
		t.Fatalf("usage recording failed: %v", err)
	}
	rotated, err := token.Rotate(db)
	if err != nil || HashToken(rotated) != token.TokenHash || token.UsageCount != 0 {
		t.Fatalf("token rotation failed: %v", err)
	}
	if err := token.Revoke(db); err != nil || token.IsValid() {
		t.Fatalf("token revoke failed: %v", err)
	}
}

func TestRegistryRepositoryAndBlobState(t *testing.T) {
	db := registryScanDB(t)
	registry := Registry{Name: "public", OwnerType: "user", OwnerID: 7, Visibility: "bad"}
	if err := db.Create(&registry).Error; err != nil {
		t.Fatal(err)
	}
	if registry.Visibility != VisibilityPrivate {
		t.Fatalf("invalid registry visibility not defaulted: %s", registry.Visibility)
	}
	if err := db.Create(&Registry{Name: "bad", OwnerType: "system"}).Error; err == nil {
		t.Fatal("invalid registry owner type accepted")
	}
	repository := Repository{RegistryID: registry.ID, Name: "alpine"}
	if err := db.Create(&repository).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&Tag{RepositoryID: repository.ID, Name: "latest", ManifestID: 1, Size: 120}).Error; err != nil {
		t.Fatal(err)
	}
	if err := repository.UpdateStats(db); err != nil || repository.TagCount != 1 || repository.Size != 120 {
		t.Fatalf("repository stats mismatch: %+v %v", repository, err)
	}
	if err := repository.IncrementPullCount(db); err != nil {
		t.Fatal(err)
	}
	if err := repository.IncrementPushCount(db); err != nil || repository.PushCount != 1 || repository.LastPushed == nil {
		t.Fatalf("push count failed: %v", err)
	}
	var tag Tag
	if err := db.First(&tag, "repository_id = ?", repository.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := tag.IncrementPullCount(db); err != nil || tag.PullCount != 1 || tag.LastPulled == nil {
		t.Fatalf("tag pull count failed: %v", err)
	}
	blob := Blob{RegistryID: registry.ID, RepositoryID: repository.ID, Digest: "sha256:def", MediaType: "application/octet-stream", StoragePath: "blobs/def", Size: 8}
	if err := db.Create(&blob).Error; err != nil {
		t.Fatal(err)
	}
	if err := blob.IncrementRefCount(db); err != nil || blob.IsOrphaned() {
		t.Fatalf("blob increment failed: %v", err)
	}
	if err := blob.DecrementRefCount(db); err != nil || !blob.IsOrphaned() {
		t.Fatalf("blob decrement failed: %v", err)
	}
	if err := registry.UpdateQuotaUsage(db, -30); err != nil || registry.QuotaUsed != 0 {
		t.Fatalf("registry quota clamp failed: %v", err)
	}
}

func TestScanVulnerabilityAndSignatureLifecycle(t *testing.T) {
	db := registryScanDB(t)
	scan := ScanResult{TagID: 12, Status: "invalid"}
	if err := db.Create(&scan).Error; err != nil {
		t.Fatal(err)
	}
	if scan.Status != ScanStatusPending {
		t.Fatalf("invalid scan status not defaulted: %s", scan.Status)
	}
	if err := scan.SetRawResult(map[string]interface{}{"artifact": "alpine"}); err != nil {
		t.Fatal(err)
	}
	raw, err := scan.GetRawResult()
	if err != nil || raw["artifact"] != "alpine" {
		t.Fatalf("raw scan result mismatch: %v %v", raw, err)
	}
	if err := scan.Start(db); err != nil || scan.Status != ScanStatusRunning {
		t.Fatalf("scan start failed: %v", err)
	}
	for _, severity := range []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown} {
		vulnerability := &Vulnerability{VulnerabilityID: "CVE-2025-0001-" + severity, PackageName: "libc", InstalledVersion: "1.0", Severity: severity, FixedVersion: "1.1"}
		if err := scan.AddVulnerability(db, vulnerability); err != nil {
			t.Fatalf("add %s vulnerability: %v", severity, err)
		}
	}
	if !scan.HasCriticalVulnerabilities() || !scan.HasHighVulnerabilities() || scan.GetHighestSeverity() != SeverityCritical || scan.FixableCount != 5 {
		t.Fatalf("scan vulnerability status incorrect: %+v", scan)
	}
	all, err := scan.GetVulnerabilities(db)
	if err != nil || len(all) != 5 {
		t.Fatalf("vulnerability list mismatch: %d %v", len(all), err)
	}
	critical, err := scan.GetVulnerabilitiesBySeverity(db, SeverityCritical)
	if err != nil || len(critical) != 1 {
		t.Fatalf("severity query mismatch: %d %v", len(critical), err)
	}
	if err := scan.AddVulnerability(db, &Vulnerability{VulnerabilityID: "invalid", PackageName: "pkg", InstalledVersion: "1", Severity: "bad"}); err == nil {
		t.Fatal("invalid vulnerability severity accepted")
	}
	if err := scan.Complete(db); err != nil || scan.Status != ScanStatusCompleted || scan.TotalCount != 5 || scan.CompletedAt == nil {
		t.Fatalf("scan completion failed: %+v %v", scan, err)
	}
	if scan.IsClean() || scan.IsPassed() {
		t.Fatalf("scan with critical and high findings was classified as clean or passed: %+v", scan)
	}
	if err := scan.Fail(db, "scanner unavailable"); err != nil || scan.Status != ScanStatusFailed {
		t.Fatalf("scan failure state failed: %v", err)
	}
	if clean := (&ScanResult{}); !clean.IsClean() || !clean.IsPassed() || clean.GetHighestSeverity() != SeverityUnknown {
		t.Fatal("empty scan state incorrect")
	}

	signature := SignatureVerification{TagID: 13, Status: "invalid"}
	if err := db.Create(&signature).Error; err != nil {
		t.Fatal(err)
	}
	if signature.Status != SignatureStatusPending {
		t.Fatalf("invalid signature state not defaulted: %s", signature.Status)
	}
	if err := signature.Verify(db, "identity", "issuer", "sha256:digest"); err != nil || !signature.IsVerified() || signature.VerifiedAt == nil {
		t.Fatalf("signature verify failed: %v", err)
	}
	if err := signature.FailVerification(db, "bad signature"); err != nil || signature.IsVerified() {
		t.Fatalf("signature failure failed: %v", err)
	}
	if err := signature.MarkAsNotSigned(db); err != nil || signature.Status != SignatureStatusNotSigned {
		t.Fatalf("unsigned state failed: %v", err)
	}
}
