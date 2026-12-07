package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

const (
	DefaultOrganizationAuditRetentionDays = 730
	MinimumOrganizationAuditRetentionDays = 90
	OrganizationAuditExportRetention      = 7 * 24 * time.Hour
)

// OrganizationAuditEvent is the org-scoped immutable copy used for compliance
// queries and exports. organization_id is the partition key for isolation.
type OrganizationAuditEvent struct {
	ID             uint      `gorm:"primaryKey" json:"-"`
	OrganizationID uint      `gorm:"not null;uniqueIndex:idx_org_audit_source;index:idx_org_audit_time,priority:1" json:"-"`
	SourceAuditID  uint      `gorm:"not null;uniqueIndex:idx_org_audit_source" json:"-"`
	AuditID        string    `gorm:"not null;size:26" json:"id"`
	CreatedAt      time.Time `gorm:"not null;index:idx_org_audit_time,priority:2" json:"time"`
	Event          string    `gorm:"not null;index" json:"event"`
	Category       string    `json:"category"`
	Severity       string    `json:"severity"`
	ActorType      string    `json:"actor_type"`
	ActorID        uint      `json:"actor_id,omitempty"`
	ActorName      string    `json:"actor_name,omitempty"`
	IPAddress      string    `json:"ip,omitempty"`
	UserAgent      string    `json:"user_agent,omitempty"`
	TargetType     string    `json:"target_type,omitempty"`
	TargetID       uint      `json:"target_id,omitempty"`
	TargetName     string    `json:"target_name,omitempty"`
	Details        string    `gorm:"type:text" json:"details,omitempty"`
	Result         string    `gorm:"not null;default:success" json:"result"`
}

func (OrganizationAuditEvent) TableName() string { return "organization_audit_events" }

// OrganizationAuditRetention stores an organization's append-only audit
// retention policy.
type OrganizationAuditRetention struct {
	ID             uint      `gorm:"primaryKey" json:"-"`
	OrganizationID uint      `gorm:"not null;uniqueIndex" json:"-"`
	RetentionDays  int       `gorm:"not null;default:730" json:"retention_days"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (OrganizationAuditRetention) TableName() string { return "organization_audit_retentions" }

// OrganizationAuditExport is a queued or ready compliance export request.
type OrganizationAuditExport struct {
	ID             string     `gorm:"primaryKey;size:26" json:"id"`
	OrganizationID uint       `gorm:"not null;index:idx_org_audit_export_active" json:"-"`
	RequestedByID  uint       `gorm:"not null;index" json:"-"`
	Format         string     `gorm:"not null;size:8" json:"format"`
	From           *time.Time `json:"from,omitempty"`
	To             *time.Time `json:"to,omitempty"`
	Status         string     `gorm:"not null;size:16;index:idx_org_audit_export_active" json:"status"`
	CreatedAt      time.Time  `gorm:"index" json:"created_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
	ExpiresAt      time.Time  `gorm:"not null;index" json:"expires_at"`
	FailureCode    string     `gorm:"size:64" json:"-"`
}

func (OrganizationAuditExport) TableName() string { return "organization_audit_exports" }

// AfterCreate copies organization events into the organization-scoped audit
// table while preserving the source transaction.
func (a *AuditLog) AfterCreate(tx *gorm.DB) error {
	if a.EntityType != AuditEntityOrganization || a.EntityID == 0 || !tx.Migrator().HasTable(&OrganizationAuditEvent{}) {
		return nil
	}
	event := strings.TrimSpace(a.Action)
	if (event == AuditActionCreate || event == AuditActionUpdate) && strings.HasPrefix(strings.TrimSpace(a.Description), "org.") {
		event = strings.TrimSpace(a.Description)
	}
	if !strings.HasPrefix(event, "org.") || strings.HasPrefix(event, "org.creation_code_") {
		return nil
	}
	if a.AuditID == "" {
		metadata, err := a.GetMetadata()
		if err == nil {
			if value, ok := metadata["audit_id"].(string); ok {
				a.AuditID = value
			}
		}
	}
	if a.AuditID == "" {
		var err error
		a.AuditID, err = newAuditID(a.CreatedAt)
		if err != nil {
			return err
		}
	}
	actorType := strings.TrimSpace(a.ActorKind)
	if actorType == "" {
		if a.UserID > 0 {
			actorType = "user"
		} else {
			actorType = "system"
		}
	}
	if actorType == "server_admin" {
		actorType = "admin"
	}
	actorID := a.ActorID
	if actorType == "user" && actorID == 0 {
		actorID = a.UserID
	}
	actorName := ""
	if actorType == "user" && actorID > 0 && tx.Migrator().HasTable(&User{}) {
		var actor User
		if tx.Select("username").First(&actor, actorID).Error == nil {
			actorName = actor.Username
		}
	}
	if actorType == "admin" && actorID > 0 && tx.Migrator().HasTable(&ServerAdmin{}) {
		var actor ServerAdmin
		if tx.Select("username").First(&actor, actorID).Error == nil {
			actorName = actor.Username
		}
	}
	details := strings.TrimSpace(a.Metadata)
	if details == "" {
		encoded, _ := json.Marshal(map[string]string{"description": a.Description})
		details = string(encoded)
	}
	entry := OrganizationAuditEvent{
		OrganizationID: a.EntityID,
		SourceAuditID:  a.ID,
		AuditID:        a.AuditID,
		CreatedAt:      a.CreatedAt.UTC(),
		Event:          event,
		Category:       a.Category,
		Severity:       a.Severity,
		ActorType:      actorType,
		ActorID:        actorID,
		ActorName:      actorName,
		IPAddress:      a.IPAddress,
		UserAgent:      a.UserAgent,
		TargetType:     a.EntityType,
		TargetID:       a.EntityID,
		TargetName:     a.EntityName,
		Details:        string(details),
		Result:         "success",
	}
	return tx.Create(&entry).Error
}

// BackfillOrganizationAuditEvents copies pre-migration organization events
// into the partitioned table. Repeated calls are idempotent by source row ID.
func BackfillOrganizationAuditEvents(db *gorm.DB, organizationID uint) error {
	if db == nil || organizationID == 0 || !db.Migrator().HasTable(&OrganizationAuditEvent{}) {
		return nil
	}
	var source []AuditLog
	if err := db.Where("entity_type = ? AND entity_id = ?", AuditEntityOrganization, organizationID).Order("id ASC").Find(&source).Error; err != nil {
		return fmt.Errorf("load source organization audit events: %w", err)
	}
	for index := range source {
		var count int64
		if err := db.Model(&OrganizationAuditEvent{}).Where("organization_id = ? AND source_audit_id = ?", organizationID, source[index].ID).Count(&count).Error; err != nil {
			return fmt.Errorf("check organization audit backfill: %w", err)
		}
		if count > 0 {
			continue
		}
		if err := source[index].AfterCreate(db); err != nil {
			return fmt.Errorf("backfill organization audit event: %w", err)
		}
	}
	return nil
}

// OrganizationAuditEventJSON returns the stable public event shape used by
// the API and the JSON export.
func OrganizationAuditEventJSON(event OrganizationAuditEvent) map[string]any {
	details := map[string]any{}
	if event.Details != "" {
		_ = json.Unmarshal([]byte(event.Details), &details)
	}
	actor := map[string]any{"type": event.ActorType}
	if event.ActorID > 0 {
		actor["id"] = event.ActorID
	}
	if event.ActorName != "" {
		actor["name"] = event.ActorName
	}
	if event.IPAddress != "" {
		actor["ip"] = event.IPAddress
	}
	if event.UserAgent != "" {
		actor["user_agent"] = event.UserAgent
	}
	target := map[string]any{"type": event.TargetType}
	if event.TargetID > 0 {
		target["id"] = event.TargetID
	}
	if event.TargetName != "" {
		target["name"] = event.TargetName
	}
	return map[string]any{
		"id": event.AuditID, "time": event.CreatedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
		"event": event.Event, "category": event.Category, "severity": event.Severity,
		"actor": actor, "target": target, "details": details, "result": event.Result,
	}
}

// ProcessOrganizationAuditExports builds queued exports and expires completed
// artifacts and events whose configured retention window has elapsed.
func ProcessOrganizationAuditExports(db *gorm.DB, dataDir string, now time.Time) error {
	if db == nil || strings.TrimSpace(dataDir) == "" {
		return errors.New("organization audit export storage is unavailable")
	}
	now = now.UTC()
	var queued []OrganizationAuditExport
	if err := db.Where("status = ?", "queued").Order("created_at ASC, id ASC").Limit(10).Find(&queued).Error; err != nil {
		return fmt.Errorf("load queued organization audit exports: %w", err)
	}
	for _, job := range queued {
		claim := db.Model(&OrganizationAuditExport{}).Where("id = ? AND status = ?", job.ID, "queued").Update("status", "processing")
		if claim.Error != nil {
			return fmt.Errorf("claim organization audit export: %w", claim.Error)
		}
		if claim.RowsAffected != 1 {
			continue
		}
		if err := buildOrganizationAuditExport(db, dataDir, job, now); err != nil {
			if updateErr := db.Model(&OrganizationAuditExport{}).Where("id = ? AND status = ?", job.ID, "processing").Updates(map[string]any{"status": "failed", "failure_code": "EXPORT_FAILED"}).Error; updateErr != nil {
				return fmt.Errorf("mark failed organization audit export: %w", updateErr)
			}
		}
	}
	var expired []OrganizationAuditExport
	if err := db.Where("expires_at <= ?", now).Find(&expired).Error; err != nil {
		return fmt.Errorf("find expired organization audit exports: %w", err)
	}
	root, err := filepath.Abs(filepath.Join(dataDir, "exports", "orgs"))
	if err != nil {
		return fmt.Errorf("resolve organization export directory: %w", err)
	}
	for _, job := range expired {
		if !validAuditExportID(job.ID) {
			continue
		}
		for _, extension := range []string{"json", "csv", "pdf"} {
			path := filepath.Join(root, job.ID+"."+extension)
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove expired organization audit export: %w", err)
			}
		}
		if err := db.Delete(&OrganizationAuditExport{}, "id = ?", job.ID).Error; err != nil {
			return fmt.Errorf("remove expired organization audit export record: %w", err)
		}
	}
	var organizations []Organization
	if err := db.Unscoped().Select("id").Find(&organizations).Error; err != nil {
		return fmt.Errorf("load organizations for audit retention: %w", err)
	}
	for _, organization := range organizations {
		retentionDays, err := organizationAuditRetentionDays(db, organization.ID)
		if err != nil {
			return fmt.Errorf("load organization audit retention: %w", err)
		}
		if retentionDays < MinimumOrganizationAuditRetentionDays {
			continue
		}
		cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
		if err := db.Where("organization_id = ? AND created_at < ?", organization.ID, cutoff).Delete(&OrganizationAuditEvent{}).Error; err != nil {
			return fmt.Errorf("expire organization audit events: %w", err)
		}
	}
	return nil
}

func buildOrganizationAuditExport(db *gorm.DB, dataDir string, job OrganizationAuditExport, now time.Time) error {
	if !validAuditExportID(job.ID) || (job.Format != "json" && job.Format != "csv" && job.Format != "pdf") {
		return errors.New("invalid organization audit export job")
	}
	query := db.Where("organization_id = ?", job.OrganizationID)
	retentionDays, err := organizationAuditRetentionDays(db, job.OrganizationID)
	if err != nil {
		return fmt.Errorf("load organization audit retention: %w", err)
	}
	from := now.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	if job.From != nil {
		from = job.From.UTC()
	}
	to := now
	if job.To != nil {
		to = job.To.UTC()
	}
	query = query.Where("created_at >= ? AND created_at <= ?", from, to)
	if err := BackfillOrganizationAuditEvents(db, job.OrganizationID); err != nil {
		return err
	}
	var events []OrganizationAuditEvent
	if err := query.Order("created_at ASC, id ASC").Find(&events).Error; err != nil {
		return fmt.Errorf("load organization audit events: %w", err)
	}
	var organization Organization
	if err := db.First(&organization, job.OrganizationID).Error; err != nil {
		return fmt.Errorf("load organization for audit export: %w", err)
	}
	var requester User
	if err := db.Select("id, username").First(&requester, job.RequestedByID).Error; err != nil {
		return fmt.Errorf("load organization audit export requester: %w", err)
	}
	publicEvents := make([]map[string]any, 0, len(events))
	for _, event := range events {
		publicEvents = append(publicEvents, OrganizationAuditEventJSON(event))
	}
	eventBytes, err := json.Marshal(publicEvents)
	if err != nil {
		return fmt.Errorf("encode organization audit events: %w", err)
	}
	hash := sha256.Sum256(eventBytes)
	fromText := from.Format(time.RFC3339)
	toText := to.Format(time.RFC3339)
	info := map[string]any{
		"org_id": opaqueOrganizationAuditID(job.OrganizationID), "org_slug": organization.Name,
		"exported_at": now.Format(time.RFC3339Nano), "exported_by": requester.Username,
		"date_range": map[string]string{"from": fromText, "to": toText}, "total_events": len(events), "hash": "sha256:" + hex.EncodeToString(hash[:]),
	}
	var output []byte
	switch job.Format {
	case "json":
		output, err = json.MarshalIndent(struct {
			ExportInfo any              `json:"export_info"`
			Events     []map[string]any `json:"events"`
		}{ExportInfo: info, Events: publicEvents}, "", "  ")
		if err == nil {
			output = append(output, '\n')
		}
	case "csv":
		output, err = encodeOrganizationAuditCSV(events)
	case "pdf":
		output, err = encodeOrganizationAuditPDF(organization.Name, events)
	}
	if err != nil {
		return fmt.Errorf("encode organization audit export: %w", err)
	}
	root := filepath.Join(dataDir, "exports", "orgs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fmt.Errorf("create organization export directory: %w", err)
	}
	path := filepath.Join(root, job.ID+"."+job.Format)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create organization audit export file: %w", err)
	}
	if _, err := file.Write(output); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write organization audit export file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close organization audit export file: %w", err)
	}
	completed := now
	if err := db.Model(&OrganizationAuditExport{}).Where("id = ? AND status = ?", job.ID, "processing").Updates(map[string]any{"status": "ready", "completed_at": &completed}).Error; err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("mark organization audit export ready: %w", err)
	}
	return nil
}

func encodeOrganizationAuditCSV(events []OrganizationAuditEvent) ([]byte, error) {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	if err := writer.Write([]string{"id", "time", "event", "category", "severity", "actor_type", "actor_id", "ip", "user_agent", "target_type", "target_id", "target_name", "details", "result"}); err != nil {
		return nil, err
	}
	for _, event := range events {
		if err := writer.Write([]string{
			event.AuditID, event.CreatedAt.UTC().Format(time.RFC3339Nano), event.Event,
			event.Category, event.Severity, event.ActorType, strconv.FormatUint(uint64(event.ActorID), 10), event.IPAddress,
			event.UserAgent, event.TargetType, strconv.FormatUint(uint64(event.TargetID), 10), event.TargetName, event.Details, event.Result,
		}); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	return buffer.Bytes(), writer.Error()
}

func encodeOrganizationAuditPDF(name string, events []OrganizationAuditEvent) ([]byte, error) {
	lines := []string{"Organization audit export: " + name, fmt.Sprintf("Events: %d", len(events)), ""}
	for _, event := range events {
		lines = append(lines, fmt.Sprintf("%s | %s | actor %d | target %s %d", event.CreatedAt.UTC().Format(time.RFC3339), event.Event, event.ActorID, event.TargetType, event.TargetID))
	}
	content := strings.Builder{}
	content.WriteString("BT /F1 8 Tf 36 756 Td 10 TL\n")
	for _, line := range lines {
		line = asciiPDFText(line)
		for len(line) > 110 {
			content.WriteString("(" + pdfEscape(line[:110]) + ") Tj T*\n")
			line = line[110:]
		}
		content.WriteString("(" + pdfEscape(line) + ") Tj T*\n")
	}
	content.WriteString("ET")
	stream := content.String()
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(stream), stream),
	}
	var output bytes.Buffer
	output.WriteString("%PDF-1.4\n")
	offsets := []int{0}
	for i, object := range objects {
		offsets = append(offsets, output.Len())
		fmt.Fprintf(&output, "%d 0 obj\n%s\nendobj\n", i+1, object)
	}
	xref := output.Len()
	fmt.Fprintf(&output, "xref\n0 %d\n0000000000 65535 f \n", len(offsets))
	for _, offset := range offsets[1:] {
		fmt.Fprintf(&output, "%010d 00000 n \n", offset)
	}
	fmt.Fprintf(&output, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), xref)
	return output.Bytes(), nil
}

func asciiPDFText(value string) string {
	var builder strings.Builder
	for _, character := range value {
		if character >= 32 && character <= 126 {
			builder.WriteRune(character)
		} else {
			builder.WriteByte('?')
		}
	}
	return builder.String()
}

func pdfEscape(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "(", "\\(")
	return strings.ReplaceAll(value, ")", "\\)")
}

func validAuditExportID(value string) bool {
	if len(value) != 26 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'A' || character > 'Z') {
			return false
		}
	}
	return true
}

func opaqueOrganizationAuditID(id uint) string {
	digest := sha256.Sum256([]byte("organization-audit:" + strconv.FormatUint(uint64(id), 10)))
	return "org_" + hex.EncodeToString(digest[:12])
}

func organizationAuditRetentionDays(db *gorm.DB, orgID uint) (int, error) {
	var retention OrganizationAuditRetention
	err := db.Where("organization_id = ?", orgID).First(&retention).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return DefaultOrganizationAuditRetentionDays, nil
	}
	return retention.RetentionDays, err
}

// OrganizationAuditRetentionDays returns the configured policy or the default.
func OrganizationAuditRetentionDays(db *gorm.DB, orgID uint) (int, error) {
	return organizationAuditRetentionDays(db, orgID)
}

// NewOrganizationAuditExportID creates an opaque time-sortable export ID.
func NewOrganizationAuditExportID(now time.Time) (string, error) {
	return newAuditID(now)
}

// ValidOrganizationAuditExportID reports whether an export ID has the
// expected ULID shape before using it in a filesystem path.
func ValidOrganizationAuditExportID(value string) bool {
	return validAuditExportID(value)
}
