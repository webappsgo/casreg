package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrInvalidClusterJoinToken = errors.New("invalid cluster join token")
var ErrClusterJoinTokenExists = errors.New("an unused join token already exists for this hostname")
var ErrClusterNodeExists = errors.New("cluster node already exists")
var ErrClusterTokenConsumed = errors.New("cluster join token cannot be completed")

var clusterJoinTokenCreateMutex sync.Mutex

var clusterNodeIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var clusterHostnameLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ClusterNode stores the node's public identity and its latest shared-database heartbeat.
type ClusterNode struct {
	ID                         string     `gorm:"primaryKey;size:63" json:"id"`
	DisplayName                string     `gorm:"size:80;not null" json:"display_name"`
	Hostname                   string     `gorm:"size:253;not null;index" json:"hostname"`
	IPAddress                  string     `gorm:"size:64" json:"-"`
	PublicURL                  string     `gorm:"size:2048;not null" json:"public_url"`
	Version                    string     `gorm:"size:64;not null" json:"version"`
	CommitHash                 string     `gorm:"size:64" json:"commit_hash"`
	Status                     string     `gorm:"size:16;not null;index" json:"status"`
	LastHeartbeat              *time.Time `gorm:"index" json:"last_heartbeat"`
	JoinedAt                   time.Time  `gorm:"not null" json:"joined_at"`
	SystemInfo                 string     `gorm:"type:text;not null;default:'{}'" json:"-"`
	InstallationSecretVersion  int        `gorm:"not null;default:0" json:"-"`
	ServerEncryptionKeyVersion int        `gorm:"column:server_security_encryption_key_version;not null;default:0" json:"-"`
	CookieSigningKeyVersion    int        `gorm:"not null;default:0" json:"-"`
	CSRFTokenSecretVersion     int        `gorm:"not null;default:0" json:"-"`
	LearnedOriginsVersion      *time.Time `json:"-"`
}

func (ClusterNode) TableName() string { return "nodes" }

// ClusterJoinToken stores only a SHA-256 digest of its one-time secret.
type ClusterJoinToken struct {
	ID           string     `gorm:"primaryKey;size:36" json:"id"`
	TokenHash    string     `gorm:"uniqueIndex;size:64;not null" json:"-"`
	Hostname     string     `gorm:"size:253;not null;index" json:"hostname"`
	Label        string     `gorm:"size:80;not null;default:''" json:"label"`
	CreatedBy    string     `gorm:"size:64;not null" json:"created_by"`
	CreatedOn    string     `gorm:"size:63;not null" json:"created_on"`
	CreatedAt    time.Time  `gorm:"not null;index" json:"created_at"`
	ExpiresAt    time.Time  `gorm:"not null;index" json:"expires_at"`
	UsedAt       *time.Time `gorm:"index" json:"used_at"`
	UsedBy       *string    `gorm:"size:63" json:"used_by"`
	LockoutUntil *time.Time `gorm:"index" json:"lockout_until"`
}

func (ClusterJoinToken) TableName() string { return "cluster_join_tokens" }

// ClusterNodeIdentity is node-local and is persisted separately from shared node rows.
type ClusterNodeIdentity struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	PublicURL   string `json:"public_url"`
}

// MigrateClusterNodes creates the shared cluster node and enrollment-token tables.
func MigrateClusterNodes(db *gorm.DB) error {
	if db == nil {
		return errors.New("database is unavailable")
	}
	if err := db.AutoMigrate(&ClusterNode{}, &ClusterJoinToken{}, &AppSecretRevocation{}); err != nil {
		return err
	}
	if err := MigrateClusterState(db); err != nil {
		return err
	}
	return MigrateClusterConfig(db)
}

// ValidClusterNodeID validates the immutable node identifier format.
func ValidClusterNodeID(value string) bool { return clusterNodeIDPattern.MatchString(value) }

// NormalizeClusterHostname accepts an RFC 1123 host name and returns its lowercase form.
func NormalizeClusterHostname(value string) (string, error) {
	hostname := strings.ToLower(strings.TrimSpace(value))
	if len(hostname) == 0 || len(hostname) > 253 || strings.HasSuffix(hostname, ".") || strings.ContainsAny(hostname, ":/\\") {
		return "", errors.New("hostname must be an RFC 1123 host name")
	}
	for _, label := range strings.Split(hostname, ".") {
		if !clusterHostnameLabelPattern.MatchString(label) {
			return "", errors.New("hostname must be an RFC 1123 host name")
		}
	}
	return hostname, nil
}

// CreateClusterJoinToken creates a bound token and returns its plaintext exactly once.
func CreateClusterJoinToken(db *gorm.DB, hostname, label string, adminID uint, nodeID string, now time.Time) (ClusterJoinToken, string, error) {
	if db == nil {
		return ClusterJoinToken{}, "", errors.New("database is unavailable")
	}
	hostname, err := NormalizeClusterHostname(hostname)
	if err != nil {
		return ClusterJoinToken{}, "", err
	}
	label = strings.TrimSpace(label)
	if label != "" && (!utf8.ValidString(label) || utf8.RuneCountInString(label) > 80) {
		return ClusterJoinToken{}, "", errors.New("label must be at most 80 characters")
	}
	if nodeID == "" {
		return ClusterJoinToken{}, "", errors.New("local node ID is unavailable")
	}
	clusterJoinTokenCreateMutex.Lock()
	defer clusterJoinTokenCreateMutex.Unlock()
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return ClusterJoinToken{}, "", fmt.Errorf("generate token secret: %w", err)
	}
	token := "node_" + base64.RawURLEncoding.EncodeToString(secret)
	digest := sha256.Sum256([]byte(token))
	now = now.UTC()
	row := ClusterJoinToken{
		ID: uuid.NewString(), TokenHash: hex.EncodeToString(digest[:]), Hostname: hostname,
		Label: label, CreatedBy: fmt.Sprint(adminID), CreatedOn: nodeID,
		CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		var active int64
		if err := tx.Model(&ClusterJoinToken{}).Clauses(clause.Locking{Strength: "UPDATE"}).Where("hostname = ? AND used_at IS NULL AND expires_at > ?", hostname, now).Count(&active).Error; err != nil {
			return err
		}
		if active != 0 {
			return ErrClusterJoinTokenExists
		}
		return tx.Create(&row).Error
	})
	if err != nil {
		return ClusterJoinToken{}, "", err
	}
	return row, token, nil
}

// InspectClusterJoinToken validates the secret and its hostname without consuming it.
func InspectClusterJoinToken(db *gorm.DB, token, hostname string, now time.Time) (ClusterJoinToken, error) {
	if db == nil || !validJoinTokenFormat(token) {
		return ClusterJoinToken{}, ErrInvalidClusterJoinToken
	}
	normalized, err := NormalizeClusterHostname(hostname)
	if err != nil {
		return ClusterJoinToken{}, ErrInvalidClusterJoinToken
	}
	digest := sha256.Sum256([]byte(token))
	var row ClusterJoinToken
	if err := db.Where("token_hash = ?", hex.EncodeToString(digest[:])).First(&row).Error; err != nil {
		return ClusterJoinToken{}, ErrInvalidClusterJoinToken
	}
	if !strings.EqualFold(row.Hostname, normalized) || row.UsedAt != nil || !row.ExpiresAt.After(now.UTC()) || row.LockoutUntil != nil && row.LockoutUntil.After(now.UTC()) {
		return ClusterJoinToken{}, ErrInvalidClusterJoinToken
	}
	return row, nil
}

// ConsumeClusterJoinToken atomically consumes one still-valid hostname-bound token.
func ConsumeClusterJoinToken(db *gorm.DB, token, hostname string, now time.Time) (ClusterJoinToken, error) {
	normalized, err := NormalizeClusterHostname(hostname)
	if err != nil {
		return ClusterJoinToken{}, ErrInvalidClusterJoinToken
	}
	row, err := InspectClusterJoinToken(db, token, normalized, now)
	if err != nil {
		return ClusterJoinToken{}, err
	}
	now = now.UTC()
	err = db.Transaction(func(tx *gorm.DB) error {
		var locked ClusterJoinToken
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", row.ID).First(&locked).Error; err != nil {
			return ErrInvalidClusterJoinToken
		}
		if locked.UsedAt != nil || !locked.ExpiresAt.After(now) || locked.LockoutUntil != nil && locked.LockoutUntil.After(now) || !strings.EqualFold(locked.Hostname, normalized) {
			return ErrInvalidClusterJoinToken
		}
		lockout := now.Add(90 * 24 * time.Hour)
		result := tx.Model(&ClusterJoinToken{}).Where("id = ? AND used_at IS NULL AND expires_at > ?", locked.ID, now).Updates(map[string]any{"used_at": now, "lockout_until": lockout})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrInvalidClusterJoinToken
		}
		locked.UsedAt, locked.LockoutUntil = &now, &lockout
		row = locked
		return nil
	})
	if err != nil {
		return ClusterJoinToken{}, err
	}
	return row, nil
}

// CompleteClusterNodeJoin registers the joining node and records token use atomically.
func CompleteClusterNodeJoin(db *gorm.DB, tokenID string, node ClusterNode) error {
	if db == nil || !ValidClusterNodeID(node.ID) || node.DisplayName == "" || node.Hostname == "" || node.PublicURL == "" {
		return errors.New("cluster node identity is invalid")
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var token ClusterJoinToken
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("id = ?", tokenID).First(&token).Error; err != nil || token.UsedAt == nil || token.UsedBy != nil {
			return ErrClusterTokenConsumed
		}
		var count int64
		if err := tx.Model(&ClusterNode{}).Where("id = ?", node.ID).Count(&count).Error; err != nil {
			return err
		}
		if count != 0 {
			return ErrClusterNodeExists
		}
		if err := tx.Create(&node).Error; err != nil {
			return err
		}
		updated := tx.Model(&ClusterJoinToken{}).Where("id = ? AND used_at IS NOT NULL AND used_by IS NULL", tokenID).Update("used_by", node.ID)
		if updated.Error != nil {
			return updated.Error
		}
		if updated.RowsAffected != 1 {
			return ErrClusterTokenConsumed
		}
		return nil
	})
}

// RegisterAutomatedClusterNode registers a node authenticated by the global cluster key.
func RegisterAutomatedClusterNode(db *gorm.DB, node ClusterNode) error {
	if db == nil || !ValidClusterNodeID(node.ID) || strings.TrimSpace(node.DisplayName) == "" || strings.TrimSpace(node.Hostname) == "" || strings.TrimSpace(node.PublicURL) == "" {
		return errors.New("cluster node identity is invalid")
	}
	if err := MigrateClusterNodes(db); err != nil {
		return err
	}
	var count int64
	if err := db.Model(&ClusterNode{}).Where("id = ? OR LOWER(hostname) = ?", node.ID, strings.ToLower(node.Hostname)).Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return ErrClusterNodeExists
	}
	if node.JoinedAt.IsZero() {
		node.JoinedAt = time.Now().UTC()
	}
	if node.Status == "" {
		node.Status = "healthy"
	}
	return db.Create(&node).Error
}

func validJoinTokenFormat(token string) bool {
	if !strings.HasPrefix(token, "node_") || len(token) != 37 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "node_"))
	return err == nil && len(decoded) == 24
}
