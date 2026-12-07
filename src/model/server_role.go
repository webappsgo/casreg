package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"
)

var (
	errInvalidServerRole = errors.New("invalid server role")
	serverRoleSlug       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

// ErrInvalidServerRole identifies invalid names or permission sets.
func ErrInvalidServerRole() error { return errInvalidServerRole }

// ServerRole scopes regular-user capabilities. It never grants Server Admin access.
type ServerRole struct {
	ID              uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	Name            string    `gorm:"size:63;not null;uniqueIndex" json:"name"`
	PermissionsJSON string    `gorm:"type:text;not null;default:'[]'" json:"-"`
	Builtin         bool      `gorm:"not null;default:false" json:"builtin"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	Permissions     []string  `gorm:"-" json:"permissions"`
}

func (ServerRole) TableName() string { return "server_roles" }

var canonicalServerRolePermissions = map[string]struct{}{
	"read": {}, "write": {}, "delete": {}, "moderate": {},
}

// ValidateServerRolePermissions validates and sorts canonical regular-user permissions.
func ValidateServerRolePermissions(permissions []string) ([]string, error) {
	seen := make(map[string]struct{}, len(permissions))
	for _, permission := range permissions {
		if _, ok := canonicalServerRolePermissions[permission]; !ok {
			return nil, fmt.Errorf("%w: unknown permission %q", errInvalidServerRole, permission)
		}
		if _, ok := seen[permission]; ok {
			return nil, fmt.Errorf("%w: duplicate permission %q", errInvalidServerRole, permission)
		}
		seen[permission] = struct{}{}
	}
	result := make([]string, 0, len(seen))
	for permission := range seen {
		result = append(result, permission)
	}
	sort.Strings(result)
	return result, nil
}

// ValidateServerRoleName enforces the API's normalized lowercase slug contract.
func ValidateServerRoleName(name string) error {
	if name != strings.TrimSpace(name) || !serverRoleSlug.MatchString(name) {
		return fmt.Errorf("%w: name must be a normalized lowercase slug", errInvalidServerRole)
	}
	return nil
}

// BeforeSave persists permissions as a stable JSON array.
func (role *ServerRole) BeforeSave(*gorm.DB) error {
	if err := ValidateServerRoleName(role.Name); err != nil {
		return err
	}
	permissions, err := ValidateServerRolePermissions(role.Permissions)
	if err != nil {
		return err
	}
	data, err := json.Marshal(permissions)
	if err != nil {
		return err
	}
	role.PermissionsJSON = string(data)
	return nil
}

// AfterFind exposes persisted permissions as the API model field.
func (role *ServerRole) AfterFind(*gorm.DB) error {
	if role.PermissionsJSON == "" {
		role.Permissions = []string{}
		return nil
	}
	if err := json.Unmarshal([]byte(role.PermissionsJSON), &role.Permissions); err != nil {
		return fmt.Errorf("decode server role permissions: %w", err)
	}
	permissions, err := ValidateServerRolePermissions(role.Permissions)
	if err != nil {
		return err
	}
	role.Permissions = permissions
	return nil
}

// SeedBuiltInServerRoles inserts the fixed built-ins with stable IDs once.
func SeedBuiltInServerRoles(db *gorm.DB) error {
	roles := []ServerRole{
		{ID: 1, Name: "admin", Builtin: true, Permissions: []string{"read", "write", "delete", "moderate"}},
		{ID: 2, Name: "moderator", Builtin: true, Permissions: []string{"read", "write", "moderate"}},
		{ID: 3, Name: "user", Builtin: true, Permissions: []string{"read"}},
	}
	for i := range roles {
		var existing ServerRole
		err := db.Where("name = ?", roles[i].Name).First(&existing).Error
		if err == nil {
			if !existing.Builtin {
				return fmt.Errorf("built-in role %q conflicts with a custom role", roles[i].Name)
			}
			continue
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err := db.Create(&roles[i]).Error; err != nil {
			return err
		}
	}
	return nil
}

// CreateServerRole persists a custom regular-user role.
func CreateServerRole(db *gorm.DB, name string, permissions []string) (*ServerRole, error) {
	if err := ValidateServerRoleName(name); err != nil {
		return nil, err
	}
	permissions, err := ValidateServerRolePermissions(permissions)
	if err != nil {
		return nil, err
	}
	role := &ServerRole{Name: name, Permissions: permissions}
	if err := db.Create(role).Error; err != nil {
		return nil, err
	}
	return role, nil
}

// UpdateServerRole changes a custom role's name and permission set.
func UpdateServerRole(db *gorm.DB, id uint, name string, permissions []string) (*ServerRole, error) {
	var role ServerRole
	if err := db.First(&role, id).Error; err != nil {
		return nil, err
	}
	if role.Builtin {
		return nil, gorm.ErrInvalidData
	}
	if err := ValidateServerRoleName(name); err != nil {
		return nil, err
	}
	permissions, err := ValidateServerRolePermissions(permissions)
	if err != nil {
		return nil, err
	}
	role.Name, role.Permissions = name, permissions
	if err := db.Save(&role).Error; err != nil {
		return nil, err
	}
	return &role, nil
}

// DeleteServerRole replaces assignments and removes a custom role atomically.
func DeleteServerRole(db *gorm.DB, id, replacementID uint) error {
	if id == replacementID || replacementID == 0 {
		return errInvalidServerRole
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var role, replacement ServerRole
		if err := tx.First(&role, id).Error; err != nil {
			return err
		}
		if role.Builtin {
			return gorm.ErrInvalidData
		}
		if err := tx.First(&replacement, replacementID).Error; err != nil {
			return err
		}
		if err := tx.Model(&User{}).Where("role_id = ?", id).Update("role_id", replacementID).Error; err != nil {
			return err
		}
		return tx.Delete(&role).Error
	})
}
