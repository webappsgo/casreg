package model

import (
	"errors"
	"net/netip"
	"time"

	"gorm.io/gorm"
)

type IPBlockType string

const (
	IPBlockTemporary IPBlockType = "temporary"
	IPBlockExtended  IPBlockType = "extended"
	IPBlockPermanent IPBlockType = "permanent"
)

type IPBlock struct {
	Base
	Network      string      `gorm:"size:64;not null;index" json:"ip"`
	Type         IPBlockType `gorm:"size:16;not null;index" json:"type"`
	Reason       string      `gorm:"size:500;not null" json:"reason"`
	BlockedAt    time.Time   `gorm:"not null;index" json:"blocked_at"`
	ExpiresAt    *time.Time  `gorm:"index" json:"expires_at,omitempty"`
	OffenseCount int         `gorm:"not null;default:1" json:"offense_count"`
	AutoBlocked  bool        `gorm:"not null;default:false;index" json:"auto_blocked"`
	BlockedBy    string      `gorm:"size:64" json:"blocked_by,omitempty"`
	ReleasedAt   *time.Time  `gorm:"index" json:"released_at,omitempty"`
}

func (IPBlock) TableName() string { return "ip_blocks" }

type IPAllowlistEntry struct {
	Base
	CIDR        string    `gorm:"column:cidr;size:64;not null;uniqueIndex" json:"cidr"`
	Description string    `gorm:"size:500;not null" json:"description"`
	AddedAt     time.Time `gorm:"not null" json:"added_at"`
	AddedBy     string    `gorm:"size:64;not null" json:"added_by"`
}

func (IPAllowlistEntry) TableName() string { return "ip_allowlist" }

var (
	ErrInvalidIPNetwork = errors.New("invalid IP address or CIDR")
	ErrIPBlockExists    = errors.New("an active block already exists")
	ErrIPBlockNotFound  = errors.New("active block not found")
	ErrAllowlistExists  = errors.New("CIDR is already allowlisted")
	ErrAllowlistMissing = errors.New("allowlist entry not found")
)

// NormalizeIPNetwork canonicalizes an IP address or CIDR into a masked prefix.
func NormalizeIPNetwork(value string) (netip.Prefix, error) {
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, ErrInvalidIPNetwork
	}
	address := prefix.Addr().Unmap()
	bits := prefix.Bits()
	if prefix.Addr().Is4In6() {
		bits -= 96
		if bits < 0 {
			return netip.Prefix{}, ErrInvalidIPNetwork
		}
	}
	if bits > address.BitLen() {
		return netip.Prefix{}, ErrInvalidIPNetwork
	}
	return netip.PrefixFrom(address, bits).Masked(), nil
}

// MigrateIPSecurity creates the durable IP security tables.
func MigrateIPSecurity(db *gorm.DB) error {
	return db.AutoMigrate(&IPBlock{}, &IPAllowlistEntry{})
}

// IPAllowlistContains reports whether an address belongs to a saved entry.
func IPAllowlistContains(db *gorm.DB, address string) (bool, string, error) {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return false, "", ErrInvalidIPNetwork
	}
	parsed = parsed.Unmap()
	var entries []IPAllowlistEntry
	if err := db.Find(&entries).Error; err != nil {
		return false, "", err
	}
	for _, entry := range entries {
		prefix, err := NormalizeIPNetwork(entry.CIDR)
		if err == nil && prefix.Contains(parsed) {
			return true, prefix.String(), nil
		}
	}
	return false, "", nil
}

// IPBlocked reports whether an address has a current, unreleased block.
func IPBlocked(db *gorm.DB, address string, now time.Time) (bool, *IPBlock, error) {
	parsed, err := netip.ParseAddr(address)
	if err != nil {
		return false, nil, ErrInvalidIPNetwork
	}
	parsed = parsed.Unmap()
	var blocks []IPBlock
	if err := db.Where("released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", now.UTC()).Order("blocked_at DESC, id DESC").Find(&blocks).Error; err != nil {
		return false, nil, err
	}
	for index := range blocks {
		prefix, err := NormalizeIPNetwork(blocks[index].Network)
		if err == nil && prefix.Contains(parsed) {
			return true, &blocks[index], nil
		}
	}
	return false, nil, nil
}
