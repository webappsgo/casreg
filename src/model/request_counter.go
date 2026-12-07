package model

import "time"

// RequestCounter stores aggregate server request counts without path or identity data.
type RequestCounter struct {
	Key       string `gorm:"primaryKey;size:64"`
	Value     uint64 `gorm:"not null;default:0"`
	UpdatedAt time.Time
}

func (RequestCounter) TableName() string { return "request_counters" }
