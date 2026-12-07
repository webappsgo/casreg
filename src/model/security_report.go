package model

import "time"

type SecurityReport struct {
	TrackingID         string     `gorm:"primaryKey;size:32"`
	IDWindow           int64      `gorm:"not null;index"`
	Severity           string     `gorm:"size:16;not null"`
	Component          string     `gorm:"size:255;not null"`
	Status             string     `gorm:"size:16;not null;default:received;index"`
	BodyEnc            []byte     `gorm:"not null"`
	BodyAlg            string     `gorm:"size:16;not null"`
	ContactEnc         []byte     `gorm:"not null"`
	ResearcherLanguage string     `gorm:"size:255;not null;default:en"`
	CreditPref         string     `gorm:"size:8;not null;default:no"`
	CreditName         *string    `gorm:"size:120"`
	ResearcherComment  string     `gorm:"type:text;not null;default:''"`
	DisclosureDate     *time.Time `gorm:"type:date"`
	CVERequested       bool       `gorm:"not null;default:false"`
	TokenHash          string     `gorm:"size:64;not null"`
	TokenLastUsed      *time.Time `gorm:"type:date"`
	CreatedAt          time.Time  `gorm:"not null;autoCreateTime"`
	UpdatedAt          time.Time  `gorm:"not null;autoUpdateTime"`
	ClosedAt           *time.Time
}

func (SecurityReport) TableName() string { return "security_reports" }

type SecurityThanks struct {
	TrackingID  string    `gorm:"primaryKey;size:32"`
	Credit      string    `gorm:"size:120;not null"`
	Handle      *string   `gorm:"size:120"`
	Visible     bool      `gorm:"not null;default:true"`
	Severity    string    `gorm:"size:16;not null"`
	DisclosedOn time.Time `gorm:"type:date;not null"`
}

func (SecurityThanks) TableName() string { return "security_thanks" }
