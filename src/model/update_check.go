package model

import (
	"errors"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const UpdateCheckStateID = "server"

type UpdateCheckState struct {
	ID             string `gorm:"primaryKey;size:32" json:"id"`
	Channel        string `gorm:"not null;size:16" json:"channel"`
	CurrentVersion string `gorm:"not null;size:128" json:"current_version"`
	LatestVersion  string `gorm:"not null;size:128" json:"latest_version"`
	Available      bool   `gorm:"not null" json:"available"`
	CheckedAt      int64  `gorm:"not null" json:"checked_at"`
}

func (UpdateCheckState) TableName() string { return "update_check_state" }

func SaveUpdateCheckState(db *gorm.DB, state UpdateCheckState) error {
	if db == nil {
		return errors.New("update check database is unavailable")
	}
	if state.ID != UpdateCheckStateID || state.Channel == "" || state.CurrentVersion == "" || state.LatestVersion == "" || state.CheckedAt <= 0 {
		return errors.New("update check result is invalid")
	}
	return db.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"channel", "current_version", "latest_version", "available", "checked_at",
		}),
	}).Create(&state).Error
}

func LoadUpdateCheckState(db *gorm.DB) (*UpdateCheckState, error) {
	if db == nil {
		return nil, errors.New("update check database is unavailable")
	}
	var state UpdateCheckState
	if err := db.First(&state, "id = ?", UpdateCheckStateID).Error; err != nil {
		return nil, err
	}
	return &state, nil
}
