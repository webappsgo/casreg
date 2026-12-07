package model

import "time"

type CaptchaChallenge struct {
	ID         string    `gorm:"primaryKey;size:32"`
	AnswerHash string    `gorm:"size:64;not null"`
	ExpiresAt  time.Time `gorm:"not null;index:idx_captcha_challenges_expires"`
}
