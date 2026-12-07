package handler

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const securityIDWindowSeconds = int64(48 * 60 * 60)

func currentSecurityID(db *gorm.DB, now time.Time) (string, error) {
	if db == nil {
		return "", gorm.ErrInvalidDB
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return "", err
	}
	window := now.UTC().Unix() / securityIDWindowSeconds
	return securityIDForWindow(secret, window), nil
}

func validSecurityID(db *gorm.DB, supplied string, now time.Time) bool {
	if db == nil || len(supplied) != 16 {
		return false
	}
	secret, err := model.GetOrCreateAppSecret(db, "installation_secret")
	if err != nil {
		return false
	}
	window := now.UTC().Unix() / securityIDWindowSeconds
	for _, candidateWindow := range []int64{window, window - 1} {
		candidate := securityIDForWindow(secret, candidateWindow)
		if hmac.Equal([]byte(candidate), []byte(supplied)) {
			return true
		}
	}
	return false
}

func securityIDForWindow(secret []byte, window int64) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(strconv.FormatInt(window, 10)))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}
