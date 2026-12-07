package model

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

const learnedOriginRetention = 30 * 24 * time.Hour
const learnedOriginLimit = 1000
const learnedOriginWriteInterval = time.Minute

type LearnedOrigin struct {
	Host       string `gorm:"primaryKey;size:260"`
	Scheme     string `gorm:"not null;default:https;size:8;check:scheme IN ('http','https')"`
	FirstSeen  int64  `gorm:"not null"`
	ObservedAt int64  `gorm:"not null;index"`
	Source     string `gorm:"not null;default:trusted_proxy;size:32"`
}

func (LearnedOrigin) TableName() string { return "learned_origins" }

func NormalizeLearnedOriginHost(value string) (string, error) {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse("//" + value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("invalid learned origin host")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return "", errors.New("invalid learned origin host")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || !clusterHostnameLabelPattern.MatchString(label) {
			return "", errors.New("invalid learned origin host")
		}
	}
	port := parsed.Port()
	if port != "" {
		portNumber, parseErr := strconv.Atoi(port)
		if parseErr != nil || portNumber < 1 || portNumber > 65535 {
			return "", errors.New("invalid learned origin port")
		}
		if port != "443" {
			host = net.JoinHostPort(host, port)
		}
	}
	return host, nil
}

func RecordLearnedOrigin(db *gorm.DB, value string, observed time.Time, schemes ...string) (bool, error) {
	if db == nil {
		return false, errors.New("learned-origin database is unavailable")
	}
	host, err := NormalizeLearnedOriginHost(value)
	if err != nil {
		return false, err
	}
	if observed.IsZero() {
		observed = time.Now().UTC()
	}
	stamp := observed.UTC().Unix()
	scheme := "https"
	if len(schemes) > 0 && strings.TrimSpace(schemes[0]) != "" {
		scheme = strings.ToLower(strings.TrimSpace(schemes[0]))
		if scheme != "http" && scheme != "https" {
			return false, errors.New("invalid learned origin scheme")
		}
	}
	created := false
	err = db.Transaction(func(tx *gorm.DB) error {
		var current LearnedOrigin
		err := tx.First(&current, "host = ?", host).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			current = LearnedOrigin{Host: host, Scheme: scheme, FirstSeen: stamp, ObservedAt: stamp, Source: "trusted_proxy"}
			if err := tx.Create(&current).Error; err != nil {
				return err
			}
			created = true
			return nil
		}
		if err != nil {
			return err
		}
		if current.Source != "trusted_proxy" {
			return errors.New("learned origin has an invalid source")
		}
		updates := map[string]any{}
		if scheme != "" && current.Scheme != scheme {
			updates["scheme"] = scheme
		}
		if stamp-current.ObservedAt >= int64(learnedOriginWriteInterval.Seconds()) || len(updates) > 0 {
			updates["observed_at"] = stamp
			return tx.Model(&current).Updates(updates).Error
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("record trusted-proxy origin: %w", err)
	}
	return created, nil
}

func ReadLearnedOrigins(db *gorm.DB, now time.Time) ([]LearnedOrigin, error) {
	if db == nil {
		return nil, errors.New("learned-origin database is unavailable")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var origins []LearnedOrigin
	err := db.Where("source = ? AND observed_at >= ?", "trusted_proxy", now.UTC().Add(-learnedOriginRetention).Unix()).
		Order("observed_at DESC").Limit(learnedOriginLimit).Find(&origins).Error
	if err != nil {
		return nil, fmt.Errorf("read trusted-proxy origins: %w", err)
	}
	return origins, nil
}

func PruneLearnedOrigins(db *gorm.DB, now time.Time) error {
	if db == nil {
		return errors.New("learned-origin database is unavailable")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := db.Where("observed_at < ?", now.UTC().Add(-learnedOriginRetention).Unix()).Delete(&LearnedOrigin{}).Error; err != nil {
		return err
	}
	var origins []LearnedOrigin
	if err := db.Order("observed_at DESC").Order("host ASC").Find(&origins).Error; err != nil {
		return err
	}
	if len(origins) <= learnedOriginLimit {
		return nil
	}
	remove := make([]string, 0, len(origins)-learnedOriginLimit)
	for _, origin := range origins[learnedOriginLimit:] {
		remove = append(remove, origin.Host)
	}
	sort.Strings(remove)
	return db.Where("host IN ?", remove).Delete(&LearnedOrigin{}).Error
}
