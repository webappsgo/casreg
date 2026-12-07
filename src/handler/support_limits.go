package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
)

type supportRateWindow struct {
	started time.Time
	count   int
}

var supportRateWindows = struct {
	sync.Mutex
	values map[string]supportRateWindow
}{values: make(map[string]supportRateWindow)}

func supportRateLimited(cfg *config.Config, r *http.Request, key string, limit int, window time.Duration) bool {
	if limit <= 0 || window <= 0 {
		return false
	}
	identity := middleware.OriginalPeerIP(r)
	if user := middleware.GetUserFromContext(r.Context()); user != nil {
		identity = "user:" + strconv.FormatUint(uint64(user.ID), 10)
	}
	digest := sha256.Sum256([]byte(identity))
	key = key + ":" + hex.EncodeToString(digest[:])
	now := time.Now().UTC()
	supportRateWindows.Lock()
	defer supportRateWindows.Unlock()
	for candidate, entry := range supportRateWindows.values {
		if now.Sub(entry.started) > window*2 {
			delete(supportRateWindows.values, candidate)
		}
	}
	entry := supportRateWindows.values[key]
	if entry.started.IsZero() || now.Sub(entry.started) >= window {
		entry = supportRateWindow{started: now}
	}
	if entry.count >= limit {
		supportRateWindows.values[key] = entry
		return true
	}
	entry.count++
	if len(supportRateWindows.values) >= 10000 {
		supportRateWindows.values = map[string]supportRateWindow{key: entry}
	} else {
		supportRateWindows.values[key] = entry
	}
	return false
}

func supportRateError(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", strconv.Itoa(60))
	writeError(w, r, http.StatusTooManyRequests, "SUPPORT_RATE_LIMITED", "Support request rate limit exceeded", nil)
}

func supportAttachmentAllowed(cfg *config.Config, mediaType, name string) bool {
	if cfg == nil || len(cfg.Support.AllowedAttachmentTypes) == 0 {
		return true
	}
	mediaType = strings.ToLower(strings.TrimSpace(strings.Split(mediaType, ";")[0]))
	name = strings.ToLower(name)
	for _, allowed := range cfg.Support.AllowedAttachmentTypes {
		allowed = strings.ToLower(strings.TrimSpace(allowed))
		if allowed == mediaType || (strings.HasPrefix(allowed, ".") && strings.HasSuffix(name, allowed)) || (strings.HasSuffix(allowed, "/*") && strings.HasPrefix(mediaType, strings.TrimSuffix(allowed, "*"))) {
			return true
		}
	}
	return false
}

func supportAttachmentSizeLimit(cfg *config.Config, user *model.User) int64 {
	if cfg == nil {
		return 25 << 20
	}
	megabytes := cfg.Support.MaxAttachmentMB
	if user == nil {
		if cfg.Support.RateLimit.GuestFileUploadMB > 0 {
			megabytes = cfg.Support.RateLimit.GuestFileUploadMB
		}
	} else if !supportStaff(user) && cfg.Support.RateLimit.UserFileUploadMB > 0 {
		megabytes = cfg.Support.RateLimit.UserFileUploadMB
	}
	if megabytes <= 0 {
		megabytes = 25
	}
	if megabytes > 1024 {
		megabytes = 1024
	}
	return int64(megabytes) << 20
}

func supportWithinBusinessHours(hours config.SupportBusinessHoursConfig, now time.Time) bool {
	zone := strings.TrimSpace(hours.Timezone)
	if zone == "" {
		zone = "UTC"
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location = time.UTC
	}
	local := now.In(location)
	if !hours.Weekend && (local.Weekday() == time.Saturday || local.Weekday() == time.Sunday) {
		return false
	}
	startText, endText := strings.TrimSpace(hours.WeekdayStart), strings.TrimSpace(hours.WeekdayEnd)
	if startText == "" {
		startText = "09:00"
	}
	if endText == "" {
		endText = "17:00"
	}
	start, errStart := time.Parse("15:04", startText)
	end, errEnd := time.Parse("15:04", endText)
	if errStart != nil || errEnd != nil || !end.After(start) {
		return false
	}
	minute := local.Hour()*60 + local.Minute()
	return minute >= start.Hour()*60+start.Minute() && minute < end.Hour()*60+end.Minute()
}
