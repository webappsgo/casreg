package metrics

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const statsBucketCount = 24

type statsBucket struct {
	hour  int64
	count uint64
}

type registeredStat struct {
	key   string
	value func() uint64
}

// ProjectStat is a named aggregate counter in registration order.
type ProjectStat struct {
	Key   string
	Value uint64
}

// Stats tracks low-cardinality process-wide HTTP totals for public health data.
type Stats struct {
	mu             sync.Mutex
	flushMu        sync.Mutex
	total          uint64
	buckets        [statsBucketCount]statsBucket
	active         uint64
	pendingTotal   uint64
	pendingBuckets map[int64]uint64
	db             *gorm.DB
	cancel         context.CancelFunc
	done           chan struct{}
	projectStats   []registeredStat
}

// Snapshot contains aggregate counters safe for public status responses.
type Snapshot struct {
	RequestsTotal     uint64
	Requests24h       uint64
	ActiveConnections uint64
	ProjectStats      []ProjectStat
}

// NewStats creates an empty health statistics collector.
func NewStats() *Stats {
	return &Stats{pendingBuckets: make(map[int64]uint64)}
}

// RegisterStat registers a cached aggregate counter once, in output order.
func (s *Stats) RegisterStat(key string, value func() uint64) error {
	if s == nil || !validStatKey(key) || value == nil {
		return fmt.Errorf("invalid project statistic registration")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, stat := range s.projectStats {
		if stat.key == key {
			return fmt.Errorf("project statistic %q is already registered", key)
		}
	}
	s.projectStats = append(s.projectStats, registeredStat{key: key, value: value})
	return nil
}

func validStatKey(key string) bool {
	if key == "requests_total" || key == "requests_24h" || key == "active_connections" {
		return false
	}
	if key == "" || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	segmentStart := true
	for _, char := range key {
		if char == '_' {
			if segmentStart {
				return false
			}
			segmentStart = true
			continue
		}
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
		segmentStart = false
	}
	for _, suffix := range []string{"_total", "_24h", "_active", "_healthy"} {
		if strings.HasSuffix(key, suffix) && len(key) > len(suffix) {
			return true
		}
	}
	return false
}

// Start restores durable counters and flushes new counts every 30 seconds.
func (s *Stats) Start(db *gorm.DB) error {
	if s == nil || db == nil {
		return fmt.Errorf("statistics collector and database are required")
	}
	s.mu.Lock()
	if s.cancel != nil {
		s.mu.Unlock()
		return fmt.Errorf("statistics collector is already running")
	}
	s.mu.Unlock()
	var counters []model.RequestCounter
	if err := db.Find(&counters).Error; err != nil {
		return fmt.Errorf("load request counters: %w", err)
	}
	s.mu.Lock()
	for _, counter := range counters {
		if counter.Key == "total" {
			s.total = counter.Value
			continue
		}
		if !strings.HasPrefix(counter.Key, "hour:") {
			continue
		}
		hour, err := strconv.ParseInt(strings.TrimPrefix(counter.Key, "hour:"), 10, 64)
		if err != nil {
			continue
		}
		bucket := &s.buckets[hour%statsBucketCount]
		if bucket.hour <= hour {
			bucket.hour = hour
			bucket.count = counter.Value
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.db = db
	s.cancel = cancel
	s.done = make(chan struct{})
	s.mu.Unlock()
	go s.flushLoop(ctx)
	return nil
}

// Stop flushes pending counts and waits for the periodic writer to stop.
func (s *Stats) Stop() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
		s.mu.Lock()
		s.cancel = nil
		s.mu.Unlock()
	}
	return s.Flush()
}

func (s *Stats) flushLoop(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.Flush(); err != nil {
				logrus.WithError(err).Warn("Request counter flush failed")
				continue
			}
		}
	}
}

// Flush atomically adds buffered counters to the shared server database.
func (s *Stats) Flush() error {
	if s == nil {
		return nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.mu.Lock()
	db := s.db
	total := s.pendingTotal
	buckets := make(map[int64]uint64, len(s.pendingBuckets))
	for hour, count := range s.pendingBuckets {
		buckets[hour] = count
	}
	s.pendingTotal = 0
	s.pendingBuckets = make(map[int64]uint64)
	s.mu.Unlock()
	if total == 0 && len(buckets) == 0 {
		return nil
	}
	if db == nil {
		s.restorePending(total, buckets)
		return fmt.Errorf("request counter database is not initialized")
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		currentHour := time.Now().UTC().Unix() / 3600
		var persisted []model.RequestCounter
		if err := tx.Select("key").Where("key LIKE ?", "hour:%").Find(&persisted).Error; err != nil {
			return err
		}
		for _, counter := range persisted {
			hour, err := strconv.ParseInt(strings.TrimPrefix(counter.Key, "hour:"), 10, 64)
			if err == nil && hour <= currentHour-statsBucketCount {
				if err := tx.Delete(&model.RequestCounter{}, "key = ?", counter.Key).Error; err != nil {
					return err
				}
			}
		}
		if total > 0 {
			if err := incrementCounter(tx, "total", total); err != nil {
				return err
			}
		}
		for hour, count := range buckets {
			if err := incrementCounter(tx, "hour:"+strconv.FormatInt(hour, 10), count); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		s.restorePending(total, buckets)
		return fmt.Errorf("flush request counters: %w", err)
	}
	return nil
}

func incrementCounter(tx *gorm.DB, key string, value uint64) error {
	result := tx.Model(&model.RequestCounter{}).Where("key = ?", key).Update("value", gorm.Expr("value + ?", value))
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected > 0 {
		return nil
	}
	if err := tx.Create(&model.RequestCounter{Key: key, Value: value}).Error; err != nil {
		return err
	}
	return nil
}

func (s *Stats) restorePending(total uint64, buckets map[int64]uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingTotal += total
	for hour, count := range buckets {
		s.pendingBuckets[hour] += count
	}
}

// Middleware records every completed HTTP request without retaining paths or IDs.
func (s *Stats) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.active++
		s.mu.Unlock()
		defer func() { s.record(r, time.Now()) }()
		next.ServeHTTP(w, r)
	})
}

// Snapshot returns lifetime and rolling 24-hour totals at the current time.
func (s *Stats) Snapshot(now time.Time) Snapshot {
	if s == nil {
		return Snapshot{}
	}
	s.mu.Lock()
	currentHour := now.UTC().Unix() / 3600
	var lastDay uint64
	for _, bucket := range s.buckets {
		if bucket.count > 0 && bucket.hour <= currentHour && bucket.hour > currentHour-statsBucketCount {
			lastDay += bucket.count
		}
	}
	registered := append([]registeredStat(nil), s.projectStats...)
	snapshot := Snapshot{RequestsTotal: s.total, Requests24h: lastDay, ActiveConnections: s.active}
	s.mu.Unlock()
	for _, stat := range registered {
		snapshot.ProjectStats = append(snapshot.ProjectStats, ProjectStat{Key: stat.key, Value: stat.value()})
	}
	return snapshot
}

func (s *Stats) record(r *http.Request, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active > 0 {
		s.active--
	}
	if isExcludedRequest(r.URL.Path) {
		return
	}
	hour := at.UTC().Unix() / 3600
	index := hour % statsBucketCount
	bucket := &s.buckets[index]
	if bucket.hour != hour {
		bucket.hour = hour
		bucket.count = 0
	}
	bucket.count++
	s.total++
	s.pendingTotal++
	s.pendingBuckets[hour]++
}

func isExcludedRequest(path string) bool {
	return path == "/server/healthz" || path == "/healthz" || path == "/api/healthz" ||
		path == "/metrics" || strings.HasPrefix(path, "/server/metrics") || strings.HasPrefix(path, "/api/metrics") ||
		strings.HasPrefix(path, "/api/") && (strings.HasSuffix(path, "/server/healthz") || strings.Contains(path, "/server/metrics"))
}
