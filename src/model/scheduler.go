package model

// SchedulerTask stores the persistent state for one scheduled task.
type SchedulerTask struct {
	ID          string  `gorm:"primaryKey;size:255" json:"id"`
	Name        string  `gorm:"not null;size:255" json:"name"`
	TaskType    string  `gorm:"not null;default:global;size:32" json:"task_type"`
	Enabled     bool    `gorm:"not null;default:true" json:"enabled"`
	Schedule    string  `gorm:"not null;size:255" json:"schedule"`
	RetryOnFail bool    `gorm:"not null;default:false" json:"retry_on_fail"`
	RetryDelay  string  `gorm:"not null;default:5m;size:32" json:"retry_delay"`
	Timeout     string  `gorm:"not null;default:1h;size:32" json:"timeout"`
	LastRun     *int64  `json:"last_run,omitempty"`
	NextRun     *int64  `json:"next_run,omitempty"`
	LastStatus  *string `gorm:"size:32" json:"last_status,omitempty"`
	LastError   *string `json:"last_error,omitempty"`
	RunCount    uint64  `gorm:"not null;default:0" json:"run_count"`
	FailCount   uint64  `gorm:"not null;default:0" json:"fail_count"`
	LockedBy    *string `gorm:"size:255" json:"locked_by,omitempty"`
	LockedAt    *int64  `json:"locked_at,omitempty"`
}

// TableName returns the canonical scheduler task table name.
func (SchedulerTask) TableName() string { return "scheduler_tasks" }

// SchedulerHistory records one task invocation.
type SchedulerHistory struct {
	ID         uint64  `gorm:"primaryKey;autoIncrement" json:"id"`
	TaskID     string  `gorm:"not null;size:255;index:idx_scheduler_history_task" json:"task_id"`
	StartedAt  int64   `gorm:"not null;index:idx_scheduler_history_started" json:"started_at"`
	FinishedAt *int64  `json:"finished_at,omitempty"`
	Status     string  `gorm:"not null;size:32" json:"status"`
	Error      *string `json:"error,omitempty"`
	DurationMS *int64  `json:"duration_ms,omitempty"`
}

// TableName returns the canonical scheduler history table name.
func (SchedulerHistory) TableName() string { return "scheduler_history" }
