package handler

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/scheduler"
	"gorm.io/gorm"
)

type schedulerSettingsInput struct {
	Enabled     *config.Bool `json:"enabled"`
	Schedule    string       `json:"schedule"`
	RetryOnFail *config.Bool `json:"retry_on_fail"`
	RetryDelay  string       `json:"retry_delay"`
	Timeout     string       `json:"timeout"`
}

type schedulerPageView struct {
	adminPageView
	Tasks      []model.SchedulerTask
	Task       model.SchedulerTask
	History    []model.SchedulerHistory
	IsDetail   bool
	CanDisable bool
}

// ListSchedulerTasks returns persisted scheduler task settings.
func ListSchedulerTasks(sched *scheduler.Scheduler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if schedulerUnavailable(w, r, sched) {
			return
		}
		tasks, err := sched.TaskSettings()
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SCHEDULER_UNAVAILABLE", "Scheduler tasks are unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, tasks)
	}
}

// GetSchedulerTask returns task settings and the latest 100 recorded runs.
func GetSchedulerTask(db *gorm.DB, sched *scheduler.Scheduler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if schedulerUnavailable(w, r, sched) {
			return
		}
		task, err := sched.TaskSettingsByID(chi.URLParam(r, "id"))
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scheduler task was not found", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SCHEDULER_UNAVAILABLE", "Scheduler task is unavailable", nil)
			return
		}
		var history []model.SchedulerHistory
		if err := db.Where("task_id = ?", task.ID).Order("started_at DESC, id DESC").Limit(100).Find(&history).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SCHEDULER_UNAVAILABLE", "Scheduler history is unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]interface{}{"task": task, "history": history})
	}
}

// PatchSchedulerTask updates only settings declared for a scheduler task.
func PatchSchedulerTask(sched *scheduler.Scheduler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if schedulerUnavailable(w, r, sched) {
			return
		}
		var input schedulerSettingsInput
		if err := decodeSchedulerInput(w, r, &input); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Request body must be valid scheduler settings", nil)
			return
		}
		id := chi.URLParam(r, "id")
		task, err := sched.TaskSettingsByID(id)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scheduler task was not found", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SCHEDULER_UNAVAILABLE", "Scheduler task is unavailable", nil)
			return
		}
		schedule, retryOnFail, retryDelay, timeout := task.Schedule, task.RetryOnFail, task.RetryDelay, task.Timeout
		var enabled *bool
		if input.Enabled != nil {
			value := bool(*input.Enabled)
			enabled = &value
		}
		if input.Schedule != "" {
			schedule = input.Schedule
		}
		if input.RetryOnFail != nil {
			retryOnFail = bool(*input.RetryOnFail)
		}
		if input.RetryDelay != "" {
			retryDelay = input.RetryDelay
		}
		if input.Timeout != "" {
			timeout = input.Timeout
		}
		if err := sched.UpdateTaskConfiguration(id, schedule, retryOnFail, retryDelay, timeout, enabled); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scheduler task was not found", nil)
				return
			}
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_SETTINGS", err.Error(), nil)
			return
		}
		updated, err := sched.TaskSettingsByID(id)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SCHEDULER_UNAVAILABLE", "Updated scheduler task is unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, updated)
	}
}

// SetSchedulerTaskEnabled enables or disables one scheduler task.
func SetSchedulerTaskEnabled(sched *scheduler.Scheduler, enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if schedulerUnavailable(w, r, sched) {
			return
		}
		id := chi.URLParam(r, "id")
		if err := sched.SetTaskEnabled(id, enabled); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scheduler task was not found", nil)
				return
			}
			writeError(w, r, http.StatusUnprocessableEntity, "INVALID_SETTINGS", err.Error(), nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]interface{}{"id": id, "enabled": enabled})
	}
}

// RunSchedulerTask queues a registered task for immediate execution.
func RunSchedulerTask(sched *scheduler.Scheduler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if schedulerUnavailable(w, r, sched) {
			return
		}
		id := chi.URLParam(r, "id")
		if err := sched.RunTaskNow(id); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scheduler task was not found", nil)
				return
			}
			writeError(w, r, http.StatusServiceUnavailable, "SCHEDULER_UNAVAILABLE", "Scheduler task could not be started", nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, map[string]interface{}{"id": id, "status": "queued"})
	}
}

// SchedulerTaskHistory returns the latest 100 executions for a task.
func SchedulerTaskHistory(db *gorm.DB, sched *scheduler.Scheduler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if schedulerUnavailable(w, r, sched) {
			return
		}
		if db == nil {
			writeError(w, r, http.StatusServiceUnavailable, "SCHEDULER_UNAVAILABLE", "Scheduler history is unavailable", nil)
			return
		}
		id := chi.URLParam(r, "id")
		if _, err := sched.TaskSettingsByID(id); errors.Is(err, gorm.ErrRecordNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scheduler task was not found", nil)
			return
		} else if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SCHEDULER_UNAVAILABLE", "Scheduler task is unavailable", nil)
			return
		}
		var history []model.SchedulerHistory
		if err := db.Where("task_id = ?", id).Order("started_at DESC, id DESC").Limit(100).Find(&history).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SCHEDULER_UNAVAILABLE", "Scheduler history is unavailable", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, history)
	}
}

// AdminSchedulerPage renders task status, controls, and recent run history.
func AdminSchedulerPage(cfg *config.Config, db *gorm.DB, templates fs.FS, sched *scheduler.Scheduler, branding ...string) http.HandlerFunc {
	page, templateErr := parseAdminShellPage(templates, "server/template/page/admin_scheduler.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if templateErr != nil {
			http.Error(w, "Scheduler page unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method == http.MethodPost {
			if schedulerUnavailable(w, r, sched) {
				return
			}
			if err := applySchedulerForm(sched, r); err != nil {
				http.Error(w, "Scheduler settings could not be updated", http.StatusUnprocessableEntity)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/scheduler?notice=updated"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		view := schedulerPageView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.shell.scheduler")), IsDetail: chi.URLParam(r, "id") != ""}
		view.Description = i18n.Translate(view.Language, "admin.scheduler.description")
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if view.IsDetail {
			id := chi.URLParam(r, "id")
			task, err := sched.TaskSettingsByID(id)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				http.NotFound(w, r)
				return
			} else if err != nil {
				http.Error(w, "Scheduler task is unavailable", http.StatusInternalServerError)
				return
			}
			view.Task = task
			view.CanDisable = scheduler.TaskCanBeDisabled(view.Task.ID)
			if err := db.Where("task_id = ?", view.Task.ID).Order("started_at DESC, id DESC").Limit(100).Find(&view.History).Error; err != nil {
				http.Error(w, "Scheduler history is unavailable", http.StatusInternalServerError)
				return
			}
		} else {
			tasks, err := sched.TaskSettings()
			if err != nil {
				http.Error(w, "Scheduler tasks are unavailable", http.StatusInternalServerError)
				return
			}
			view.Tasks = tasks
		}
		switch r.URL.Query().Get("notice") {
		case "updated":
			view.Notice = i18n.Translate(view.Language, "admin.scheduler.notice_updated")
		case "run":
			view.Notice = i18n.Translate(view.Language, "admin.scheduler.notice_run")
		case "enable":
			view.Notice = i18n.Translate(view.Language, "admin.scheduler.notice_enabled")
		case "disable":
			view.Notice = i18n.Translate(view.Language, "admin.scheduler.notice_disabled")
		}
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func applySchedulerForm(sched *scheduler.Scheduler, r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "" {
		return gorm.ErrRecordNotFound
	}
	switch r.FormValue("action") {
	case "update":
		task, err := sched.TaskSettingsByID(id)
		if err != nil {
			return err
		}
		return sched.UpdateTaskConfiguration(id, r.FormValue("schedule"), task.RetryOnFail, task.RetryDelay, task.Timeout, nil)
	default:
		return errors.New("unsupported scheduler action")
	}
}

// AdminSchedulerWebAction executes a scheduler control from its dedicated
// no-JavaScript form route.
func AdminSchedulerWebAction(cfg *config.Config, sched *scheduler.Scheduler, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if schedulerUnavailable(w, r, sched) {
			return
		}
		id := strings.TrimSpace(chi.URLParam(r, "id"))
		var err error
		switch action {
		case "run":
			err = sched.RunTaskNow(id)
		case "enable":
			err = sched.SetTaskEnabled(id, true)
		case "disable":
			err = sched.SetTaskEnabled(id, false)
		default:
			http.NotFound(w, r)
			return
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "Scheduler action could not be completed", http.StatusUnprocessableEntity)
			return
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfgPath(r)+"/scheduler/"+url.PathEscape(id)+"?notice="+url.QueryEscape(action)), http.StatusSeeOther)
	}
}

func decodeSchedulerInput(w http.ResponseWriter, r *http.Request, value interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("request contains multiple JSON values")
	}
	return nil
}

func schedulerUnavailable(w http.ResponseWriter, r *http.Request, sched *scheduler.Scheduler) bool {
	if sched != nil {
		return false
	}
	writeError(w, r, http.StatusServiceUnavailable, "SCHEDULER_UNAVAILABLE", "Scheduler is unavailable", nil)
	return true
}
