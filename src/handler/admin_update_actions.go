package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type UpdateCheckResult struct {
	LatestVersion   string
	UpdateAvailable bool
}

type UpdateCheckOperation func(context.Context, string) (UpdateCheckResult, error)
type UpdateApplyOperation func(context.Context, string) error
type UpdateRestartOperation func(context.Context) error

type UpdateActionError struct {
	Status  int
	Code    string
	Message string
}

func (err UpdateActionError) Error() string { return err.Message }

var updateDismissedVersionPattern = regexp.MustCompile(`^(?:[0-9]+\.[0-9]+\.[0-9]+|[0-9]{14}-beta|devel)$`)

// AdminUpdateActionsAPI implements the update checks and per-admin dismissal
// operation. Apply is supplied by the application because it owns process
// lifecycle and protected binary replacement.
func AdminUpdateActionsAPI(cfg *config.Config, db *gorm.DB, action string, check UpdateCheckOperation, apply UpdateApplyOperation, restart ...UpdateRestartOperation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if r.Method != http.MethodPost {
			methodNotAllowed(w, r, http.MethodPost)
			return
		}
		if cfg == nil || db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Update operations are unavailable", nil)
			return
		}
		switch action {
		case "check":
			if check == nil {
				writeError(w, r, http.StatusServiceUnavailable, "UPDATE_UNAVAILABLE", "Update checks are unavailable", nil)
				return
			}
			channel := configuredUpdateBranch(cfg.Server.Update.Branch)
			result, err := check(r.Context(), channel)
			if err != nil {
				writeError(w, r, http.StatusBadGateway, "UPDATE_CHECK_FAILED", "The update service could not be checked", nil)
				return
			}
			latest := result.LatestVersion
			if !result.UpdateAvailable {
				latest = cfg.Version
			}
			if latest == "" {
				writeError(w, r, http.StatusBadGateway, "UPDATE_CHECK_FAILED", "The update service returned an invalid result", nil)
				return
			}
			state := model.UpdateCheckState{ID: model.UpdateCheckStateID, Channel: channel, CurrentVersion: cfg.Version, LatestVersion: latest, Available: result.UpdateAvailable, CheckedAt: time.Now().UTC().Unix()}
			if err := model.SaveUpdateCheckState(db, state); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "The update result could not be saved", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"current": cfg.Version, "latest": latest, "channel": channel, "update_available": result.UpdateAvailable})
		case "apply":
			var request struct {
				Confirm string `json:"confirm"`
			}
			if err := decodeUpdateActionJSON(w, r, &request); err != nil || request.Confirm != "UPDATE" {
				writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Type UPDATE to confirm the update", nil)
				return
			}
			if apply == nil {
				writeError(w, r, http.StatusServiceUnavailable, "UPDATE_UNAVAILABLE", "Update installation is unavailable", nil)
				return
			}
			state, err := model.LoadUpdateCheckState(db)
			if err != nil || !state.Available || state.CurrentVersion != cfg.Version || state.Channel != configuredUpdateBranch(cfg.Server.Update.Branch) {
				writeError(w, r, http.StatusConflict, "NO_UPDATE_AVAILABLE", "Run an update check before applying an update", nil)
				return
			}
			if err := apply(r.Context(), state.LatestVersion); err != nil {
				var actionErr UpdateActionError
				if errors.As(err, &actionErr) && actionErr.Status >= 400 && actionErr.Code != "" {
					writeError(w, r, actionErr.Status, actionErr.Code, actionErr.Message, nil)
					return
				}
				writeError(w, r, http.StatusInternalServerError, "UPDATE_FAILED", "The update could not be staged", nil)
				return
			}
			writeSuccess(w, r, http.StatusAccepted, map[string]string{"status": "staged", "version": state.LatestVersion})
		case "dismiss":
			var request struct {
				Version string `json:"version"`
			}
			if err := decodeUpdateActionJSON(w, r, &request); err != nil || !updateDismissedVersionPattern.MatchString(request.Version) {
				writeError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "A valid update version is required", nil)
				return
			}
			if err := saveUpdateDismissal(db, admin.ID, request.Version); err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "The update dismissal could not be saved", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]string{"dismissed_version": request.Version})
		case "restart":
			var request struct {
				Confirm string `json:"confirm"`
			}
			if err := decodeUpdateActionJSON(w, r, &request); err != nil || request.Confirm != "RESTART" {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Type RESTART to confirm the server restart", nil)
				return
			}
			if len(restart) == 0 || restart[0] == nil {
				writeError(w, r, http.StatusServiceUnavailable, "RESTART_UNAVAILABLE", "Server restart is unavailable", nil)
				return
			}
			if err := restart[0](r.Context()); err != nil {
				var actionErr UpdateActionError
				if errors.As(err, &actionErr) && actionErr.Status >= 400 && actionErr.Code != "" {
					writeError(w, r, actionErr.Status, actionErr.Code, actionErr.Message, nil)
					return
				}
				writeError(w, r, http.StatusInternalServerError, "RESTART_FAILED", "The server could not be restarted", nil)
				return
			}
			writeSuccess(w, r, http.StatusAccepted, map[string]string{"status": "restarting"})
		default:
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Update action not found", nil)
		}
	}
}

// AdminUpdateActionsWeb handles the no-JavaScript forms paired with the update
// API. The security middleware validates the signed double-submit CSRF token.
func AdminUpdateActionsWeb(cfg *config.Config, db *gorm.DB, action string, check UpdateCheckOperation, apply UpdateApplyOperation, restart ...UpdateRestartOperation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Update operations are unavailable", http.StatusInternalServerError)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Update form is invalid", http.StatusBadRequest)
			return
		}
		var err error
		notice := ""
		switch action {
		case "check":
			if check == nil {
				err = UpdateActionError{Status: http.StatusServiceUnavailable, Code: "UPDATE_UNAVAILABLE", Message: "Update checks are unavailable"}
				break
			}
			channel := configuredUpdateBranch(cfg.Server.Update.Branch)
			var result UpdateCheckResult
			result, err = check(r.Context(), channel)
			if err == nil {
				latest := result.LatestVersion
				if !result.UpdateAvailable {
					latest = cfg.Version
				}
				if latest == "" {
					err = errors.New("update service returned an invalid result")
				} else {
					state := model.UpdateCheckState{ID: model.UpdateCheckStateID, Channel: channel, CurrentVersion: cfg.Version, LatestVersion: latest, Available: result.UpdateAvailable, CheckedAt: time.Now().UTC().Unix()}
					err = model.SaveUpdateCheckState(db, state)
					if result.UpdateAvailable {
						notice = "checked-available"
					} else {
						notice = "checked-current"
					}
				}
			}
		case "apply":
			if r.FormValue("confirm") != "UPDATE" {
				err = UpdateActionError{Status: http.StatusBadRequest, Code: "VALIDATION_FAILED", Message: "Type UPDATE to confirm the update"}
				break
			}
			if apply == nil {
				err = UpdateActionError{Status: http.StatusServiceUnavailable, Code: "UPDATE_UNAVAILABLE", Message: "Update installation is unavailable"}
				break
			}
			var state *model.UpdateCheckState
			state, err = model.LoadUpdateCheckState(db)
			if err == nil && state.Available && state.CurrentVersion == cfg.Version && state.Channel == configuredUpdateBranch(cfg.Server.Update.Branch) {
				err = apply(r.Context(), state.LatestVersion)
				notice = "staged"
			} else if err == nil {
				err = UpdateActionError{Status: http.StatusConflict, Code: "NO_UPDATE_AVAILABLE", Message: "Run an update check before applying an update"}
			}
		case "dismiss":
			version := r.FormValue("version")
			err = saveUpdateDismissal(db, admin.ID, version)
			notice = "dismissed"
		case "restart":
			if r.FormValue("confirm") != "RESTART" {
				err = UpdateActionError{Status: http.StatusBadRequest, Code: "VALIDATION_FAILED", Message: "Type RESTART to confirm the server restart"}
				break
			}
			if len(restart) == 0 || restart[0] == nil {
				err = UpdateActionError{Status: http.StatusServiceUnavailable, Code: "RESTART_UNAVAILABLE", Message: "Server restart is unavailable"}
				break
			}
			err = restart[0](r.Context())
			notice = "restarting"
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			var actionErr UpdateActionError
			if errors.As(err, &actionErr) && actionErr.Status >= 400 {
				notice = "invalid"
			} else {
				notice = "failed"
			}
		}
		http.Redirect(w, r, pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/updates?notice="+notice), http.StatusSeeOther)
	}
}

func decodeUpdateActionJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func saveUpdateDismissal(db *gorm.DB, adminID uint, version string) error {
	if adminID == 0 || strings.TrimSpace(version) != version || !updateDismissedVersionPattern.MatchString(version) {
		return errors.New("invalid update dismissal")
	}
	preferences, err := loadAdminPreferencesRecord(db, adminID)
	if err != nil {
		return err
	}
	preferences.UpdateDismissedVersion = version
	return db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "admin_id"}}, DoUpdates: clause.AssignmentColumns([]string{"update_dismissed_version"})}).Create(&preferences).Error
}
