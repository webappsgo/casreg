package handler

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type lockedAccountSummary struct {
	Kind        string    `json:"kind"`
	ID          uint      `json:"id"`
	LockedUntil time.Time `json:"locked_until"`
}

// AdminLockedAccountsAPI lists active account locks or clears one account's
// lockout state. It never returns usernames or other account details.
func AdminLockedAccountsAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if db == nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Locked accounts are unavailable", nil)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			listLockedAccounts(w, r, db)
		case http.MethodDelete:
			unlockAccount(w, r, db, admin)
		default:
			w.Header().Set("Allow", "GET, HEAD, DELETE")
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method is not allowed", nil)
		}
	}
}

func listLockedAccounts(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	now := time.Now().UTC()
	locked := make([]lockedAccountSummary, 0)
	var users []model.User
	if err := db.Select("id", "locked_until").Find(&users).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Locked accounts are unavailable", nil)
		return
	}
	for _, user := range users {
		if user.LockedUntil != nil && user.LockedUntil.After(now) {
			locked = append(locked, lockedAccountSummary{Kind: "user", ID: user.ID, LockedUntil: user.LockedUntil.UTC()})
		}
	}
	var admins []model.ServerAdmin
	if err := db.Select("id", "locked_until").Find(&admins).Error; err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Locked accounts are unavailable", nil)
		return
	}
	for _, account := range admins {
		if account.LockedUntil != nil && account.LockedUntil.After(now) {
			locked = append(locked, lockedAccountSummary{Kind: "admin", ID: account.ID, LockedUntil: account.LockedUntil.UTC()})
		}
	}
	sort.Slice(locked, func(i, j int) bool {
		if locked[i].Kind == locked[j].Kind {
			return locked[i].ID < locked[j].ID
		}
		return locked[i].Kind < locked[j].Kind
	})
	writeSuccess(w, r, http.StatusOK, map[string]any{"accounts": locked})
}

func unlockAccount(w http.ResponseWriter, r *http.Request, db *gorm.DB, actor *model.ServerAdmin) {
	kind := strings.TrimSpace(chi.URLParam(r, "kind"))
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id == 0 || (kind != "user" && kind != "admin") {
		writeError(w, r, http.StatusNotFound, "ACCOUNT_NOT_FOUND", "Locked account does not exist", nil)
		return
	}
	var entity any
	entityType := kind
	var username string
	switch kind {
	case "user":
		var user model.User
		if err := db.Select("id", "username").First(&user, id).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "ACCOUNT_NOT_FOUND", "Locked account does not exist", nil)
			return
		}
		entity, username = &user, user.Username
	case "admin":
		var account model.ServerAdmin
		if err := db.Select("id", "username").First(&account, id).Error; err != nil {
			writeError(w, r, http.StatusNotFound, "ACCOUNT_NOT_FOUND", "Locked account does not exist", nil)
			return
		}
		entity, username = &account, account.Username
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(entity).Updates(map[string]any{"locked_until": nil, "failed_logins": 0}).Error; err != nil {
			return err
		}
		return tx.Create(&model.AuditLog{
			ActorKind: "admin", ActorID: actor.ID, Action: "security.account_unlocked",
			EntityType: entityType, EntityID: uint(id), EntityName: username,
			Description: "Account lockout cleared by an administrator",
			IPAddress:   middleware.ClientIP(r), Method: r.Method, Path: r.URL.Path,
			Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity,
		}).Error
	})
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Account lockout could not be cleared", nil)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{"kind": kind, "id": id, "unlocked": true})
}
