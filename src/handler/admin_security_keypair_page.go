package handler

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/securitykey"
	"gorm.io/gorm"
)

type adminSecurityKeypairView struct {
	adminPageView
	Fingerprint       string
	CreatedAt         string
	ExpiresAt         string
	LastRotatedAt     string
	HasKey            bool
	PublicKey         string
	RotationSignature string
	KeyPath           string
	Publications      []securitykey.PublicationStatus
}

// AdminSecurityKeypairPage serves keypair management and its no-JavaScript actions.
func AdminSecurityKeypairPage(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_security_keypair.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil || pageErr != nil {
			http.Error(w, "Security key management is unavailable", http.StatusServiceUnavailable)
			return
		}
		manager, err := securityKeyManager(cfg, db)
		if err != nil {
			http.Error(w, "Security key management is unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodPost {
			err = runSecurityKeypairAction(w, r, db, admin, manager)
			if errors.Is(err, securitykey.ErrIdentityMismatch) {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/security/keypair?notice=identity_mismatch"), http.StatusSeeOther)
				return
			}
			if errors.Is(err, securitykey.ErrKeypairExists) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			if err != nil {
				http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/security/keypair?notice=failed"), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, pagePath(r, cfg, "/server/"+adminPathValue(r, cfg)+"/security/keypair?notice=saved"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		language := accountLanguage(cfg, r)
		view := adminSecurityKeypairView{adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(language, "admin.security_keypair.title")), KeyPath: filepath.Join(cfg.ConfigDir, "security", "pgp.pub.asc")}
		view.CurrentPage = "security"
		view.Description = i18n.Translate(language, "admin.security_keypair.description")
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		var metadata model.SecurityKeypair
		if err := db.Where("revoked = ?", false).Order("created_at DESC").First(&metadata).Error; err == nil {
			view.HasKey = true
			view.Fingerprint = strings.ToUpper(metadata.Fingerprint)
			view.CreatedAt = metadata.CreatedAt.UTC().Format(time.RFC3339)
			view.ExpiresAt = metadata.ExpiresAt.UTC().Format(time.RFC3339)
			if metadata.LastRotatedAt != nil {
				view.LastRotatedAt = metadata.LastRotatedAt.UTC().Format(time.RFC3339)
			}
		} else if err != gorm.ErrRecordNotFound {
			http.Error(w, "Security key metadata is unavailable", http.StatusInternalServerError)
			return
		}
		if pub, err := manager.Public(); err == nil {
			view.PublicKey = string(pub)
		}
		if signature, err := manager.RotationSignature(); err == nil {
			view.RotationSignature = string(signature)
		}
		if view.HasKey {
			if view.Publications, err = manager.PublicationStatuses(); err != nil {
				http.Error(w, "Keyserver publication state is unavailable", http.StatusInternalServerError)
				return
			}
		}
		switch r.URL.Query().Get("notice") {
		case "saved":
			view.Notice = i18n.Translate(language, "admin.security_keypair.saved")
		case "failed":
			view.Error = i18n.Translate(language, "admin.security_keypair.failed")
		case "identity_mismatch":
			view.Error = i18n.Translate(language, "admin.security_keypair.identity_mismatch")
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

// PublicSecurityKey serves the active ASCII-armored security report public key.
func PublicSecurityKey(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil {
			http.NotFound(w, r)
			return
		}
		file := filepath.Join(cfg.ConfigDir, "security", "pgp.pub.asc")
		data, err := os.ReadFile(file)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, "pgp-key.asc", time.Time{}, bytes.NewReader(data))
	}
}

func securityKeyManager(cfg *config.Config, db *gorm.DB) (*securitykey.Manager, error) {
	return securitykey.NewManager(cfg, db)
}

func runSecurityKeypairAction(w http.ResponseWriter, r *http.Request, db *gorm.DB, admin *model.ServerAdmin, manager *securitykey.Manager) error {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		if err := r.ParseForm(); err != nil {
			return err
		}
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/generate"):
		_, err := manager.Generate(time.Now().UTC())
		return err
	case strings.HasSuffix(r.URL.Path, "/export"):
		if err := authorizeKeyAction(db, admin, r, "EXPORT PGP KEY"); err != nil {
			return err
		}
		data, err := manager.ExportPrivate()
		if err != nil {
			return err
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/pgp-keys")
		w.Header().Set("Content-Disposition", `attachment; filename="pgp.priv.asc"`)
		w.WriteHeader(http.StatusOK)
		_, err = w.Write(data)
		return err
	case strings.HasSuffix(r.URL.Path, "/import"):
		if err := authorizeKeyAction(db, admin, r, "IMPORT PGP KEY"); err != nil {
			return err
		}
		file, _, err := r.FormFile("key")
		if err != nil {
			return err
		}
		data, readErr := ioReadAllLimit(file, 2<<20)
		if closeErr := file.Close(); readErr == nil {
			readErr = closeErr
		}
		if readErr != nil {
			return readErr
		}
		_, err = manager.ImportPrivate(data, r.FormValue("identity_override") == "yes", time.Now().UTC())
		if errors.Is(err, securitykey.ErrIdentityMismatch) {
			var audit model.AuditLog
			if auditErr := db.Where("user_id = ? AND action = ?", admin.ID, "security.keypair_import").Order("id DESC").First(&audit).Error; auditErr != nil {
				return auditErr
			}
			if auditErr := db.Model(&audit).Updates(map[string]any{"action": "security.keypair_import_rejected", "description": "admin=" + admin.Username + " reason=" + r.FormValue("reason") + " outcome=identity_mismatch", "severity": "warning"}).Error; auditErr != nil {
				return auditErr
			}
		}
		return err
	case strings.HasSuffix(r.URL.Path, "/delete"):
		if err := authorizeKeyAction(db, admin, r, "DELETE PGP KEY"); err != nil {
			return err
		}
		return manager.Delete()
	case strings.HasSuffix(r.URL.Path, "/rotate"):
		if err := authorizeKeyAction(db, admin, r, "ROTATE PGP KEY"); err != nil {
			return err
		}
		return manager.Rotate(time.Now().UTC())
	case strings.HasSuffix(r.URL.Path, "/publish"):
		return manager.Publish(time.Now().UTC())
	default:
		return gorm.ErrInvalidData
	}
}

func ioReadAllLimit(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("uploaded key exceeds size limit")
	}
	return data, nil
}

func authorizeKeyAction(db *gorm.DB, admin *model.ServerAdmin, r *http.Request, expected string) error {
	reason := strings.TrimSpace(r.FormValue("reason"))
	password := r.FormValue("password")
	baseAction := "security.keypair_" + strings.ToLower(strings.ReplaceAll(strings.TrimSuffix(expected, " PGP KEY"), " ", "_"))
	var recent int64
	if err := db.Model(&model.AuditLog{}).Where("user_id = ? AND (action LIKE ? OR action LIKE ?) AND created_at >= ?", admin.ID, "security.keypair_%", "security.private_key_exported%", time.Now().UTC().Add(-time.Hour)).Count(&recent).Error; err != nil {
		return err
	}
	allowed := recent < 5
	if expected == "EXPORT PGP KEY" {
		var exports int64
		if err := db.Model(&model.AuditLog{}).Where("user_id = ? AND action LIKE ? AND created_at >= ?", admin.ID, "security.private_key_exported%", time.Now().UTC().Add(-time.Hour)).Count(&exports).Error; err != nil {
			return err
		}
		if exports > 0 {
			allowed = false
		}
	}
	ok := allowed && r.FormValue("confirm") == expected && len([]rune(reason)) >= 10 && len([]rune(reason)) <= 500 && admin.CheckPassword(password) == nil
	action := baseAction + "_rejected"
	if expected == "EXPORT PGP KEY" {
		action = "security.private_key_exported_rejected"
		if ok {
			action = "security.private_key_exported"
		}
	} else if ok {
		action = baseAction
	}
	if err := model.CreateSecurityAuditLog(db, admin.ID, action, "security_keypair", 0, "admin="+admin.Username+" reason="+reason+" outcome="+map[bool]string{true: "accepted", false: "rejected"}[ok], middleware.ClientIP(r), "warning"); err != nil {
		return err
	}
	if !ok {
		return gorm.ErrInvalidData
	}
	return nil
}
