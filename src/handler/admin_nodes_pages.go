package handler

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

const clusterRevealCookiePrefix = "cluster_token_reveal_"

var clusterPathSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type clusterNodesPageData struct {
	adminPageView
	Action                  string
	Nodes                   []clusterNodePageRow
	Node                    clusterNodePageRow
	Identity                model.ClusterNodeIdentity
	Joined                  bool
	TokenReady              bool
	Token                   string
	TokenExpiry             string
	PrimaryURL              string
	DatabaseMode            string
	CacheReady              bool
	ClusterAPIKeyKnown      bool
	ClusterAPIKeyConfigured bool
}

type clusterNodePageRow struct {
	ID, DisplayName, Hostname, IPAddress, PublicURL          string
	Version, CommitHash, Status, LastHeartbeat, JoinedAt     string
	StatusKey                                                string
	CPUPercent, MemoryUsed, MemoryTotal, DiskUsed, DiskTotal string
	DatabaseStatus, DatabaseLatency, TorStatus, OnionAddress string
}

// ClusterBootstrapApplier owns local atomic persistence and process lifecycle.
// Implementations must finish all file and shared-data persistence before returning nil.
type ClusterBootstrapApplier interface {
	ApplyClusterBootstrap(context.Context, *config.Config, map[string]any) error
	RefuseRequests()
	Restart() error
	RemoveClusterNode(*config.Config, *gorm.DB) error
}

type ClusterRemovalApplier interface {
	RemoveClusterNode(*config.Config, *gorm.DB) error
}

// AdminNodesPage renders the server-admin cluster node pages and their forms.
// The action is one of list, detail, add, add-join, settings, or remove.
func AdminNodesPage(cfg *config.Config, db *gorm.DB, assets fs.FS, action string, appliers ...ClusterBootstrapApplier) http.HandlerFunc {
	page, pageErr := parseAdminShellPage(assets, "server/template/page/admin_nodes.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if cfg == nil || db == nil {
			http.Error(w, "Cluster information is unavailable", http.StatusServiceUnavailable)
			return
		}
		if pageErr != nil {
			http.Error(w, "Cluster administration page is unavailable", http.StatusInternalServerError)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Method == http.MethodPost {
			switch action {
			case "add":
				if !generateClusterJoinToken(w, r, cfg, db) {
					return
				}
			case "add-join":
				var applier ClusterBootstrapApplier
				if len(appliers) > 0 {
					applier = appliers[0]
				}
				if !submitClusterJoin(w, r, cfg, db, applier) {
					return
				}
			case "settings":
				if !saveClusterNodeSettings(w, r, cfg, db) {
					return
				}
			case "remove":
				var remover ClusterRemovalApplier
				if len(appliers) > 0 {
					remover = appliers[0]
				}
				if !submitClusterNodeLeave(w, r, cfg, db, remover) {
					return
				}
			default:
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
		}
		view := clusterNodesPageData{
			adminPageView: newAdminPageView(cfg, r, admin, i18n.Translate(accountLanguage(cfg, r), "admin.cluster_nodes.title")),
			Action:        action, Nodes: []clusterNodePageRow{}, Identity: nodeIdentity(cfg),
			PrimaryURL: nodeIdentity(cfg).PublicURL, DatabaseMode: cfg.Database.Type,
			CacheReady: cfg.Redis.Enabled, TokenReady: clusterSetupReady(cfg, db),
		}
		view.CurrentPage = "nodes"
		if action == "settings" {
			keyHash, err := model.GetClusterAPIKeyHash(db)
			if err == nil {
				view.ClusterAPIKeyKnown = true
				view.ClusterAPIKeyConfigured = keyHash != ""
			}
		}
		view.Joined = clusterNodeIdentityExists(db, view.Identity.ID)
		if r.URL.Query().Get("notice") != "" {
			view.Notice = clusterPageNotice(r.URL.Query().Get("notice"), view.Language)
		}
		if action == "list" {
			var nodes []model.ClusterNode
			if err := db.Order("joined_at ASC, id ASC").Find(&nodes).Error; err != nil {
				http.Error(w, "Cluster node information is unavailable", http.StatusInternalServerError)
				return
			}
			now := time.Now().UTC()
			for _, node := range nodes {
				row := clusterNodePageRowFromModel(r, cfg, node, now, false)
				row.StatusKey = row.Status
				row.Status = clusterLocalizedStatus(view.Language, row.Status)
				view.Nodes = append(view.Nodes, row)
			}
		}
		if action == "detail" {
			id := chi.URLParam(r, "node")
			var node model.ClusterNode
			if err := db.Where("id = ?", id).First(&node).Error; err != nil {
				if err == gorm.ErrRecordNotFound {
					http.NotFound(w, r)
				} else {
					http.Error(w, "Cluster node information is unavailable", http.StatusInternalServerError)
				}
				return
			}
			view.Node = clusterNodePageRowFromModel(r, cfg, node, time.Now().UTC(), true)
			view.Node.StatusKey = view.Node.Status
			view.Node.Status = clusterLocalizedStatus(view.Language, view.Node.Status)
			view.Node.DatabaseStatus = clusterLocalizedStatus(view.Language, view.Node.DatabaseStatus)
			view.Node.TorStatus = clusterLocalizedStatus(view.Language, view.Node.TorStatus)
		}
		if action == "add" {
			readClusterJoinReveal(w, r, cfg, db, &view)
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func generateClusterJoinToken(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Join token request is invalid", http.StatusBadRequest)
		return false
	}
	hostname, err := model.NormalizeClusterHostname(r.FormValue("hostname"))
	label := strings.TrimSpace(r.FormValue("label"))
	if err != nil || len([]rune(label)) > 80 {
		redirectClusterPage(w, r, cfg, "/nodes/add", "invalid")
		return false
	}
	if !clusterSetupReady(cfg, db) {
		redirectClusterPage(w, r, cfg, "/nodes/add", "not-ready")
		return false
	}
	if cfg.Security.JWTSecret == "" {
		redirectClusterPage(w, r, cfg, "/nodes/add", "failed")
		return false
	}
	admin := middleware.GetServerAdminFromContext(r.Context())
	identity := nodeIdentity(cfg)
	if identity.PublicURL == "" || validateClusterPublicURL(r.Context(), identity.PublicURL) != nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "public-url-invalid")
		return false
	}
	row, token, err := model.CreateClusterJoinToken(db, hostname, label, admin.ID, identity.ID, time.Now().UTC())
	if err != nil {
		if err == model.ErrClusterJoinTokenExists {
			redirectClusterPage(w, r, cfg, "/nodes/add", "token-exists")
		} else {
			redirectClusterPage(w, r, cfg, "/nodes/add", "failed")
		}
		return false
	}
	ciphertext, err := sealInviteReveal(cfg, token)
	if err != nil {
		_ = db.Where("id = ? AND used_at IS NULL", row.ID).Delete(&model.ClusterJoinToken{}).Error
		redirectClusterPage(w, r, cfg, "/nodes/add", "failed")
		return false
	}
	name := clusterRevealCookiePrefix + row.ID
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: ciphertext, Path: pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/nodes/add"),
		MaxAge: 120, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode,
	})
	clusterAudit(db, r, admin.ID, "cluster.join_token_created", hostname, "Cluster join token created for "+hostname)
	redirectClusterPage(w, r, cfg, "/nodes/add", "created")
	return false
}

func readClusterJoinReveal(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, view *clusterNodesPageData) {
	for _, cookie := range r.Cookies() {
		if !strings.HasPrefix(cookie.Name, clusterRevealCookiePrefix) {
			continue
		}
		id := strings.TrimPrefix(cookie.Name, clusterRevealCookiePrefix)
		var row model.ClusterJoinToken
		if cfg != nil && cfg.Security.JWTSecret != "" && db != nil && db.Where("id = ?", id).First(&row).Error == nil && row.ExpiresAt.After(time.Now().UTC()) {
			token, err := openInviteReveal(cfg, cookie.Value)
			if err == nil {
				view.Token = token
				view.TokenExpiry = clusterTimeLabel(r, cfg, row.ExpiresAt)
			}
		}
		http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: pagePath(r, cfg, "/server/"+cfg.Server.AdminPath+"/nodes/add"), MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	}
}

func saveClusterNodeSettings(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Node settings are invalid", http.StatusBadRequest)
		return false
	}
	if sensitiveAction := strings.TrimSpace(r.FormValue("api_key_action")); sensitiveAction != "" {
		if sensitiveAction != "set" && sensitiveAction != "remove" {
			redirectClusterPage(w, r, cfg, "/nodes/settings", "invalid")
			return false
		}
		notice := saveClusterAPIKeySetting(r, db, sensitiveAction)
		redirectClusterPage(w, r, cfg, "/nodes/settings", notice)
		return false
	}
	patch := map[string]string{
		"display_name": strings.TrimSpace(r.FormValue("display_name")),
		"public_url":   strings.TrimSpace(r.FormValue("public_url")),
	}
	if !clusterNodeIdentityExists(db, nodeIdentity(cfg).ID) {
		patch["id"] = strings.TrimSpace(r.FormValue("node_id"))
	}
	encoded, _ := json.Marshal(patch)
	apiRequest := r.Clone(r.Context())
	apiRequest.Body = io.NopCloser(bytes.NewReader(encoded))
	apiRequest.Header.Set("Content-Type", "application/json")
	apiRequest.Method = http.MethodPatch
	result := httptest.NewRecorder()
	patchClusterNodeSettings(result, apiRequest, cfg, db)
	if result.Code >= 200 && result.Code < 300 {
		redirectClusterPage(w, r, cfg, "/nodes/settings", "saved")
		return false
	}
	redirectClusterPage(w, r, cfg, "/nodes/settings", clusterErrorCode(result.Body.Bytes()))
	return false
}

func saveClusterAPIKeySetting(r *http.Request, db *gorm.DB, action string) string {
	admin := middleware.GetServerAdminFromContext(r.Context())
	if admin == nil || db == nil {
		return "failed"
	}
	input := clusterAPIKeyChangeRequest{
		Key: r.FormValue("api_key"), CurrentPassword: r.FormValue("current_password"),
		ConfirmPassword: r.FormValue("confirm_password"), Confirm: r.FormValue("api_key_confirm"),
		Reason: r.FormValue("reason"), TOTPCode: r.FormValue("totp_code"), RecoveryKey: r.FormValue("recovery_key"),
	}
	err := applyClusterAPIKeyChange(db, r, admin, action, input)
	switch {
	case errors.Is(err, errClusterAPIKeyInvalidConfirmation) && action == "set":
		return "confirm-set"
	case errors.Is(err, errClusterAPIKeyInvalidConfirmation) && action == "remove":
		return "confirm-remove"
	case errors.Is(err, errClusterAPIKeyPasswordConfirmation):
		return "password-confirmation"
	case errors.Is(err, errClusterAPIKeyInvalidReason):
		return "reason-invalid"
	case errors.Is(err, errClusterAPIKeyInvalidKey):
		return "api-key-invalid"
	case errors.Is(err, errClusterAPIKeyReauthentication), errors.Is(err, errClusterAPIKeySecondFactor):
		return "reauthentication"
	case err != nil:
		return "failed"
	case action == "set":
		return "api-key-set"
	default:
		return "api-key-removed"
	}
}

func submitClusterJoin(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, applier ClusterBootstrapApplier) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Join request is invalid", http.StatusBadRequest)
		return false
	}
	primaryURL := strings.TrimSpace(r.FormValue("primary_url"))
	adminPath := strings.TrimSpace(r.FormValue("primary_admin_path"))
	if adminPath == "" {
		adminPath = "administration"
	}
	if !clusterPathSegmentPattern.MatchString(adminPath) || validateClusterPublicURL(r.Context(), primaryURL) != nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "invalid-primary")
		return false
	}
	hostname := strings.TrimSpace(cfg.Server.FQDN)
	if hostname == "" {
		var err error
		hostname, err = os.Hostname()
		if err != nil {
			redirectClusterPage(w, r, cfg, "/nodes/add", "failed")
			return false
		}
	}
	var err error
	hostname, err = model.NormalizeClusterHostname(hostname)
	if err != nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "invalid-hostname")
		return false
	}
	identity := nodeIdentity(cfg)
	if !model.ValidClusterNodeID(identity.ID) || strings.TrimSpace(identity.DisplayName) == "" || utf8.RuneCountInString(identity.DisplayName) > 80 || validateClusterPublicURL(r.Context(), identity.PublicURL) != nil {
		redirectClusterPage(w, r, cfg, "/nodes/settings", "public-url-invalid")
		return false
	}
	if clusterNodeIdentityExists(db, identity.ID) {
		redirectClusterPage(w, r, cfg, "/nodes/settings", "identity-exists")
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), clusterHealthTimeout)
	defer cancel()
	client, err := pinnedClusterHTTPClient(ctx, primaryURL)
	if err != nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "invalid-primary")
		return false
	}
	defer client.CloseIdleConnections()
	response, err := clusterJoinRequest(ctx, client, primaryURL, cfg.Server.APIVersion, adminPath, strings.TrimSpace(r.FormValue("join_token")), hostname, cfg.Version)
	if err != nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "failed")
		return false
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if readErr != nil || response.StatusCode < 200 || response.StatusCode >= 300 {
		code := clusterErrorCode(responseBody)
		redirectClusterPage(w, r, cfg, "/nodes/add", code)
		return false
	}
	if applier == nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "bootstrap-unavailable")
		return false
	}
	bootstrap, err := decryptClusterBootstrap(responseBody, strings.TrimSpace(r.FormValue("join_token")), hostname)
	if err != nil || bootstrap["token_id"] == nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "bootstrap-invalid")
		return false
	}
	if err := applier.ApplyClusterBootstrap(ctx, cfg, bootstrap); err != nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "bootstrap-failed")
		return false
	}
	applier.RefuseRequests()
	if err := applier.Restart(); err != nil {
		redirectClusterPage(w, r, cfg, "/nodes/add", "bootstrap-restart-failed")
		return false
	}
	redirectClusterPage(w, r, cfg, "/nodes/add", "joined")
	return false
}

func decryptClusterBootstrap(body []byte, token, hostname string) (map[string]any, error) {
	var envelope struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || !envelope.OK || envelope.Data == nil {
		return nil, fmt.Errorf("invalid cluster bootstrap response")
	}
	cluster, ok := envelope.Data["cluster"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("cluster identity is missing")
	}
	clusterID, ok := cluster["id"].(string)
	if !ok {
		return nil, fmt.Errorf("cluster identity is invalid")
	}
	cipher, err := model.NewClusterBootstrapCipher(token, clusterID, hostname)
	if err != nil {
		return nil, err
	}
	decrypt := func(objectName, fieldName, fieldPath string) error {
		object, ok := envelope.Data[objectName].(map[string]any)
		if !ok {
			return fmt.Errorf("bootstrap field %s is missing", objectName)
		}
		encoded, ok := object[fieldName].(string)
		if !ok {
			return fmt.Errorf("bootstrap field %s is invalid", fieldPath)
		}
		plaintext, err := cipher.DecryptField(fieldPath, encoded)
		if err != nil {
			return err
		}
		object[fieldName] = string(plaintext)
		return nil
	}
	for _, connection := range []string{"database", "cache"} {
		object, ok := envelope.Data[connection].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("bootstrap %s connection is missing", connection)
		}
		if _, ok := object["url_encrypted"]; ok {
			if err := decrypt(connection, "url_encrypted", connection+".url_encrypted"); err != nil {
				return nil, err
			}
		} else if err := decrypt(connection, "password_encrypted", connection+".password_encrypted"); err != nil {
			return nil, err
		}
	}
	if err := decrypt("encryption", "key_encrypted", "encryption.key_encrypted"); err != nil {
		return nil, err
	}
	if err := decrypt("secrets", "encrypted", "secrets.encrypted"); err != nil {
		return nil, err
	}
	if err := decrypt("tls_files", "encrypted", "tls_files.encrypted"); err != nil {
		return nil, err
	}
	for _, name := range []string{"secrets", "tls_files"} {
		object := envelope.Data[name].(map[string]any)
		var decoded map[string]string
		if err := json.Unmarshal([]byte(object["encrypted"].(string)), &decoded); err != nil {
			return nil, fmt.Errorf("bootstrap %s data is invalid", name)
		}
		envelope.Data[name] = decoded
	}
	return envelope.Data, nil
}

func submitClusterNodeLeave(w http.ResponseWriter, r *http.Request, cfg *config.Config, db *gorm.DB, remover ClusterRemovalApplier) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Removal confirmation is invalid", http.StatusBadRequest)
		return false
	}
	if r.FormValue("confirm") != "LEAVE" {
		redirectClusterPage(w, r, cfg, "/nodes/remove", "confirm")
		return false
	}
	apiRequest := r.Clone(r.Context())
	apiRequest.Body = io.NopCloser(strings.NewReader(`{"confirm":"LEAVE"}`))
	apiRequest.Header.Set("Content-Type", "application/json")
	apiRequest.Method = http.MethodPost
	result := httptest.NewRecorder()
	leaveCluster(result, apiRequest, cfg, db, remover)
	notice := clusterErrorCode(result.Body.Bytes())
	if result.Code < http.StatusBadRequest {
		notice = "removed"
	}
	redirectClusterPage(w, r, cfg, "/nodes/remove", notice)
	return false
}

func clusterNodeIdentityExists(db *gorm.DB, id string) bool {
	if db == nil || id == "" {
		return false
	}
	var count int64
	return db.Model(&model.ClusterNode{}).Where("id = ?", id).Count(&count).Error == nil && count > 0
}

func clusterNodePageRowFromModel(r *http.Request, cfg *config.Config, node model.ClusterNode, now time.Time, details bool) clusterNodePageRow {
	row := clusterNodePageRow{
		ID: node.ID, DisplayName: node.DisplayName, Hostname: node.Hostname, IPAddress: node.IPAddress,
		PublicURL: node.PublicURL, Version: node.Version, CommitHash: node.CommitHash,
		Status:   nodePublicSummary(node, now)["status"].(string),
		JoinedAt: clusterTimeLabel(r, cfg, node.JoinedAt), DatabaseStatus: "unavailable", TorStatus: "unavailable",
	}
	if node.LastHeartbeat != nil {
		row.LastHeartbeat = clusterTimeLabel(r, cfg, *node.LastHeartbeat)
	}
	if !details || node.LastHeartbeat == nil || now.Sub(node.LastHeartbeat.UTC()) >= 90*time.Second {
		return row
	}
	var payload struct {
		System struct {
			CPUPercent  *float64 `json:"cpu_percent"`
			MemoryUsed  *int64   `json:"memory_used_bytes"`
			MemoryTotal *int64   `json:"memory_total_bytes"`
			DiskUsed    *int64   `json:"disk_used_bytes"`
			DiskTotal   *int64   `json:"disk_total_bytes"`
		} `json:"system"`
		Database struct {
			Status  string `json:"status"`
			Latency *int64 `json:"latency_ms"`
		} `json:"database"`
		Tor struct {
			Status  string `json:"status"`
			Address string `json:"onion_address"`
		} `json:"tor"`
	}
	if json.Unmarshal([]byte(node.SystemInfo), &payload) != nil {
		return row
	}
	if payload.System.CPUPercent != nil {
		row.CPUPercent = fmt.Sprintf("%.1f%%", *payload.System.CPUPercent)
	}
	row.MemoryUsed, row.MemoryTotal = clusterBytes(payload.System.MemoryUsed), clusterBytes(payload.System.MemoryTotal)
	row.DiskUsed, row.DiskTotal = clusterBytes(payload.System.DiskUsed), clusterBytes(payload.System.DiskTotal)
	row.DatabaseStatus = payload.Database.Status
	if row.DatabaseStatus != "healthy" && row.DatabaseStatus != "degraded" && row.DatabaseStatus != "unavailable" {
		row.DatabaseStatus = "unavailable"
	}
	if payload.Database.Latency != nil {
		row.DatabaseLatency = fmt.Sprintf("%d ms", *payload.Database.Latency)
	}
	row.TorStatus = payload.Tor.Status
	if row.TorStatus != "enabled" && row.TorStatus != "disabled" && row.TorStatus != "unavailable" {
		row.TorStatus = "unavailable"
	}
	if row.TorStatus == "enabled" {
		row.OnionAddress = payload.Tor.Address
	}
	return row
}

func clusterBytes(value *int64) string {
	if value == nil || *value < 0 {
		return ""
	}
	const unit = 1024
	if *value < unit {
		return fmt.Sprintf("%d B", *value)
	}
	div, exp := int64(unit), 0
	for n := *value / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(*value)/float64(div), "KMGTPE"[exp])
}

func clusterTimeLabel(r *http.Request, cfg *config.Config, value time.Time) string {
	return formatTimeForRequest(r, value, accountLanguage(cfg, r), "", middleware.IsTorRequest(r), cfg.Server.Timezone)
}

func clusterPageNotice(code, language string) string {
	key := "admin.cluster_nodes.message." + code
	if i18n.Translate(language, key) == key {
		key = "admin.cluster_nodes.message.failed"
	}
	return i18n.Translate(language, key)
}

func clusterLocalizedStatus(language, status string) string {
	switch status {
	case "healthy", "degraded", "offline", "unavailable", "enabled", "disabled":
	default:
		status = "unavailable"
	}
	return i18n.Translate(language, "admin.cluster_nodes.status_value."+status)
}

func clusterErrorCode(body []byte) string {
	var response struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &response) == nil {
		var code string
		if json.Unmarshal(response.Error, &code) != nil {
			var detail struct {
				Code string `json:"code"`
			}
			_ = json.Unmarshal(response.Error, &detail)
			code = detail.Code
		}
		if code != "" {
			return strings.ToLower(strings.ReplaceAll(code, "_", "-"))
		}
	}
	return "failed"
}

func redirectClusterPage(w http.ResponseWriter, r *http.Request, cfg *config.Config, path, notice string) {
	base := "/server/administration"
	if cfg != nil && cfg.Server.AdminPath != "" {
		base = "/server/" + cfg.Server.AdminPath
	}
	http.Redirect(w, r, pagePath(r, cfg, base+path+"?notice="+url.QueryEscape(notice)), http.StatusSeeOther)
}

func pinnedClusterHTTPClient(ctx context.Context, origin string) (*http.Client, error) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("invalid cluster primary URL")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if !validAdminFQDN(host) || strings.EqualFold(host, "localhost") {
		return nil, fmt.Errorf("cluster primary URL must use a public DNS name")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, fmt.Errorf("cluster primary host could not be resolved")
	}
	var chosen netip.Addr
	for _, item := range addresses {
		address, parseErr := netip.ParseAddr(item.IP.String())
		if parseErr != nil || !globallyReachableIP(item.IP) {
			return nil, fmt.Errorf("cluster primary host has a non-public address")
		}
		if !chosen.IsValid() {
			chosen = address
		}
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: clusterHealthTimeout}).DialContext(dialCtx, "tcp", net.JoinHostPort(chosen.String(), port))
		},
	}
	return &http.Client{Transport: transport, Timeout: clusterHealthTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func clusterJoinRequest(ctx context.Context, client *http.Client, primaryURL, apiVersion, adminPath, token, hostname, version string) (*http.Response, error) {
	base, err := url.Parse(primaryURL)
	if err != nil {
		return nil, err
	}
	endpoint := *base
	endpoint.Path = fmt.Sprintf("/api/%s/server/%s/nodes/join", apiVersion, adminPath)
	body, err := json.Marshal(map[string]string{"token": token, "version": version, "hostname": hostname})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	return client.Do(request)
}
