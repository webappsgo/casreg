package handler

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	appmiddleware "github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

var ipDurationPattern = regexp.MustCompile(`^([1-9][0-9]*)(m|h|d)$`)

type adminBlockRequest struct {
	IP       string `json:"ip"`
	Reason   string `json:"reason"`
	Duration string `json:"duration"`
}

type adminBlockPatch struct {
	Extend    string `json:"extend"`
	Permanent *bool  `json:"permanent"`
}

type adminBlockBulk struct {
	Action string   `json:"action"`
	IPs    []string `json:"ips"`
}

type adminAllowlistRequest struct {
	CIDR        string `json:"cidr"`
	Description string `json:"description"`
}

type ipAllowlistResponse struct {
	ID          string    `json:"id"`
	CIDR        string    `json:"cidr"`
	Description string    `json:"description"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by"`
}

// AdminBlockedIPsAPI handles one action on the persistent blocked-IP resource.
func AdminBlockedIPsAPI(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := appmiddleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch action {
		case "list":
			if r.Method != http.MethodGet {
				ipMethod(w, r)
				return
			}
			var rows []model.IPBlock
			if err := db.Where("released_at IS NULL").Order("blocked_at DESC").Find(&rows).Error; err != nil {
				ipServerError(w, r)
				return
			}
			writeSuccess(w, r, http.StatusOK, rows)
		case "create":
			if r.Method != http.MethodPost {
				ipMethod(w, r)
				return
			}
			var input adminBlockRequest
			if !decodeIPJSON(w, r, &input) {
				return
			}
			prefix, err := model.NormalizeIPNetwork(strings.TrimSpace(input.IP))
			if err != nil || len(input.Reason) > 500 {
				ipInvalid(w, r)
				return
			}
			reason := strings.TrimSpace(input.Reason)
			if reason == "" {
				reason = "manual"
			}
			now := time.Now().UTC()
			block := model.IPBlock{Network: prefix.String(), Type: model.IPBlockPermanent, Reason: reason, BlockedAt: now, OffenseCount: 1, BlockedBy: strconv.FormatUint(uint64(admin.ID), 10)}
			if input.Duration != "" {
				duration, ok := parseIPDuration(input.Duration)
				if !ok {
					ipInvalid(w, r)
					return
				}
				expires := now.Add(duration)
				block.Type, block.ExpiresAt = model.IPBlockTemporary, &expires
			}
			if err := db.Transaction(func(tx *gorm.DB) error {
				var existing model.IPBlock
				if err := tx.Where("network = ? AND released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", block.Network, now).First(&existing).Error; err == nil {
					return model.ErrIPBlockExists
				} else if err != gorm.ErrRecordNotFound {
					return err
				}
				if err := tx.Create(&block).Error; err != nil {
					return err
				}
				return ipAudit(tx, admin, "security.ip_blocked", block.ID, block.Network, "IP blocked: "+reason)
			}); err != nil {
				if err == model.ErrIPBlockExists {
					writeError(w, r, http.StatusConflict, "IP_ALREADY_BLOCKED", err.Error(), nil)
				} else {
					ipServerError(w, r)
				}
				return
			}
			writeSuccess(w, r, http.StatusCreated, block)
		case "detail", "delete", "patch":
			prefix, ok := ipPathNetwork(r)
			if !ok {
				ipInvalid(w, r)
				return
			}
			var block model.IPBlock
			if err := db.Where("network = ? AND released_at IS NULL", prefix.String()).Order("blocked_at DESC").First(&block).Error; err != nil {
				if err == gorm.ErrRecordNotFound {
					ipNotFound(w, r)
				} else {
					ipServerError(w, r)
				}
				return
			}
			switch action {
			case "detail":
				if r.Method != http.MethodGet {
					ipMethod(w, r)
					return
				}
				writeSuccess(w, r, http.StatusOK, block)
			case "delete":
				if r.Method != http.MethodDelete {
					ipMethod(w, r)
					return
				}
				now := time.Now().UTC()
				if err := db.Transaction(func(tx *gorm.DB) error {
					if err := tx.Model(&block).Update("released_at", now).Error; err != nil {
						return err
					}
					return ipAudit(tx, admin, "security.ip_unblocked", block.ID, block.Network, "IP block released")
				}); err != nil {
					ipServerError(w, r)
					return
				}
				writeSuccess(w, r, http.StatusOK, map[string]any{"unblocked": true, "ip": block.Network})
			case "patch":
				if r.Method != http.MethodPatch {
					ipMethod(w, r)
					return
				}
				var input adminBlockPatch
				if !decodeIPJSON(w, r, &input) {
					return
				}
				if (input.Extend == "") == (input.Permanent == nil) || (input.Permanent != nil && !*input.Permanent) {
					ipInvalid(w, r)
					return
				}
				actionName, desc := "security.ip_block_extended", "IP block extended"
				if input.Extend != "" {
					d, valid := parseIPDuration(input.Extend)
					if !valid {
						ipInvalid(w, r)
						return
					}
					base := time.Now().UTC()
					if block.ExpiresAt != nil && block.ExpiresAt.After(base) {
						base = *block.ExpiresAt
					}
					expiry := base.Add(d)
					block.ExpiresAt = &expiry
					block.Type = model.IPBlockExtended
				} else {
					block.Type = model.IPBlockPermanent
					block.ExpiresAt = nil
					actionName = "security.ip_blocked"
					desc = "IP block made permanent"
				}
				if err := db.Transaction(func(tx *gorm.DB) error {
					if err := tx.Save(&block).Error; err != nil {
						return err
					}
					return ipAudit(tx, admin, actionName, block.ID, block.Network, desc)
				}); err != nil {
					ipServerError(w, r)
					return
				}
				writeSuccess(w, r, http.StatusOK, block)
			}
		case "bulk":
			if r.Method != http.MethodPost {
				ipMethod(w, r)
				return
			}
			var input adminBlockBulk
			if !decodeIPJSON(w, r, &input) {
				return
			}
			if input.Action != "unblock" || len(input.IPs) < 1 || len(input.IPs) > 500 {
				ipInvalid(w, r)
				return
			}
			prefixes := make([]string, 0, len(input.IPs))
			for _, value := range input.IPs {
				p, e := model.NormalizeIPNetwork(value)
				if e != nil {
					ipInvalid(w, r)
					return
				}
				prefixes = append(prefixes, p.String())
			}
			count := 0
			missing := []string{}
			now := time.Now().UTC()
			err := db.Transaction(func(tx *gorm.DB) error {
				for _, network := range prefixes {
					var block model.IPBlock
					e := tx.Where("network = ? AND released_at IS NULL", network).Order("blocked_at DESC").First(&block).Error
					if e == gorm.ErrRecordNotFound {
						missing = append(missing, network)
						continue
					}
					if e != nil {
						return e
					}
					if e = tx.Model(&block).Update("released_at", now).Error; e != nil {
						return e
					}
					if e = ipAudit(tx, admin, "security.ip_unblocked", block.ID, network, "IP block released in bulk"); e != nil {
						return e
					}
					count++
				}
				return nil
			})
			if err != nil {
				ipServerError(w, r)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"unblocked": count, "not_found": missing})
		case "expired":
			if r.Method != http.MethodDelete {
				ipMethod(w, r)
				return
			}
			now := time.Now().UTC()
			result := db.Where("type = ? AND released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?", model.IPBlockTemporary, now).Delete(&model.IPBlock{})
			if result.Error != nil {
				ipServerError(w, r)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"deleted": result.RowsAffected})
		case "export":
			if r.Method != http.MethodGet {
				ipMethod(w, r)
				return
			}
			format := r.URL.Query().Get("format")
			if format == "" {
				format = "csv"
			}
			if format != "csv" && format != "json" {
				ipInvalid(w, r)
				return
			}
			var rows []model.IPBlock
			if err := db.Find(&rows).Error; err != nil {
				ipServerError(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			if format == "json" {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Disposition", "attachment; filename=blocked-ips.json")
				_ = json.NewEncoder(w).Encode(rows)
				return
			}
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename=blocked-ips.csv")
			writer := csv.NewWriter(w)
			_ = writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
			for _, row := range rows {
				ip, cidr := row.Network, row.Network
				if p, e := netip.ParsePrefix(row.Network); e == nil && p.Bits() == p.Addr().BitLen() {
					ip = p.Addr().String()
					cidr = ""
				}
				expires := ""
				if row.ExpiresAt != nil {
					expires = row.ExpiresAt.UTC().Format(time.RFC3339)
				}
				_ = writer.Write([]string{ip, cidr, string(row.Type), row.Reason, row.BlockedAt.UTC().Format(time.RFC3339), expires, strconv.Itoa(row.OffenseCount), strconv.FormatBool(row.AutoBlocked), row.BlockedBy})
			}
			writer.Flush()
		default:
			ipInvalid(w, r)
		}
	}
}

// AdminAllowlistAPI handles persistent allowlist management.
func AdminAllowlistAPI(db *gorm.DB, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin := appmiddleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		switch action {
		case "list":
			if r.Method != http.MethodGet {
				ipMethod(w, r)
				return
			}
			var entries []model.IPAllowlistEntry
			if err := db.Order("added_at DESC").Find(&entries).Error; err != nil {
				ipServerError(w, r)
				return
			}
			items := make([]ipAllowlistResponse, 0, len(entries))
			for _, entry := range entries {
				items = append(items, allowlistView(entry))
			}
			writeSuccess(w, r, http.StatusOK, items)
		case "create":
			if r.Method != http.MethodPost {
				ipMethod(w, r)
				return
			}
			var input adminAllowlistRequest
			if !decodeIPJSON(w, r, &input) {
				return
			}
			prefix, err := model.NormalizeIPNetwork(strings.TrimSpace(input.CIDR))
			if err != nil || len(input.Description) > 500 {
				ipInvalid(w, r)
				return
			}
			description := strings.TrimSpace(input.Description)
			if description == "" {
				description = "(no description)"
			}
			entry := model.IPAllowlistEntry{CIDR: prefix.String(), Description: description, AddedAt: time.Now().UTC(), AddedBy: strconv.FormatUint(uint64(admin.ID), 10)}
			err = db.Transaction(func(tx *gorm.DB) error {
				if e := tx.Create(&entry).Error; e != nil {
					return e
				}
				return ipAudit(tx, admin, "security.ip_allowlist_added", entry.ID, entry.CIDR, "IP allowlist entry added")
			})
			if err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "duplicate") {
					writeError(w, r, http.StatusConflict, "DUPLICATE_CIDR", "CIDR is already allowlisted", nil)
				} else {
					ipServerError(w, r)
				}
				return
			}
			writeSuccess(w, r, http.StatusCreated, allowlistView(entry))
		case "delete":
			if r.Method != http.MethodDelete {
				ipMethod(w, r)
				return
			}
			id := strings.TrimSpace(chi.URLParam(r, "id"))
			decoded, e := base64.RawURLEncoding.DecodeString(id)
			if e != nil {
				ipInvalid(w, r)
				return
			}
			prefix, e := model.NormalizeIPNetwork(string(decoded))
			if e != nil || prefix.String() != string(decoded) {
				ipInvalid(w, r)
				return
			}
			var entry model.IPAllowlistEntry
			if e = db.Where("cidr = ?", prefix.String()).First(&entry).Error; e != nil {
				if e == gorm.ErrRecordNotFound {
					ipNotFound(w, r)
				} else {
					ipServerError(w, r)
				}
				return
			}
			if e = db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Delete(&entry).Error; err != nil {
					return err
				}
				return ipAudit(tx, admin, "security.ip_allowlist_removed", entry.ID, entry.CIDR, "IP allowlist entry removed")
			}); e != nil {
				ipServerError(w, r)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"deleted": true, "cidr": entry.CIDR})
		default:
			ipInvalid(w, r)
		}
	}
}

// AdminAllowlistCheckAPI reports whether an address matches a persistent entry.
func AdminAllowlistCheckAPI(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if appmiddleware.GetServerAdminFromContext(r.Context()) == nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required", nil)
			return
		}
		if r.Method != http.MethodGet {
			ipMethod(w, r)
			return
		}
		address := chi.URLParam(r, "ip")
		allowed, cidr, err := model.IPAllowlistContains(db, address)
		if err != nil {
			ipInvalid(w, r)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"ip": address, "allowed": allowed, "matched_cidr": cidr})
	}
}

func ipPathNetwork(r *http.Request) (netip.Prefix, bool) {
	value := strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/")
	prefix, err := model.NormalizeIPNetwork(value)
	return prefix, err == nil && prefix.String() == value
}
func allowlistView(entry model.IPAllowlistEntry) ipAllowlistResponse {
	return ipAllowlistResponse{ID: base64.RawURLEncoding.EncodeToString([]byte(entry.CIDR)), CIDR: entry.CIDR, Description: entry.Description, AddedAt: entry.AddedAt, AddedBy: entry.AddedBy}
}
func parseIPDuration(value string) (time.Duration, bool) {
	matches := ipDurationPattern.FindStringSubmatch(value)
	if matches == nil {
		return 0, false
	}
	n, e := strconv.ParseInt(matches[1], 10, 64)
	if e != nil {
		return 0, false
	}
	unit := time.Minute
	switch matches[2] {
	case "h":
		unit = time.Hour
	case "d":
		unit = 24 * time.Hour
	}
	if n > int64((365*24*time.Hour)/unit) {
		return 0, false
	}
	d := time.Duration(n) * unit
	return d, d >= time.Minute && d <= 365*24*time.Hour
}
func decodeIPJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "A valid JSON object is required", nil)
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Only one JSON object is allowed", nil)
		return false
	}
	return true
}
func ipAudit(tx *gorm.DB, admin *model.ServerAdmin, action string, id uint, name, description string) error {
	return tx.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: action, EntityType: "ip_security", EntityID: id, EntityName: name, Description: description, Severity: model.AuditSeverityInfo, Category: model.AuditCategorySecurity}).Error
}
func ipMethod(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
}
func ipInvalid(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The IP security request is invalid", nil)
}
func ipNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusNotFound, "NOT_FOUND", "IP security entry does not exist", nil)
}
func ipServerError(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "IP security data is unavailable", nil)
}
