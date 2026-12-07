package handler

import (
	"encoding/json"
	"fmt"
	stdhtml "html"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	htmlnode "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
	"gorm.io/gorm"
)

type adminAnnouncement struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Title       string `json:"title"`
	Message     string `json:"message"`
	Start       string `json:"start"`
	End         string `json:"end"`
	Dismissible bool   `json:"dismissible"`
}

type announcementsSettings struct {
	Enabled  bool                `json:"enabled"`
	Messages []adminAnnouncement `json:"messages"`
}

// AdminAnnouncementsAPI reads and replaces the server announcement list.
func AdminAnnouncementsAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			settings, err := readAnnouncementSettings(db)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Announcements are unavailable", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"web": map[string]any{"announcements": settings}})
			return
		}
		if r.Method != http.MethodPatch {
			adminAPIWrongMethod(w, r, "GET, PATCH")
			return
		}
		var input struct {
			Web struct {
				Announcements announcementsSettings `json:"announcements"`
			} `json:"web"`
		}
		if err := decodeSettingsJSON(w, r, &input); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Announcements are invalid", nil)
			return
		}
		settings := input.Web.Announcements
		if settings.Messages == nil {
			settings.Messages = []adminAnnouncement{}
		}
		if err := validateAdminAnnouncements(settings); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
			return
		}
		if err := writeAdminWebJSON(cfg, db, "announcements", settings); err != nil {
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Announcements could not be saved", nil)
			return
		}
		auditAdminWebChange(db, r, "announcements")
		writeSuccess(w, r, http.StatusOK, map[string]any{"web": map[string]any{"announcements": settings}})
	}
}

func readAnnouncementSettings(db *gorm.DB) (announcementsSettings, error) {
	settings := announcementsSettings{Messages: []adminAnnouncement{}}
	if err := readAdminWebJSON(db, "announcements", &settings); err != nil {
		return announcementsSettings{}, err
	}
	return settings, nil
}

func validateAdminAnnouncements(settings announcementsSettings) error {
	seen := make(map[string]struct{}, len(settings.Messages))
	for index, message := range settings.Messages {
		message.ID = strings.TrimSpace(message.ID)
		if message.ID == "" {
			return fmt.Errorf("message %d requires an id", index)
		}
		if _, exists := seen[message.ID]; exists {
			return fmt.Errorf("message id %q is duplicated", message.ID)
		}
		seen[message.ID] = struct{}{}
		switch message.Type {
		case "warning", "info", "error", "success":
		default:
			return fmt.Errorf("message %q has an invalid type", message.ID)
		}
		var start, end time.Time
		var err error
		if message.Start != "" {
			start, err = time.Parse(time.RFC3339, message.Start)
			if err != nil {
				return fmt.Errorf("message %q start must be an ISO 8601 timestamp", message.ID)
			}
		}
		if message.End != "" {
			end, err = time.Parse(time.RFC3339, message.End)
			if err != nil {
				return fmt.Errorf("message %q end must be an ISO 8601 timestamp", message.ID)
			}
		}
		if !start.IsZero() && !end.IsZero() && !end.After(start) {
			return fmt.Errorf("message %q end must be after start", message.ID)
		}
	}
	return nil
}

// AdminFooterAPI reads and replaces the operator supplied footer fragment.
func AdminFooterAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if cfg == nil {
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Footer is unavailable", nil)
			return
		}
		if r.Method == http.MethodGet {
			html, err := readBrandingBody(cfg, "footer", accountLanguage(cfg, r))
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Footer is unavailable", nil)
				return
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"html": html, "preview": sanitizeAdminFooter(html)})
			return
		}
		if r.Method != http.MethodPatch {
			adminAPIWrongMethod(w, r, "GET, PATCH")
			return
		}
		var input struct {
			HTML *string `json:"html"`
		}
		if err := decodeSettingsJSON(w, r, &input); err != nil || input.HTML == nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Footer html must be a string", nil)
			return
		}
		if len(*input.HTML) > 256*1024 {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Footer HTML exceeds 256 KiB", nil)
			return
		}
		if err := config.WriteBrandingContent(cfg.ConfigDir, "footer", map[string]any{"format": "html", "body": *input.HTML}); err != nil {
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Footer could not be saved", nil)
			return
		}
		auditAdminWebChange(db, r, "footer")
		writeSuccess(w, r, http.StatusOK, map[string]any{"html": *input.HTML, "preview": sanitizeAdminFooter(*input.HTML)})
	}
}

func readBrandingBody(cfg *config.Config, name, language string) (string, error) {
	if cfg == nil || strings.TrimSpace(cfg.ConfigDir) == "" {
		return "", fmt.Errorf("configuration directory is required")
	}
	settings, err := config.ReadBrandingSettings(cfg.ConfigDir)
	if err != nil {
		return "", err
	}
	serverSettings, _ := settings["server"].(map[string]any)
	branding, _ := serverSettings["branding"].(map[string]any)
	content, _ := branding["content"].(map[string]any)
	entry, _ := content[name].(map[string]any)
	if entry == nil {
		return "", nil
	}
	switch body := entry["body"].(type) {
	case string:
		return body, nil
	case map[string]any:
		if selected, ok := body[language].(string); ok && strings.TrimSpace(selected) != "" {
			return selected, nil
		}
		defaultBody, _ := body["default"].(string)
		return defaultBody, nil
	default:
		return "", nil
	}
}

func sanitizeAdminFooter(value string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	context := &htmlnode.Node{Type: htmlnode.ElementNode, Data: "div", DataAtom: atom.Div}
	fragment, err := htmlnode.ParseFragment(strings.NewReader(value), context)
	if err != nil {
		return stdhtml.EscapeString(value)
	}
	var output strings.Builder
	for _, node := range fragment {
		renderFooterNode(&output, node)
	}
	return output.String()
}

func renderFooterNode(output *strings.Builder, node *htmlnode.Node) {
	if node.Type == htmlnode.TextNode {
		output.WriteString(stdhtml.EscapeString(node.Data))
		return
	}
	if node.Type != htmlnode.ElementNode {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			renderFooterNode(output, child)
		}
		return
	}
	tag := strings.ToLower(node.Data)
	if tag == "script" || tag == "style" || tag == "iframe" || tag == "object" || tag == "form" || tag == "svg" || tag == "math" {
		return
	}
	allowed := map[string]bool{"p": true, "br": true, "span": true, "div": true, "strong": true, "b": true, "em": true, "i": true, "u": true, "s": true, "small": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true, "ul": true, "ol": true, "li": true, "a": true, "img": true}
	if !allowed[tag] {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			renderFooterNode(output, child)
		}
		return
	}
	output.WriteByte('<')
	output.WriteString(tag)
	hasAlt := false
	for _, attribute := range node.Attr {
		name, value := strings.ToLower(attribute.Key), attribute.Val
		if tag == "img" && name == "alt" {
			hasAlt = true
		}
		if !footerAttributeAllowed(tag, name) {
			continue
		}
		if (name == "href" || name == "src") && !safeFooterURL(value) {
			continue
		}
		output.WriteByte(' ')
		output.WriteString(name)
		output.WriteString(`="`)
		output.WriteString(stdhtml.EscapeString(value))
		output.WriteByte('"')
	}
	if tag == "img" && !hasAlt {
		output.WriteString(` alt=""`)
	}
	if tag == "a" {
		output.WriteString(` rel="noopener noreferrer"`)
	}
	output.WriteByte('>')
	if tag != "br" && tag != "img" {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			renderFooterNode(output, child)
		}
		output.WriteString("</" + tag + ">")
	}
}

func footerAttributeAllowed(tag, name string) bool {
	if name == "class" || name == "id" {
		return true
	}
	if tag == "a" {
		return name == "href" || name == "title" || name == "target"
	}
	if tag == "img" {
		return name == "src" || name == "alt" || name == "title" || name == "width" || name == "height"
	}
	return false
}

func safeFooterURL(value string) bool {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "" && !strings.EqualFold(parsed.Scheme, "https") {
		return false
	}
	return !strings.HasPrefix(strings.TrimSpace(value), "//") && !strings.EqualFold(strings.TrimRight(parsed.Path, "/"), "/server/contact")
}

// AdminWebSettingsAPI serves the general web, robots, security and well-known JSON settings.
func AdminWebSettingsAPI(cfg *config.Config, db *gorm.DB, section string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := "web/" + section
		if r.Method == http.MethodGet {
			var value map[string]any
			if err := readAdminWebJSON(db, key, &value); err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Web settings are unavailable", nil)
				return
			}
			if value == nil {
				value = map[string]any{}
			}
			writeSuccess(w, r, http.StatusOK, value)
			return
		}
		if r.Method != http.MethodPatch {
			adminAPIWrongMethod(w, r, "GET, PATCH")
			return
		}
		var value map[string]any
		if err := decodeSettingsJSON(w, r, &value); err != nil || value == nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Web settings must be a JSON object", nil)
			return
		}
		if err := validateWebSettings(section, value); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
			return
		}
		if err := writeAdminWebJSON(cfg, db, key, value); err != nil {
			writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Web settings could not be saved", nil)
			return
		}
		auditAdminWebChange(db, r, key)
		writeSuccess(w, r, http.StatusOK, value)
	}
}

func validateWebSettings(section string, value map[string]any) error {
	allowed := map[string]map[string]bool{
		"web":        {"healthz_root_enabled": true, "well_known": true, "cors": true},
		"robots":     {"allow": true, "deny": true},
		"security":   {"report_url": true, "expires": true, "contact": true},
		"well-known": {"contact": true, "expires": true},
	}
	fields, ok := allowed[section]
	if !ok {
		return fmt.Errorf("unknown web settings section")
	}
	for name := range value {
		if !fields[name] {
			return fmt.Errorf("unsupported %s setting %q", section, name)
		}
	}
	if section == "web" {
		if cors, exists := value["cors"]; exists {
			text, ok := cors.(string)
			if !ok {
				return fmt.Errorf("cors must be a string")
			}
			if err := config.ValidateWebCORS(text); err != nil {
				return err
			}
		}
	}
	return nil
}

// AdminPagesAPI exposes the editable public page settings and content.
func AdminPagesAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := chi.URLParam(r, "page")
		if page == "" {
			if r.Method != http.MethodGet {
				adminAPIWrongMethod(w, r, "GET")
				return
			}
			pages := make(map[string]any, 5)
			for _, name := range []string{"about", "privacy", "contact", "help", "terms"} {
				var settings map[string]any
				if err := readAdminWebJSON(db, "pages/"+name, &settings); err != nil {
					writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Page settings are unavailable", nil)
					return
				}
				if settings == nil {
					if name == "contact" && cfg != nil {
						settings = map[string]any{"enabled": cfg.Pages.Contact.Enabled, "recipient_email": cfg.Contact.General.Email, "captcha": cfg.Pages.Contact.Captcha, "success_message": cfg.Pages.Contact.SuccessMessage}
					} else {
						settings = map[string]any{"format": "md", "body": ""}
					}
				}
				pages[name] = settings
			}
			writeSuccess(w, r, http.StatusOK, map[string]any{"pages": pages})
			return
		}
		if !isAdminEditablePage(page) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Page not found", nil)
			return
		}
		key := "pages/" + page
		switch r.Method {
		case http.MethodGet:
			var value map[string]any
			if err := readAdminWebJSON(db, key, &value); err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Page content is unavailable", nil)
				return
			}
			if value == nil {
				value = map[string]any{"format": "md", "body": ""}
			}
			writeSuccess(w, r, http.StatusOK, value)
		case http.MethodPatch:
			var value map[string]any
			if err := decodeSettingsJSON(w, r, &value); err != nil || value == nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Page content is invalid", nil)
				return
			}
			if err := validateAdminPage(page, value); err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
				return
			}
			if page == "contact" {
				var current map[string]any
				if err := readAdminWebJSON(db, key, &current); err != nil {
					writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Contact page settings are unavailable", nil)
					return
				}
				if current == nil {
					current = map[string]any{}
					if cfg != nil {
						current["enabled"] = cfg.Pages.Contact.Enabled
						current["recipient_email"] = cfg.Contact.General.Email
						current["captcha"] = cfg.Pages.Contact.Captcha
						current["success_message"] = cfg.Pages.Contact.SuccessMessage
					}
				}
				for name, field := range value {
					current[name] = field
				}
				value = current
			}
			if recipient, ok := value["recipient_email"].(string); ok && recipient != "" {
				if _, err := mail.ParseAddress(recipient); err != nil {
					writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "recipient_email must be a valid email address", nil)
					return
				}
			}
			if err := writeAdminWebJSON(cfg, db, key, value); err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Page content could not be saved", nil)
				return
			}
			auditAdminWebChange(db, r, key)
			writeSuccess(w, r, http.StatusOK, value)
		case http.MethodDelete:
			if page == "contact" {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Page has no content override", nil)
				return
			}
			if err := db.Delete(&model.WebAdminSetting{}, "key = ?", key).Error; err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Page override could not be reset", nil)
				return
			}
			auditAdminWebChange(db, r, key)
			writeSuccess(w, r, http.StatusOK, map[string]any{"reset": true, "page": page})
		default:
			adminAPIWrongMethod(w, r, "GET, PATCH, DELETE")
		}
	}
}

// AdminPagePreviewAPI renders unsaved page content for the admin editor.
func AdminPagePreviewAPI(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page := chi.URLParam(r, "page")
		if r.Method != http.MethodPost {
			adminAPIWrongMethod(w, r, "POST")
			return
		}
		if !isAdminEditablePage(page) || page == "contact" {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Page preview is unavailable", nil)
			return
		}
		var value map[string]any
		if err := decodeSettingsJSON(w, r, &value); err != nil || value == nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "Page content is invalid", nil)
			return
		}
		if err := validateAdminPage(page, value); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error(), nil)
			return
		}
		body := value["body"].(string)
		preview := sanitizeAdminFooter(body)
		if value["format"] != "html" {
			preview = "<p>" + stdhtml.EscapeString(body) + "</p>"
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"html": preview})
	}
}

func isAdminEditablePage(page string) bool {
	switch page {
	case "about", "privacy", "contact", "help", "terms":
		return true
	default:
		return false
	}
}

func validateAdminPage(page string, value map[string]any) error {
	if page == "contact" {
		for key := range value {
			if key != "enabled" && key != "recipient_email" && key != "captcha" && key != "success_message" {
				return fmt.Errorf("unsupported contact page field %q", key)
			}
		}
		if enabled, exists := value["enabled"]; exists {
			if _, ok := enabled.(bool); !ok {
				return fmt.Errorf("enabled must be a boolean")
			}
		}
		for _, key := range []string{"recipient_email", "captcha", "success_message"} {
			if field, exists := value[key]; exists {
				if _, ok := field.(string); !ok {
					return fmt.Errorf("%s must be a string", key)
				}
			}
		}
		return nil
	}
	for key := range value {
		if key != "format" && key != "body" {
			return fmt.Errorf("unsupported page field %q", key)
		}
	}
	format, ok := value["format"].(string)
	if !ok || (format != "md" && format != "html" && format != "txt") {
		return fmt.Errorf("format must be md, html, or txt")
	}
	body, ok := value["body"].(string)
	if !ok || len(body) > 256*1024 {
		return fmt.Errorf("body must be a string no larger than 256 KiB")
	}
	return nil
}

func readAdminWebJSON(db *gorm.DB, key string, target any) error {
	raw, err := model.ReadWebAdminSetting(db, key, "null")
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), target)
}

func writeAdminWebJSON(cfg *config.Config, db *gorm.DB, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if cfg != nil && strings.TrimSpace(cfg.ConfigDir) != "" {
		if err := persistAdminWebConfig(cfg.ConfigDir, key, raw); err != nil {
			return err
		}
	}
	if err := model.WriteWebAdminSetting(db, key, string(raw)); err != nil {
		return err
	}
	if cfg != nil && key == "web/web" {
		var settings map[string]any
		if err := json.Unmarshal(raw, &settings); err != nil {
			return err
		}
		if value, ok := settings["cors"].(string); ok {
			cfg.Server.WebCORS = value
		}
		if value, ok := settings["healthz_root_enabled"].(bool); ok {
			cfg.Server.HealthzRootEnabled = value
		}
	}
	return nil
}

func persistAdminWebConfig(configDir, key string, raw []byte) error {
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	switch {
	case key == "announcements":
		return config.WriteWebSettings(configDir, map[string]any{"announcements": value})
	case key == "footer":
		var footer struct {
			HTML string `json:"html"`
		}
		if err := json.Unmarshal(raw, &footer); err != nil {
			return err
		}
		return config.WriteBrandingContent(configDir, "footer", map[string]any{"format": "html", "body": footer.HTML})
	case strings.HasPrefix(key, "web/"):
		return config.WriteWebSettings(configDir, map[string]any{strings.TrimPrefix(key, "web/"): value})
	case strings.HasPrefix(key, "pages/"):
		page := strings.TrimPrefix(key, "pages/")
		if page == "contact" {
			return config.WritePageSettings(configDir, value)
		}
		return config.WriteBrandingContent(configDir, page, value)
	default:
		return fmt.Errorf("unsupported web setting %q", key)
	}
}

func adminAPIWrongMethod(w http.ResponseWriter, r *http.Request, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
}

func auditAdminWebChange(db *gorm.DB, r *http.Request, key string) {
	admin := middleware.GetServerAdminFromContext(r.Context())
	if admin == nil {
		return
	}
	_ = db.Create(&model.AuditLog{ActorKind: "admin", ActorID: admin.ID, Action: "config.updated", EntityType: "configuration", EntityName: key, Description: "Server web configuration updated", IPAddress: middleware.OriginalPeerIP(r), Method: r.Method, Path: r.URL.Path, Severity: model.AuditSeverityInfo, Category: model.AuditCategoryConfiguration}).Error
}
