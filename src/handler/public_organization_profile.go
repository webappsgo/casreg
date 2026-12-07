package handler

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type publicOrganizationProfileView struct {
	ApplicationName string
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	CSRF            string
	Name            string
	DisplayName     string
	Description     string
	Website         string
	Location        string
	AvatarURL       string
	MemberCount     int64
	Registries      []publicUserRegistryView
}

type publicOrganizationProfileResponse struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	AvatarURL   string `json:"avatar_url"`
	Website     string `json:"website,omitempty"`
	Location    string `json:"location,omitempty"`
	CreatedAt   string `json:"created_at"`
	MemberCount int64  `json:"member_count"`
}

// PublicOrganizationProfile renders filtered public organization details.
func PublicOrganizationProfile(cfg *config.Config, db *gorm.DB, assets fs.FS, api bool) http.HandlerFunc {
	var page *template.Template
	var parseErr error
	if !api {
		page, parseErr = parsePublicPageTemplate(assets, "server/template/page/public_organization_profile.tmpl")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		name := model.NormalizePublicName(chi.URLParam(r, "slug"))
		if name == "" {
			name = model.NormalizePublicName(chi.URLParam(r, "name"))
		}
		var organization model.Organization
		if err := db.Where("name = ?", name).First(&organization).Error; err != nil || !organizationActive(db, organization.ID) {
			notFoundProfile(w, r, api, "ORGANIZATION_NOT_FOUND", "Organization profile does not exist")
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		if !organizationPublic(organization) && (user == nil || !organization.IsMember(db, user.ID)) {
			notFoundProfile(w, r, api, "ORGANIZATION_NOT_FOUND", "Organization profile does not exist")
			return
		}
		profile, err := loadPublicOrganizationProfile(cfg, db, organization, r)
		if err != nil {
			if api {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to load organization profile", nil)
			} else {
				http.Error(w, "Unable to load organization profile", http.StatusInternalServerError)
			}
			return
		}
		if api {
			response := publicOrganizationProfileResponse{Slug: organization.Name, Name: profile.DisplayName, Description: organization.Description, AvatarURL: profile.AvatarURL, Website: profile.Website, Location: profile.Location, CreatedAt: organization.CreatedAt.UTC().Format(time.RFC3339), MemberCount: profile.MemberCount}
			writeSuccess(w, r, http.StatusOK, response)
			return
		}
		if parseErr != nil {
			http.Error(w, "Organization profile template is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		var output bytes.Buffer
		description := i18n.TranslateFormat(profile.Language, "profile.organization_description", map[string]string{"name": profile.DisplayName})
		data := publicShellTemplateData(profile, cfg, r, profile.DisplayName, description)
		if err := page.ExecuteTemplate(&output, "public_organization_profile", data); err != nil {
			http.Error(w, "Unable to render organization profile", http.StatusInternalServerError)
			return
		}
		_, _ = output.WriteTo(w)
	}
}

func loadPublicOrganizationProfile(cfg *config.Config, db *gorm.DB, organization model.Organization, r *http.Request) (publicOrganizationProfileView, error) {
	appName := config.InternalName
	if cfg != nil && strings.TrimSpace(cfg.Application.Name) != "" {
		appName = strings.TrimSpace(cfg.Application.Name)
	}
	displayName := organization.DisplayName
	if displayName == "" {
		displayName = organization.Name
	}
	avatarURL := gravatarURL(organization.Name, 256, r)
	if organization.AvatarType == "upload" {
		avatarURL = fmt.Sprintf("/uploads/avatars/org_%d_256.png", organization.ID)
	}
	current := middleware.GetUserFromContext(r.Context())
	theme := accountTheme(r, current)
	language := accountLanguage(cfg, r)
	profile := publicOrganizationProfileView{ApplicationName: appName, Language: language, Dir: languageDirection(language), Theme: theme, NextTheme: nextPublicTheme(theme), CSRF: middleware.CSRFTokenFromContext(r), Name: organization.Name, DisplayName: displayName, Description: organization.Description, Website: organization.Website, Location: organization.Location, AvatarURL: avatarURL}
	if err := db.Model(&model.OrganizationMember{}).Joins("JOIN users ON users.id = organization_members.user_id").Where("organization_members.organization_id = ? AND users.is_active = ?", organization.ID, true).Count(&profile.MemberCount).Error; err != nil {
		return publicOrganizationProfileView{}, err
	}
	var registries []model.Registry
	if err := db.Where("owner_type = ? AND owner_id = ? AND (is_public = ? OR visibility = ?)", "organization", organization.ID, true, model.VisibilityPublic).Order("name ASC").Find(&registries).Error; err != nil {
		return publicOrganizationProfileView{}, err
	}
	for _, registry := range registries {
		item := publicUserRegistryView{Name: registry.Name, DisplayName: registry.DisplayName, Description: registry.Description}
		if item.DisplayName == "" {
			item.DisplayName = registry.Name
		}
		var repositories []model.Repository
		if err := db.Where("registry_id = ? AND (is_public = ? OR visibility = ? OR (visibility = ? AND ?))", registry.ID, true, model.VisibilityPublic, "inherit", registry.IsPublic || registry.Visibility == model.VisibilityPublic).Order("pull_count DESC, name ASC").Limit(6).Find(&repositories).Error; err != nil {
			return publicOrganizationProfileView{}, err
		}
		for _, repository := range repositories {
			item.Images = append(item.Images, publicUserImageView{Name: repository.Name, URL: "/images/" + url.PathEscape(registry.Name) + "/" + escapeImagePath(repository.Name)})
		}
		profile.Registries = append(profile.Registries, item)
	}
	return profile, nil
}

// PublicOrganizationMembers returns public member usernames without private account fields.
func PublicOrganizationMembers(db *gorm.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := model.NormalizePublicName(chi.URLParam(r, "slug"))
		if name == "" {
			name = model.NormalizePublicName(chi.URLParam(r, "name"))
		}
		var organization model.Organization
		if err := db.Where("name = ?", name).First(&organization).Error; err != nil || !organizationActive(db, organization.ID) {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		current := middleware.GetUserFromContext(r.Context())
		if !organizationPublic(organization) && (current == nil || !organization.IsMember(db, current.ID)) {
			writeError(w, r, http.StatusNotFound, "ORGANIZATION_NOT_FOUND", "Organization does not exist", nil)
			return
		}
		var members []model.OrganizationMember
		if err := db.Preload("User").Where("organization_id = ?", organization.ID).Order("created_at ASC, id ASC").Find(&members).Error; err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to list organization members", nil)
			return
		}
		result := make([]map[string]any, 0, len(members))
		for _, member := range members {
			if !member.User.IsActive {
				continue
			}
			if organizationPublic(organization) {
				if member.User.Visibility == model.VisibilityPublic {
					result = append(result, map[string]any{"username": member.User.Username, "display_name": member.User.DisplayName, "avatar_url": "/static/img/default-avatar.svg"})
				} else if member.User.OrgVisibility {
					result = append(result, map[string]any{"username": member.User.Username})
				}
				continue
			}
			result = append(result, map[string]any{"username": member.User.Username, "role": member.Role})
		}
		writeSuccess(w, r, http.StatusOK, result)
	}
}

func notFoundProfile(w http.ResponseWriter, r *http.Request, api bool, code, message string) {
	if api {
		writeError(w, r, http.StatusNotFound, code, message, nil)
		return
	}
	http.NotFound(w, r)
}
