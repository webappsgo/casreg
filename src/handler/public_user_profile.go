package handler

import (
	"bytes"
	"context"
	"errors"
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

// PublicVanityProfile resolves a shared root-level username or organization slug.
func PublicVanityProfile(cfg *config.Config, db *gorm.DB, assets fs.FS) http.HandlerFunc {
	userPage := PublicUserProfile(cfg, db, assets, false)
	orgPage := PublicOrganizationProfile(cfg, db, assets, false)
	notFoundPage := NewPublicPages(cfg, db, assets).ErrorPage(http.StatusNotFound)
	return func(w http.ResponseWriter, r *http.Request) {
		slug := model.NormalizePublicName(chi.URLParam(r, "username"))
		if model.IsReservedPublicName(slug) {
			notFoundPage.ServeHTTP(w, r)
			return
		}
		var user model.User
		userErr := db.Select("id").Where("username = ?", slug).First(&user).Error
		routeContext := chi.NewRouteContext()
		if userErr == nil {
			routeContext.URLParams.Add("username", slug)
			userPage.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext)))
			return
		}
		if cfg == nil || (cfg.Users.Enabled && cfg.Organizations.Enabled) {
			var organization model.Organization
			if err := db.Select("id").Where("name = ?", slug).First(&organization).Error; err == nil {
				routeContext.URLParams.Add("slug", slug)
				orgPage.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext)))
				return
			}
		}
		notFoundPage.ServeHTTP(w, r)
	}
}

type publicUserProfileView struct {
	ApplicationName string
	Language        string
	Dir             string
	Theme           string
	NextTheme       string
	CSRF            string
	Username        string
	DisplayName     string
	AvatarURL       string
	Bio             string
	Location        string
	Website         string
	Email           string
	Verified        bool
	CreatedAt       string
	Registries      []publicUserRegistryView
}

type publicUserRegistryView struct {
	Name        string
	DisplayName string
	Description string
	Images      []publicUserImageView
}

type publicUserImageView struct {
	Name string
	URL  string
}

type publicUserProfileResponse struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name,omitempty"`
	AvatarURL   string `json:"avatar_url"`
	Bio         string `json:"bio,omitempty"`
	Website     string `json:"website,omitempty"`
	Location    string `json:"location,omitempty"`
	Email       string `json:"email,omitempty"`
	Verified    bool   `json:"verified"`
	CreatedAt   string `json:"created_at"`
}

// PublicUserProfile serves the user's filtered public profile as a page or API.
func PublicUserProfile(cfg *config.Config, db *gorm.DB, assets fs.FS, api bool) http.HandlerFunc {
	var page *template.Template
	var parseErr error
	if !api {
		page, parseErr = parsePublicPageTemplate(assets, "server/template/page/public_user_profile.tmpl")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		username := model.NormalizePublicName(chi.URLParam(r, "username"))
		var user model.User
		if err := db.Where("username = ?", username).First(&user).Error; err != nil || !user.IsActive {
			if api {
				writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User profile does not exist", nil)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		current := middleware.GetUserFromContext(r.Context())
		owner := current != nil && current.ID == user.ID
		if user.Visibility != model.VisibilityPublic && !owner {
			if api {
				writeError(w, r, http.StatusNotFound, "USER_NOT_FOUND", "User profile does not exist", nil)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		profile, err := loadPublicUserProfile(db, cfg, r, user)
		if err != nil {
			if api {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to load public profile", nil)
			} else {
				http.Error(w, "Unable to load public profile", http.StatusInternalServerError)
			}
			return
		}
		if api {
			response := publicUserProfileResponse{Username: user.Username, DisplayName: user.DisplayName, AvatarURL: profile.AvatarURL, Bio: user.Bio, Website: user.Website, Location: user.Location, Verified: user.EmailVerified, CreatedAt: user.CreatedAt.UTC().Format(time.RFC3339)}
			if owner {
				response.Email = user.Email
			} else if profile.Email != "" {
				response.Email = profile.Email
			}
			writeSuccess(w, r, http.StatusOK, response)
			return
		}
		if parseErr != nil {
			http.Error(w, "Public profile template is unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		var output bytes.Buffer
		description := i18n.TranslateFormat(profile.Language, "profile.user_description", map[string]string{"username": profile.Username})
		data := publicShellTemplateData(profile, cfg, r, profile.DisplayName, description)
		if err := page.ExecuteTemplate(&output, "public_user_profile", data); err != nil {
			http.Error(w, "Unable to render public profile", http.StatusInternalServerError)
			return
		}
		_, _ = output.WriteTo(w)
	}
}

func loadPublicUserProfile(db *gorm.DB, cfg *config.Config, r *http.Request, user model.User) (publicUserProfileView, error) {
	name := config.InternalName
	if cfg != nil && strings.TrimSpace(cfg.Application.Name) != "" {
		name = strings.TrimSpace(cfg.Application.Name)
	}
	current := middleware.GetUserFromContext(r.Context())
	language := accountLanguage(cfg, r)
	userTimezone := ""
	if current != nil {
		userTimezone = current.Timezone
	}
	view := publicUserProfileView{ApplicationName: name, Language: language, Dir: languageDirection(language), Theme: accountTheme(r, current), NextTheme: nextPublicTheme(accountTheme(r, current)), CSRF: middleware.CSRFTokenFromContext(r), Username: user.Username, DisplayName: user.DisplayName, Bio: user.Bio, Location: user.Location, Website: user.Website, Verified: user.EmailVerified, CreatedAt: formatDateForRequest(r, user.CreatedAt, language, displayTimezone(cfg, userTimezone), middleware.IsTorRequest(r), cfg.Server.Timezone)}
	if view.DisplayName == "" {
		view.DisplayName = user.Username
	}
	if user.AvatarType == "upload" {
		view.AvatarURL = fmt.Sprintf("/uploads/avatars/user_%d_256.png", user.ID)
	} else {
		view.AvatarURL = gravatarURL(user.Email, 256, r)
	}
	if !isTorRequest(r) {
		var preference model.UserPreference
		err := db.Select("show_email").Where("user_id = ?", user.ID).First(&preference).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return publicUserProfileView{}, err
		}
		if preference.ShowEmail && user.Visibility == model.VisibilityPublic {
			view.Email = user.Email
		}
	}
	var registries []model.Registry
	if err := db.Where("owner_type = ? AND owner_id = ? AND (is_public = ? OR visibility = ?)", "user", user.ID, true, model.VisibilityPublic).Order("name ASC").Find(&registries).Error; err != nil {
		return publicUserProfileView{}, err
	}
	for _, registry := range registries {
		item := publicUserRegistryView{Name: registry.Name, DisplayName: registry.DisplayName, Description: registry.Description}
		if item.DisplayName == "" {
			item.DisplayName = registry.Name
		}
		var repositories []model.Repository
		if err := db.Where("registry_id = ? AND (is_public = ? OR visibility = ? OR (visibility = ? AND ?))", registry.ID, true, model.VisibilityPublic, "inherit", registry.IsPublic || registry.Visibility == model.VisibilityPublic).Order("pull_count DESC, name ASC").Limit(6).Find(&repositories).Error; err != nil {
			return publicUserProfileView{}, err
		}
		for _, repository := range repositories {
			item.Images = append(item.Images, publicUserImageView{Name: repository.Name, URL: "/images/" + url.PathEscape(registry.Name) + "/" + escapeImagePath(repository.Name)})
		}
		view.Registries = append(view.Registries, item)
	}
	return view, nil
}
