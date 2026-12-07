package handler

import (
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/server"
	"gorm.io/gorm"
)

type supportKnowledgeView struct {
	Name      string
	Title     string
	BaseURL   string
	Language  string
	Dir       string
	Theme     string
	NextTheme string
	SignedIn  bool
	Query     string
	Category  string
	State     string
	Articles  []model.SupportArticle
	Article   *model.SupportArticle
	Rendered  template.HTML
	CanAuthor bool
	Admin     bool
	Editing   bool
	Error     string
	CSRF      string
}

// SupportKnowledgePage serves searchable public articles and agent authoring forms.
func SupportKnowledgePage(cfg *config.Config, db *gorm.DB) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(server.Assets, "support_knowledge.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if parseErr != nil {
			http.Error(w, "Support articles are unavailable", http.StatusInternalServerError)
			return
		}
		user := middleware.GetUserFromContext(r.Context())
		language := accountLanguage(cfg, r)
		theme := validThemeCookie(r)
		editing, err := config.ParseBool(r.URL.Query().Get("edit"), false)
		if err != nil {
			http.Error(w, "Invalid edit parameter", http.StatusBadRequest)
			return
		}
		view := supportKnowledgeView{Name: cfg.Application.Name, Title: "Support knowledge base", BaseURL: resolvedBaseURL(r, cfg), Language: language, Dir: languageDirection(language), Theme: theme, NextTheme: nextPublicTheme(theme), SignedIn: user != nil, Query: strings.TrimSpace(r.URL.Query().Get("q")), Category: strings.TrimSpace(r.URL.Query().Get("category")), State: strings.TrimSpace(r.URL.Query().Get("state")), CanAuthor: supportStaff(user), Admin: user != nil && user.IsAdmin(), Editing: editing, CSRF: middleware.CSRFTokenFromContext(r)}
		if r.Method == http.MethodPost {
			if !view.CanAuthor {
				http.Error(w, "Support staff access required", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
			if err := r.ParseForm(); err != nil {
				view.Error = "Article form is invalid."
			} else {
				article := model.SupportArticle{Title: strings.TrimSpace(r.FormValue("title")), Slug: strings.TrimSpace(r.FormValue("slug")), Category: strings.TrimSpace(r.FormValue("category")), Visibility: r.FormValue("visibility"), State: r.FormValue("state"), Body: strings.TrimSpace(r.FormValue("body")), AuthorID: user.ID}
				if article.Slug == "" || article.Title == "" || article.Body == "" || !supportSlugPattern.MatchString(article.Slug) || (article.Visibility != model.VisibilityPublic && article.Visibility != model.VisibilityInternal) || (article.State != "draft" && article.State != "review" && article.State != "published" && article.State != "archived") || (article.State == "published" && !user.IsAdmin() && chi.URLParam(r, "id") == "") {
					view.Error = "Provide a valid title, slug, visibility, and article body. Only administrators can publish."
				} else {
					if article.State == "published" {
						now := time.Now().UTC()
						article.PublishedAt = &now
					}
					if id := chi.URLParam(r, "id"); id != "" {
						var existing model.SupportArticle
						if err := db.Where("slug = ?", id).First(&existing).Error; err != nil || (!user.IsAdmin() && existing.AuthorID != user.ID) {
							http.NotFound(w, r)
							return
						}
						if !user.IsAdmin() && article.State == "published" && existing.State != "published" {
							view.Error = "Only administrators can publish articles."
						} else {
							article.ID, article.CreatedAt, article.ViewCount, article.Helpful, article.NotHelpful = existing.ID, existing.CreatedAt, existing.ViewCount, existing.Helpful, existing.NotHelpful
							article.AuthorID = existing.AuthorID
							if existing.State == "published" && !user.IsAdmin() {
								article.State = existing.State
								article.PublishedAt = existing.PublishedAt
							} else if article.State == "published" {
								now := time.Now().UTC()
								article.PublishedAt = &now
							}
							if err := db.Save(&article).Error; err != nil {
								view.Error = "Unable to save article; its slug may already be in use."
							} else {
								http.Redirect(w, r, pagePath(r, cfg, "/support/docs/"+article.Slug), http.StatusSeeOther)
								return
							}
						}
					} else if err := db.Create(&article).Error; err != nil {
						view.Error = "Unable to save article; its slug may already be in use."
					} else {
						http.Redirect(w, r, pagePath(r, cfg, "/support/docs/"+article.Slug), http.StatusSeeOther)
						return
					}
				}
			}
		}
		if id := chi.URLParam(r, "id"); id != "" {
			var article model.SupportArticle
			query := db.Where("slug = ?", id)
			if !view.CanAuthor {
				query = query.Where("visibility = ? AND state = ?", model.VisibilityPublic, "published")
			}
			if err := query.First(&article).Error; err != nil {
				http.NotFound(w, r)
				return
			}
			view.Article = &article
			view.Title = article.Title
			view.Rendered = renderSupportMarkdown(article.Body)
			if view.Editing && (!view.CanAuthor || (!user.IsAdmin() && article.AuthorID != user.ID)) {
				http.Error(w, "Article author access required", http.StatusForbidden)
				return
			}
		} else {
			query := db.Model(&model.SupportArticle{})
			if !view.CanAuthor {
				query = query.Where("state = ? AND visibility = ?", "published", model.VisibilityPublic)
			} else if view.State == "draft" || view.State == "review" || view.State == "archived" {
				query = query.Where("state = ?", view.State)
				if !view.Admin {
					query = query.Where("author_id = ?", user.ID)
				}
			} else {
				query = query.Where("state = ?", "published")
			}
			if view.Category != "" {
				query = query.Where("category = ?", view.Category)
			}
			var articles []model.SupportArticle
			if err := query.Order("updated_at DESC").Limit(200).Find(&articles).Error; err != nil {
				http.Error(w, "Support articles are unavailable", http.StatusInternalServerError)
				return
			}
			if view.Query != "" {
				scored := make([]scoredArticle, 0, len(articles))
				for _, article := range articles {
					if score := articleSearchScore(article, strings.ToLower(view.Query)); score > 0 {
						scored = append(scored, scoredArticle{article: article, score: score})
					}
				}
				sortSupportArticles(scored)
				articles = articles[:0]
				for _, item := range scored {
					articles = append(articles, item.article)
				}
			}
			view.Articles = articles
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodHead {
			data := publicShellTemplateData(view, cfg, r, view.Title, "Search public support articles and guides.")
			data["ApplicationName"] = view.Name
			data["Mode"] = "support"
			if err := executePageTemplate(w, page, data); err != nil {
				http.Error(w, "Support articles are unavailable", http.StatusInternalServerError)
			}
		}
	}
}

func sortSupportArticles(items []scoredArticle) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j].score > items[j-1].score; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}
