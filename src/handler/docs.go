package handler

import (
	"html/template"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
)

var documentIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

type documentationEntry struct {
	ID       string        `json:"id"`
	Title    string        `json:"title"`
	Body     string        `json:"body,omitempty"`
	Rendered template.HTML `json:"-"`
}

func ListDocs(docs fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		entries, err := listDocumentation(docs)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DOCUMENTATION_ERROR", "Unable to read documentation", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, entries)
	}
}

func GetDoc(docs fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		if !documentIDPattern.MatchString(id) {
			writeError(w, r, http.StatusBadRequest, "INVALID_DOCUMENT_ID", "Document identifier is invalid", nil)
			return
		}
		filename := "docs/" + id + ".md"
		content, err := fs.ReadFile(docs, filename)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "DOCUMENT_NOT_FOUND", "Document does not exist", nil)
			return
		}
		lines := strings.SplitN(string(content), "\n", 2)
		title := strings.TrimSpace(strings.TrimPrefix(lines[0], "#"))
		writeSuccess(w, r, http.StatusOK, documentationEntry{ID: id, Title: title, Body: string(content)})
	}
}

func DocumentationPage(docs fs.FS, assets fs.FS, branding ...string) http.HandlerFunc {
	return DocumentationPageWithConfig(nil, docs, assets, branding...)
}

func DocumentationPageWithConfig(cfg *config.Config, docs fs.FS, assets fs.FS, branding ...string) http.HandlerFunc {
	page, err := parsePublicShellPage(assets, "docs.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Unable to render documentation", nil)
			return
		}
		entries, readErr := listDocumentation(docs)
		if readErr != nil {
			writeError(w, r, http.StatusInternalServerError, "DOCUMENTATION_ERROR", "Unable to read documentation", nil)
			return
		}
		basePath := "/server/docs"
		if strings.HasPrefix(r.URL.Path, "/support/docs") {
			basePath = "/support/docs"
		}
		var selected *documentationEntry
		if r.URL.Path != basePath && r.URL.Path != basePath+"/" {
			id := path.Base(r.URL.Path)
			if !documentIDPattern.MatchString(id) {
				http.NotFound(w, r)
				return
			}
			for i := range entries {
				if entries[i].ID == id {
					selected = &entries[i]
					break
				}
			}
			if selected == nil {
				http.NotFound(w, r)
				return
			}
			content, readErr := fs.ReadFile(docs, "docs/"+id+".md")
			if readErr != nil {
				http.NotFound(w, r)
				return
			}
			selected.Body = string(content)
			selected.Rendered = renderDocumentationMarkdown(selected.Body)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodHead {
			name, tagline := "", ""
			applyPageBranding(&name, &tagline, branding)
			language := accountLanguage(cfg, r)
			title := i18n.Translate(language, "docs.title")
			if selected != nil {
				title = selected.Title
			}
			description := i18n.Translate(language, "docs.description")
			data := publicShellTemplateData(struct {
				Entries         []documentationEntry
				Selected        *documentationEntry
				ApplicationName string
				Tagline         string
				BasePath        string
			}{Entries: entries, Selected: selected, ApplicationName: name, Tagline: tagline, BasePath: basePath}, cfg, r, title, description)
			data["ApplicationName"] = name
			data["Mode"] = "docs"
			data["Title"] = title
			data["Description"] = description
			data["Canonical"] = (&PublicPages{cfg: cfg}).buildURL(r, r.URL.Path)
			data["Robots"] = "index,follow"
			if executeErr := executePageTemplate(w, page, data); executeErr != nil {
				return
			}
		}
	}
}

func renderDocumentationMarkdown(source string) template.HTML {
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	if len(lines) > 0 && strings.HasPrefix(strings.TrimSpace(lines[0]), "# ") {
		lines = lines[1:]
	}
	rendered := string(renderSupportMarkdown(strings.Join(lines, "\n")))
	for level := 5; level >= 2; level-- {
		current := "h" + string(rune('0'+level))
		next := "h" + string(rune('1'+level))
		rendered = strings.ReplaceAll(rendered, "<"+current+">", "<"+next+">")
		rendered = strings.ReplaceAll(rendered, "</"+current+">", "</"+next+">")
	}
	return template.HTML(rendered)
}

func listDocumentation(docs fs.FS) ([]documentationEntry, error) {
	files, err := fs.ReadDir(docs, "docs")
	if err != nil {
		return nil, err
	}
	entries := make([]documentationEntry, 0, len(files))
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".md") {
			continue
		}
		id := strings.TrimSuffix(file.Name(), ".md")
		if !documentIDPattern.MatchString(id) {
			continue
		}
		content, readErr := fs.ReadFile(docs, "docs/"+file.Name())
		if readErr != nil {
			return nil, readErr
		}
		firstLine := strings.SplitN(string(content), "\n", 2)[0]
		entries = append(entries, documentationEntry{ID: id, Title: strings.TrimSpace(strings.TrimPrefix(firstLine, "#"))})
	}
	return entries, nil
}
