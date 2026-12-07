package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"html"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/casreg/src/common/i18n"
	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/route"
	"gorm.io/gorm"
)

const publicImagePageSize = 24

var (
	publicHostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	xmlTagPattern   = regexp.MustCompile(`<[^>]*>`)
	markdownLink    = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)]+)\)`)
)

// PublicPages serves anonymous registry discovery pages and standards files.
type PublicPages struct {
	cfg           *config.Config
	db            *gorm.DB
	templates     *template.Template
	apiOperations *APIOperationRegistry
	version       string
	buildDate     string
	pageRegistry  *route.PageRegistry
	torAddress    func() string
	i2pAddress    func() string
}

type publicImage struct {
	RepositoryID  uint        `json:"-"`
	ResourceType  string      `json:"-"`
	RollingPulls  int64       `json:"-"`
	Registry      string      `json:"registry"`
	Name          string      `json:"name"`
	Title         string      `json:"title"`
	Description   string      `json:"description"`
	URL           string      `json:"url"`
	PullReference string      `json:"pull_reference"`
	Type          string      `json:"type"`
	OS            []string    `json:"os"`
	Architectures []string    `json:"architectures"`
	LastPushed    *time.Time  `json:"last_pushed,omitempty"`
	CreatedAt     time.Time   `json:"created_at"`
	UpdatedAt     time.Time   `json:"updated_at"`
	PullCount     int64       `json:"pull_count"`
	Size          int64       `json:"size"`
	TagCount      int         `json:"tag_count"`
	Tags          []publicTag `json:"tags"`
}

type publicTag struct {
	Name          string `json:"name"`
	Digest        string `json:"digest"`
	Size          int64  `json:"size"`
	OS            string `json:"os"`
	Architecture  string `json:"architecture"`
	ScanStatus    string `json:"scan_status"`
	CriticalCount int    `json:"critical_count"`
	Signature     string `json:"signature"`
}

type publicPageData struct {
	Mode                       string
	FlashMessage               string
	FlashType                  string
	Error                      string
	Token                      string
	Reset                      bool
	Submitted                  bool
	Valid                      bool
	UsernameReminder           bool
	BaseURL                    string
	SignedIn                   bool
	Username                   string
	SignedInUsername           string
	SignedInAvatarURL          string
	LoginEnabled               bool
	RegistrationEnabled        bool
	NotificationCount          int64
	Notifications              []middleware.NotificationSummaryItem
	NotificationCenterPath     string
	NotificationReadAllPath    string
	ApplicationName            string
	Title                      string
	StatusCode                 int
	StatusText                 string
	Message                    string
	Description                string
	Timezone                   string
	DateFormat                 string
	TimeFormat                 string
	ServerTimezone             string
	Tagline                    string
	PageDescription            string
	Canonical                  string
	Origin                     string
	Robots                     string
	Theme                      string
	Language                   string
	LanguageName               string
	Dir                        string
	Query                      string
	PreviousURL                string
	NextURL                    string
	ImageType                  string
	OSFilter                   string
	ArchFilter                 string
	Page                       int
	Pages                      int
	Total                      int64
	Images                     []publicImage
	Detail                     *publicImage
	PolicySections             []policySection
	PolicyHTML                 template.HTML
	Contacts                   []securityContact
	Thanks                     []securityThanksView
	ContactFormURL             string
	SecurityStatus             string
	SecurityComment            string
	SecurityDisclosureDate     string
	SecurityDisclosureDateTime string
	Expires                    string
	Sections                   []publicPageSection
	Version                    string
	BuildDate                  string
	FooterBuildDate            string
	CSRF                       string
	NextTheme                  string
	PreferenceLang             string
	ConsentPrefs               bool
	ConsentAnalytics           bool
	MCPURL                     string
	MCPAliases                 []string
	MCPTools                   []publicPageItem
	MCPProject                 string
	HelpPages                  []route.Page
	GraphQLEndpoint            string
	SwaggerEndpoint            string
	Operations                 []APIOperation
	OnionAddress               string
	I2PAddress                 string
	OperatorFooter             template.HTML
	TorEnabled                 bool
	TorRunning                 bool
	TorExpose                  bool
	I2PEnabled                 bool
	I2PRunning                 bool
	Tor                        bool
	HomepageSections           []homepageSection
}

type homepageSection struct {
	ID        string
	Component string
	Items     []homepageItem
}

type homepageItem struct {
	ID          string
	Title       string
	Description string
	URL         string
}

func (p *PublicPages) SetPageRegistry(registry *route.PageRegistry) { p.pageRegistry = registry }

func (p *PublicPages) SetAPIOperationRegistry(registry *APIOperationRegistry) {
	p.apiOperations = registry
}

func (p *PublicPages) SetTorAddressProvider(provider func() string) { p.torAddress = provider }

func (p *PublicPages) SetI2PAddressProvider(provider func() string) { p.i2pAddress = provider }

func (p *PublicPages) exposedTorAddress() string {
	if p == nil || p.cfg == nil || !p.cfg.Server.Tor.Expose || p.torAddress == nil {
		return ""
	}
	return p.torAddress()
}

func (p *PublicPages) exposedI2PAddress() string {
	if p == nil || p.cfg == nil || !p.cfg.Server.I2P.Expose || p.i2pAddress == nil {
		return ""
	}
	return p.i2pAddress()
}

type publicPageSection struct {
	ID           string
	Title        string
	Paragraphs   []string
	Items        []publicPageItem
	Subheading   string
	StepsHeading string
	Benefits     []string
	Steps        []publicPageItem
	Action       string
}

type publicPageItem struct {
	Title string
	Body  string
	URL   string
}

type policySection struct {
	Title string
	Body  string
}

type securityContact struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	Label string `json:"-"`
}

type securityThanksView struct {
	Credit      string `json:"credit"`
	Date        string `json:"date"`
	DisplayDate string `json:"-"`
	Severity    string `json:"severity"`
}

// NewPublicPages creates handlers for public pages using the supplied embedded assets.
func parsePublicShellPage(assets fs.FS, page string) (*template.Template, error) {
	return parsePublicPageTemplate(assets, "server/template/page/"+page)
}

func newAuthPageView(cfg *config.Config, r *http.Request, titleKey, descriptionKey string) publicPageData {
	language := accountLanguage(cfg, r)
	pages := &PublicPages{cfg: cfg}
	description := i18n.Translate(language, descriptionKey)
	view := publicPageData{
		Mode: "auth", ApplicationName: pages.applicationName(),
		Title: i18n.Translate(language, titleKey), Description: description, PageDescription: description,
		BaseURL: "", CSRF: middleware.CSRFTokenFromContext(r),
		Theme: validThemeCookie(r), NextTheme: nextPublicTheme(validThemeCookie(r)),
		Language: language, Dir: languageDirection(language),
		LoginEnabled:        cfg != nil && cfg.Users.Enabled,
		RegistrationEnabled: cfg != nil && cfg.Users.Enabled && cfg.Users.RegistrationMode != "private",
		Tor:                 middleware.IsTorRequest(r) || middleware.IsI2PRequest(r),
		OnionAddress:        pages.exposedTorAddress(), I2PAddress: pages.exposedI2PAddress(),
		TorEnabled: pages.torAddress != nil, TorExpose: cfg != nil && cfg.Server.Tor.Expose,
		I2PEnabled: cfg != nil && cfg.Server.I2P.Enabled,
	}
	view.TorRunning = view.OnionAddress != ""
	view.I2PRunning = view.I2PAddress != ""
	if cfg != nil {
		view.BaseURL = strings.TrimRight(cfg.Server.BaseURL, "/")
		view.FooterBuildDate = formatFooterBuildDate(cfg.BuildEpoch, cfg.Server.Timezone)
	}
	if locale, ok := i18n.LocaleFor(language); ok {
		view.LanguageName = locale.NativeName
	}
	return view
}

func NewPublicPages(cfg *config.Config, db *gorm.DB, assets fs.FS, buildInfo ...string) *PublicPages {
	if cfg == nil {
		cfg = &config.Config{}
	}
	pages := &PublicPages{cfg: cfg, db: db, pageRegistry: route.NewDefaultPageRegistry()}
	if len(buildInfo) > 0 {
		pages.version = buildInfo[0]
	}
	if len(buildInfo) > 1 {
		pages.buildDate = buildInfo[1]
	}
	var parsed *template.Template
	var err error
	if _, layoutErr := fs.Stat(assets, "server/template/layout/public.tmpl"); layoutErr == nil {
		parsed, err = template.New("page").Funcs(pageTemplateFuncs()).ParseFS(assets,
			"server/template/layout/base.tmpl",
			"server/template/layout/public.tmpl",
			"server/template/partial/head.tmpl",
			"server/template/partial/skip_links.tmpl",
			"server/template/partial/banner_dock.tmpl",
			"server/template/partial/toast.tmpl",
			"server/template/partial/confirm_dialog.tmpl",
			"server/template/partial/scripts.tmpl",
			"server/template/partial/public/header.tmpl",
			"server/template/partial/public/actions.tmpl",
			"server/template/partial/public/actions_guest.tmpl",
			"server/template/partial/public/actions_user.tmpl",
			"server/template/partial/public/nav.tmpl",
			"server/template/partial/public/nav_drawer.tmpl",
			"server/template/partial/public/footer.tmpl",
			"server/template/page/public.tmpl",
		)
	} else {
		parsed, err = template.New("page").Funcs(pageTemplateFuncs()).ParseFS(assets, "server/template/page/public.tmpl")
	}
	if err == nil {
		pages.templates = parsed
	}
	return pages
}

// GraphQLExplorer renders the API explorer inside the shared public page shell.
func (p *PublicPages) GraphQLExplorer(endpoint string) http.HandlerFunc {
	if endpoint == "" {
		endpoint = "/api/graphql"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mode := "graphql"
		if r.URL.Query().Get("text") == "1" {
			mode = "graphql-text"
		}
		language := accountLanguage(p.cfg, r)
		p.render(w, r, publicPageData{
			Mode:            mode,
			Title:           i18n.Translate(language, "docs.graphql_title"),
			Description:     i18n.Translate(language, "docs.graphql_description"),
			Canonical:       p.buildURL(r, "/server/docs/graphql"),
			Robots:          "index,follow",
			GraphQLEndpoint: endpoint,
		})
	}
}

// SwaggerExplorer renders the REST API explorer inside the shared public shell.
func (p *PublicPages) SwaggerExplorer(endpoint string) http.HandlerFunc {
	if endpoint == "" {
		endpoint = "/api/swagger"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mode := "swagger"
		if r.URL.Query().Get("text") == "1" {
			mode = "swagger-text"
		}
		language := accountLanguage(p.cfg, r)
		operations := make([]APIOperation, 0)
		if p.apiOperations != nil {
			for _, operation := range p.apiOperations.Operations() {
				if operation.Listed && !operation.Internal {
					operations = append(operations, operation)
				}
			}
		}
		p.render(w, r, publicPageData{
			Mode:            mode,
			Title:           i18n.Translate(language, "docs.swagger_title"),
			Description:     i18n.Translate(language, "docs.swagger_description"),
			Canonical:       p.buildURL(r, "/server/docs/swagger"),
			Robots:          "index,follow",
			SwaggerEndpoint: endpoint,
			Operations:      operations,
		})
	}
}

// About renders project identity, supported capabilities, build information, and links.
func (p *PublicPages) About() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := p.applicationName()
		p.render(w, r, publicPageData{
			Mode:        "about",
			Title:       "About " + name,
			Description: name + " is a self-hosted, public-first OCI image registry.",
			Canonical:   p.buildURL(r, "/server/about"),
			Robots:      "index,follow",
			Version:     p.version,
			BuildDate:   p.buildDate,
			Sections: []publicPageSection{
				{ID: "description", Title: "About", Paragraphs: []string{
					name + " is a self-hosted, public-first image registry. Visitors can browse, search, and pull public OCI images without creating an account. Operators run the service and control its database and storage configuration.",
				}},
				{ID: "features", Title: "Available features", Items: []publicPageItem{
					{Title: "Public image discovery", Body: "Browse and search public OCI repositories, inspect tag digests and platform metadata, and copy a pull reference."},
					{Title: "OCI Registry API", Body: "Use the Docker Registry HTTP API V2 routes for manifests, blobs, uploads, and tag listings."},
					{Title: "Accounts and access", Body: "Create an account, manage API tokens, and use organization, registry, and repository management endpoints."},
					{Title: "Server rendered pages", Body: "Use the public image pages and administrator pages with ordinary HTML forms."},
					{Title: "Support tickets", Body: "Submit and follow support tickets through the versioned management API."},
				}},
				{ID: "links", Title: "Project links", Items: []publicPageItem{
					{Title: "Source code", URL: "https://github.com/webappsgo/casreg"},
					{Title: "Documentation", URL: "https://webappsgo-casreg.readthedocs.io"},
				}},
				{ID: "attribution", Title: "Third-party attribution", Items: []publicPageItem{
					{Title: "IP Geolocation by DB-IP", URL: "https://db-ip.com/"},
					{Title: "ip-location-db public routing and network data (PDDL)", URL: "https://github.com/sapics/ip-location-db"},
				}},
			},
		})
	}
}

// Privacy renders the current data and cookie practices without claiming configurable policies that are not implemented.
func (p *PublicPages) Privacy() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := p.applicationName()
		p.render(w, r, publicPageData{
			Mode:        "privacy",
			Title:       "Privacy",
			Description: "Information about data and cookies used by this " + name + " instance.",
			Canonical:   p.buildURL(r, "/server/privacy"),
			Robots:      "index,follow",
			Sections: []publicPageSection{
				{ID: "summary", Title: "Summary", Paragraphs: []string{
					name + " stores account, registry metadata, and image content needed to operate this instance. The server operator controls this installation and its retention practices.",
				}},
				{ID: "cookies", Title: "Cookies", Items: []publicPageItem{
					{Title: "Session cookies", Body: "Authentication cookies keep signed-in user and administrator sessions. They are HttpOnly and scoped to the routes that use them."},
					{Title: "CSRF cookie", Body: "A security cookie helps protect browser form submissions from cross-site requests."},
					{Title: "Theme preference", Body: "A theme preference cookie may be used to render dark, light, or automatic colors."},
				}},
				{ID: "collection", Title: "Data collected", Paragraphs: []string{
					"The service processes account identifiers, authentication and security events, registry and repository metadata, and image data submitted to the registry. Requests may also be logged for service operation and abuse prevention.",
				}},
				{ID: "use", Title: "How data is used", Paragraphs: []string{
					"Data is used to authenticate accounts, apply access rules, serve and manage image content, operate the API, and protect the service. Optional integrations are controlled by the instance operator.",
				}},
				{ID: "privacy-signals", Title: "Privacy signals", Paragraphs: []string{
					"Requests carrying Sec-GPC: 1 are treated as opt-outs of data sale or sharing and optional cookies. When the instance operator enables DNT honoring, DNT: 1 disables optional cookies and personalization for that request; DNT does not signal a CCPA sale or sharing opt-out. Honored signals are recorded for compliance.",
				}},
				{ID: "storage", Title: "Storage and sharing", Paragraphs: []string{
					"The operator chooses the database and storage configuration for this instance. Data may be processed by services the operator enables, such as configured email delivery. Ask the instance operator about the deployment's storage location and sharing practices.",
				}},
				{ID: "retention", Title: "Retention and requests", Paragraphs: []string{
					"Retention depends on the data type and the operator's deployment. For privacy questions or data requests, use the public security information page to find the available contact channel.",
				}, Items: []publicPageItem{{Title: "Contact information", URL: "/server/security"}}},
			},
		})
	}
}

// Terms renders the built-in terms for this self-hosted registry.
func (p *PublicPages) Terms() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := p.applicationName()
		p.render(w, r, publicPageData{
			Mode:        "terms",
			Title:       "Terms of service",
			Description: "Terms for using this " + name + " instance.",
			Canonical:   p.buildURL(r, "/server/terms"),
			Robots:      "index,follow",
			Sections: []publicPageSection{
				{ID: "acceptance", Title: "Acceptance", Paragraphs: []string{"Using " + name + " means accepting these terms. Stop using this service if you do not agree."}},
				{ID: "acceptable-use", Title: "Acceptable use", Paragraphs: []string{"Do not use the service unlawfully, abuse other people, bypass rate limits or access controls, or test beyond the published security policy."}},
				{ID: "accounts", Title: "Accounts", Paragraphs: []string{"You are responsible for activity under your account and for keeping its credentials secret. Notify the instance operator about suspected account misuse."}},
				{ID: "content", Title: "Content", Paragraphs: []string{"You retain rights to content you submit and grant the operator the permission needed to store and serve it as the service works. Do not submit content you have no right to share."}},
				{ID: "termination", Title: "Suspension and termination", Paragraphs: []string{"The operator may suspend or end access that violates these terms. You may stop using the service at any time."}},
				{ID: "liability", Title: "Liability", Paragraphs: []string{"The service is provided as is, without warranty of any kind. To the extent permitted by law, the operator is not liable for loss arising from its use."}},
				{ID: "changes", Title: "Changes", Paragraphs: []string{"The operator may update these terms. The version published on this page applies from the time it is published."}},
				{ID: "jurisdiction", Title: "Governing law", Paragraphs: []string{"These default terms are written for the United States. The operator should publish instance-specific terms when a different jurisdiction or legal entity applies."}},
			},
		})
	}
}

// Help renders usage information based on the currently implemented public and API routes.
func (p *PublicPages) Help() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := p.applicationName()
		language := accountLanguage(p.cfg, r)
		sections := []publicPageSection{
			{ID: "getting-started", Title: "Getting started", Paragraphs: []string{
				"Browse public images from the home page or search by image name and platform. Open an image to review its tags, digest, size, operating system, and architecture before pulling it.",
				"Public images can be pulled without an account. Use the pull reference shown on the image detail page with Docker or another OCI-compatible client.",
			}},
			{ID: "managing-images", Title: "Managing images", Paragraphs: []string{
				"Account registration and API tokens are available for authenticated management. The versioned API documents user, organization, registry, repository, tag, and support-ticket routes.",
			}},
			{
				ID: "install", Title: i18n.Translate(language, "pwa.install.heading"),
				Paragraphs: []string{
					i18n.Translate(language, "pwa.install.limits"),
				},
				Subheading:   i18n.Translate(language, "pwa.install.why"),
				StepsHeading: i18n.Translate(language, "pwa.install.how"),
				Benefits: []string{
					i18n.Translate(language, "pwa.install.benefit_window"),
					i18n.Translate(language, "pwa.install.benefit_icon"),
					i18n.Translate(language, "pwa.install.benefit_speed"),
					i18n.Translate(language, "pwa.install.benefit_offline"),
				},
				Steps: []publicPageItem{
					{Body: i18n.Translate(language, "pwa.install.chrome_edge")},
					{Body: i18n.Translate(language, "pwa.install.safari_ios")},
					{Body: i18n.Translate(language, "pwa.install.safari_macos")},
					{Body: i18n.Translate(language, "pwa.install.firefox_android")},
					{Body: i18n.Translate(language, "pwa.install.firefox_desktop")},
				},
				Action: i18n.Translate(language, "pwa.install.action"),
			},
			{ID: "api-docs", Title: "API documentation", Items: []publicPageItem{
				{Title: "HTTP API reference", URL: "/server/docs"},
				{Title: "API guide", URL: "https://webappsgo-casreg.readthedocs.io/en/latest/api/"},
			}},
			{ID: "faq", Title: "Frequently asked questions", Items: []publicPageItem{
				{Title: "Do I need an account to pull a public image?", Body: "No. Public images can be pulled anonymously."},
				{Title: "How do I check an image digest?", Body: "Open the image detail page and review the digest listed for each tag."},
				{Title: "Where can I report a security issue?", Body: "Read the security policy and use its private reporting channel.", URL: "/server/security"},
			}},
			{ID: "troubleshooting", Title: "Troubleshooting", Items: []publicPageItem{
				{Title: "Image not found", Body: "Check the registry, repository, and tag in the pull reference. Public discovery only lists repositories the instance exposes publicly."},
				{Title: "Authentication failed", Body: "Check that the token is active and has access to the requested registry. Contact the instance operator if the account or token was disabled."},
			}},
		}
		if address := p.exposedTorAddress(); address != "" {
			sections = append(sections, publicPageSection{ID: "tor-access", Title: "Tor access", Paragraphs: []string{"This service is also available as a Tor hidden service."}, Items: []publicPageItem{{Title: "Open the Tor hidden service", URL: "http://" + address}}})
		}
		if address := p.exposedI2PAddress(); address != "" {
			sections = append(sections, publicPageSection{ID: "i2p-access", Title: "I2P access", Paragraphs: []string{"This service is also available as an I2P eepsite."}, Items: []publicPageItem{{Title: "Open the I2P eepsite", URL: "http://" + address}}})
		}
		p.render(w, r, publicPageData{
			Mode:         "help",
			Title:        "Help",
			Description:  "How to browse, pull, and manage images with " + name + ".",
			Canonical:    p.buildURL(r, "/server/help"),
			Robots:       "index,follow",
			HelpPages:    p.pageRegistry.Pages("help"),
			OnionAddress: p.exposedTorAddress(),
			I2PAddress:   p.exposedI2PAddress(),
			Sections:     sections,
		})
	}
}

// JSONPage serves the same server-rendered page content through its API pair.
func (p *PublicPages) JSONPage(page http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		request := r.Clone(r.Context())
		request.Header = r.Header.Clone()
		request.Header.Set("Accept", "application/json")
		page.ServeHTTP(w, request)
	}
}

// ErrorPage renders a themed public error response with a hardcoded last resort.
func (p *PublicPages) ErrorPage(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if status < 400 || status > 599 {
			status = http.StatusInternalServerError
		}
		message := http.StatusText(status)
		if message == "" {
			message = "Request failed"
		}
		data := publicPageData{
			Mode:        "error",
			Title:       fmt.Sprintf("%d %s", status, message),
			StatusCode:  status,
			StatusText:  message,
			Message:     "The request could not be completed.",
			Description: "The request could not be completed.",
			Canonical:   p.buildURL(r, r.URL.Path),
			Robots:      "noindex,nofollow",
		}
		p.renderStatus(w, r, data, status)
	}
}

// Home renders a public-first image registry landing page.
func (p *PublicPages) Home() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		language := accountLanguage(p.cfg, r)
		sections, err := p.homepageSections(language)
		if err != nil {
			http.Error(w, "Public image discovery is temporarily unavailable", http.StatusInternalServerError)
			return
		}
		tagline, description := "", ""
		if p.cfg != nil {
			tagline = strings.TrimSpace(p.cfg.Application.Tagline)
			description = strings.TrimSpace(p.cfg.Application.Description)
		}
		if description == "" {
			description = publicDescription
		}
		p.render(w, r, publicPageData{Mode: "home", Title: p.applicationName(), Tagline: tagline, Description: description, Canonical: p.buildURL(r, "/"), Robots: p.robotsDirective("/"), HomepageSections: sections})
	}
}

const publicDescription = "Browse, search, and pull public OCI container images from casreg without an account."

func (p *PublicPages) homepageSections(language string) ([]homepageSection, error) {
	spotlight, _, err := p.discoveryImages("spotlight", time.Time{}, publicImagePageSize, nil, nil)
	if err != nil {
		return nil, err
	}
	excludedOCI, excludedIncus := make([]uint, 0, len(spotlight)), make([]uint, 0, len(spotlight))
	appendExcluded := func(images []publicImage) {
		for _, image := range images {
			if image.ResourceType == model.PullResourceIncusImage {
				excludedIncus = append(excludedIncus, image.RepositoryID)
			} else {
				excludedOCI = append(excludedOCI, image.RepositoryID)
			}
		}
	}
	appendExcluded(spotlight)
	newest, _, err := p.discoveryImages("recent", time.Now().UTC().Add(-7*24*time.Hour), publicImagePageSize, excludedOCI, excludedIncus)
	if err != nil {
		return nil, err
	}
	appendExcluded(newest)
	mostPulled, _, err := p.discoveryImages("popular", time.Now().UTC().Add(-7*24*time.Hour), publicImagePageSize, excludedOCI, excludedIncus)
	if err != nil {
		return nil, err
	}
	return []homepageSection{
		{ID: "search", Component: "Public image search"},
		{ID: "spotlight", Items: homepageItems(spotlight, language)},
		{ID: "newest", Items: homepageItems(newest, language)},
		{ID: "most-pulled", Items: homepageItems(mostPulled, language)},
	}, nil
}

func homepageItems(images []publicImage, language string) []homepageItem {
	items := make([]homepageItem, 0, len(images))
	for _, image := range images {
		description := strings.TrimSpace(image.Description)
		if description == "" {
			description = i18n.Translate(language, "homepage.item.default_description")
		}
		digest := sha256.Sum256([]byte(image.ResourceType + "\x00" + image.Registry + "\x00" + image.Name))
		items = append(items, homepageItem{
			ID:          hex.EncodeToString(digest[:8]),
			Title:       image.Title,
			Description: description,
			URL:         image.URL,
		})
	}
	return items
}

// Search renders filtered public OCI image results.
func (p *PublicPages) Search() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query := strings.TrimSpace(r.URL.Query().Get("q"))
		if len(query) > 100 {
			http.Error(w, "Search query is too long", http.StatusBadRequest)
			return
		}
		imageType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
		if imageType != "" && imageType != "oci" && imageType != "incus" {
			http.Error(w, "Image type must be oci or incus", http.StatusBadRequest)
			return
		}
		osFilter := strings.TrimSpace(r.URL.Query().Get("os"))
		archFilter := strings.TrimSpace(r.URL.Query().Get("architecture"))
		if len(osFilter) > 64 || len(archFilter) > 64 {
			http.Error(w, "Platform filters are too long", http.StatusBadRequest)
			return
		}
		page := 1
		if rawPage := r.URL.Query().Get("page"); rawPage != "" {
			parsed, err := strconv.Atoi(rawPage)
			if err != nil || parsed < 1 || parsed > 10000 {
				http.Error(w, "Page must be a positive integer", http.StatusBadRequest)
				return
			}
			page = parsed
		}
		var images []publicImage
		var total int64
		var err error
		if imageType != "incus" {
			images, total, err = p.findImages(query, osFilter, archFilter, page, publicImagePageSize, "recent")
		}
		if err != nil {
			http.Error(w, "Public images are temporarily unavailable", http.StatusInternalServerError)
			return
		}
		pages := int((total + publicImagePageSize - 1) / publicImagePageSize)
		if pages == 0 {
			pages = 1
		}
		data := publicPageData{Mode: "search", Title: "Search public images", Description: "Search public OCI images by name and platform.", Canonical: p.buildURL(r, "/search"), Robots: p.robotsDirective("/search"), Query: query, ImageType: imageType, OSFilter: osFilter, ArchFilter: archFilter, Page: page, Pages: pages, Total: total, Images: images}
		if page > 1 {
			data.PreviousURL = searchPageURL(r, page-1)
		}
		if page < pages {
			data.NextURL = searchPageURL(r, page+1)
		}
		p.render(w, r, data)
	}
}

// SearchAPI serves the public, paginated image search as a JSON endpoint.
func (p *PublicPages) SearchAPI(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	imageType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	osFilter := strings.TrimSpace(r.URL.Query().Get("os"))
	archFilter := strings.TrimSpace(r.URL.Query().Get("architecture"))
	if len(query) > 100 || imageType != "" && imageType != "oci" && imageType != "incus" || len(osFilter) > 64 || len(archFilter) > 64 {
		writeError(w, r, http.StatusBadRequest, "INVALID_SEARCH", "Search filters are invalid", nil)
		return
	}
	page, perPage, valid := ticketPagination(r)
	if !valid || page > 10000 || perPage > publicImagePageSize {
		writeError(w, r, http.StatusBadRequest, "INVALID_PAGINATION", "Search pagination is invalid", nil)
		return
	}
	var images []publicImage
	var total int64
	var err error
	if imageType == "incus" {
		images, total, err = findIncusImageSummaries(p.db, query, osFilter, archFilter, page, perPage, "recent", time.Time{}, nil)
	} else {
		images, total, err = p.findImages(query, osFilter, archFilter, page, perPage, "recent")
	}
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Public images are temporarily unavailable", nil)
		return
	}
	writeJSON(w, r, http.StatusOK, apiResponse{
		OK: true, Data: images,
		Pagination: map[string]int64{"page": int64(page), "per_page": int64(perPage), "total": total},
	})
}

// DiscoveryAPI returns ranked public image summaries for a homepage section.
func (p *PublicPages) DiscoveryAPI(section string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, perPage, valid := ticketPagination(r)
		if !valid || page > 10000 || perPage > publicImagePageSize {
			writeError(w, r, http.StatusBadRequest, "INVALID_PAGINATION", "Discovery pagination is invalid", nil)
			return
		}
		var excludedOCI, excludedIncus []uint
		if section == "newest" || section == "most-pulled" {
			spotlight, _, err := p.discoveryImages("spotlight", time.Time{}, publicImagePageSize, nil, nil)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Public images are temporarily unavailable", nil)
				return
			}
			for _, image := range spotlight {
				if image.ResourceType == model.PullResourceIncusImage {
					excludedIncus = append(excludedIncus, image.RepositoryID)
				} else {
					excludedOCI = append(excludedOCI, image.RepositoryID)
				}
			}
			if section == "most-pulled" {
				newest, _, err := p.discoveryImages("recent", time.Now().UTC().Add(-7*24*time.Hour), publicImagePageSize, excludedOCI, excludedIncus)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Public images are temporarily unavailable", nil)
					return
				}
				for _, image := range newest {
					if image.ResourceType == model.PullResourceIncusImage {
						excludedIncus = append(excludedIncus, image.RepositoryID)
					} else {
						excludedOCI = append(excludedOCI, image.RepositoryID)
					}
				}
			}
		}
		since := time.Time{}
		order := "spotlight"
		switch section {
		case "newest":
			since = time.Now().UTC().Add(-7 * 24 * time.Hour)
			order = "recent"
		case "most-pulled":
			since = time.Now().UTC().Add(-7 * 24 * time.Hour)
			order = "popular"
		}
		limit := page * perPage
		images, total, err := p.discoveryImages(order, since, limit, excludedOCI, excludedIncus)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SERVER_ERROR", "Public images are temporarily unavailable", nil)
			return
		}
		start := (page - 1) * perPage
		if start > len(images) {
			start = len(images)
		}
		end := start + perPage
		if end > len(images) {
			end = len(images)
		}
		images = images[start:end]
		writeJSON(w, r, http.StatusOK, apiResponse{
			OK: true, Data: images,
			Pagination: map[string]int64{"page": int64(page), "per_page": int64(perPage), "total": total},
		})
	}
}

func (p *PublicPages) discoveryImages(order string, since time.Time, limit int, excludedOCI, excludedIncus []uint) ([]publicImage, int64, error) {
	oci, ociTotal, err := p.findImagesFiltered("", "", "", 1, limit, order, since, excludedOCI)
	if err != nil {
		return nil, 0, err
	}
	incus, incusTotal, err := findIncusImageSummaries(p.db, "", "", "", 1, limit, order, since, excludedIncus)
	if err != nil {
		return nil, 0, err
	}
	images := append(oci, incus...)
	sort.SliceStable(images, func(i, j int) bool {
		if order == "popular" || order == "spotlight" {
			if images[i].RollingPulls != images[j].RollingPulls {
				return images[i].RollingPulls > images[j].RollingPulls
			}
		} else {
			left, right := images[i].CreatedAt, images[j].CreatedAt
			if images[i].LastPushed != nil {
				left = *images[i].LastPushed
			}
			if images[j].LastPushed != nil {
				right = *images[j].LastPushed
			}
			if !left.Equal(right) {
				return left.After(right)
			}
		}
		if images[i].Registry != images[j].Registry {
			return images[i].Registry < images[j].Registry
		}
		return images[i].Name < images[j].Name
	})
	return images, ociTotal + incusTotal, nil
}

// ImageDetail renders a public repository's tags, platform metadata, and scan state.
func (p *PublicPages) ImageDetail() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		registryName := strings.TrimSpace(chi.URLParam(r, "registry"))
		repositoryName := strings.Trim(strings.TrimSpace(chi.URLParam(r, "*")), "/")
		if registryName == "" || repositoryName == "" || len(repositoryName) > 255 {
			http.NotFound(w, r)
			return
		}
		var registry model.Registry
		if err := p.db.Where("name = ?", registryName).First(&registry).Error; err != nil || !registryIsPublic(registry) {
			http.NotFound(w, r)
			return
		}
		var repository model.Repository
		if err := p.db.Where("registry_id = ? AND name = ?", registry.ID, repositoryName).First(&repository).Error; err != nil || !repositoryIsPublic(repository) {
			http.NotFound(w, r)
			return
		}
		image := summarizeImage(registry, repository)
		image.PullReference = strings.TrimPrefix(strings.TrimPrefix(p.buildURL(r, ""), "https://"), "http://") + "/" + registryName + "/" + repositoryName
		var tags []model.Tag
		if err := p.db.Preload("Manifest").Preload("ScanResult").Preload("Signature").Where("repository_id = ?", repository.ID).Order("name ASC").Find(&tags).Error; err != nil {
			http.Error(w, "Image details are temporarily unavailable", http.StatusInternalServerError)
			return
		}
		for _, tag := range tags {
			item := publicTag{Name: tag.Name, Size: tag.Size, Digest: tag.Manifest.Digest}
			item.OS = tag.Manifest.OS
			item.Architecture = tag.Manifest.Architecture
			if tag.ScanResult != nil {
				item.ScanStatus = tag.ScanResult.Status
				item.CriticalCount = tag.ScanResult.CriticalCount
			}
			if tag.Signature != nil {
				item.Signature = tag.Signature.Status
			}
			image.Tags = append(image.Tags, item)
		}
		image.OS, image.Architectures = imagePlatforms(tags)
		if image.Description == "" {
			image.Description = "No description has been published for this image."
		}
		page := publicPageData{Mode: "detail", Title: image.Title, Description: image.Description, Canonical: p.buildURL(r, image.URL), Robots: p.robotsDirective(r.URL.Path), Detail: &image}
		p.render(w, r, page)
	}
}

// SecurityOverview renders the public security contact and disclosure policy.
func (p *PublicPages) SecurityOverview() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := p.buildURL(r, "")
		policy := p.securityPolicyForRequest(r)
		contacts := p.securityContacts(r)
		contactFormURL := ""
		if p.cfg.Pages.Contact.Enabled {
			contactFormURL = "/server/contact"
		}
		policyExpiry := time.Now().UTC().AddDate(1, 0, 0)
		p.render(w, r, publicPageData{Mode: "security", Title: "Security reporting", Description: "How to report a security vulnerability in " + p.cfg.Application.Name + ".", Canonical: p.buildURL(r, "/server/security"), Origin: origin, Robots: p.robotsDirective(r.URL.Path), PolicySections: policy, PolicyHTML: renderDisclosurePolicyMarkdown(p.effectiveSecurityPolicy(r)), Contacts: contacts, ContactFormURL: contactFormURL, Expires: formatDateForRequest(r, policyExpiry, accountLanguage(p.cfg, r), "", middleware.IsTorRequest(r), p.cfg.Server.Timezone)})
	}
}

// SecurityPolicy renders the built-in coordinated disclosure policy.
func (p *PublicPages) SecurityPolicy() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		policy := p.effectiveSecurityPolicy(r)
		p.render(w, r, publicPageData{Mode: "policy", Title: "Security disclosure policy", Description: "The coordinated disclosure policy for " + p.cfg.Application.Name + ".", Canonical: p.buildURL(r, "/server/security/policy"), Robots: p.robotsDirective(r.URL.Path), PolicyHTML: renderDisclosurePolicyMarkdown(policy)})
	}
}

// SecurityPolicyAPI returns the disclosure policy source as Markdown.
func (p *PublicPages) SecurityPolicyAPI() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeSuccess(w, r, http.StatusOK, map[string]string{"policy": p.effectiveSecurityPolicy(r)})
	}
}

// SecurityThanks renders the public acknowledgments list.
func (p *PublicPages) SecurityThanks() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rows []model.SecurityThanks
		if p.db == nil || p.db.Where("visible = ?", true).Order("disclosed_on DESC, tracking_id DESC").Find(&rows).Error != nil {
			http.Error(w, "Security acknowledgments are temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		entries := make([]securityThanksView, 0, len(rows))
		for _, row := range rows {
			entries = append(entries, securityThanksView{Credit: row.Credit, Date: row.DisclosedOn.UTC().Format("2006-01-02"), DisplayDate: formatDateForRequest(r, row.DisclosedOn, accountLanguage(p.cfg, r), "", middleware.IsTorRequest(r), p.cfg.Server.Timezone), Severity: row.Severity})
		}
		p.render(w, r, publicPageData{Mode: "security-thanks", Title: "Security acknowledgments", Description: "Researchers acknowledged for responsible security disclosures.", Canonical: p.buildURL(r, "/server/security/thanks"), Robots: p.robotsDirective(r.URL.Path), Thanks: entries})
	}
}

// SecurityThanksAPI returns the public acknowledgment entries.
func (p *PublicPages) SecurityThanksAPI() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rows []model.SecurityThanks
		if p.db == nil || p.db.Where("visible = ?", true).Order("disclosed_on DESC, tracking_id DESC").Find(&rows).Error != nil {
			writeError(w, r, http.StatusServiceUnavailable, "SECURITY_THANKS_UNAVAILABLE", "Security acknowledgments are temporarily unavailable", nil)
			return
		}
		entries := make([]securityThanksView, 0, len(rows))
		for _, row := range rows {
			entries = append(entries, securityThanksView{Credit: row.Credit, Date: row.DisclosedOn.UTC().Format("2006-01-02"), Severity: row.Severity})
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"entries": entries})
	}
}

func (p *PublicPages) Robots() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		settings := map[string]any{}
		if p.db != nil {
			if err := readAdminWebJSON(p.db, "web/robots", &settings); err != nil {
				http.Error(w, "Robots policy is temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		allow := webSettingPaths(settings["allow"], []string{"/", "/api"})
		deny := webSettingPaths(settings["deny"], []string{"/server/" + p.cfg.Server.AdminPath})
		var body strings.Builder
		body.WriteString("User-agent: *\n")
		for _, entry := range allow {
			body.WriteString("Allow: " + entry + "\n")
		}
		for _, entry := range deny {
			body.WriteString("Disallow: " + entry + "\n")
		}
		body.WriteString("Sitemap: " + p.buildURL(r, "/sitemap.xml") + "\n")
		writePublicText(w, body.String(), "public, max-age=300")
	}
}

func (p *PublicPages) SecurityTxt() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if body, found, err := p.operatorWellKnownFile("security.txt"); err != nil {
			http.Error(w, "Security contact file is temporarily unavailable", http.StatusServiceUnavailable)
			return
		} else if found {
			writePublicText(w, body, "public, max-age=3600")
			return
		}
		var body strings.Builder
		for _, contact := range p.securityContacts(r) {
			body.WriteString("Contact: ")
			body.WriteString(contact.Value)
			body.WriteByte('\n')
		}
		if policyURL := p.buildURL(r, "/server/security/policy"); policyURL != "" {
			body.WriteString("Policy: ")
			body.WriteString(policyURL)
			body.WriteByte('\n')
		}
		body.WriteString("Expires: ")
		body.WriteString(p.securityTxtExpiry())
		body.WriteByte('\n')
		if !middleware.IsTorRequest(r) && !middleware.IsI2PRequest(r) {
			if languages := preferredSecurityLanguages(p.cfg); languages != "" {
				body.WriteString("Preferred-Languages: ")
				body.WriteString(languages)
				body.WriteByte('\n')
			}
		}
		writePublicText(w, body.String(), "public, max-age=3600")
	}
}

func (p *PublicPages) securityTxtExpiry() string {
	settings := map[string]any{}
	if p.db != nil {
		if err := readAdminWebJSON(p.db, "web/well-known", &settings); err != nil {
			return time.Now().UTC().AddDate(1, 0, 0).Format("2006-01-02T15:04:05Z")
		}
	}
	if expires, ok := settings["expires"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339, expires); err == nil {
			return parsed.UTC().Format("2006-01-02T15:04:05Z")
		}
	}
	if p.db != nil {
		settings = map[string]any{}
		if err := readAdminWebJSON(p.db, "web/security", &settings); err == nil {
			if expires, ok := settings["expires"].(string); ok {
				if parsed, err := time.Parse(time.RFC3339, expires); err == nil {
					return parsed.UTC().Format("2006-01-02T15:04:05Z")
				}
			}
		}
	}
	return time.Now().UTC().AddDate(1, 0, 0).Format("2006-01-02T15:04:05Z")
}

func webSettingPaths(value any, fallback []string) []string {
	entries, ok := value.([]any)
	if !ok {
		return fallback
	}
	paths := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, item := range entries {
		entry, ok := item.(string)
		if !ok || entry == "" || entry[0] != '/' || strings.ContainsAny(entry, "\r\n") {
			continue
		}
		if _, exists := seen[entry]; exists {
			continue
		}
		seen[entry] = struct{}{}
		paths = append(paths, entry)
	}
	return paths
}

func writePublicText(w http.ResponseWriter, body, cacheControl string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", cacheControl)
	_, _ = io.WriteString(w, body)
}

func (p *PublicPages) operatorWellKnownFile(name string) (string, bool, error) {
	if p.cfg == nil || p.cfg.DataDir == "" {
		return "", false, nil
	}
	switch name {
	case "security.txt", "llms.txt":
	default:
		return "", false, os.ErrNotExist
	}
	filename := filepath.Join(p.cfg.DataDir, "web", ".well-known", name)
	file, err := os.Open(filename)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, nil
		}
		return "", false, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() || info.Size() > 256*1024 {
		return "", false, fmt.Errorf("operator web file is not a supported regular file")
	}
	content, err := io.ReadAll(io.LimitReader(file, 256*1024+1))
	if err != nil {
		return "", false, err
	}
	if len(content) > 256*1024 {
		return "", false, fmt.Errorf("operator web file exceeds size limit")
	}
	return string(content), true, nil
}

func preferredSecurityLanguages(cfg *config.Config) string {
	if cfg == nil || len(cfg.I18n.AvailableLanguages) < 2 {
		return ""
	}
	languages := make([]string, 0, len(cfg.I18n.AvailableLanguages))
	seen := make(map[string]struct{}, len(cfg.I18n.AvailableLanguages))
	appendLanguage := func(code string) {
		code = strings.TrimSpace(code)
		if code == "" || !i18n.IsSupported(code) {
			return
		}
		if _, exists := seen[code]; exists {
			return
		}
		seen[code] = struct{}{}
		languages = append(languages, code)
	}
	appendLanguage(cfg.I18n.DefaultLanguage)
	for _, code := range cfg.I18n.AvailableLanguages {
		appendLanguage(code)
	}
	if len(languages) < 2 {
		return ""
	}
	return strings.Join(languages, ", ")
}

func (p *PublicPages) securityContacts(r *http.Request) []securityContact {
	contacts := make([]securityContact, 0, 3)
	if !middleware.IsTorRequest(r) {
		reportURL := p.securityReportURL()
		contacts = append(contacts, securityContact{Type: "github", Value: reportURL, Label: "GitHub private vulnerability reporting"})
	}
	if p.cfg.Pages.Contact.Enabled {
		if id, err := currentSecurityID(p.db, time.Now().UTC()); err == nil {
			if formURL := p.buildURL(r, "/server/contact"); formURL != "" {
				parsed, parseErr := url.Parse(formURL)
				if parseErr == nil {
					query := parsed.Query()
					query.Set("security_id", id)
					parsed.RawQuery = query.Encode()
					contacts = append(contacts, securityContact{Type: "contact_form", Value: parsed.String(), Label: "Instance security report form"})
				}
			}
		}
	}
	email := p.securityContactEmail()
	if middleware.IsTorRequest(r) || middleware.IsI2PRequest(r) {
		email = strings.TrimSpace(p.cfg.Server.Tor.ContactEmail)
	}
	if email != "" {
		contacts = append(contacts, securityContact{Type: "email", Value: (&url.URL{Scheme: "mailto", Opaque: email}).String(), Label: "Security contact email"})
	}
	return contacts
}

func (p *PublicPages) securityReportURL() string {
	if p.db != nil {
		settings := map[string]any{}
		if readAdminWebJSON(p.db, "web/security", &settings) == nil {
			if value, ok := settings["report_url"].(string); ok && strings.TrimSpace(value) != "" {
				return strings.TrimSpace(value)
			}
		}
	}
	if value := p.wellKnownContact("https"); value != "" {
		return value
	}
	return "https://github.com/" + config.InternalOrg + "/" + config.InternalName + "/security/advisories/new"
}

func (p *PublicPages) securityContactEmail() string {
	if value := p.wellKnownContact("mailto"); value != "" {
		return strings.TrimPrefix(value, "mailto:")
	}
	if p.cfg == nil {
		return ""
	}
	return strings.TrimSpace(p.cfg.Contact.Security.Email)
}

func (p *PublicPages) wellKnownContact(scheme string) string {
	if p.db == nil {
		return ""
	}
	settings := map[string]any{}
	if readAdminWebJSON(p.db, "web/well-known", &settings) != nil {
		return ""
	}
	contacts, ok := settings["contact"].([]any)
	if !ok {
		return ""
	}
	for _, item := range contacts {
		value, ok := item.(string)
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(strings.ToLower(value), scheme+":") {
			return value
		}
	}
	return ""
}

// SecurityAPI returns the public reporting channels without exposing secret state.
func (p *PublicPages) SecurityAPI() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := p.buildURL(r, "")
		var policyURL, thanksURL, reportURL any
		if base != "" {
			policyURL = p.buildURL(r, "/server/security/policy")
			thanksURL = p.buildURL(r, "/server/security/thanks")
			if p.cfg.Pages.Contact.Enabled {
				reportURL = p.buildURL(r, "/server/contact")
			}
		}
		pgp := map[string]any{"available": false, "url": nil, "fingerprint": nil}
		writeSuccess(w, r, http.StatusOK, map[string]any{
			"contacts":   p.securityContacts(r),
			"expires":    time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339),
			"pgp":        pgp,
			"policy_url": policyURL,
			"thanks_url": thanksURL,
			"report_url": reportURL,
		})
	}
}

func (p *PublicPages) LLmsTxt() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if body, found, err := p.operatorWellKnownFile("llms.txt"); err != nil {
			http.Error(w, "Discovery file is temporarily unavailable", http.StatusServiceUnavailable)
			return
		} else if found {
			writePublicText(w, body, "public, max-age=300")
			return
		}
		base := p.buildURL(r, "")
		body := fmt.Sprintf("# casreg\n> %s\n\n## API\nBase URL: %s/api/%s\nAuthentication: Bearer token for write operations; public image reads do not require an account.\n\n## Endpoints\n- GET /server/healthz - Health check\n- GET /search - Search public OCI images\n- GET /images/{registry}/{repository} - Public image details\n- POST /api/%s/server/auth/login - Sign in\n- POST /api/%s/users/tokens - Create a user API token\n\n## Capabilities\n- Public OCI image browsing and pulling\n- Image tags, platform metadata, and scan status\n- Server-rendered public search and image pages\n\n## Security\n%s\n", "Self-hosted, public-first OCI container image registry.", base, p.cfg.Server.APIVersion, p.cfg.Server.APIVersion, p.cfg.Server.APIVersion, p.buildURL(r, "/server/security"))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write([]byte(body))
	}
}

func (p *PublicPages) Sitemap() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		images, _, err := p.findImages("", "", "", 1, 50000, "recent")
		if err != nil {
			http.Error(w, "Sitemap is temporarily unavailable", http.StatusInternalServerError)
			return
		}
		type sitemapURL struct {
			Loc        string `xml:"loc"`
			LastMod    string `xml:"lastmod,omitempty"`
			ChangeFreq string `xml:"changefreq,omitempty"`
			Priority   string `xml:"priority,omitempty"`
		}
		var urls []sitemapURL
		if p.pageRegistry != nil {
			for _, page := range p.pageRegistry.SitemapPages() {
				entry := sitemapURL{Loc: p.buildURL(r, page.Path), ChangeFreq: page.SitemapFrequency, Priority: page.SitemapPriority}
				if page.Path == "/" {
					entry.LastMod = time.Now().UTC().Format("2006-01-02")
				}
				urls = append(urls, entry)
			}
		} else {
			urls = []sitemapURL{{Loc: p.buildURL(r, "/"), LastMod: time.Now().UTC().Format("2006-01-02"), ChangeFreq: "daily", Priority: "1.0"}, {Loc: p.buildURL(r, "/search"), ChangeFreq: "weekly", Priority: "0.8"}, {Loc: p.buildURL(r, "/server/docs/swagger"), ChangeFreq: "weekly", Priority: "0.7"}, {Loc: p.buildURL(r, "/server/docs/graphql"), ChangeFreq: "weekly", Priority: "0.7"}, {Loc: p.buildURL(r, "/server/security"), ChangeFreq: "weekly", Priority: "0.8"}, {Loc: p.buildURL(r, "/server/security/policy"), ChangeFreq: "weekly", Priority: "0.8"}}
		}
		for _, image := range images {
			lastmod := image.UpdatedAt.UTC().Format("2006-01-02")
			urls = append(urls, sitemapURL{Loc: p.buildURL(r, image.URL), LastMod: lastmod, ChangeFreq: "weekly", Priority: "0.6"})
		}
		body, err := xml.Marshal(struct {
			XMLName xml.Name     `xml:"urlset"`
			XMLNS   string       `xml:"xmlns,attr"`
			URLs    []sitemapURL `xml:"url"`
		}{XMLNS: "http://www.sitemaps.org/schemas/sitemap/0.9", URLs: urls})
		if err != nil {
			http.Error(w, "Sitemap is temporarily unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(append([]byte(xml.Header), body...))
	}
}

func (p *PublicPages) FeedAtom() http.HandlerFunc { return p.feed(true) }
func (p *PublicPages) FeedRSS() http.HandlerFunc  { return p.feed(false) }

func (p *PublicPages) feed(atom bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		images, _, err := p.findImages("", "", "", 1, 50, "recent")
		if err != nil {
			http.Error(w, "Public feed is temporarily unavailable", http.StatusInternalServerError)
			return
		}
		now := time.Now().UTC()
		lastModified := time.Unix(0, 0).UTC()
		for _, image := range images {
			if image.UpdatedAt.After(lastModified) {
				lastModified = image.UpdatedAt.UTC()
			}
		}
		items := make([]feedItem, 0, len(images))
		for _, image := range images {
			published := image.CreatedAt.UTC()
			updated := image.UpdatedAt.UTC()
			if updated.IsZero() {
				updated = published
			}
			items = append(items, feedItem{URL: p.buildURL(r, image.URL), Title: xmlText(image.Title, 140), Summary: xmlText(image.Description, 280), Published: published, Updated: updated})
		}
		var body []byte
		contentType := "application/rss+xml; charset=utf-8"
		if atom {
			contentType = "application/atom+xml; charset=utf-8"
			body, err = makeAtomFeed("casreg", p.buildURL(r, "/feed.xml"), now, items)
		} else {
			body, err = makeRSSFeed("casreg", p.buildURL(r, ""), now, items)
		}
		if err != nil {
			http.Error(w, "Public feed is temporarily unavailable", http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(body)
		etag := `"` + hex.EncodeToString(sum[:]) + `"`
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("ETag", etag)
		w.Header().Set("Last-Modified", lastModified.Format(http.TimeFormat))
		if noneMatch := r.Header.Get("If-None-Match"); noneMatch != "" && noneMatch == etag || noneMatch == "" && r.Header.Get("If-Modified-Since") != "" && !lastModified.After(parseHTTPDate(r.Header.Get("If-Modified-Since"))) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(body)
	}
}

type feedItem struct {
	URL       string
	Title     string
	Summary   string
	Published time.Time
	Updated   time.Time
}

func makeAtomFeed(title, self string, updated time.Time, items []feedItem) ([]byte, error) {
	type atomEntry struct {
		ID        string      `xml:"id"`
		Title     string      `xml:"title"`
		Link      atomLink    `xml:"link"`
		Summary   string      `xml:"summary"`
		Author    *atomAuthor `xml:"author,omitempty"`
		Published string      `xml:"published"`
		Updated   string      `xml:"updated"`
	}
	feed := struct {
		XMLName xml.Name    `xml:"feed"`
		XMLNS   string      `xml:"xmlns,attr"`
		Title   string      `xml:"title"`
		ID      string      `xml:"id"`
		Updated string      `xml:"updated"`
		Self    atomLink    `xml:"link"`
		Entries []atomEntry `xml:"entry"`
	}{XMLNS: "http://www.w3.org/2005/Atom", Title: title, ID: self, Updated: updated.Format(time.RFC3339), Self: atomLink{Href: self, Rel: "self", Type: "application/atom+xml"}}
	for _, item := range items {
		feed.Entries = append(feed.Entries, atomEntry{ID: item.URL, Title: item.Title, Link: atomLink{Href: item.URL}, Summary: item.Summary, Published: item.Published.Format(time.RFC3339), Updated: item.Updated.Format(time.RFC3339)})
	}
	data, err := xml.Marshal(feed)
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), data...), nil
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
	Type string `xml:"type,attr,omitempty"`
}

type atomAuthor struct {
	Name string `xml:"name"`
}

func makeRSSFeed(title, link string, updated time.Time, items []feedItem) ([]byte, error) {
	type rssItem struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		GUID        string `xml:"guid"`
		Description string `xml:"description"`
		PubDate     string `xml:"pubDate"`
	}
	channel := struct {
		Title         string    `xml:"title"`
		Link          string    `xml:"link"`
		Description   string    `xml:"description"`
		LastBuildDate string    `xml:"lastBuildDate"`
		Items         []rssItem `xml:"item"`
	}{Title: title, Link: link, Description: "Recent public images", LastBuildDate: updated.Format(time.RFC1123Z)}
	for _, item := range items {
		channel.Items = append(channel.Items, rssItem{Title: item.Title, Link: item.URL, GUID: item.URL, Description: item.Summary, PubDate: item.Published.Format(time.RFC1123Z)})
	}
	feed := struct {
		XMLName xml.Name    `xml:"rss"`
		Version string      `xml:"version,attr"`
		Channel interface{} `xml:"channel"`
	}{Version: "2.0", Channel: channel}
	data, err := xml.Marshal(feed)
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), data...), nil
}

func (p *PublicPages) findImages(query, osFilter, archFilter string, page, limit int, order string) ([]publicImage, int64, error) {
	return p.findImagesFiltered(query, osFilter, archFilter, page, limit, order, time.Time{}, nil)
}

func (p *PublicPages) findImagesFiltered(query, osFilter, archFilter string, page, limit int, order string, since time.Time, excluded []uint) ([]publicImage, int64, error) {
	base := p.db.Model(&model.Repository{}).
		Joins("JOIN registries ON registries.id = repositories.registry_id").
		Where("(registries.is_public = ? OR registries.visibility = ?)", true, model.VisibilityPublic).
		Where("(repositories.is_public = ? OR repositories.visibility IN ?)", true, []string{model.VisibilityPublic, "inherit"})
	if order != "popular" && order != "spotlight" {
		base = base.Omit("RollingPulls")
	}
	if !since.IsZero() {
		if order == "popular" {
			base = base.Where("COALESCE(repositories.last_pushed, repositories.created_at) < ?", since)
		} else {
			base = base.Where("COALESCE(repositories.last_pushed, repositories.created_at) >= ?", since)
		}
	}
	if len(excluded) > 0 {
		base = base.Where("repositories.id NOT IN ?", excluded)
	}
	if query != "" {
		needle := "%" + strings.ToLower(query) + "%"
		base = base.Where("(LOWER(repositories.name) LIKE ? OR LOWER(repositories.description) LIKE ? OR LOWER(registries.name) LIKE ? OR LOWER(registries.display_name) LIKE ?)", needle, needle, needle, needle)
	}
	if osFilter != "" {
		base = base.Where("EXISTS (SELECT 1 FROM manifests WHERE manifests.repository_id = repositories.id AND LOWER(manifests.os) = ?)", strings.ToLower(osFilter))
	}
	if archFilter != "" {
		base = base.Where("EXISTS (SELECT 1 FROM manifests WHERE manifests.repository_id = repositories.id AND LOWER(manifests.architecture) = ?)", strings.ToLower(archFilter))
	}
	var total int64
	if err := base.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	if order == "popular" || order == "spotlight" {
		window := 30 * 24 * time.Hour
		if order == "spotlight" {
			window = 7 * 24 * time.Hour
		}
		cutoff := utcDay(time.Now().UTC().Add(-window))
		base = base.Select("repositories.*, COALESCE((SELECT SUM(pull_count) FROM pull_stats WHERE resource_type = ? AND resource_id = repositories.id AND date >= ?), 0) AS rolling_pulls", model.PullResourceOCIRepository, cutoff).
			Order("rolling_pulls DESC, repositories.name ASC")
	} else {
		base = base.Order("COALESCE(repositories.last_pushed, repositories.created_at) DESC, repositories.name ASC")
	}
	if page > 0 && limit > 0 {
		base = base.Offset((page - 1) * limit).Limit(limit)
	}
	var repositories []model.Repository
	if err := base.Preload("Registry").Preload("Manifests").Find(&repositories).Error; err != nil {
		return nil, 0, err
	}
	images := make([]publicImage, 0, len(repositories))
	for _, repository := range repositories {
		if !registryIsPublic(repository.Registry) || !repositoryIsPublic(repository) {
			continue
		}
		image := summarizeImage(repository.Registry, repository)
		image.RepositoryID = repository.ID
		image.ResourceType = model.PullResourceOCIRepository
		image.RollingPulls = repository.RollingPulls
		oses, architectures := map[string]bool{}, map[string]bool{}
		for _, manifest := range repository.Manifests {
			if manifest.OS != "" {
				oses[manifest.OS] = true
			}
			if manifest.Architecture != "" {
				architectures[manifest.Architecture] = true
			}
		}
		image.OS, image.Architectures = sortedKeys(oses), sortedKeys(architectures)
		images = append(images, image)
	}
	return images, total, nil
}

func utcDay(value time.Time) time.Time {
	value = value.UTC()
	return time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
}

// GraphQLSearchImages returns only public image metadata for anonymous GraphQL reads.
func (p *PublicPages) GraphQLSearchImages(ctx context.Context, arguments map[string]any) (any, error) {
	query, _ := arguments["query"].(string)
	osFilter, _ := arguments["os"].(string)
	architecture, _ := arguments["architecture"].(string)
	page, _ := arguments["page"].(int)
	limit, _ := arguments["limit"].(int)
	if page < 1 {
		page = 1
	}
	if limit < 1 || limit > publicImagePageSize {
		limit = publicImagePageSize
	}
	requestPages := *p
	requestPages.db = p.db.WithContext(ctx)
	images, total, err := requestPages.findImages(strings.TrimSpace(query), strings.TrimSpace(osFilter), strings.TrimSpace(architecture), page, limit, "recent")
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": images, "total": total, "page": page, "limit": limit}, nil
}

// GraphQLPublicImage returns public repository metadata and safe tag summaries.
func (p *PublicPages) GraphQLPublicImage(ctx context.Context, arguments map[string]any) (any, error) {
	registryName, _ := arguments["registry"].(string)
	repositoryName, _ := arguments["repository"].(string)
	var registry model.Registry
	if err := p.db.WithContext(ctx).Where("name = ?", strings.TrimSpace(registryName)).First(&registry).Error; err != nil || !registryIsPublic(registry) {
		return nil, nil
	}
	var repository model.Repository
	if err := p.db.WithContext(ctx).Where("registry_id = ? AND name = ?", registry.ID, strings.TrimSpace(repositoryName)).First(&repository).Error; err != nil || !repositoryIsPublic(repository) {
		return nil, nil
	}
	image := summarizeImage(registry, repository)
	var tags []model.Tag
	if err := p.db.WithContext(ctx).Preload("Manifest").Preload("ScanResult").Preload("Signature").Where("repository_id = ?", repository.ID).Order("name ASC").Find(&tags).Error; err != nil {
		return nil, err
	}
	for _, tag := range tags {
		item := publicTag{Name: tag.Name, Size: tag.Size, Digest: tag.Manifest.Digest, OS: tag.Manifest.OS, Architecture: tag.Manifest.Architecture}
		if tag.ScanResult != nil {
			item.ScanStatus, item.CriticalCount = tag.ScanResult.Status, tag.ScanResult.CriticalCount
		}
		if tag.Signature != nil {
			item.Signature = tag.Signature.Status
		}
		image.Tags = append(image.Tags, item)
	}
	image.OS, image.Architectures = imagePlatforms(tags)
	return image, nil
}

func summarizeImage(registry model.Registry, repository model.Repository) publicImage {
	description := strings.TrimSpace(repository.Description)
	if description == "" {
		description = strings.TrimSpace(repository.README)
	}
	if description == "" {
		description = strings.TrimSpace(registry.Description)
	}
	pagePath := "/images/" + url.PathEscape(registry.Name) + "/" + escapeImagePath(repository.Name)
	return publicImage{Registry: registry.Name, Name: repository.Name, Title: registry.Name + "/" + repository.Name, Description: description, URL: pagePath, Type: "OCI", LastPushed: repository.LastPushed, CreatedAt: repository.CreatedAt, UpdatedAt: repository.UpdatedAt, PullCount: repository.PullCount, Size: repository.Size, TagCount: repository.TagCount}
}

func (p *PublicPages) render(w http.ResponseWriter, r *http.Request, data publicPageData) {
	p.renderStatus(w, r, data, http.StatusOK)
}

func (p *PublicPages) renderStatus(w http.ResponseWriter, r *http.Request, data publicPageData, status int) {
	if middleware.IsTorRequest(r) {
		data.Sections = torSafeSections(data.Sections)
		data.PolicySections = append([]policySection(nil), data.PolicySections...)
		for index := range data.PolicySections {
			data.PolicySections[index].Body = markdownLink.ReplaceAllString(data.PolicySections[index].Body, "$1 ($2)")
		}
	}
	if data.Mode == "error" && acceptsJSON(r) {
		writeError(w, r, status, publicErrorCode(status), data.Message, nil)
		return
	}
	if acceptsJSON(r) && len(data.Sections) > 0 {
		content := publicSectionsMarkdown(data.Sections)
		if data.Mode == "about" && data.Version != "" {
			content += "\n\n## Build information\n\nVersion: " + data.Version + "\n"
			if data.BuildDate != "" {
				content += "Build date: " + data.BuildDate + "\n"
			}
		}
		response := map[string]any{
			"title":   data.Title,
			"content": content,
			"format":  "markdown",
		}
		if data.Mode == "help" {
			response["pages"] = data.HelpPages
		}
		writeSuccess(w, r, http.StatusOK, response)
		return
	}
	if p.templates == nil {
		if data.Mode == "error" {
			renderFallbackError(w, r, status)
			return
		}
		http.Error(w, "Public page template is unavailable", http.StatusInternalServerError)
		return
	}
	data.ApplicationName = p.applicationName()
	if data.Version == "" {
		data.Version = p.version
	}
	if data.BuildDate == "" {
		data.BuildDate = p.buildDate
	}
	data.FooterBuildDate = formatFooterBuildDate(data.BuildDate, p.cfg.Server.Timezone)
	user := middleware.GetUserFromContext(r.Context())
	data.SignedIn = user != nil
	if user != nil {
		data.Username = user.Username
		data.SignedInUsername = user.Username
	}
	data.NotificationCenterPath = "/users/notifications"
	data.NotificationReadAllPath = "/users/notifications/read-all"
	data.Notifications = []middleware.NotificationSummaryItem{}
	data.LoginEnabled = p.cfg.Users.Enabled && user == nil && middleware.GetServerAdminFromContext(r.Context()) == nil
	data.RegistrationEnabled = data.LoginEnabled && p.cfg.Users.RegistrationMode != "private"
	data.Origin = p.buildURL(r, "")
	data.CSRF = middleware.CSRFTokenFromContext(r)
	data.Theme = "dark"
	data.Language = accountLanguage(p.cfg, r)
	flashData := make(map[string]any)
	addRedirectFlash(flashData, r, data.Language)
	if message, ok := flashData["FlashMessage"]; ok {
		data.FlashMessage = fmt.Sprint(message)
		data.FlashType = fmt.Sprint(flashData["FlashType"])
	}
	preference := middleware.GetDisplayFormatPreference(r.Context())
	data.Timezone = displayTimezone(p.cfg, "")
	data.DateFormat = preference.DateFormat
	data.TimeFormat = preference.TimeFormat
	data.ServerTimezone = p.cfg.Server.Timezone
	if locale, ok := i18n.LocaleFor(data.Language); ok {
		data.LanguageName = locale.NativeName
	} else {
		data.LanguageName = "English"
	}
	data.Dir = languageDirection(data.Language)
	if user != nil {
		if !guestPrivacyOptOut(r) && (user.Theme == "dark" || user.Theme == "light" || user.Theme == "auto") {
			data.Theme = user.Theme
		}
		if user.AvatarType == "upload" && user.AvatarURL != "" {
			data.SignedInAvatarURL = fmt.Sprintf("/uploads/avatars/user_%d_256.png", user.ID)
		}
		if summary, ok := middleware.GetNotificationSummary(r.Context()); ok {
			data.NotificationCount = summary.Count
			data.Notifications = summary.Notifications
			if summary.CenterPath != "" {
				data.NotificationCenterPath = summary.CenterPath
			}
			if summary.ReadAllPath != "" {
				data.NotificationReadAllPath = summary.ReadAllPath
			}
		}
	} else if !guestPrivacyOptOut(r) {
		if cookie, err := r.Cookie("theme"); err == nil {
			switch cookie.Value {
			case "dark", "light", "auto":
				data.Theme = cookie.Value
			}
		}
	}
	data.NextTheme = nextPublicTheme(data.Theme)
	if offlineVariant, eligible := publicOfflineVariant(r, data, status, p.cfg); eligible {
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", offlineVariant)
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Accept-Language")
	}
	data.OnionAddress = p.exposedTorAddress()
	data.I2PAddress = p.exposedI2PAddress()
	data.TorEnabled = p.torAddress != nil
	data.TorRunning = data.OnionAddress != ""
	data.TorExpose = p.cfg.Server.Tor.Expose
	data.I2PEnabled = p.cfg.Server.I2P.Enabled
	data.I2PRunning = data.I2PAddress != ""
	data.OperatorFooter = operatorHTML(p.cfg, r, "footer", map[string]string{
		"{onion_address}":   data.OnionAddress,
		"{i2p_address}":     data.I2PAddress,
		"{project_version}": data.Version,
		"{build_datetime}":  data.FooterBuildDate,
	})
	data.Tor = middleware.IsTorRequest(r) || middleware.IsI2PRequest(r)
	if data.Robots == "" {
		data.Robots = p.robotsDirective(r.URL.Path)
	}
	if data.Canonical == "" {
		data.Canonical = p.buildURL(r, r.URL.Path)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if p.cfg.Server.Debug {
		w.Header().Set("Cache-Control", "no-store")
	}
	if status >= 400 {
		w.Header().Set("Cache-Control", "no-store")
	}
	var output bytes.Buffer
	if err := p.templates.ExecuteTemplate(&output, "public", pageTemplateData(data, resolvedBaseURL(r, p.cfg), p.cfg)); err != nil {
		if data.Mode == "error" {
			renderFallbackError(w, r, status)
			return
		}
		http.Error(w, "Public page is unavailable", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = output.WriteTo(w)
}

func publicOfflineVariant(r *http.Request, data publicPageData, status int, cfg *config.Config) (string, bool) {
	if r.Method != http.MethodGet || status != http.StatusOK || cfg == nil || strings.TrimSpace(cfg.Server.PublicOrigin) == "" || middleware.GetUserFromContext(r.Context()) != nil || middleware.IsTorRequest(r) || middleware.IsI2PRequest(r) {
		return "", false
	}
	publicOrigin, err := url.Parse(strings.TrimSpace(cfg.Server.PublicOrigin))
	requestOrigin := &url.URL{Scheme: requestScheme(r, cfg, "http"), Host: r.Host}
	if err != nil || publicOrigin.Host == "" || !offlineOriginIsSecure(publicOrigin) || !offlineOriginIsSecure(requestOrigin) || !offlineRequestHostAllowed(r, publicOrigin, cfg) {
		return "", false
	}
	switch data.Mode {
	case "detail", "about", "terms", "help", "policy", "security-thanks":
	default:
		return "", false
	}
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if name == "theme" || name == "lang" || name == "cookie_consent" || name == "ccpa_opt_out" || name == "csrf_token" || strings.Contains(name, "_pref_") {
			continue
		}
		return "", false
	}
	consent := readGuestConsent(r)
	consentVariant := "e0p0a0"
	if consent.Preferences {
		consentVariant = "e0p1a0"
	}
	if consent.Analytics {
		consentVariant = strings.Replace(consentVariant, "a0", "a1", 1)
	}
	if validConsentCookie(r) {
		consentVariant = strings.Replace(consentVariant, "e0", "e1", 1)
	}
	return strings.ToLower(data.Theme + "." + data.Language + "." + consentVariant), true
}

func offlineRequestHostAllowed(r *http.Request, publicOrigin *url.URL, cfg *config.Config) bool {
	if strings.EqualFold(r.Host, publicOrigin.Host) {
		return true
	}
	if r.URL == nil {
		return false
	}
	requestHost, requestPort, err := net.SplitHostPort(r.Host)
	if err != nil {
		requestHost = r.Host
	}
	if cfg.Server.Port > 0 && requestPort != strconv.Itoa(cfg.Server.Port) {
		return false
	}
	devMode := config.IsDevelopmentMode(cfg.Server.Mode)
	for _, domain := range config.ValidDomainEntries(os.Getenv("DOMAIN"), devMode) {
		if strings.EqualFold(strings.TrimSuffix(domain, "."), strings.TrimSuffix(requestHost, ".")) {
			return true
		}
	}
	return false
}

func offlineOriginIsSecure(origin *url.URL) bool {
	if origin == nil {
		return false
	}
	if origin.Scheme == "https" {
		return true
	}
	if origin.Scheme != "http" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(origin.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

func torSafeSections(sections []publicPageSection) []publicPageSection {
	safe := make([]publicPageSection, len(sections))
	copy(safe, sections)
	for index := range safe {
		safe[index].Items = append([]publicPageItem(nil), safe[index].Items...)
		for itemIndex := range safe[index].Items {
			item := &safe[index].Items[itemIndex]
			parsed, err := url.Parse(item.URL)
			if err == nil && parsed.IsAbs() && parsed.Host != "" {
				if item.Body != "" {
					item.Body += " "
				}
				item.Body += item.URL
				item.URL = ""
			}
		}
	}
	return safe
}

func (p *PublicPages) applicationName() string {
	if p != nil && p.cfg != nil && strings.TrimSpace(p.cfg.Application.Name) != "" {
		return strings.TrimSpace(p.cfg.Application.Name)
	}
	return config.InternalName
}

func publicErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "BAD_REQUEST"
	case http.StatusUnauthorized:
		return "UNAUTHORIZED"
	case http.StatusForbidden:
		return "FORBIDDEN"
	case http.StatusNotFound:
		return "NOT_FOUND"
	case http.StatusBadGateway:
		return "BAD_GATEWAY"
	case http.StatusServiceUnavailable:
		return "SERVICE_UNAVAILABLE"
	default:
		return "SERVER_ERROR"
	}
}

func nextPublicTheme(current string) string {
	switch current {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func renderFallbackError(w http.ResponseWriter, r *http.Request, status int) {
	if acceptsJSON(r) {
		writeError(w, r, status, publicErrorCode(status), http.StatusText(status), nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "%d %s\n", status, http.StatusText(status))
}

func publicSectionsMarkdown(sections []publicPageSection) string {
	var content strings.Builder
	for _, section := range sections {
		content.WriteString("## ")
		content.WriteString(section.Title)
		content.WriteString("\n\n")
		for _, paragraph := range section.Paragraphs {
			content.WriteString(paragraph)
			content.WriteString("\n\n")
		}
		if section.Subheading != "" {
			content.WriteString("### ")
			content.WriteString(section.Subheading)
			content.WriteString("\n\n")
		}
		for _, benefit := range section.Benefits {
			content.WriteString("- ")
			content.WriteString(benefit)
			content.WriteString("\n")
		}
		if len(section.Benefits) > 0 {
			content.WriteString("\n")
		}
		if len(section.Steps) > 0 {
			content.WriteString("### ")
			content.WriteString(section.StepsHeading)
			content.WriteString("\n\n")
		}
		for _, step := range section.Steps {
			content.WriteString("- ")
			content.WriteString(step.Body)
			content.WriteString("\n")
		}
		for _, item := range section.Items {
			content.WriteString("- ")
			if item.URL != "" {
				content.WriteString("[")
				content.WriteString(item.Title)
				content.WriteString("](")
				content.WriteString(item.URL)
				content.WriteString(")")
			} else {
				content.WriteString(item.Title)
			}
			if item.Body != "" {
				content.WriteString(": ")
				content.WriteString(item.Body)
			}
			content.WriteString("\n")
		}
		content.WriteString("\n")
	}
	return strings.TrimSpace(content.String())
}

func acceptsJSON(r *http.Request) bool {
	for _, mediaType := range strings.Split(r.Header.Get("Accept"), ",") {
		if strings.TrimSpace(strings.SplitN(mediaType, ";", 2)[0]) == "application/json" {
			return true
		}
	}
	return false
}

func (p *PublicPages) robotsDirective(route string) string {
	if strings.HasPrefix(route, "/api/") || strings.HasPrefix(route, "/server/auth/") || strings.HasPrefix(route, "/server/"+p.cfg.Server.AdminPath) || strings.HasPrefix(route, "/users/") {
		return "noindex,nofollow"
	}
	return "index,follow"
}

func (p *PublicPages) securityPolicyForRequest(r *http.Request) []policySection {
	policy := p.effectiveSecurityPolicy(r)
	sections := make([]policySection, 0)
	var title string
	var body strings.Builder
	for _, line := range strings.Split(policy, "\n") {
		if strings.HasPrefix(line, "## ") {
			if title != "" {
				sections = append(sections, policySection{Title: title, Body: strings.TrimSpace(body.String())})
			}
			title, _ = strings.CutPrefix(line, "## ")
			body.Reset()
		} else if title != "" && strings.TrimSpace(line) != "" {
			if body.Len() > 0 {
				body.WriteByte(' ')
			}
			body.WriteString(line)
		}
	}
	if title != "" {
		sections = append(sections, policySection{Title: title, Body: strings.TrimSpace(body.String())})
	}
	return sections
}

func (p *PublicPages) effectiveSecurityPolicy(r *http.Request) string {
	policy := strings.TrimSpace(configuredSecurityPolicy(p.cfg, p.db))
	if policy == "" {
		policy = defaultSecurityPolicy(p.cfg.Application.Name)
	}
	fqdn := ""
	if origin, err := url.Parse(p.buildURL(r, "")); err == nil {
		fqdn = origin.Hostname()
	}
	policy = strings.ReplaceAll(policy, "{app_name}", p.cfg.Application.Name)
	return strings.ReplaceAll(policy, "{fqdn}", fqdn)
}

func (p *PublicPages) buildURL(r *http.Request, requestPath string) string {
	origin := p.buildOrigin(r)
	if origin == "" {
		return ""
	}
	return p.buildURLFromOrigin(r, origin, requestPath)
}

func (p *PublicPages) buildOrigin(r *http.Request) string {
	if p == nil || p.cfg == nil {
		return ""
	}
	origin := ""
	if r != nil {
		address := ""
		if p.torAddress != nil {
			address = p.torAddress()
		}
		if middleware.IsTorHost(r.Host, address) {
			origin = "http://" + address
		} else if p.i2pAddress != nil && middleware.IsI2PHost(r.Host, p.i2pAddress()) {
			origin = "http://" + p.i2pAddress()
		} else {
			origin = requestOriginWithFallback(r, "", p.cfg, false)
		}
	} else {
		origin = startupOrigin(p.cfg, p.db)
	}
	if origin == "" && r != nil {
		origin = validatedPublicOrigin(p.cfg.Server.PublicOrigin, config.IsDevelopmentMode(p.cfg.Server.Mode))
	}
	if origin == "" && r != nil {
		origin = requestOrigin(r, "", p.cfg)
	}
	if origin == "" {
		return ""
	}
	return origin
}

func (p *PublicPages) buildURLFromOrigin(r *http.Request, origin, requestPath string) string {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return ""
	}
	if base.Port() == "80" && base.Scheme == "http" || base.Port() == "443" && base.Scheme == "https" {
		base.Host = base.Hostname()
	}
	prefix := resolvedBaseURL(r, p.cfg)
	cleanPath := "/" + strings.TrimLeft(requestPath, "/")
	if prefix != "" && cleanPath != prefix && !strings.HasPrefix(cleanPath, prefix+"/") {
		cleanPath = prefix + cleanPath
	}
	if requestPath == "" {
		cleanPath = prefix
	}
	return base.Scheme + "://" + base.Host + cleanPath
}

func validatedPublicOrigin(value string, development ...bool) string {
	normalized, err := config.NormalizePublicOrigin(value, development...)
	if err != nil {
		return ""
	}
	parsed, err := url.Parse(normalized)
	if err != nil || !validPublicHost(parsed.Host) {
		return ""
	}
	if parsed.Port() == "443" && parsed.Scheme == "https" || parsed.Port() == "80" && parsed.Scheme == "http" {
		parsed.Host = parsed.Hostname()
	}
	return parsed.Scheme + "://" + parsed.Host
}

func resolvedBaseURL(r *http.Request, cfg *config.Config) string {
	value := ""
	if r != nil && middleware.IsTrustedPeer(r, cfg) {
		for _, name := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
			if candidate := strings.TrimSpace(r.Header.Get(name)); candidate != "" {
				value = candidate
				break
			}
		}
	}
	if value == "" && cfg != nil {
		value = strings.TrimSpace(cfg.Server.BaseURL)
	}
	if value == "" || value == "/" {
		return ""
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\?#%\r\n\t ") {
		return ""
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return ""
		}
	}
	clean := path.Clean(value)
	if clean == "." || clean == "/" || clean == "/.." || strings.HasPrefix(clean, "/../") {
		return ""
	}
	return strings.TrimSuffix(clean, "/")
}

func pagePath(r *http.Request, cfg *config.Config, target string) string {
	if target == "" || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		return target
	}
	prefix := resolvedBaseURL(r, cfg)
	if prefix == "" || target == prefix || strings.HasPrefix(target, prefix+"/") {
		return target
	}
	return prefix + target
}

// BuildURL returns a public URL using configured origin and trusted request metadata.
func (p *PublicPages) BuildURL(r *http.Request, requestPath string) string {
	return p.buildURL(r, requestPath)
}

// BuildOrigin resolves the public request origin without a path prefix.
func (p *PublicPages) BuildOrigin(r *http.Request) (string, bool) {
	origin := p.buildOrigin(r)
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
		return "", false
	}
	return parsed.Scheme + "://" + parsed.Host, true
}

// BuildStartupURL builds a URL without consulting request headers or Host.
func (p *PublicPages) BuildStartupURL(requestPath string) (string, bool) {
	if p == nil || p.cfg == nil {
		return "", false
	}
	origin := startupOrigin(p.cfg, p.db)
	if origin == "" {
		return "", false
	}
	resolved := p.buildURLFromOrigin(nil, origin, requestPath)
	return resolved, resolved != ""
}

func validPublicHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "@/\\?#%\r\n\t ") {
		return false
	}
	parsed, err := url.Parse("//" + host)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return false
	}
	name := parsed.Hostname()
	if net.ParseIP(name) != nil {
		return parsed.Port() == "" || validPort(parsed.Port())
	}
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(name), ".") {
		if !publicHostLabel.MatchString(label) {
			return false
		}
	}
	return parsed.Port() == "" || validPort(parsed.Port())
}

func validPort(port string) bool {
	value, err := strconv.Atoi(port)
	return err == nil && value > 0 && value <= 65535
}

func registryIsPublic(registry model.Registry) bool {
	return registry.IsPublic || registry.Visibility == model.VisibilityPublic
}

func repositoryIsPublic(repository model.Repository) bool {
	return repository.IsPublic || repository.Visibility == model.VisibilityPublic || repository.Visibility == "inherit"
}

func imagePlatforms(tags []model.Tag) ([]string, []string) {
	oses, architectures := map[string]bool{}, map[string]bool{}
	for _, tag := range tags {
		if tag.Manifest.OS != "" {
			oses[tag.Manifest.OS] = true
		}
		if tag.Manifest.Architecture != "" {
			architectures[tag.Manifest.Architecture] = true
		}
	}
	return sortedKeys(oses), sortedKeys(architectures)
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

func escapeImagePath(value string) string {
	parts := strings.Split(value, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func xmlText(value string, limit int) string {
	value = html.UnescapeString(xmlTagPattern.ReplaceAllString(value, " "))
	value = strings.ToValidUTF8(value, "")
	var cleaned strings.Builder
	for _, r := range value {
		if r == 0x9 || r == 0xA || r == 0xD || r >= 0x20 && r <= 0xD7FF || r >= 0xE000 && r <= 0xFFFD || r >= 0x10000 && r <= 0x10FFFF {
			cleaned.WriteRune(r)
		}
	}
	value = strings.Join(strings.Fields(cleaned.String()), " ")
	runes := []rune(value)
	if len(runes) > limit {
		value = string(runes[:limit])
	}
	return value
}

func parseHTTPDate(value string) time.Time {
	parsed, err := http.ParseTime(value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

// HeadOnly drops a response body while preserving the GET handler's headers and status.
func HeadOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(headResponseWriter{ResponseWriter: w}, r)
	}
}

type headResponseWriter struct{ http.ResponseWriter }

func (headResponseWriter) Write([]byte) (int, error) { return 0, nil }

func searchPageURL(r *http.Request, page int) string {
	query := r.URL.Query()
	query.Set("page", strconv.Itoa(page))
	return "/search?" + query.Encode()
}
