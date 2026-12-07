package route

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/go-chi/chi/v5"
)

type Kind string

const (
	KindAPI      Kind = "API"
	KindPage     Kind = "PAGE"
	KindDownload Kind = "DOWNLOAD"
	KindInternal Kind = "INTERNAL"
)

type Route struct {
	Method          string
	Path            string
	Kind            Kind
	OperationID     string
	Summary         string
	Auth            string
	Listed          bool
	Internal        bool
	MountedWhen     string
	QueryParameters []Parameter
	Request         any
	Response        any
	Primary         string
	Message         string
	Binary          string
	Handler         http.Handler
	Page            *Page
	mountPath       string
	mount           func()
}

// Parameter describes one declared URL parameter in an API route.
type Parameter struct {
	Name        string
	Type        string
	Required    bool
	Description string
}

type Page struct {
	Path             string `json:"path"`
	TitleKey         string `json:"title_key"`
	DescriptionKey   string `json:"desc_key"`
	Title            string `json:"-"`
	Description      string `json:"-"`
	Hub              string `json:"-"`
	Order            int    `json:"order"`
	Enabled          string `json:"enabled,omitempty"`
	IncludeInSitemap bool   `json:"-"`
	SitemapFrequency string `json:"-"`
	SitemapPriority  string `json:"-"`
}

type PageRegistry struct {
	mu         sync.RWMutex
	pages      map[string]Page
	children   []*PageRegistry
	conditions map[string]bool
}

func NewPageRegistry() *PageRegistry { return &PageRegistry{pages: make(map[string]Page)} }

func NewDefaultPageRegistry(adminPath ...string) *PageRegistry {
	global, help, preferences := NewPageRegistry(), NewPageRegistry(), NewPageRegistry()
	global.SetConditions(map[string]bool{
		"auth.external.enabled":               false,
		"auth.ldap.enabled":                   false,
		"auth.oidc.enabled":                   false,
		"auth.saml.enabled":                   false,
		"healthz.root.enabled":                false,
		"organizations.enabled":               false,
		"organizations.creation.enabled":      false,
		"organizations.invites.enabled":       false,
		"organizations.user_creation.enabled": false,
		"overlay.tor":                         false,
		"users.enabled":                       false,
	})
	admin := "administration"
	if len(adminPath) > 0 && adminPath[0] != "" {
		admin = adminPath[0]
	}
	for _, page := range []Page{
		{Path: "/", TitleKey: "pages.home.title", DescriptionKey: "pages.home.description", Title: "Public container images", Description: "Browse and pull public container images.", Order: 1, IncludeInSitemap: true, SitemapFrequency: "daily", SitemapPriority: "1.0"},
		{Path: "/search", TitleKey: "pages.search.title", DescriptionKey: "pages.search.description", Title: "Search public images", Description: "Search public container images.", Order: 2, IncludeInSitemap: true, SitemapFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/healthz", TitleKey: "pages.server.health.title", DescriptionKey: "pages.server.health.description", Title: "Server health", Description: "View the current service health and dependency status.", Order: 9, Enabled: "healthz.root.enabled"},
		{Path: "/server/healthz", TitleKey: "pages.server.health.title", DescriptionKey: "pages.server.health.description", Title: "Server health", Description: "View the current service health and dependency status.", Order: 7},
		{Path: "/server/docs/swagger", TitleKey: "pages.swagger.title", DescriptionKey: "pages.swagger.description", Title: "API reference", Description: "Explore the HTTP API.", Order: 3, IncludeInSitemap: true, SitemapFrequency: "weekly", SitemapPriority: "0.7"},
		{Path: "/server/docs/graphql", TitleKey: "pages.graphql.title", DescriptionKey: "pages.graphql.description", Title: "GraphQL explorer", Description: "Explore the GraphQL API.", Order: 4, IncludeInSitemap: true, SitemapFrequency: "weekly", SitemapPriority: "0.7"},
		{Path: "/server/security", TitleKey: "pages.security.title", DescriptionKey: "pages.security.description", Title: "Security reporting", Description: "Learn how to report a security vulnerability.", Order: 5, IncludeInSitemap: true, SitemapFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/server/security/policy", TitleKey: "pages.security_policy.title", DescriptionKey: "pages.security_policy.description", Title: "Security disclosure policy", Description: "Read the coordinated disclosure policy.", Order: 6, IncludeInSitemap: true, SitemapFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/server/auth/oidc/{provider}", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "External sign in", Description: "Continue sign in with the configured identity provider.", Order: 11, Enabled: "auth.oidc.enabled"},
		{Path: "/server/auth/oidc/{provider}/callback", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "External sign in", Description: "Complete sign in with the configured identity provider.", Order: 12, Enabled: "auth.oidc.enabled"},
		{Path: "/server/auth/ldap", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "External sign in", Description: "Choose an enabled LDAP identity provider.", Order: 13, Enabled: "auth.ldap.enabled"},
		{Path: "/server/auth/ldap/{provider}", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "Sign in", Description: "Sign in with the selected LDAP identity provider.", Order: 14, Enabled: "auth.ldap.enabled"},
		{Path: "/server/auth/saml/{provider}", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "External sign in", Description: "Continue sign in with the configured SAML identity provider.", Order: 15, Enabled: "auth.saml.enabled"},
		{Path: "/server/auth/saml/{provider}/slo", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "External sign out", Description: "Complete sign out with the configured SAML identity provider.", Order: 16, Enabled: "auth.saml.enabled"},
		{Path: "/server/auth/saml/{provider}/slo/callback", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "External sign out", Description: "Complete sign out with the configured SAML identity provider.", Order: 17, Enabled: "auth.saml.enabled"},
		{Path: "/server/auth/external/username", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "Choose a username", Description: "Choose a username to complete external account setup.", Order: 18, Enabled: "auth.external.enabled"},
	} {
		_ = global.Register(page)
	}
	_ = help.Register(Page{Path: "/server/help/mcp", TitleKey: "pages.help.mcp.title", DescriptionKey: "pages.help.mcp.description", Title: "Connect an assistant", Description: "Connect an MCP client using an existing API token.", Hub: "help", Order: 10})
	_ = preferences.Register(Page{Path: "/server/preferences/sync", TitleKey: "pages.preferences.sync.title", DescriptionKey: "pages.preferences.sync.description", Title: "Sync", Description: "Move browser preferences to another device.", Hub: "preferences", Order: 10})
	_ = global.Register(Page{Path: "/support/verify", TitleKey: "pages.support.verify.title", DescriptionKey: "pages.support.verify.description", Title: "Verify support request", Description: "Verify your email address and review your support request.", Order: 10})
	for _, page := range []Page{
		{Path: "/server/about", TitleKey: "pages.about.title", DescriptionKey: "pages.about.description", Title: "About", Description: "About this registry."},
		{Path: "/server/privacy", TitleKey: "pages.privacy.title", DescriptionKey: "pages.privacy.description", Title: "Privacy", Description: "Privacy information."},
		{Path: "/server/terms", TitleKey: "pages.terms.title", DescriptionKey: "pages.terms.description", Title: "Terms", Description: "Terms of service."},
		{Path: "/server/help", TitleKey: "pages.help.title", DescriptionKey: "pages.help.description", Title: "Help", Description: "Help for browsing and managing images."},
		{Path: "/server/security/thanks", TitleKey: "pages.security_thanks.title", DescriptionKey: "pages.security_thanks.description", Title: "Security acknowledgments", Description: "Researchers acknowledged for responsible disclosures."},
		{Path: "/server/security/report/{tracking_id}", TitleKey: "pages.security_report_status.title", DescriptionKey: "pages.security_report_status.description", Title: "Security report status", Description: "View the current state of a submitted security report."},
		{Path: "/server/contact", TitleKey: "pages.contact.title", DescriptionKey: "pages.contact.description", Title: "Contact", Description: "Contact the registry operator."},
		{Path: "/server/dpo", TitleKey: "pages.dpo.title", DescriptionKey: "pages.dpo.description", Title: "Data protection", Description: "Data protection information."},
		{Path: "/images/{registry}/*", TitleKey: "pages.image_detail.title", DescriptionKey: "pages.image_detail.description", Title: "Image details", Description: "Inspect a public image and its tags."},
		{Path: "/server/docs/graphql", TitleKey: "pages.graphql.title", DescriptionKey: "pages.graphql.description", Title: "GraphQL explorer", Description: "Explore the GraphQL API.", Order: 4, IncludeInSitemap: true, SitemapFrequency: "weekly", SitemapPriority: "0.7"},
		{Path: "/server/docs/swagger", TitleKey: "pages.swagger.title", DescriptionKey: "pages.swagger.description", Title: "API reference", Description: "Explore the HTTP API.", Order: 3, IncludeInSitemap: true, SitemapFrequency: "weekly", SitemapPriority: "0.7"},
		{Path: "/server/docs", TitleKey: "pages.docs.title", DescriptionKey: "pages.docs.description", Title: "Documentation", Description: "Read project documentation."},
		{Path: "/server/docs/{id}", TitleKey: "pages.docs_article.title", DescriptionKey: "pages.docs_article.description", Title: "Documentation article", Description: "Read a project documentation article."},
		{Path: "/support/docs", TitleKey: "pages.support_docs.title", DescriptionKey: "pages.support_docs.description", Title: "Support documentation", Description: "Browse support documentation."},
		{Path: "/support/docs/{id}", TitleKey: "pages.support_doc.title", DescriptionKey: "pages.support_doc.description", Title: "Support article", Description: "Read a support article."},
		{Path: "/server/preferences", TitleKey: "pages.preferences.title", DescriptionKey: "pages.preferences.description", Title: "Preferences", Description: "Manage browser preferences."},
		{Path: "/server/auth/login", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "Sign in", Description: "Sign in to an account."},
		{Path: "/server/auth/passkey", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "Passkey sign in", Description: "Sign in to a server administrator account with a passkey."},
		{Path: "/server/auth/password/forgot", TitleKey: "pages.auth.password_forgot.title", DescriptionKey: "pages.auth.password_forgot.description", Title: "Reset password", Description: "Request a password reset."},
		{Path: "/server/auth/password/reset/{token}", TitleKey: "pages.auth.password_reset.title", DescriptionKey: "pages.auth.password_reset.description", Title: "Set password", Description: "Set a new account password."},
		{Path: "/server/auth/password/change-required", TitleKey: "pages.auth.password_change.title", DescriptionKey: "pages.auth.password_change.description", Title: "Change password", Description: "Choose a new password to continue."},
		{Path: "/server/auth/username/forgot", TitleKey: "pages.auth.username_forgot.title", DescriptionKey: "pages.auth.username_forgot.description", Title: "Recover username", Description: "Request a username reminder."},
		{Path: "/server/auth/2fa", TitleKey: "pages.auth.2fa.title", DescriptionKey: "pages.auth.2fa.description", Title: "Two-factor authentication", Description: "Complete sign-in verification."},
		{Path: "/server/auth/recovery/use", TitleKey: "pages.auth.2fa.title", DescriptionKey: "pages.auth.2fa.description", Title: "Use recovery key", Description: "Complete sign-in with a one-time recovery key."},
		{Path: "/server/auth/register", TitleKey: "pages.auth.register.title", DescriptionKey: "pages.auth.register.description", Title: "Register", Description: "Create a user account."},
		{Path: "/server/auth/verify/{token}", TitleKey: "pages.auth.verify.title", DescriptionKey: "pages.auth.verify.description", Title: "Confirm email address", Description: "Confirm an email address change."},
		{Path: "/server/auth/activate/{token}", TitleKey: "pages.auth.activate.title", DescriptionKey: "pages.auth.activate.description", Title: "Activate account", Description: "Activate a user account."},
		{Path: "/support/tickets", TitleKey: "pages.support_tickets.title", DescriptionKey: "pages.support_tickets.description", Title: "Support tickets", Description: "Review and manage support tickets."},
		{Path: "/support/tickets/{id}", TitleKey: "pages.support_ticket.title", DescriptionKey: "pages.support_ticket.description", Title: "Support ticket", Description: "Review a support ticket."},
		{Path: "/users/security/password", TitleKey: "pages.users.password.title", DescriptionKey: "pages.users.password.description", Title: "Password", Description: "Change your password.", Enabled: "users.enabled"},
		{Path: "/users/security/sessions", TitleKey: "pages.users.sessions.title", DescriptionKey: "pages.users.sessions.description", Title: "Sessions", Description: "Review active sessions.", Enabled: "users.enabled"},
		{Path: "/users/security/passkeys", TitleKey: "pages.users.security.title", DescriptionKey: "pages.users.security.description", Title: "Passkeys", Description: "Manage account passkeys.", Enabled: "users.enabled"},
		{Path: "/users", TitleKey: "pages.users.profile.title", DescriptionKey: "pages.users.profile.description", Title: "Profile", Description: "Manage your user profile.", Enabled: "users.enabled"},
		{Path: "/users/{username}", TitleKey: "pages.users.public_profile.title", DescriptionKey: "pages.users.public_profile.description", Title: "User profile", Description: "View a public user profile.", Enabled: "users.enabled"},
		{Path: "/orgs/{slug}", TitleKey: "pages.organizations.profile.title", DescriptionKey: "pages.organizations.profile.description", Title: "Organization", Description: "View an organization profile.", Enabled: "organizations.enabled"},
		{Path: "/orgs", TitleKey: "organization_management.title", DescriptionKey: "organization_management.list_description", Title: "Your organizations", Description: "Review organizations you belong to.", Enabled: "organizations.enabled", Order: 30},
		{Path: "/orgs/new", TitleKey: "organization_management.new_title", DescriptionKey: "organization_management.new_description", Title: "Create an organization", Description: "Create an organization when the configured mode allows it.", Enabled: "organizations.user_creation.enabled", Order: 31},
		{Path: "/orgs/{slug}/settings", TitleKey: "organization_management.settings_title", DescriptionKey: "organization_management.description", Title: "Organization settings", Description: "Manage organization settings.", Enabled: "organizations.enabled", Order: 32},
		{Path: "/orgs/{slug}/members", TitleKey: "organization_management.members_title", DescriptionKey: "organization_management.description", Title: "Organization members", Description: "Review and manage organization membership.", Enabled: "organizations.enabled", Order: 33},
		{Path: "/orgs/{slug}/members/invite", TitleKey: "organization_management.invite_title", DescriptionKey: "organization_management.description", Title: "Invite organization member", Description: "Invite a member to the organization.", Enabled: "organizations.enabled", Order: 34},
		{Path: "/orgs/{slug}/tokens", TitleKey: "organization_management.tokens_title", DescriptionKey: "organization_management.description", Title: "Organization tokens", Description: "Manage organization API tokens.", Enabled: "organizations.enabled", Order: 35},
		{Path: "/orgs/{slug}/security", TitleKey: "organization_management.security_title", DescriptionKey: "organization_management.security_description", Title: "Organization security", Description: "Review organization security settings.", Enabled: "organizations.enabled", Order: 36},
		{Path: "/orgs/{slug}/security/sessions", TitleKey: "organization_management.sessions_title", DescriptionKey: "organization_management.description", Title: "Organization sessions", Description: "Review active organization sessions.", Enabled: "organizations.enabled", Order: 37},
		{Path: "/orgs/{slug}/security/audit", TitleKey: "organization_audit.title", DescriptionKey: "organization_audit.description", Title: "Organization audit log", Description: "Review security relevant events for this organization.", Enabled: "organizations.enabled"},
		{Path: "/orgs/{slug}/security/audit/export", TitleKey: "organization_management.export_title", DescriptionKey: "organization_management.export_description", Title: "Organization audit export", Description: "Request and download an organization audit export.", Enabled: "organizations.enabled", Order: 38},
		{Path: "/users/settings", TitleKey: "pages.users.settings.title", DescriptionKey: "pages.users.settings.description", Title: "Settings", Description: "Manage account settings.", Enabled: "users.enabled"},
		{Path: "/users/data/export", TitleKey: "user_data.title", DescriptionKey: "user_data.description", Title: "Your data", Description: "Request an export or deletion of your account data.", Enabled: "users.enabled"},
		{Path: "/users/data/requests/{request_id}", TitleKey: "user_data.status_title", DescriptionKey: "user_data.status_description", Title: "Data request status", Description: "Review the status of your data request.", Enabled: "users.enabled"},
		{Path: "/users/consents", TitleKey: "user_data.consent_title", DescriptionKey: "user_data.consent_description", Title: "Consent history", Description: "Review and update consent preferences.", Enabled: "users.enabled"},
		{Path: "/users/data/requests/{request_id}/status", TitleKey: "user_data.status_title", DescriptionKey: "user_data.status_description", Title: "Deletion request status", Description: "Check a deletion request result.", Enabled: "users.enabled"},
		{Path: "/users/settings/privacy", TitleKey: "pages.users.settings_privacy.title", DescriptionKey: "pages.users.settings_privacy.description", Title: "Privacy settings", Description: "Manage privacy settings.", Enabled: "users.enabled"},
		{Path: "/users/settings/appearance", TitleKey: "pages.users.settings_appearance.title", DescriptionKey: "pages.users.settings_appearance.description", Title: "Appearance settings", Description: "Manage appearance settings.", Enabled: "users.enabled"},
		{Path: "/users/settings/notifications", TitleKey: "pages.users.settings_notifications.title", DescriptionKey: "pages.users.settings_notifications.description", Title: "Notification settings", Description: "Manage notification settings.", Enabled: "users.enabled"},
		{Path: "/users/settings/email", TitleKey: "pages.users.settings_email.title", DescriptionKey: "pages.users.settings_email.description", Title: "Email settings", Description: "Manage account and notification email.", Enabled: "users.enabled"},
		{Path: "/users/tokens", TitleKey: "pages.users.tokens.title", DescriptionKey: "pages.users.tokens.description", Title: "API tokens", Description: "Manage personal API tokens.", Enabled: "users.enabled"},
		{Path: "/users/security", TitleKey: "pages.users.security.title", DescriptionKey: "pages.users.security.description", Title: "Security", Description: "Manage account security.", Enabled: "users.enabled"},
		{Path: "/users/security/2fa", TitleKey: "pages.users.security_2fa.title", DescriptionKey: "pages.users.security_2fa.description", Title: "Two-factor authentication", Description: "Manage two-factor authentication.", Enabled: "users.enabled"},
		{Path: "/users/security/recovery", TitleKey: "pages.users.security_recovery.title", DescriptionKey: "pages.users.security_recovery.description", Title: "Recovery keys", Description: "Manage recovery keys.", Enabled: "users.enabled"},
		{Path: "/users/notifications", TitleKey: "notifications.center.title", DescriptionKey: "notifications.center.description", Title: "Notifications", Description: "Review notifications for this account.", Enabled: "users.enabled"},
		{Path: "/server/" + admin, TitleKey: "pages.admin.dashboard.title", DescriptionKey: "pages.admin.dashboard.description", Title: "Administration", Description: "Manage the server."},
		{Path: "/server/" + admin + "/setup", TitleKey: "pages.admin.setup.title", DescriptionKey: "pages.admin.setup.description", Title: "Setup", Description: "Configure the server."},
		{Path: "/server/" + admin + "/admins", TitleKey: "pages.admin.users.title", DescriptionKey: "pages.admin.users.description", Title: "Administrators", Description: "Manage server administrator accounts."},
		{Path: "/server/" + admin + "/admins/invite", TitleKey: "pages.admin.users.title", DescriptionKey: "pages.admin.users.description", Title: "Administrator invitations", Description: "Create and revoke your administrator invitations."},
		{Path: "/server/" + admin + "/users/invites", TitleKey: "pages.admin.users.title", DescriptionKey: "pages.admin.users.description", Title: "User invitations", Description: "Create and revoke user invitations.", Enabled: "users.enabled"},
		{Path: "/server/" + admin + "/maintenance", TitleKey: "admin.maintenance.title", DescriptionKey: "admin.maintenance.title", Title: "Maintenance", Description: "Review startup recovery and service health."},
		{Path: "/server/" + admin + "/network/blocklists", TitleKey: "admin.network.blocklists_title", DescriptionKey: "admin.network.blocklists_description", Title: "Network blocklists", Description: "Manage network blocklist sources and request policy."},
		{Path: "/server/" + admin + "/network/geoip", TitleKey: "admin.network.geoip_title", DescriptionKey: "admin.network.geoip_title", Title: "GeoIP policy", Description: "Manage country restrictions and GeoIP databases."},
		{Path: "/server/" + admin + "/network", TitleKey: "admin.network_page.title", DescriptionKey: "admin.network_page.description", Title: "Network", Description: "Review listener status and configure trusted proxy handling."},
		{Path: "/server/" + admin + "/nodes", TitleKey: "admin.cluster_nodes.title", DescriptionKey: "admin.cluster_nodes.title", Title: "Cluster nodes", Description: "Review and manage cluster nodes."},
		{Path: "/server/" + admin + "/nodes/add", TitleKey: "admin.cluster_nodes.title", DescriptionKey: "admin.cluster_nodes.title", Title: "Add a cluster node", Description: "Generate a join token or join this node to a cluster."},
		{Path: "/server/" + admin + "/nodes/remove", TitleKey: "admin.cluster_nodes.title", DescriptionKey: "admin.cluster_nodes.title", Title: "Remove this node", Description: "Remove this node from its cluster."},
		{Path: "/server/" + admin + "/nodes/settings", TitleKey: "admin.cluster_nodes.title", DescriptionKey: "admin.cluster_nodes.title", Title: "Node settings", Description: "Manage this node's identity."},
		{Path: "/server/" + admin + "/nodes/{node}", TitleKey: "admin.cluster_nodes.title", DescriptionKey: "admin.cluster_nodes.title", Title: "Cluster node details", Description: "Review cluster node health and status."},
		{Path: "/server/" + admin + "/notifications", TitleKey: "notifications.center.title", DescriptionKey: "notifications.center.description", Title: "Notifications", Description: "Review server administrator notifications."},
		{Path: "/server/auth/invite/server/{token}", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "Accept administrator invitation", Description: "Accept a server administrator invitation."},
		{Path: "/server/auth/invite/user/{token}", TitleKey: "pages.auth.login.title", DescriptionKey: "pages.auth.login.description", Title: "Accept user invitation", Description: "Accept an account invitation.", Enabled: "users.enabled"},
		{Path: "/server/" + admin + "/settings", TitleKey: "pages.admin.settings.title", DescriptionKey: "pages.admin.settings.description", Title: "Settings", Description: "Manage server settings."},
		{Path: "/server/" + admin + "/branding", TitleKey: "pages.admin.branding.title", DescriptionKey: "pages.admin.branding.description", Title: "Branding", Description: "Manage the public name, description, and theme."},
		{Path: "/server/" + admin + "/privacy", TitleKey: "pages.admin.privacy.title", DescriptionKey: "pages.admin.privacy.description", Title: "Privacy", Description: "Manage consent and privacy behavior."},
		{Path: "/server/" + admin + "/compliance", TitleKey: "admin_compliance.title", DescriptionKey: "admin_compliance.description", Title: "Compliance", Description: "Review account data requests."},
		{Path: "/server/" + admin + "/updates", TitleKey: "pages.admin.updates.title", DescriptionKey: "pages.admin.updates.description", Title: "Updates", Description: "Review update policy and release channel."},
		{Path: "/server/" + admin + "/storage", TitleKey: "admin.shell.storage", DescriptionKey: "admin.storage.description", Title: "Storage", Description: "Review storage usage and queue garbage collection."},
		{Path: "/server/" + admin + "/email", TitleKey: "pages.admin.email.title", DescriptionKey: "pages.admin.email.description", Title: "Email and SMTP", Description: "Configure outgoing email delivery."},
		{Path: "/server/" + admin + "/email/templates", TitleKey: "admin.email_templates.title", DescriptionKey: "admin.email_templates.description", Title: "Email templates", Description: "Review and edit server email templates."},
		{Path: "/server/" + admin + "/email/templates/{name}", TitleKey: "admin.email_templates.title", DescriptionKey: "admin.email_templates.description", Title: "Edit email template", Description: "Edit and preview one server email template."},
		{Path: "/server/" + admin + "/backup", TitleKey: "admin.backup.title", DescriptionKey: "admin.backup.description", Title: "Backups", Description: "Create, verify, restore, and manage backup archives."},
		{Path: "/server/" + admin + "/info", TitleKey: "pages.admin.info.title", DescriptionKey: "pages.admin.info.description", Title: "Server information", Description: "Review the server version, runtime, environment, and dependencies."},
		{Path: "/server/" + admin + "/ssl", TitleKey: "pages.admin.ssl.title", DescriptionKey: "pages.admin.ssl.description", Title: "SSL/TLS", Description: "Manage HTTPS and certificates."},
		{Path: "/server/" + admin + "/security", TitleKey: "pages.admin.security.title", DescriptionKey: "pages.admin.security.description", Title: "Security", Description: "Manage server security."},
		{Path: "/server/" + admin + "/security/firewall", TitleKey: "pages.admin.security.title", DescriptionKey: "pages.admin.security.description", Title: "Firewall", Description: "Review active protections and related security controls."},
		{Path: "/server/" + admin + "/security/settings", TitleKey: "admin.security_settings.title", DescriptionKey: "admin.security_settings.description", Title: "Security settings", Description: "Configure server security controls."},
		{Path: "/server/" + admin + "/security/ratelimit", TitleKey: "admin.security_settings.ratelimit_title", DescriptionKey: "admin.security_settings.ratelimit_description", Title: "Rate limits", Description: "Configure request limits."},
		{Path: "/server/" + admin + "/security/auth", TitleKey: "pages.admin.security_auth.title", DescriptionKey: "pages.admin.security_auth.description", Title: "Authentication", Description: "Manage server authentication."},
		{Path: "/server/" + admin + "/security/auth/oidc", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "OIDC providers", Description: "Manage OpenID Connect providers."},
		{Path: "/server/" + admin + "/security/auth/oidc/new", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "Add OIDC provider", Description: "Configure an OpenID Connect provider."},
		{Path: "/server/" + admin + "/security/auth/oidc/{provider}", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "Edit OIDC provider", Description: "Review and edit an OpenID Connect provider."},
		{Path: "/server/" + admin + "/security/auth/ldap", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "LDAP providers", Description: "Manage LDAP providers."},
		{Path: "/server/" + admin + "/security/auth/ldap/new", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "Add LDAP provider", Description: "Configure an LDAP provider."},
		{Path: "/server/" + admin + "/security/auth/ldap/{provider}", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "Edit LDAP provider", Description: "Review and edit an LDAP provider."},
		{Path: "/server/" + admin + "/security/auth/saml", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "SAML providers", Description: "Manage SAML providers."},
		{Path: "/server/" + admin + "/security/auth/saml/new", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "Add SAML provider", Description: "Configure a SAML provider."},
		{Path: "/server/" + admin + "/security/auth/saml/{provider}", TitleKey: "admin.external_auth.title", DescriptionKey: "admin.external_auth.description", Title: "Edit SAML provider", Description: "Review and edit a SAML provider."},
		{Path: "/server/" + admin + "/announcements", TitleKey: "admin.web.announcements_title", DescriptionKey: "admin.web.announcements_title", Title: "Announcements", Description: "Manage public announcements."},
		{Path: "/server/" + admin + "/footer", TitleKey: "admin.web.footer_title", DescriptionKey: "admin.web.footer_description", Title: "Footer content", Description: "Manage sanitized footer content."},
		{Path: "/server/" + admin + "/pages", TitleKey: "admin.web.pages_title", DescriptionKey: "admin.web.pages_title", Title: "Public pages", Description: "Edit public page content."},
		{Path: "/server/" + admin + "/pages/about", TitleKey: "pages.about.title", DescriptionKey: "pages.about.description", Title: "About page", Description: "Edit the public about page."},
		{Path: "/server/" + admin + "/pages/privacy", TitleKey: "pages.privacy.title", DescriptionKey: "pages.privacy.description", Title: "Privacy page", Description: "Edit the public privacy page."},
		{Path: "/server/" + admin + "/pages/contact", TitleKey: "pages.contact.title", DescriptionKey: "pages.contact.description", Title: "Contact page", Description: "Edit contact form settings."},
		{Path: "/server/" + admin + "/pages/help", TitleKey: "pages.help.title", DescriptionKey: "pages.help.description", Title: "Help page", Description: "Edit the public help page."},
		{Path: "/server/" + admin + "/pages/terms", TitleKey: "pages.terms.title", DescriptionKey: "pages.terms.description", Title: "Terms page", Description: "Edit the public terms page."},
		{Path: "/server/" + admin + "/web", TitleKey: "admin.web.web_settings", DescriptionKey: "admin.web.web_settings", Title: "Web settings", Description: "Manage public web settings."},
		{Path: "/server/" + admin + "/web/robots", TitleKey: "admin.web.robots_title", DescriptionKey: "admin.web.robots_title", Title: "Robots policy", Description: "Manage the robots.txt policy."},
		{Path: "/server/" + admin + "/web/security", TitleKey: "admin.web.security_title", DescriptionKey: "admin.web.security_title", Title: "Security policy file", Description: "Manage security.txt settings."},
		{Path: "/server/" + admin + "/web/well-known", TitleKey: "admin.web.well_known_title", DescriptionKey: "admin.web.well_known_title", Title: "Well-known files", Description: "Review generated well-known entries."},
		{Path: "/server/" + admin + "/{username}/profile", TitleKey: "pages.admin.profile.title", DescriptionKey: "pages.admin.profile.description", Title: "Administrator profile", Description: "Manage an administrator profile."},
		{Path: "/server/" + admin + "/scheduler", TitleKey: "pages.admin.scheduler.title", DescriptionKey: "pages.admin.scheduler.description", Title: "Scheduler", Description: "Manage scheduled tasks."},
		{Path: "/server/" + admin + "/scheduler/{id}", TitleKey: "pages.admin.scheduler_task.title", DescriptionKey: "pages.admin.scheduler_task.description", Title: "Scheduled task", Description: "Review and manage a scheduled task."},
		{Path: "/server/" + admin + "/network/tor", TitleKey: "pages.admin.network_tor.title", DescriptionKey: "pages.admin.network_tor.description", Title: "Tor hidden service", Description: "Review and manage the Tor hidden service.", Enabled: "overlay.tor"},
		{Path: "/server/" + admin + "/network/i2p", TitleKey: "pages.admin.network_i2p.title", DescriptionKey: "pages.admin.network_i2p.description", Title: "I2P eepsite", Description: "Review and manage the I2P eepsite."},
		{Path: "/server/" + admin + "/security/tokens", TitleKey: "pages.admin.tokens.title", DescriptionKey: "pages.admin.tokens.description", Title: "Admin tokens", Description: "Manage administrator API tokens."},
		{Path: "/server/" + admin + "/security/blocked-ips", TitleKey: "admin.ip_security.blocked_title", DescriptionKey: "admin.ip_security.blocked_description", Title: "Blocked IP addresses", Description: "Review and manage runtime IP blocks."},
		{Path: "/server/" + admin + "/security/allowlist", TitleKey: "admin.ip_security.allowlist_title", DescriptionKey: "admin.ip_security.allowlist_description", Title: "IP allowlist", Description: "Manage trusted IP addresses and networks."},
		{Path: "/server/" + admin + "/security/locked-accounts", TitleKey: "admin.ip_security.locked_title", DescriptionKey: "admin.ip_security.locked_description", Title: "Locked accounts", Description: "Review active account lockouts."},
		{Path: "/server/" + admin + "/security/reports", TitleKey: "pages.admin.reports.title", DescriptionKey: "pages.admin.reports.description", Title: "Security reports", Description: "Review submitted security reports."},
		{Path: "/server/" + admin + "/security/policy", TitleKey: "admin.security_policy.title", DescriptionKey: "admin.security_policy.description", Title: "Security disclosure policy", Description: "Edit the public coordinated disclosure policy."},
		{Path: "/server/" + admin + "/security/reports/{tracking_id}", TitleKey: "pages.admin.report.title", DescriptionKey: "pages.admin.report.description", Title: "Security report", Description: "Review a submitted security report."},
		{Path: "/server/" + admin + "/security/keypair", TitleKey: "admin.security_keypair.title", DescriptionKey: "admin.security_keypair.description", Title: "Security keypair", Description: "Manage the security report encryption keypair."},
		{Path: "/server/" + admin + "/security/thanks", TitleKey: "admin.security_thanks.title", DescriptionKey: "admin.security_thanks.description", Title: "Security acknowledgments", Description: "Manage public security researcher acknowledgments."},
		{Path: "/server/" + admin + "/tracking", TitleKey: "admin.tracking.title", DescriptionKey: "admin.tracking.description", Title: "Tracking", Description: "Configure analytics and tracking providers."},
		{Path: "/server/" + admin + "/users", TitleKey: "pages.admin.users.title", DescriptionKey: "pages.admin.users.description", Title: "Users", Description: "Manage user accounts."},
		{Path: "/server/" + admin + "/moderation/users", TitleKey: "pages.admin.moderation.title", DescriptionKey: "pages.admin.moderation.description", Title: "User moderation", Description: "Review and moderate users."},
		{Path: "/server/" + admin + "/moderation/users/{id}", TitleKey: "pages.admin.moderation_user.title", DescriptionKey: "pages.admin.moderation_user.description", Title: "User moderation", Description: "Review and moderate a user."},
		{Path: "/server/" + admin + "/moderation/orgs", TitleKey: "admin.org_moderation.title", DescriptionKey: "admin.org_moderation.description", Title: "Organization moderation", Description: "Review and moderate organizations.", Enabled: "organizations.enabled", Order: 10006},
		{Path: "/server/" + admin + "/moderation/orgs/{slug}", TitleKey: "admin.org_moderation.detail_title", DescriptionKey: "admin.org_moderation.description", Title: "Organization details", Description: "Review one organization's moderation status.", Enabled: "organizations.enabled", Order: 10007},
		{Path: "/server/" + admin + "/moderation/orgs/new", TitleKey: "admin.org_moderation.create_title", DescriptionKey: "admin.org_moderation.description", Title: "Create organization", Description: "Create an organization as a server administrator.", Enabled: "organizations.creation.enabled", Order: 10008},
		{Path: "/server/" + admin + "/moderation/orgs/invites", TitleKey: "admin.org_moderation.invites_title", DescriptionKey: "admin.org_moderation.description", Title: "Organization creation codes", Description: "Issue and revoke one-time organization creation codes.", Enabled: "organizations.invites.enabled", Order: 10009},
		{Path: "/server/" + admin + "/orgs", TitleKey: "pages.admin.organizations.title", DescriptionKey: "pages.admin.organizations.description", Title: "Organizations", Description: "Review organizations.", Enabled: "organizations.enabled"},
		{Path: "/server/" + admin + "/orgs/registries", TitleKey: "pages.admin.registries.title", DescriptionKey: "pages.admin.registries.description", Title: "Registries", Description: "Review registries.", Enabled: "organizations.enabled"},
		{Path: "/server/" + admin + "/stats", TitleKey: "pages.admin.stats.title", DescriptionKey: "pages.admin.stats.description", Title: "System statistics", Description: "Review server statistics."},
		{Path: "/server/" + admin + "/metrics", TitleKey: "admin.shell.statistics", DescriptionKey: "admin.stats.description", Title: "Metrics dashboard", Description: "Review metrics endpoint availability and safe aggregate request statistics."},
		{Path: "/server/" + admin + "/url", TitleKey: "admin.url_detection.title", DescriptionKey: "admin.url_detection.description", Title: "URL Detection", Description: "Configure public URL detection and origin settings."},
		{Path: "/server/" + admin + "/logs", TitleKey: "pages.admin.logs.title", DescriptionKey: "pages.admin.logs.description", Title: "Logs", Description: "Review server logs."},
		{Path: "/server/" + admin + "/logs/audit", TitleKey: "pages.admin.logs_audit.title", DescriptionKey: "pages.admin.logs_audit.description", Title: "Audit log", Description: "Review security and administrator audit events."},
		{Path: "/server/" + admin + "/logs/{type}", TitleKey: "pages.admin.log_view.title", DescriptionKey: "pages.admin.log_view.description", Title: "Log viewer", Description: "Review filtered log entries."},
		{Path: "/server/" + admin + "/{username}/profile/security", TitleKey: "pages.admin.profile_security.title", DescriptionKey: "pages.admin.profile_security.description", Title: "Profile security", Description: "Manage administrator security."},
		{Path: "/server/" + admin + "/{username}/profile/security/totp/setup", TitleKey: "pages.admin.profile_security.title", DescriptionKey: "pages.admin.profile_security.description", Title: "Authenticator setup", Description: "Set up two-factor authentication for this administrator."},
		{Path: "/server/" + admin + "/{username}/profile/security/passkey/setup", TitleKey: "pages.admin.profile_security.title", DescriptionKey: "pages.admin.profile_security.description", Title: "Passkey setup", Description: "Set up a passkey for this administrator."},
		{Path: "/server/" + admin + "/{username}/preferences", TitleKey: "account_pages.preferences_title", DescriptionKey: "account_pages.preferences_description", Title: "Appearance preferences", Description: "Manage administrator appearance preferences."},
		{Path: "/server/" + admin + "/{username}/notifications", TitleKey: "notifications.center.title", DescriptionKey: "notifications.center.description", Title: "Notifications", Description: "Review notifications for this administrator."},
		{Path: "/server/" + admin + "/{username}/notifications/preferences", TitleKey: "admin.notifications.preferences.title", DescriptionKey: "admin.notifications.preferences.description", Title: "Notification preferences", Description: "Manage administrator notification delivery preferences."},
		{Path: "/{username}", TitleKey: "pages.users.vanity_profile.title", DescriptionKey: "pages.users.vanity_profile.description", Title: "User profile", Description: "View a public user profile."},
	} {
		if page.Order == 0 {
			page.Order = 100 + len(global.pages)
		}
		if _, exists := global.Page(page.Path); !exists {
			_ = global.Register(page)
		}
	}
	global.Compose(help)
	global.Compose(preferences)
	return global
}

func (r *PageRegistry) Register(page Page) bool {
	if r == nil || page.Path == "" || page.TitleKey == "" || page.DescriptionKey == "" || page.Title == "" || page.Description == "" || page.Order < 1 {
		return false
	}
	if page.Hub != "" {
		prefix := "/server/" + page.Hub + "/"
		if !strings.HasPrefix(page.Path, prefix) || strings.Contains(strings.TrimPrefix(page.Path, prefix), "/") {
			return false
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.pages[page.Path]; exists {
		return false
	}
	r.pages[page.Path] = page
	return true
}

// DeclaredPages returns all metadata declarations, including pages disabled by
// the current configuration, in stable path order.
func (r *PageRegistry) DeclaredPages() []Page {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	pages := make([]Page, 0, len(r.pages))
	children := append([]*PageRegistry(nil), r.children...)
	for _, page := range r.pages {
		pages = append(pages, page)
	}
	r.mu.RUnlock()
	for _, child := range children {
		pages = append(pages, child.DeclaredPages()...)
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].Path < pages[j].Path })
	return pages
}

// ValidateMetadata checks metadata completeness, unique page paths and order
// positions, and that every conditional page names a configured predicate.
func (r *PageRegistry) ValidateMetadata() error {
	if r == nil {
		return fmt.Errorf("page registry is nil")
	}
	pages := r.DeclaredPages()
	paths := make(map[string]bool, len(pages))
	orders := make(map[string]map[int]string)
	r.mu.RLock()
	conditions := make(map[string]bool, len(r.conditions))
	for name, enabled := range r.conditions {
		conditions[name] = enabled
	}
	r.mu.RUnlock()
	for _, page := range pages {
		if page.Path == "" || page.TitleKey == "" || page.DescriptionKey == "" || page.Title == "" || page.Description == "" || page.Order < 1 {
			return fmt.Errorf("page %q has incomplete metadata", page.Path)
		}
		if paths[page.Path] {
			return fmt.Errorf("page %q is registered more than once", page.Path)
		}
		paths[page.Path] = true
		if page.Enabled != "" {
			if _, configured := conditions[page.Enabled]; !configured {
				return fmt.Errorf("page %q uses unknown enable predicate %q", page.Path, page.Enabled)
			}
		}
		if orders[page.Hub] == nil {
			orders[page.Hub] = make(map[int]string)
		}
		if other, exists := orders[page.Hub][page.Order]; exists {
			return fmt.Errorf("pages %q and %q share order %d in hub %q", other, page.Path, page.Order, page.Hub)
		}
		orders[page.Hub][page.Order] = page.Path
	}
	return nil
}

func (r *PageRegistry) Compose(child *PageRegistry) {
	if r == nil || child == nil || r == child {
		return
	}
	r.mu.Lock()
	r.children = append(r.children, child)
	r.mu.Unlock()
}

func (r *PageRegistry) Page(path string) (Page, bool) {
	page, ok := r.DeclaredPage(path)
	if !ok {
		return Page{}, false
	}
	r.mu.RLock()
	enabled := page.Enabled == "" || r.conditions[page.Enabled]
	r.mu.RUnlock()
	if enabled {
		return page, true
	}
	return Page{}, false
}

func (r *PageRegistry) DeclaredPage(path string) (Page, bool) {
	if r == nil {
		return Page{}, false
	}
	r.mu.RLock()
	page, ok := r.pages[path]
	children := append([]*PageRegistry(nil), r.children...)
	r.mu.RUnlock()
	if ok {
		return page, true
	}
	for _, child := range children {
		if page, ok := child.DeclaredPage(path); ok {
			return page, true
		}
	}
	return Page{}, false
}

func (r *PageRegistry) Pages(hub string) []Page {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	pages := make([]Page, 0, len(r.pages))
	children := append([]*PageRegistry(nil), r.children...)
	for _, page := range r.pages {
		if (hub == "" || page.Hub == hub) && (page.Enabled == "" || r.conditions[page.Enabled]) {
			pages = append(pages, page)
		}
	}
	r.mu.RUnlock()
	for _, child := range children {
		pages = append(pages, child.Pages(hub)...)
	}
	sort.Slice(pages, func(i, j int) bool {
		if pages[i].Order == pages[j].Order {
			return pages[i].Path < pages[j].Path
		}
		return pages[i].Order < pages[j].Order
	})
	return pages
}

func (r *PageRegistry) SetConditions(conditions map[string]bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.conditions = make(map[string]bool, len(conditions))
	for key, value := range conditions {
		r.conditions[key] = value
	}
	children := append([]*PageRegistry(nil), r.children...)
	r.mu.Unlock()
	for _, child := range children {
		child.SetConditions(conditions)
	}
}

func (r *PageRegistry) SitemapExcluded(path string) bool {
	page, ok := r.Page(path)
	return ok && !page.IncludeInSitemap
}

func (r *PageRegistry) SitemapPages() []Page {
	pages := r.Pages("")
	result := pages[:0]
	for _, page := range pages {
		if page.IncludeInSitemap {
			result = append(result, page)
		}
	}
	return result
}

type RouteRegistry struct {
	mu         sync.RWMutex
	routes     []Route
	active     []Route
	conditions map[string]bool
	pages      *PageRegistry
	adminPath  string
}

func NewRouteRegistry(conditions map[string]bool, adminPath ...string) *RouteRegistry {
	copy := make(map[string]bool, len(conditions))
	for name, enabled := range conditions {
		copy[name] = enabled
	}
	if _, exists := copy["organizations.enabled"]; !exists {
		copy["organizations.enabled"] = false
	}
	if _, exists := copy["organizations.creation.enabled"]; !exists {
		copy["organizations.creation.enabled"] = false
	}
	if _, exists := copy["organizations.invites.enabled"]; !exists {
		copy["organizations.invites.enabled"] = false
	}
	if _, exists := copy["organizations.user_creation.enabled"]; !exists {
		copy["organizations.user_creation.enabled"] = false
	}
	for _, condition := range []string{"auth.external.enabled", "auth.ldap.enabled", "auth.oidc.enabled", "auth.saml.enabled"} {
		if _, exists := copy[condition]; !exists {
			copy[condition] = false
		}
	}
	if _, exists := copy["users.enabled"]; !exists {
		copy["users.enabled"] = false
	}
	if _, exists := copy["healthz.root.enabled"]; !exists {
		copy["healthz.root.enabled"] = false
	}
	pages := NewDefaultPageRegistry(adminPath...)
	pages.SetConditions(copy)
	admin := "administration"
	if len(adminPath) > 0 && adminPath[0] != "" {
		admin = adminPath[0]
	}
	return &RouteRegistry{conditions: copy, pages: pages, adminPath: admin}
}

func (r *RouteRegistry) Pages() *PageRegistry {
	if r == nil {
		return nil
	}
	return r.pages
}

func (r *RouteRegistry) IsMountedWhenEnabled(condition string) bool {
	if r == nil {
		return false
	}
	return condition == "" || r.conditions[condition]
}

func (r *RouteRegistry) Routes() []Route {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Route(nil), r.active...)
}

func (r *RouteRegistry) Declarations() []Route {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Route(nil), r.routes...)
}

func (r *RouteRegistry) ValidatePageRoutes() error {
	if r == nil {
		return fmt.Errorf("route registry is nil")
	}
	if err := r.pages.ValidateMetadata(); err != nil {
		return err
	}
	activePages := make(map[string]bool)
	missingPages := make([]string, 0)
	for _, declaration := range r.Routes() {
		if declaration.Method != http.MethodGet || declaration.Kind != KindPage {
			continue
		}
		if declaration.Page == nil {
			missingPages = append(missingPages, declaration.Path)
			continue
		}
		if declaration.Page != nil {
			activePages[declaration.Path] = true
		}
	}
	if len(missingPages) > 0 {
		sort.Strings(missingPages)
		return fmt.Errorf("rendered pages have no metadata declarations: %s", strings.Join(missingPages, ", "))
	}
	for _, page := range r.pages.Pages("") {
		if !activePages[page.Path] {
			return fmt.Errorf("registered page %q has no mounted GET PAGE route", page.Path)
		}
	}
	return nil
}

func (r *RouteRegistry) Add(router chi.Router, route Route) bool {
	if r == nil || router == nil || route.Handler == nil {
		return false
	}
	if route.Kind == "" {
		route.Kind = Classify(route.Path)
	}
	if route.Kind == KindAPI && route.OperationID == "" && route.Method != "ALL" {
		route.OperationID = OperationID(route.Method, route.Path)
	}
	if route.Method == http.MethodGet {
		page, ok := r.pages.DeclaredPage(route.Path)
		if ok {
			route.Page = &page
			if route.MountedWhen == "" {
				route.MountedWhen = page.Enabled
			}
		}
	}
	if route.Kind == KindInternal {
		route.Internal = true
		route.Auth = "service"
		route.Listed = false
	}
	if route.Kind == KindAPI {
		adminPrefix := "/server/" + r.adminPath
		if strings.HasSuffix(route.Path, "/notifications/ws") {
			route.Auth = "bearer"
		} else if strings.Contains(route.Path, adminPrefix) {
			route.Auth = "operator"
		}
		if !route.Internal {
			route.Listed = true
		}
	}
	r.mu.Lock()
	r.routes = append(r.routes, route)
	if route.MountedWhen != "" && !r.conditions[route.MountedWhen] {
		r.mu.Unlock()
		if route.Method == http.MethodGet {
			headRoute := route
			headRoute.Method = http.MethodHead
			headRoute.Summary = http.MethodHead + " " + route.Path
			headRoute.OperationID = ""
			headRoute.Handler = headOnlyHandler(route.Handler)
			headRoute.mount = nil
			headRoute.mountPath = route.mountPath
			r.Add(router, headRoute)
		}
		return false
	}
	r.active = append(r.active, route)
	r.mu.Unlock()
	mountPath := route.mountPath
	if mountPath == "" {
		mountPath = route.Path
	}
	if route.mount != nil {
		route.mount()
	} else if route.Method == "ALL" {
		router.Handle(mountPath, route.Handler)
	} else {
		router.Method(route.Method, mountPath, route.Handler)
	}
	if route.Method == http.MethodGet {
		headRoute := route
		headRoute.Method = http.MethodHead
		headRoute.Summary = http.MethodHead + " " + route.Path
		headRoute.OperationID = ""
		headRoute.Handler = headOnlyHandler(route.Handler)
		headRoute.mount = nil
		headRoute.mountPath = mountPath
		r.Add(router, headRoute)
	}
	return true
}

type headResponseWriter struct{ http.ResponseWriter }

func (w headResponseWriter) Write(body []byte) (int, error) { return len(body), nil }

func headOnlyHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		next.ServeHTTP(headResponseWriter{ResponseWriter: w}, request)
	})
}

func (r *RouteRegistry) hasRoute(method, path string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, declaration := range r.active {
		if declaration.Method == method && declaration.Path == path {
			return true
		}
	}
	return false
}

// SetAPIContract attaches the typed request and response shape and URL
// parameters to an already mounted API route without changing its handler.
func (r *RouteRegistry) SetAPIContract(method, path string, response any, queryParameters ...Parameter) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	updated := false
	for index := range r.routes {
		if strings.EqualFold(r.routes[index].Method, method) && r.routes[index].Path == path {
			r.routes[index].Response = response
			r.routes[index].QueryParameters = append([]Parameter(nil), queryParameters...)
			updated = true
		}
	}
	for index := range r.active {
		if strings.EqualFold(r.active[index].Method, method) && r.active[index].Path == path {
			r.active[index].Response = response
			r.active[index].QueryParameters = append([]Parameter(nil), queryParameters...)
		}
	}
	return updated
}

func (r *RouteRegistry) SetAPIRequestContract(method, path string, request, response any, queryParameters ...Parameter) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	updated := false
	for index := range r.routes {
		if strings.EqualFold(r.routes[index].Method, method) && r.routes[index].Path == path {
			r.routes[index].Request = request
			r.routes[index].Response = response
			r.routes[index].QueryParameters = append([]Parameter(nil), queryParameters...)
			updated = true
		}
	}
	return updated
}

// SetAPIAuth changes the documented auth class for an existing API endpoint.
func (r *RouteRegistry) SetAPIAuth(method, path, auth string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	updated := false
	for index := range r.routes {
		if strings.EqualFold(r.routes[index].Method, method) && r.routes[index].Path == path {
			r.routes[index].Auth = auth
			updated = true
		}
	}
	for index := range r.active {
		if strings.EqualFold(r.active[index].Method, method) && r.active[index].Path == path {
			r.active[index].Auth = auth
		}
	}
	return updated
}

func Classify(path string) Kind {
	resourcePath := path
	path = strings.TrimSuffix(path, ".txt")
	if isAdminMetricsDashboardPath(path) {
		return KindPage
	}
	if path == "/server/preferences/sync/import" {
		return KindInternal
	}
	if path == "/mcp" {
		return KindAPI
	}
	if strings.HasPrefix(path, "/api/") {
		if path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") || strings.Contains(path, "/server/metrics") {
			return KindInternal
		}
		return KindAPI
	}
	if strings.Contains(path, "/security/auth/saml/") && strings.HasSuffix(path, "/metadata") {
		return KindDownload
	}
	if strings.HasPrefix(path, "/locales/") && strings.HasSuffix(path, ".json") {
		return KindDownload
	}
	if strings.HasPrefix(path, "/users/data/export/") {
		return KindDownload
	}
	if strings.HasPrefix(path, "/orgs/") && strings.Contains(path, "/security/audit/export/") {
		return KindDownload
	}
	if strings.HasPrefix(path, "/server/") && (strings.HasSuffix(path, "/download") || strings.HasSuffix(path, "/export") || strings.Contains(path, "/compliance/breaches/") && strings.HasSuffix(path, "/report") || strings.Contains(path, "/compliance/report/")) {
		return KindDownload
	}
	if strings.HasSuffix(path, "/ws") {
		if strings.HasPrefix(path, "/api/") {
			return KindAPI
		}
		return KindInternal
	}
	if path == "/metrics" || path == "/api/metrics" || strings.HasSuffix(path, "/metrics") || strings.Contains(path, "/metrics/") || strings.HasPrefix(path, "/debug/") || strings.HasPrefix(path, "/tor/") {
		return KindInternal
	}
	if resourcePath == "/server" || resourcePath == "/favicon.ico" || strings.HasPrefix(resourcePath, "/.well-known/") || resourcePath == "/1.0" || strings.HasPrefix(resourcePath, "/1.0/") || strings.HasPrefix(resourcePath, "/streams/") || strings.HasPrefix(resourcePath, "/v2/") || strings.HasPrefix(resourcePath, "/static/") || strings.HasPrefix(resourcePath, "/uploads/") || resourcePath == "/feed.xml" || resourcePath == "/llms.txt" || resourcePath == "/manifest.json" || resourcePath == "/robots.txt" || resourcePath == "/rss.xml" || resourcePath == "/sitemap.xml" || resourcePath == "/sw.js" {
		return KindInternal
	}
	return KindPage
}

func isAdminMetricsDashboardPath(path string) bool {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	return len(segments) == 3 && segments[0] == "server" && segments[2] == "metrics"
}

func MountedCondition(path string) string {
	if strings.Contains(path, "/server/auth/external/username") {
		return "auth.external.enabled"
	}
	if strings.Contains(path, "/server/auth/oidc") {
		return "auth.oidc.enabled"
	}
	if strings.Contains(path, "/server/auth/ldap") {
		return "auth.ldap.enabled"
	}
	if strings.Contains(path, "/server/auth/saml") {
		return "auth.saml.enabled"
	}
	if path == "/users" || strings.HasPrefix(path, "/users/") {
		return "users.enabled"
	}
	if path == "/orgs" || strings.HasSuffix(path, "/orgs") || strings.Contains(path, "/orgs/") || strings.Contains(path, "/organizations/") || strings.HasSuffix(path, "/organizations") {
		return "organizations.enabled"
	}
	if path == "/healthz" {
		return "healthz.root.enabled"
	}
	if path == "/metrics" || strings.HasPrefix(path, "/metrics/") {
		return "metrics.root.enabled"
	}
	if strings.HasPrefix(path, "/debug/") {
		return "debug.enabled"
	}
	return ""
}

type Registrar struct {
	registry *RouteRegistry
	router   chi.Router
	prefix   string
	auth     string
}

func Wrap(registry *RouteRegistry, router chi.Router) *Registrar {
	return &Registrar{registry: registry, router: router}
}

func (r *Registrar) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.router.ServeHTTP(w, req) }
func (r *Registrar) Routes() []chi.Route                                { return r.router.Routes() }
func (r *Registrar) Middlewares() chi.Middlewares                       { return r.router.Middlewares() }
func (r *Registrar) Match(ctx *chi.Context, method, path string) bool {
	return r.router.Match(ctx, method, path)
}
func (r *Registrar) Use(m ...func(http.Handler) http.Handler) { r.router.Use(m...) }
func (r *Registrar) NotFound(h http.HandlerFunc)              { r.router.NotFound(h) }
func (r *Registrar) MethodNotAllowed(h http.HandlerFunc)      { r.router.MethodNotAllowed(h) }
func (r *Registrar) With(m ...func(http.Handler) http.Handler) chi.Router {
	return &Registrar{registry: r.registry, router: r.router.With(m...), prefix: r.prefix, auth: r.auth}
}

// WithAuth attaches the documented authentication class to routes registered
// through this router scope.
func (r *Registrar) WithAuth(auth string) chi.Router {
	return &Registrar{registry: r.registry, router: r.router, prefix: r.prefix, auth: auth}
}
func (r *Registrar) Group(fn func(chi.Router)) chi.Router {
	r.router.Group(func(child chi.Router) {
		fn(&Registrar{registry: r.registry, router: child, prefix: r.prefix, auth: r.auth})
	})
	return r
}
func (r *Registrar) Route(path string, fn func(chi.Router)) chi.Router {
	prefix := join(r.prefix, path)
	r.router.Route(path, func(child chi.Router) {
		fn(&Registrar{registry: r.registry, router: child, prefix: prefix, auth: r.auth})
	})
	return r
}
func (r *Registrar) Mount(path string, h http.Handler) {
	fullPath := join(r.prefix, strings.TrimSuffix(path, "/")) + "/*"
	r.registry.Add(r.router, Route{Method: "ALL", Path: fullPath, Kind: Classify(fullPath), Summary: "Mounted handler " + fullPath, Handler: h, mount: func() { r.router.Mount(path, h) }})
}
func (r *Registrar) Handle(path string, h http.Handler)                 { r.mount("*", path, h) }
func (r *Registrar) HandleFunc(path string, h http.HandlerFunc)         { r.Handle(path, h) }
func (r *Registrar) Method(method, path string, h http.Handler)         { r.mount(method, path, h) }
func (r *Registrar) MethodFunc(method, path string, h http.HandlerFunc) { r.Method(method, path, h) }
func (r *Registrar) Connect(path string, h http.HandlerFunc)            { r.Method(http.MethodConnect, path, h) }
func (r *Registrar) Delete(path string, h http.HandlerFunc)             { r.Method(http.MethodDelete, path, h) }
func (r *Registrar) Get(path string, h http.HandlerFunc) {
	fullPath := join(r.prefix, path)
	auth := r.auth
	if auth == "" && Classify(fullPath) == KindAPI {
		auth = "none"
	}
	declaration := Route{Method: http.MethodGet, Path: fullPath, Kind: Classify(fullPath), OperationID: OperationID(http.MethodGet, fullPath), Summary: http.MethodGet + " " + fullPath, Auth: auth, MountedWhen: MountedCondition(fullPath), Handler: h, mountPath: path}
	r.registry.Add(r.router, declaration)
}
func (r *Registrar) Head(path string, h http.HandlerFunc) {
	fullPath := join(r.prefix, path)
	if r.registry.hasRoute(http.MethodHead, fullPath) {
		return
	}
	r.Method(http.MethodHead, path, h)
}
func (r *Registrar) Options(path string, h http.HandlerFunc) { r.Method(http.MethodOptions, path, h) }
func (r *Registrar) Patch(path string, h http.HandlerFunc)   { r.Method(http.MethodPatch, path, h) }
func (r *Registrar) Post(path string, h http.HandlerFunc)    { r.Method(http.MethodPost, path, h) }
func (r *Registrar) Put(path string, h http.HandlerFunc)     { r.Method(http.MethodPut, path, h) }
func (r *Registrar) Trace(path string, h http.HandlerFunc)   { r.Method(http.MethodTrace, path, h) }

func (r *Registrar) mount(method, path string, h http.Handler) {
	fullPath := join(r.prefix, path)
	if method == "*" {
		r.registry.Add(r.router, Route{Method: "ALL", Path: fullPath, Kind: Classify(fullPath), Summary: "All methods " + fullPath, Handler: h, mountPath: path})
		return
	}
	auth := r.auth
	if auth == "" && Classify(fullPath) == KindAPI {
		auth = "none"
	}
	r.registry.Add(r.router, Route{Method: method, Path: fullPath, Kind: Classify(fullPath), OperationID: OperationID(method, fullPath), Summary: method + " " + fullPath, Auth: auth, MountedWhen: MountedCondition(fullPath), Handler: h, mountPath: path})
}

func join(prefix, path string) string {
	if prefix == "" {
		return path
	}
	return strings.TrimSuffix(prefix, "/") + "/" + strings.TrimPrefix(path, "/")
}

func OperationID(method, path string) string {
	trailingSlash := strings.HasSuffix(path, "/") && path != "/"
	var words []string
	words = append(words, strings.ToLower(method))
	for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			segment = "by-" + strings.Trim(segment, "{}")
		}
		words = append(words, segment)
	}
	var result strings.Builder
	upper := false
	for _, character := range strings.Join(words, "-") {
		if !unicode.IsLetter(character) && !unicode.IsDigit(character) {
			upper = true
			continue
		}
		if result.Len() == 0 {
			result.WriteRune(unicode.ToLower(character))
			upper = false
			continue
		}
		if upper {
			result.WriteRune(unicode.ToUpper(character))
			upper = false
		} else {
			result.WriteRune(character)
		}
	}
	if trailingSlash {
		result.WriteString("Slash")
	}
	return result.String()
}
