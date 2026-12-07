package handler

import (
	"net/http"

	"github.com/webappsgo/casreg/src/config"
)

const mcpProjectDescription = "casreg is a self-hosted public-first OCI and Incus image registry. Use the versioned API tools to discover public registries, repositories, image tags, and platform metadata; authenticated tools manage resources allowed by the caller's existing token. OCI pulls use Docker Registry HTTP API V2, while Incus images are discovered and transferred through Incus and simplestreams endpoints."

type mcpHelpPayload struct {
	Enabled bool              `json:"enabled"`
	URL     string            `json:"url"`
	Aliases []string          `json:"aliases"`
	Auth    map[string]string `json:"auth"`
	Tools   []mcpHelpTool     `json:"tools"`
	Project string            `json:"project"`
}

type mcpHelpTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func buildMCPHelpPayload(pages *PublicPages, cfg *config.Config, registry *APIOperationRegistry, r *http.Request) mcpHelpPayload {
	base := pages.buildURL(r, "")
	versioned := "/api/" + cfg.Server.APIVersion + "/server/mcp"
	tools := mcpTools(registry, mcpIdentity{Kind: "user", Scopes: []string{"read"}}, cfg.Server.AdminPath)
	publicTools := make([]mcpHelpTool, 0, len(tools))
	for _, item := range tools {
		name, _ := item["name"].(string)
		description, _ := item["description"].(string)
		publicTools = append(publicTools, mcpHelpTool{Name: name, Description: description})
	}
	return mcpHelpPayload{
		Enabled: true,
		URL:     base + versioned,
		Aliases: []string{base + "/api/mcp", base + "/mcp"},
		Auth:    map[string]string{"scheme": "Bearer"},
		Tools:   publicTools,
		Project: mcpProjectDescription,
	}
}

// MCPHelpAPI returns the machine-readable help data used by the HTML page.
func MCPHelpAPI(pages *PublicPages, cfg *config.Config, registry *APIOperationRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeSuccess(w, r, http.StatusOK, buildMCPHelpPayload(pages, cfg, registry, r))
	}
}

// MCPHelpPage renders connection details and the live read-scoped MCP tool list.
func MCPHelpPage(pages *PublicPages, cfg *config.Config, registry *APIOperationRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		payload := buildMCPHelpPayload(pages, cfg, registry, r)
		name := pages.applicationName()
		items := make([]publicPageItem, 0, len(payload.Tools))
		for _, tool := range payload.Tools {
			items = append(items, publicPageItem{Title: tool.Name, Body: tool.Description})
		}
		pages.render(w, r, publicPageData{
			Mode: "mcp-help", Title: "Connect an assistant", Description: "Connect an MCP client to " + name + " using an existing API token.",
			Canonical: pages.buildURL(r, "/server/help/mcp"), Robots: "index,follow",
			MCPURL: payload.URL, MCPAliases: payload.Aliases, MCPTools: items, MCPProject: payload.Project,
		})
	}
}
