package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/app"
	"github.com/webappsgo/casreg/src/config"
	publicgraphql "github.com/webappsgo/casreg/src/graphql"
	"github.com/webappsgo/casreg/src/route"
	"github.com/webappsgo/casreg/src/server/metrics"
)

func main() {
	cfg, err := config.LoadFromDir("")
	if err != nil {
		fail(err)
	}
	cfg.Version = "snapshot"
	exporter := metrics.NewExporter(cfg.Version, cfg.CommitID, cfg.BuildEpoch, time.Now(), nil, cfg)
	_, operations, err := app.NewRouterWithAPIOperations(cfg, nil, nil, metrics.NewStats(), exporter, time.Now())
	if err != nil {
		fail(err)
	}
	idea, err := os.ReadFile("IDEA.md")
	if err != nil {
		fail(err)
	}
	expected, err := ideaAPIRoutes(string(idea), cfg.Server.APIVersion, cfg.Server.AdminPath)
	if err != nil {
		fail(err)
	}
	template, err := os.ReadFile("AI.md")
	if err != nil {
		fail(err)
	}
	spec, err := os.ReadFile("SPEC.md")
	if err != nil {
		fail(err)
	}
	templateRoutes, err := tableAPIRoutesForProject(string(template), cfg.Server.APIVersion, cfg.Server.AdminPath, enabledOptionalParts(string(spec)), string(idea))
	if err != nil {
		fail(err)
	}
	for route := range templateRoutes {
		expected[route] = struct{}{}
	}
	graphqlFields, err := ideaGraphQLFields(string(idea))
	if err != nil {
		fail(err)
	}
	graphqlSchema, err := publicgraphql.NewSchema(nil)
	if err != nil {
		fail(err)
	}
	declaredGraphQLFields := graphqlSchema.QueryType().Fields()
	var missingGraphQLFields []string
	for _, field := range graphqlFields {
		if _, exists := declaredGraphQLFields[field]; !exists {
			missingGraphQLFields = append(missingGraphQLFields, field)
		}
	}
	openAPIDocument := operations.OpenAPI("casreg", "snapshot", "")
	openAPIRoutes := openAPIRoutesFromDocument(openAPIDocument)
	var missingOpenAPI, extraOpenAPI []string
	for _, operation := range operations.Operations() {
		key := routeKey(operation.Method, operation.Path)
		if operation.Listed && !operation.Internal {
			if _, exists := openAPIRoutes[key]; !exists {
				missingOpenAPI = append(missingOpenAPI, key)
			}
		}
	}
	for key := range openAPIRoutes {
		if _, exists := expected[key]; !exists {
			extraOpenAPI = append(extraOpenAPI, key)
		}
	}
	expectedPage := make(map[string]struct{})
	pageConditions := map[string]bool{
		"debug.enabled":         cfg.Server.Debug,
		"metrics.enabled":       cfg.Server.Metrics.Enabled,
		"users.enabled":         cfg.Users.Enabled,
		"organizations.enabled": cfg.Users.Enabled && cfg.Organizations.Enabled,
		"overlay.tor":           false,
		"auth.oidc.enabled":     enabledOIDC(cfg),
		"auth.ldap.enabled":     enabledLDAP(cfg),
		"auth.saml.enabled":     enabledSAML(cfg),
		"auth.external.enabled": enabledOIDC(cfg) || enabledLDAP(cfg) || enabledSAML(cfg),
		"acme.http01.enabled":   cfg.Server.LetsEncrypt.Enabled && cfg.Server.LetsEncrypt.Challenge == "http-01",
	}
	pageExpected, err := pageRouteInventoriesForProject(string(template), string(idea), cfg.Server.AdminPath, enabledOptionalParts(string(spec)), pageConditions)
	if err != nil {
		fail(err)
	}
	for route := range pageExpected {
		expectedPage[route] = struct{}{}
	}
	expectedPageRegistry := pageRegistryInventoriesForProject(expectedPage)
	var missing, extra []string
	routerRoutes := make(map[string]struct{})
	routerPages := make(map[string]struct{})
	routerPageRegistry := make(map[string]struct{})
	for _, declaration := range operations.RouteDeclarations() {
		declarationKey := routeKey(strings.ToUpper(declaration.Method), declaration.Path)
		_, internalExpected := expectedPage[declarationKey]
		if isPageInventoryPath(declaration.Path) && declaration.Method != "OPTIONS" && declaration.Method != "ALL" && (declaration.Kind != route.KindInternal || internalExpected) {
			routerPages[declarationKey] = struct{}{}
			if declaration.Method == "GET" && declaration.Kind == route.KindPage && declaration.Page != nil {
				routerPageRegistry[routeKey("GET", declaration.Path)] = struct{}{}
			}
		}
		if declaration.Kind != route.KindAPI || declaration.Method == "OPTIONS" || declaration.Method == "ALL" || strings.Contains(declaration.Path, "*") {
			continue
		}
		routerRoutes[routeKey(strings.ToUpper(declaration.Method), declaration.Path)] = struct{}{}
	}
	for route := range expected {
		if _, exists := routerRoutes[route]; !exists {
			missing = append(missing, "router: "+route)
		}
	}
	for route := range routerRoutes {
		if _, exists := expected[route]; !exists {
			extra = append(extra, "router: "+route)
		}
	}
	var missingPages, extraPages []string
	for route := range expectedPage {
		if _, exists := routerPages[route]; !exists {
			missingPages = append(missingPages, "router page: "+route)
		}
	}
	for route := range routerPages {
		if _, exists := expectedPage[route]; !exists {
			extraPages = append(extraPages, "router page: "+route)
		}
	}
	var missingRegistry, extraRegistry []string
	for page := range expectedPageRegistry {
		if _, exists := routerPageRegistry[page]; !exists {
			missingRegistry = append(missingRegistry, "page registry: "+page)
		}
	}
	for page := range routerPageRegistry {
		if _, exists := expectedPageRegistry[page]; !exists {
			extraRegistry = append(extraRegistry, "page registry: "+page)
		}
	}
	if len(missing)+len(extra)+len(missingPages)+len(extraPages)+len(missingRegistry)+len(extraRegistry)+len(missingGraphQLFields)+len(missingOpenAPI)+len(extraOpenAPI) > 0 {
		sort.Strings(missing)
		sort.Strings(extra)
		sort.Strings(missingPages)
		sort.Strings(extraPages)
		sort.Strings(missingRegistry)
		sort.Strings(extraRegistry)
		sort.Strings(missingGraphQLFields)
		sort.Strings(missingOpenAPI)
		sort.Strings(extraOpenAPI)
		for _, route := range missing {
			fmt.Fprintln(os.Stderr, "API route missing from router:", route)
		}
		for _, route := range extra {
			fmt.Fprintln(os.Stderr, "Router API route missing from inventory:", route)
		}
		for _, route := range missingPages {
			fmt.Fprintln(os.Stderr, "Page route missing from router:", route)
		}
		for _, route := range extraPages {
			fmt.Fprintln(os.Stderr, "Router page route missing from inventory:", route)
		}
		for _, page := range missingRegistry {
			fmt.Fprintln(os.Stderr, "Rendered page missing from PageRegistry:", page)
		}
		for _, page := range extraRegistry {
			fmt.Fprintln(os.Stderr, "PageRegistry page missing from inventory:", page)
		}
		for _, field := range missingGraphQLFields {
			fmt.Fprintln(os.Stderr, "IDEA.md GraphQL field missing from schema:", field)
		}
		for _, route := range missingOpenAPI {
			fmt.Fprintln(os.Stderr, "OpenAPI route missing from generated document:", route)
		}
		for _, route := range extraOpenAPI {
			fmt.Fprintln(os.Stderr, "OpenAPI route missing from inventory:", route)
		}
		os.Exit(1)
	}
}

func openAPIRoutesFromDocument(document map[string]any) map[string]struct{} {
	routes := make(map[string]struct{})
	paths, _ := document["paths"].(map[string]map[string]any)
	for path, pathItem := range paths {
		for method := range pathItem {
			switch strings.ToUpper(method) {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD":
				routes[routeKey(strings.ToUpper(method), path)] = struct{}{}
			}
		}
	}
	return routes
}

func ideaGraphQLFields(contents string) ([]string, error) {
	start := strings.Index(contents, "### API routes")
	if start < 0 {
		return nil, fmt.Errorf("IDEA.md has no ### API routes subsection")
	}
	lines := strings.Split(contents[start:], "\n")
	columns := map[string]int{}
	var fields []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			break
		}
		if !strings.HasPrefix(trimmed, "|") {
			columns = map[string]int{}
			continue
		}
		cells := splitTableRow(trimmed)
		if len(columns) == 0 {
			for index, cell := range cells {
				if strings.EqualFold(strings.TrimSpace(cell), "GraphQL field") {
					columns["field"] = index
				}
				if strings.EqualFold(strings.TrimSpace(cell), "method") {
					columns["method"] = index
				}
			}
			continue
		}
		if strings.Trim(trimmed, "| -:") == "" {
			continue
		}
		fieldIndex, hasField := columns["field"]
		methodIndex, hasMethod := columns["method"]
		if !hasField || !hasMethod || len(cells) <= fieldIndex || len(cells) <= methodIndex {
			continue
		}
		method := strings.Trim(strings.TrimSpace(cells[methodIndex]), "`")
		field := strings.Trim(strings.TrimSpace(cells[fieldIndex]), "`")
		if method == "GET" && field != "" && field != "-" && !isGraphQLSkipReason(field) {
			fields = append(fields, field)
		}
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("IDEA.md API routes inventory has no GraphQL field declarations")
	}
	sort.Strings(fields)
	return fields, nil
}

func isGraphQLSkipReason(value string) bool {
	switch value {
	case "Authenticated", "Binary", "service", "Internal", "Transport", "Cookie write", "Personalized", "Redirect", "Document", "Compatibility", "Stateful":
		return true
	default:
		return false
	}
}

func pageRouteInventoriesForProject(template, idea, adminPath string, activeParts map[int]bool, conditions ...map[string]bool) (map[string]struct{}, error) {
	if !strings.Contains(idea, "### Page routes") {
		return nil, fmt.Errorf("IDEA.md has no ### Page routes subsection")
	}
	project, err := ideaPageRoutes(idea, adminPath)
	if err != nil {
		return nil, err
	}
	var enabled map[string]bool
	if len(conditions) > 0 {
		enabled = conditions[0]
	}
	for route := range templatePageRoutesForProject(template, adminPath, activeParts, idea, enabled) {
		project[route] = struct{}{}
	}
	for route := range templateMethodlessPageRoutesForProject(template, adminPath, activeParts, idea, enabled) {
		project[route] = struct{}{}
	}
	return project, nil
}

func pageRegistryInventoriesForProject(routes map[string]struct{}) map[string]struct{} {
	pages := make(map[string]struct{})
	for routeKeyValue := range routes {
		method, path, ok := strings.Cut(routeKeyValue, " ")
		if !ok || method != "GET" || !isPageInventoryPath(path) || route.Classify(path) != route.KindPage || path == "/server/preferences/sync/import" {
			continue
		}
		pages[routeKey("GET", path)] = struct{}{}
	}
	return pages
}

func isPageInventoryPath(path string) bool {
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return false
	}
	kind := route.Classify(path)
	return kind != route.KindAPI
}

func ideaPageRoutes(contents, adminPath string) (map[string]struct{}, error) {
	lines := strings.Split(contents, "\n")
	section := -1
	for index, line := range lines {
		if strings.TrimSpace(line) == "### Page routes" {
			section = index + 1
			break
		}
	}
	if section < 0 {
		return nil, fmt.Errorf("IDEA.md has no ### Page routes subsection")
	}
	columns := map[string]int{}
	var table bool
	routes := make(map[string]struct{})
	for _, line := range lines[section:] {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") || strings.HasPrefix(trimmed, "## ") {
			break
		}
		if !strings.HasPrefix(trimmed, "|") {
			columns, table = map[string]int{}, false
			continue
		}
		cells := splitTableRow(trimmed)
		if !table {
			for index, cell := range cells {
				switch strings.TrimSpace(cell) {
				case "Path":
					columns["path"] = index
				case "Method":
					columns["method"] = index
				case "Description":
					columns["description"] = index
				}
			}
			_, hasPath := columns["path"]
			_, hasMethod := columns["method"]
			_, hasDescription := columns["description"]
			table = hasPath && hasMethod && hasDescription
			continue
		}
		if len(cells) == 0 || strings.Trim(cells[0], " -:") == "" {
			continue
		}
		maxColumn := columns["path"]
		for _, name := range []string{"method", "description"} {
			if columns[name] > maxColumn {
				maxColumn = columns[name]
			}
		}
		if len(cells) <= maxColumn {
			return nil, fmt.Errorf("malformed IDEA.md page route row: %q", line)
		}
		pathCell := strings.TrimSpace(cells[columns["path"]])
		path, ok := exactBacktickedPath(pathCell)
		methodCell := strings.Trim(strings.TrimSpace(cells[columns["method"]]), "`")
		if !ok || !strings.HasPrefix(path, "/") || methodCell == "" || strings.TrimSpace(cells[columns["description"]]) == "" {
			return nil, fmt.Errorf("invalid IDEA.md page route row: %q", line)
		}
		path = strings.ReplaceAll(path, "{admin_path}", adminPath)
		path = strings.SplitN(path, "?", 2)[0]
		methods, err := parseRouteMethods(methodCell, path)
		if err != nil {
			return nil, fmt.Errorf("IDEA.md page route %q: %w", path, err)
		}
		for _, expandedPath := range expandTemplatePath(path, cells[columns["description"]]) {
			if !isPageInventoryPath(expandedPath) {
				continue
			}
			for _, optionalPath := range expandOptionalPath(expandedPath) {
				for _, method := range methods {
					routes[routeKey(method, optionalPath)] = struct{}{}
					if method == "GET" {
						routes[routeKey("HEAD", optionalPath)] = struct{}{}
					}
				}
			}
		}
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("IDEA.md ### Page routes subsection contains no page routes")
	}
	return routes, nil
}

func templatePageRoutes(contents, adminPath string, activeParts map[int]bool, idea string, conditions ...map[string]bool) map[string]struct{} {
	var enabled map[string]bool
	if len(conditions) > 0 {
		enabled = conditions[0]
	}
	return templatePageRoutesForProject(contents, adminPath, activeParts, idea, enabled)
}

func templatePageRoutesForProject(contents, adminPath string, activeParts map[int]bool, idea string, conditions map[string]bool) map[string]struct{} {
	routes := make(map[string]struct{})
	var columns map[string]int
	var isRouteTable, fenced bool
	currentPart := 0
	for _, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fenced = !fenced
			columns, isRouteTable = nil, false
			continue
		}
		if fenced {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			words := strings.Fields(strings.TrimLeft(trimmed, "# "))
			if len(words) >= 2 && strings.EqualFold(words[0], "PART") {
				currentPart, _ = strconv.Atoi(strings.TrimRight(words[1], ":."))
			} else if len(trimmed)-len(strings.TrimLeft(trimmed, "#")) == 1 {
				currentPart = 0
			}
		}
		if !strings.HasPrefix(trimmed, "|") {
			columns, isRouteTable = nil, false
			continue
		}
		cells := splitTableRow(trimmed)
		if columns == nil {
			columns = make(map[string]int)
			for index, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "path", "endpoint", "route", "api route":
					columns["path"] = index
				case "method", "methods":
					columns["method"] = index
				}
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cell)), "web action") {
					columns["web_action"] = index
				}
			}
			_, hasPath := columns["path"]
			_, hasMethod := columns["method"]
			_, hasWebAction := columns["web_action"]
			isRouteTable = hasPath && hasMethod || hasWebAction
			continue
		}
		if !isRouteTable || len(cells) == 0 || strings.Trim(cells[0], " -:") == "" || templateRouteCapabilityDisabled(cells, idea) || templatePageConditionDisabled(cells, idea, conditions) || currentPart >= 34 && currentPart <= 36 && !activeParts[currentPart] {
			continue
		}
		pathCell, methodCell := "", ""
		if index, ok := columns["path"]; ok && index < len(cells) {
			pathCell = cells[index]
		}
		if index, ok := columns["method"]; ok && index < len(cells) {
			methodCell = strings.Trim(cells[index], "`")
		}
		if index, ok := columns["web_action"]; ok && index < len(cells) {
			methodCell, pathCell = parseWebActionCell(cells[index])
		}
		path, ok := exactBacktickedPath(pathCell)
		if !ok || !strings.HasPrefix(path, "/") {
			continue
		}
		path = strings.ReplaceAll(path, "{admin_path}", adminPath)
		path = strings.SplitN(path, "?", 2)[0]
		if templatePathConditionDisabled(path, conditions, idea) {
			continue
		}
		methods, err := parseRouteMethods(methodCell, path)
		if err != nil {
			continue
		}
		if len(methods) == 1 && methods[0] == "ALL" {
			continue
		}
		for _, valuePath := range expandTemplatePath(path, strings.Join(cells, " ")) {
			for _, expandedPath := range expandOptionalPath(valuePath) {
				if !isPageInventoryPath(expandedPath) {
					continue
				}
				for _, method := range methods {
					routes[routeKey(method, expandedPath)] = struct{}{}
					if method == "GET" {
						routes[routeKey("HEAD", expandedPath)] = struct{}{}
					}
				}
			}
		}
	}
	return routes
}

func templateMethodlessPageRoutes(contents, adminPath string, activeParts map[int]bool, idea string, conditions ...map[string]bool) map[string]struct{} {
	var enabled map[string]bool
	if len(conditions) > 0 {
		enabled = conditions[0]
	}
	return templateMethodlessPageRoutesForProject(contents, adminPath, activeParts, idea, enabled)
}

func templateMethodlessPageRoutesForProject(contents, adminPath string, activeParts map[int]bool, idea string, conditions map[string]bool) map[string]struct{} {
	routes := make(map[string]struct{})
	explicitPaths := make(map[string]map[string]struct{})
	for key := range templatePageRoutes(contents, adminPath, activeParts, idea) {
		method, path, ok := strings.Cut(key, " ")
		if !ok {
			continue
		}
		if explicitPaths[path] == nil {
			explicitPaths[path] = make(map[string]struct{})
		}
		explicitPaths[path][method] = struct{}{}
	}
	if ideaRoutes, err := ideaPageRoutes(idea, adminPath); err == nil {
		for key := range ideaRoutes {
			method, path, ok := strings.Cut(key, " ")
			if !ok {
				continue
			}
			if explicitPaths[path] == nil {
				explicitPaths[path] = make(map[string]struct{})
			}
			explicitPaths[path][method] = struct{}{}
		}
	}
	var headingStack []string
	var headingLevels []int
	var columns map[string]int
	var routeTable, frontendPageList, webRoutesPageList, staticFiles, wellKnownMatrix, fenced bool
	currentPart := 0
	for _, line := range strings.Split(contents, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fenced = !fenced
			columns, routeTable = nil, false
			continue
		}
		if fenced {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			level := len(trimmed) - len(strings.TrimLeft(trimmed, "#"))
			heading := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			for len(headingLevels) > 0 && headingLevels[len(headingLevels)-1] >= level {
				headingStack = headingStack[:len(headingStack)-1]
				headingLevels = headingLevels[:len(headingLevels)-1]
			}
			headingStack = append(headingStack, heading)
			headingLevels = append(headingLevels, level)
			joinedHeadings := strings.ToLower(strings.Join(headingStack, " "))
			frontendPageList = strings.Contains(joinedHeadings, "frontend page list") || strings.Contains(joinedHeadings, "frontend pages inventory") || strings.Contains(joinedHeadings, "/server/ frontend routes")
			webRoutesPageList = strings.Contains(joinedHeadings, "web routes") && len(headingStack) > 1
			staticFiles = strings.Contains(joinedHeadings, "static files")
			wellKnownMatrix = strings.Contains(joinedHeadings, "well-known support matrix")
			fields := strings.Fields(heading)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "PART") {
				currentPart, _ = strconv.Atoi(strings.TrimRight(fields[1], ":."))
			} else if level == 1 {
				currentPart = 0
			}
		}
		if !strings.HasPrefix(trimmed, "|") {
			columns, routeTable = nil, false
			continue
		}
		cells := splitTableRow(trimmed)
		if columns == nil {
			columns = make(map[string]int)
			for column, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "path", "route", "endpoint":
					columns["path"] = column
				case "file":
					if staticFiles {
						columns["path"] = column
					}
				case "method", "methods":
					columns["method"] = column
				case "platform", "os", "placeholder", "gitignored", "allowed":
					columns["filesystem"] = column
				case "present":
					if !wellKnownMatrix {
						columns["filesystem"] = column
					}
				}
			}
			_, hasPath := columns["path"]
			_, hasMethod := columns["method"]
			_, filesystem := columns["filesystem"]
			routeTable = hasPath && !hasMethod && !filesystem && (frontendPageList || webRoutesPageList || staticFiles || wellKnownMatrix)
			continue
		}
		if !routeTable || len(cells) == 0 || strings.Trim(cells[0], " -:") == "" || !webRoutesPageList && currentPart >= 34 && currentPart <= 36 && !activeParts[currentPart] || templateRouteCapabilityDisabled(cells, idea) || templatePageConditionDisabled(cells, idea, conditions) {
			continue
		}
		pathColumn := columns["path"]
		if pathColumn >= len(cells) {
			continue
		}
		path, ok := exactBacktickedPath(cells[pathColumn])
		if !ok {
			path = strings.TrimSpace(cells[pathColumn])
			ok = strings.HasPrefix(path, "/") && !strings.ContainsAny(path, " \t")
		}
		if !ok || !strings.HasPrefix(path, "/") || isFilesystemLocation(path) || strings.Contains(path, "*") {
			continue
		}
		path = strings.ReplaceAll(path, "{admin_path}", adminPath)
		path = strings.SplitN(path, "?", 2)[0]
		if templatePathConditionDisabled(path, conditions, idea) {
			continue
		}
		description := strings.Join(cells, " ")
		if methodlessDescriptionExcludesPage(description) {
			continue
		}
		for _, valuePath := range expandTemplatePath(path, description) {
			for _, expandedPath := range expandOptionalPath(valuePath) {
				if !isPageInventoryPath(expandedPath) {
					continue
				}
				kind := route.Classify(expandedPath)
				if kind != route.KindPage && !staticFiles && !wellKnownMatrix && expandedPath != "/server" && !strings.HasPrefix(expandedPath, "/.well-known/") {
					continue
				}
				if methods := explicitPaths[routeKey("GET", expandedPath)[4:]]; len(methods) > 0 {
					_, hasGet := methods["GET"]
					_, hasPost := methods["POST"]
					if !hasGet && !hasPost && !methodlessDescriptionDeclaresPage(description) {
						continue
					}
				}
				routes[routeKey("GET", expandedPath)] = struct{}{}
				routes[routeKey("HEAD", expandedPath)] = struct{}{}
			}
		}
	}
	return routes
}

func templatePathConditionDisabled(path string, conditions map[string]bool, idea string) bool {
	if conditions == nil {
		return false
	}
	if strings.HasPrefix(path, "/debug/") && !conditions["debug.enabled"] || strings.HasPrefix(path, "/server/metrics") && !conditions["metrics.enabled"] {
		return true
	}
	if (path == "/orgs" || strings.HasPrefix(path, "/orgs/")) && !conditions["organizations.enabled"] || (path == "/users" || strings.HasPrefix(path, "/users/")) && !conditions["users.enabled"] {
		return true
	}
	if strings.Contains(path, "/network/tor") {
		return !conditions["overlay.tor"]
	}
	for _, family := range []string{"oidc", "ldap", "saml"} {
		if strings.HasPrefix(path, "/server/auth/"+family) && !conditions["auth."+family+".enabled"] {
			return true
		}
	}
	if path == "/server/auth/external/username" && !conditions["auth.external.enabled"] {
		return true
	}
	if strings.HasPrefix(path, "/.well-known/") {
		switch strings.TrimPrefix(path, "/.well-known/") {
		case "security.txt", "llms.txt", "change-password":
			return false
		case "acme-challenge/{token}":
			return !conditions["acme.http01.enabled"]
		default:
			return !templateIdeaEnablesWellKnown(idea, path)
		}
	}
	return false
}

func templateIdeaEnablesWellKnown(idea, path string) bool {
	lower := strings.ToLower(idea)
	switch strings.TrimPrefix(path, "/.well-known/") {
	case "webfinger":
		return strings.Contains(lower, "webfinger") || strings.Contains(lower, "activitypub")
	case "nodeinfo":
		return strings.Contains(lower, "nodeinfo") || strings.Contains(lower, "activitypub") || strings.Contains(lower, "fediverse")
	case "oauth-protected-resource":
		return strings.Contains(lower, "oauth-protected-resource") || strings.Contains(lower, "oauth for mcp") || strings.Contains(lower, "oauth-enabled mcp")
	case "oauth-authorization-server":
		return strings.Contains(lower, "oauth authorization server") || strings.Contains(lower, "oauth issuer")
	case "openid-configuration":
		return strings.Contains(lower, "acts as an oidc provider") || strings.Contains(lower, "oidc issuer")
	case "gpc.json":
		return strings.Contains(lower, "global privacy control")
	case "pgp-key.asc", "openpgpkey/policy", "openpgpkey/hu/{hash}":
		return strings.Contains(lower, "pgp keypair") || strings.Contains(lower, "openpgp")
	case "assetlinks.json":
		return strings.Contains(lower, "android app links")
	case "apple-app-site-association":
		return strings.Contains(lower, "apple universal links")
	case "mta-sts.txt":
		return strings.Contains(lower, "inbound mail")
	case "autoconfig/mail/config-v1.1.xml":
		return strings.Contains(lower, "mail autoconfiguration")
	default:
		return false
	}
}

func enabledOIDC(cfg *config.Config) bool {
	if cfg == nil || !cfg.Auth.OIDC.Enabled {
		return false
	}
	for _, provider := range cfg.Auth.OIDC.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func enabledLDAP(cfg *config.Config) bool {
	if cfg == nil || !cfg.Auth.LDAP.Enabled {
		return false
	}
	for _, provider := range cfg.Auth.LDAP.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func enabledSAML(cfg *config.Config) bool {
	if cfg == nil || !cfg.Auth.SAML.Enabled {
		return false
	}
	for _, provider := range cfg.Auth.SAML.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func methodlessDescriptionDeclaresPage(description string) bool {
	description = strings.ToLower(description)
	return strings.Contains(description, "get` renders the page") || strings.Contains(description, "get renders the page") || strings.Contains(description, "get page")
}

func methodlessDescriptionExcludesPage(description string) bool {
	description = strings.ToLower(description)
	for _, phrase := range []string{"post only", "not a page", "protocol endpoint", "get answers `405`", "get answers 405"} {
		if strings.Contains(description, phrase) {
			return true
		}
	}
	return false
}

func isFilesystemLocation(path string) bool {
	for _, prefix := range []string{"/etc", "/var", "/usr", "/opt", "/Library", "/home", "/srv", "/run", "/tmp", "/data", "~/", "%"} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return strings.HasPrefix(path, "{config_dir}") || strings.HasPrefix(path, "{data_dir}")
}

func expandTemplatePath(path, description string) []string {
	paths := []string{path}
	for _, expansion := range []struct {
		placeholder string
		values      []string
	}{
		{placeholder: "{kind}", values: []string{"oidc", "ldap", "saml"}},
		{placeholder: "{page}", values: []string{"about", "privacy", "contact", "help", "terms"}},
		{placeholder: "{action}", values: []string{"investigate", "contain", "notify", "resolve"}},
	} {
		if !strings.Contains(path, expansion.placeholder) {
			continue
		}
		if expansion.placeholder == "{action}" && !strings.Contains(path, "/compliance/breaches/") {
			continue
		}
		values := expansion.values
		if expansion.placeholder == "{kind}" && strings.Contains(path, "/security/locked-accounts/") {
			continue
		}
		matched := make([]string, 0, len(expansion.values))
		for _, value := range values {
			if strings.Contains(strings.ToLower(description), value) {
				matched = append(matched, value)
			}
		}
		if len(matched) == 0 && (expansion.placeholder == "{kind}" || expansion.placeholder == "{page}" || expansion.placeholder == "{action}") {
			matched = values
		}
		if len(matched) == 0 {
			continue
		}
		expanded := make([]string, 0, len(paths)*len(matched))
		for _, candidate := range paths {
			for _, value := range matched {
				expanded = append(expanded, strings.ReplaceAll(candidate, expansion.placeholder, value))
			}
		}
		paths = expanded
	}
	return paths
}

func templatePageConditionDisabled(cells []string, idea string, conditions map[string]bool) bool {
	description := strings.ToLower(strings.Join(cells, " "))
	if strings.Contains(description, "/orgs/{slug}/billing") && !ideaDeclaresOrganizationBilling(idea) {
		return true
	}
	if strings.Contains(description, "when billing is enabled") && !ideaDeclaresBilling(idea) {
		return true
	}
	if strings.Contains(description, "agent component") && !ideaDeclaresAgentComponent(idea) {
		return true
	}
	if strings.Contains(description, "when multi-user is enabled") && conditions != nil && !conditions["users.enabled"] {
		return true
	}
	if strings.Contains(description, "when orgs enabled") && conditions != nil && !conditions["organizations.enabled"] {
		return true
	}
	return false
}

func ideaDeclaresOrganizationBilling(idea string) bool {
	start := strings.Index(idea, "### Page routes")
	if start < 0 {
		return false
	}
	section := idea[start:]
	if end := strings.Index(section, "\n### "); end >= 0 {
		section = section[:end]
	}
	return strings.Contains(section, "`/orgs/{slug}/billing`")
}

func ideaDeclaresBilling(idea string) bool {
	start := strings.Index(idea, "## Business logic")
	if start < 0 {
		return false
	}
	logic := idea[start+len("## Business logic"):]
	if end := strings.Index(logic, "\n## "); end >= 0 {
		logic = logic[:end]
	}
	logic = strings.ReplaceAll(strings.ToLower(logic), "billing-inquiry", "")
	return strings.Contains(logic, "billing")
}

func ideaDeclaresAgentComponent(idea string) bool {
	lines := strings.Split(idea, "\n")
	inScope := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") {
			inScope = strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(trimmed, "### ")), "Product scope & non-goals")
		}
		if inScope && trimmed == "Component: agent" {
			return true
		}
	}
	return false
}

func parseWebActionCell(cell string) (string, string) {
	parts := strings.Fields(strings.TrimSpace(strings.Trim(cell, "`")))
	if len(parts) != 2 {
		return "", ""
	}
	return parts[0], "`" + parts[1] + "`"
}

func exactBacktickedPath(cell string) (string, bool) {
	cell = strings.TrimSpace(cell)
	if len(cell) < 3 || cell[0] != '`' || cell[len(cell)-1] != '`' || strings.Count(cell, "`") != 2 {
		return "", false
	}
	return cell[1 : len(cell)-1], true
}

func parseRouteMethods(cell, path string) ([]string, error) {
	cell = strings.Trim(strings.TrimSpace(cell), "`")
	methods := strings.FieldsFunc(strings.ToUpper(cell), func(character rune) bool {
		return character == '/' || character == ',' || character == ' ' || character == '\t'
	})
	if len(methods) == 0 {
		return nil, fmt.Errorf("method is missing")
	}
	for index, method := range methods {
		methods[index] = strings.TrimSpace(method)
		switch methods[index] {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		case "ALL":
			if !strings.HasSuffix(path, "/*") {
				return nil, fmt.Errorf("ALL is only valid for a prefix route")
			}
		default:
			return nil, fmt.Errorf("invalid explicit method %q", method)
		}
	}
	return methods, nil
}

func ideaAPIRoutes(contents, apiVersion, adminPath string) (map[string]struct{}, error) {
	if !strings.Contains(contents, "### API routes") {
		return nil, fmt.Errorf("IDEA.md has no ### API routes subsection")
	}
	return tableAPIRoutes(contents, apiVersion, adminPath, nil)
}

func tableAPIRoutes(contents, apiVersion, adminPath string, activeParts map[int]bool) (map[string]struct{}, error) {
	return tableAPIRoutesForProject(contents, apiVersion, adminPath, activeParts, "")
}

func tableAPIRoutesForProject(contents, apiVersion, adminPath string, activeParts map[int]bool, ideaContents string) (map[string]struct{}, error) {
	lines := strings.Split(contents, "\n")
	columns := map[string]int{}
	var routesTable bool
	currentPart := 0
	routes := make(map[string]struct{})
	sawVersionedRoute := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			words := strings.Fields(strings.TrimLeft(trimmed, "# "))
			if len(words) >= 2 && strings.EqualFold(words[0], "PART") {
				currentPart, _ = strconv.Atoi(strings.TrimRight(words[1], ":."))
			}
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "|") {
			columns = map[string]int{}
			routesTable = false
			continue
		}
		cells := splitTableRow(line)
		if len(cells) == 0 {
			continue
		}
		if !routesTable {
			for index, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "method", "methods":
					columns["method"] = index
				case "path", "endpoint", "route", "api route":
					columns["path"] = index
				}
			}
			if _, hasMethod := columns["method"]; hasMethod {
				_, hasPath := columns["path"]
				routesTable = hasPath
			}
			continue
		}
		if strings.Trim(cells[0], " -:") == "" {
			continue
		}
		maxIndex := columns["method"]
		if columns["path"] > maxIndex {
			maxIndex = columns["path"]
		}
		if len(cells) <= maxIndex {
			continue
		}
		if activeParts != nil && currentPart >= 34 && currentPart <= 36 && !activeParts[currentPart] {
			continue
		}
		if templateRouteCapabilityDisabled(cells, ideaContents) {
			continue
		}
		paths := strings.Split(strings.Trim(cells[columns["path"]], "`"), ",")
		methodCell := strings.Trim(cells[columns["method"]], "`")
		methods := strings.FieldsFunc(strings.ToUpper(methodCell), func(r rune) bool { return r == '/' || r == ',' || r == ' ' || r == '\t' })
		for _, method := range methods {
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
				continue
			case "ALL":
				for _, path := range paths {
					if !strings.HasSuffix(strings.TrimSpace(path), "/*") {
						return nil, fmt.Errorf("route inventory ALL method is only valid for a prefix: %s", path)
					}
				}
			default:
				return nil, fmt.Errorf("IDEA API route method %q is not explicit", method)
			}
		}
		for _, rawPath := range paths {
			path := strings.TrimSpace(strings.Trim(rawPath, "`"))
			if strings.HasPrefix(path, "/api/{api_version}") || path == "/api/{api_version}" {
				sawVersionedRoute = true
			}
			path = strings.ReplaceAll(path, "{api_version}", apiVersion)
			path = strings.ReplaceAll(path, "{admin_path}", adminPath)
			if optionalCapabilityRouteDisabled(path, ideaContents) {
				continue
			}
			for _, expandedPath := range expandOptionalPath(path) {
				if route.Classify(expandedPath) != route.KindAPI {
					continue
				}
				if expandedPath == "/api/"+apiVersion+"/{resource}" {
					continue
				}
				if !strings.HasPrefix(expandedPath, "/api/") && expandedPath != "/mcp" {
					continue
				}
				for _, method := range methods {
					switch method {
					case "GET", "POST", "PUT", "PATCH", "DELETE":
						routes[routeKey(method, expandedPath)] = struct{}{}
						if method == "GET" {
							routes[routeKey("HEAD", expandedPath)] = struct{}{}
						}
						if method == "GET" && expandedPath == "/api/"+apiVersion {
							routes[routeKey(method, expandedPath+"/")] = struct{}{}
							routes[routeKey("HEAD", expandedPath+"/")] = struct{}{}
						}
					}
				}
			}
		}
	}
	if len(routes) == 0 && !sawVersionedRoute {
		return nil, fmt.Errorf("route inventories contain no versioned API routes")
	}
	return routes, nil
}

func optionalCapabilityRouteDisabled(path, ideaContents string) bool {
	if ideaContents == "" {
		return false
	}
	capabilities := map[string]string{
		"/users/{username}/repos":      "user_public_repositories",
		"/users/{user_name}/repos":     "user_public_repositories",
		"/users/{username}/followers":  "user_social_graph",
		"/users/{user_name}/followers": "user_social_graph",
		"/users/{username}/following":  "user_social_graph",
		"/users/{user_name}/following": "user_social_graph",
		"/orgs/{slug}/repos":           "org_public_repositories",
		"/orgs/{org_name}/repos":       "org_public_repositories",
		"/orgs/{slug}/teams":           "org_teams",
		"/orgs/{org_name}/teams":       "org_teams",
	}
	for suffix, capability := range capabilities {
		if strings.HasSuffix(path, suffix) && !strings.Contains(ideaContents, "`"+capability+"`") {
			return true
		}
	}
	return false
}

func templateRouteCapabilityDisabled(cells []string, ideaContents string) bool {
	if ideaContents == "" {
		return false
	}
	for _, cell := range cells {
		marker := " is declared in IDEA.md"
		index := strings.Index(cell, marker)
		if index < 0 {
			continue
		}
		prefix := strings.TrimSpace(cell[:index])
		if strings.HasSuffix(prefix, "`") {
			capability := strings.Trim(prefix[strings.LastIndex(prefix, "`")+1:], "`")
			if capability != "" && !strings.Contains(ideaContents, "`"+capability+"`") {
				return true
			}
		}
	}
	return false
}

func enabledOptionalParts(spec string) map[int]bool {
	parts := map[int]bool{}
	for _, line := range strings.Split(spec, "\n") {
		fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-")))
		if len(fields) < 3 || !strings.EqualFold(fields[0], "PART") {
			continue
		}
		number, err := strconv.Atoi(strings.TrimRight(fields[1], ":"))
		if err != nil || number < 34 || number > 36 {
			continue
		}
		parts[number] = strings.Contains(strings.ToLower(line), "enabled")
	}
	return parts
}

func expandOptionalPath(path string) []string {
	start := strings.IndexByte(path, '[')
	if start < 0 {
		return []string{path}
	}
	end := strings.IndexByte(path[start+1:], ']')
	if end < 0 {
		return []string{path}
	}
	end += start + 1
	without := path[:start] + path[end+1:]
	with := path[:start] + path[start+1:end] + path[end+1:]
	paths := []string{without}
	return append(paths, expandOptionalPath(with)...)
}

func routeKey(method, path string) string {
	var normalized strings.Builder
	for index := 0; index < len(path); {
		if path[index] != '{' {
			normalized.WriteByte(path[index])
			index++
			continue
		}
		end := strings.IndexByte(path[index+1:], '}')
		if end < 0 {
			normalized.WriteString(path[index:])
			break
		}
		normalized.WriteString("{}")
		index += end + 2
	}
	return method + " " + normalized.String()
}

func splitTableRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	cells := strings.Split(line, "|")
	for index := range cells {
		cells[index] = strings.TrimSpace(cells[index])
	}
	return cells
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
