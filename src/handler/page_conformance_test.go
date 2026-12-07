package handler

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/route"
	"github.com/webappsgo/casreg/src/server"
	"golang.org/x/net/html"
)

type pageStylesheetIndex struct {
	classes   map[string]struct{}
	selectors []string
}

var (
	pageStylesOnce  sync.Once
	pageStylesIndex pageStylesheetIndex
	pageStylesErr   error
)

// TestRegisteredPageTemplatesConformToSharedShell renders every page template
// that uses either shared shell, then checks the resulting HTML as a document.
func TestRegisteredPageTemplatesConformToSharedShell(t *testing.T) {
	files, err := fs.ReadDir(server.Assets, "server/template/page")
	if err != nil {
		t.Fatal(err)
	}
	registry := route.NewDefaultPageRegistry()
	if err := registry.ValidateMetadata(); err != nil {
		t.Fatalf("default page registry metadata: %v", err)
	}
	pageCount := 0
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".tmpl") {
			continue
		}
		name := file.Name()
		t.Run(name, func(t *testing.T) {
			filename := "server/template/page/" + name
			source, err := fs.ReadFile(server.Assets, filename)
			if err != nil {
				t.Fatal(err)
			}
			admin := strings.Contains(string(source), `{{template "layout/admin"`)
			public := strings.Contains(string(source), `{{template "layout/public"`) || strings.Contains(string(source), `{{template "layout/account"`)
			if name == "public.tmpl" {
				pages := NewPublicPages(nil, nil, server.Assets)
				var rendered bytes.Buffer
				data := conformanceTemplateData(false)
				data["Mode"], data["StatusCode"], data["StatusText"] = "error", 404, "Not found"
				if err := executePageTemplate(&rendered, pages.templates, data); err != nil {
					t.Fatalf("render %s: %v", filename, err)
				}
				pageCount++
				checkPageConformance(t, rendered.String(), false, registry)
				return
			}
			if !admin && !public {
				return
			}
			pageCount++
			var parsed *template.Template
			if admin {
				parsed, err = parseAdminShellPage(server.Assets, filename)
			} else {
				parsed, err = parsePublicShellPage(server.Assets, name)
			}
			if err != nil {
				t.Fatalf("parse %s: %v", filename, err)
			}
			var rendered bytes.Buffer
			data := conformanceTemplateData(admin)
			if name == "debug_components.tmpl" {
				data = debugComponentsTemplateData(httptest.NewRequest("GET", "/debug/components", nil))
			}
			if err := executePageTemplate(&rendered, parsed, data); err != nil {
				t.Fatalf("render %s: %v", filename, err)
			}
			checkPageConformance(t, rendered.String(), admin, registry)
		})
	}
	if pageCount == 0 {
		t.Fatal("no registered public or admin page templates were rendered")
	}
	for _, status := range []int{400, 403, 404, 500, 503} {
		t.Run(fmt.Sprintf("error-%d", status), func(t *testing.T) {
			pages := NewPublicPages(nil, nil, server.Assets)
			response := httptestNewErrorResponse(pages, status)
			checkPageConformance(t, response, false, registry)
		})
	}
}

func httptestNewErrorResponse(pages *PublicPages, status int) string {
	response := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/missing", nil)
	pages.ErrorPage(status).ServeHTTP(response, request)
	return response.Body.String()
}

// conformanceTemplateData supplies inert values for conditionals and ranges so
// templates render their shell and ordinary empty-state branches without a DB.
func conformanceTemplateData(admin bool) map[string]any {
	data := map[string]any{
		"ApplicationName": "Registry", "Title": "Page", "Description": "Page description",
		"RuntimeCSSURL":   "/static/css/runtime.css?v=conformance",
		"PageDescription": "Page description", "Language": "en", "Dir": "ltr", "Theme": "dark",
		"NextTheme": "light", "Mode": "page", "APIVersion": "v1",
		"ServerTimezone": "UTC",
		"BaseURL":        "", "BasePath": "", "CSRF": "test-token", "FormToken": "test-token",
		"ToastDuration": 7, "ToastWarningDuration": 11,
		"LoginEnabled": true, "RegistrationEnabled": true, "Available": true,
		"Features": map[string]any{}, "Checks": map[string]string{}, "Project": map[string]any{},
		"Build": map[string]any{}, "Cluster": map[string]any{}, "Counts": map[string]uint64{},
		"Preferences": map[string]any{}, "Info": map[string]any{}, "Stats": map[string]any{},
		"Filters":      map[string]string{},
		"Settings":     map[string]any{"enabled": false, "html": "", "contact": map[string]any{}, "backup": map[string]any{"retention": map[string]any{"daily": 7, "weekly": 4, "monthly": 12}}, "import": map[string]any{}},
		"ValuesByName": map[string]string{}, "CancelURL": "#", "MemberCount": int64(0),
		"Status": struct{ State string }{State: "stopped"},
		"Rows":   []any{}, "UnreadCount": int64(0), "NotificationCount": int64(0),
		"NotificationCenterPath": "/users/notifications", "NotificationReadAllPath": "/users/notifications/read-all",
		"OnlineAdminCount": 0, "OnlineAdmins": []string{}, "SignedIn": false,
		"AdminCount":       0,
		"SignedInUsername": "", "SignedInAvatarURL": "",
	}
	for _, key := range []string{
		"Images", "Tags", "Sections", "Contacts", "Thanks", "MCPTools", "MCPAliases", "HelpPages",
		"Operations", "Organizations", "Registries", "Users", "Tokens", "Keys", "Items", "Entries",
		"Tickets", "Articles", "Attachments", "Reports", "Sessions", "Notifications", "Languages",
		"PreferencePages", "Providers", "Fields", "Values", "History", "RecoveryKeys", "LoginHistory",
		"Candidates", "Tasks", "Statuses", "Severities", "EditableSettings", "ReviewFields",
	} {
		data[key] = []any{}
	}
	data["Block"] = model.IPBlock{Network: "192.0.2.1/32"}
	data["AuditEvents"] = []adminBlockedIPAuditEvent{}
	data["Role"] = model.ServerRole{}
	data["Roles"] = []model.ServerRole{}
	data["PermissionMap"] = map[string]bool{}
	data["Breach"] = model.Breach{BreachID: "breach-conformance", Timeline: []model.BreachEvent{}}
	data["Breaches"] = []model.Breach{}
	data["NotificationTotals"] = map[string]int64{"queued": 0, "sent": 0, "failed": 0}
	for _, key := range []string{
		"Error", "Notice", "Message", "Status", "StatusText", "Username", "Email", "Query", "URL",
		"Path", "Value", "Name", "Mode", "Token", "Secret", "QRCode", "CurrentPage", "Admin",
		"ContactEmail", "MCPURL", "MCPProject", "GraphQLEndpoint", "SwaggerEndpoint", "Origin",
	} {
		data[key] = ""
	}
	data["Status"] = "stopped"
	if admin {
		data["Preferences"] = map[string]any{"FontSize": "medium", "ReduceMotion": false, "DateFormat": "auto", "TimeFormat": "auto"}
		data["TorRequest"] = false
		data["Status"] = struct {
			State, Provider, BinaryPath, SAMAddress, Address, BinaryVersion string
			UptimeSeconds                                                   int64
			CircuitsActive                                                  int
		}{State: "running", Provider: "test", BinaryPath: "/usr/bin/overlay", SAMAddress: "127.0.0.1:7656", Address: "example.b32.i2p", BinaryVersion: "1.0"}
		data["AdminPath"] = "administration"
		data["CurrentPage"] = "overview"
		data["Admin"] = "operator"
		data["NotificationCenterPath"] = "/server/administration/operator/notifications"
		data["NotificationReadAllPath"] = "/server/administration/operator/notifications/read-all"
		data["OnlineAdminCount"] = 1
		data["OnlineAdmins"] = []string{"operator"}
	}
	return data
}

func checkPageConformance(t *testing.T, document string, admin bool, registry *route.PageRegistry) {
	t.Helper()
	root, err := html.Parse(strings.NewReader(document))
	if err != nil {
		t.Fatalf("parse rendered HTML: %v", err)
	}
	nodes := pageElements(root)
	toastCount := 0
	for _, node := range nodes {
		if pageAttr(node, "id") != "toast-container" {
			continue
		}
		toastCount++
		if !hasPageClass(node, "toast-container") || pageAttr(node, "data-toast-duration") == "" || pageAttr(node, "data-toast-warning-duration") == "" {
			t.Errorf("toast region is missing its shared classes or duration attributes: %#v", node.Attr)
		}
	}
	if toastCount != 1 {
		t.Errorf("toast region count = %d, want 1", toastCount)
	}
	if got := countPageNodes(nodes, "main"); got != 1 {
		t.Errorf("main landmark count = %d, want 1", got)
	}
	if got := countPageNodes(nodes, "h1"); got != 1 {
		t.Errorf("h1 count = %d, want 1", got)
	}
	main := firstPageNode(nodes, "main")
	if main == nil || !hasPageAttr(main, "id", "main-content") || !hasPageClass(main, "site-main") {
		t.Error("page is missing <main id=main-content class=site-main>")
	}
	if !hasPageClass(firstPageNode(nodes, "h1"), "page-title") {
		t.Error("the single h1 must carry page-title")
	}
	checkNoUnsafePageMarkup(t, nodes)
	checkProjectStylesheetConformance(t, nodes, admin)
	checkPageImagesFormsTables(t, nodes)
	if main != nil {
		checkPageContainer(t, pageElements(main))
	}
	checkPageHeaderAndLinks(t, nodes, admin, registry)
}

func checkProjectStylesheetConformance(t *testing.T, nodes []*html.Node, admin bool) {
	t.Helper()
	pageStylesOnce.Do(func() {
		pageStylesIndex, pageStylesErr = readPageStylesheets(server.Assets)
	})
	if pageStylesErr != nil {
		t.Fatalf("read project stylesheets: %v", pageStylesErr)
	}
	classesPresent := make(map[string]bool)
	for _, node := range nodes {
		for _, class := range strings.Fields(pageAttr(node, "class")) {
			classesPresent[class] = true
		}
	}
	for _, node := range nodes {
		classes := strings.Fields(pageAttr(node, "class"))
		for _, class := range classes {
			if _, styled := pageStylesIndex.classes[class]; styled || strings.HasPrefix(class, "theme-") {
				continue
			}
			if node.Data == "body" && strings.HasPrefix(class, "page-") {
				continue
			}
			styledCompanion := false
			for _, companion := range classes {
				if _, styled := pageStylesIndex.classes[companion]; styled {
					styledCompanion = true
					break
				}
			}
			if !styledCompanion {
				t.Errorf("class %q has no project stylesheet rule or styled companion", class)
			}
		}
	}
	for _, selector := range pageStylesIndex.selectors {
		if hasBareChromeElementSelector(selector) {
			t.Errorf("stylesheet selects a bare page-chrome element: %q", selector)
		}
		if !admin {
			for _, class := range chromeClassPattern.FindAllStringSubmatch(selector, -1) {
				if !classesPresent[class[1]] {
					t.Errorf("header or drawer selector %q has no rendered .%s target", selector, class[1])
				}
			}
		}
	}
}

func readPageStylesheets(assets fs.FS) (pageStylesheetIndex, error) {
	index := pageStylesheetIndex{classes: make(map[string]struct{})}
	files, err := fs.ReadDir(assets, "server/static/css")
	if err != nil {
		return index, err
	}
	for _, file := range files {
		name := file.Name()
		if file.IsDir() || !strings.HasSuffix(name, ".css") || name == "runtime.css" || name == "graphql-theme.css" || name == "swagger-theme.css" {
			continue
		}
		contents, err := fs.ReadFile(assets, "server/static/css/"+name)
		if err != nil {
			return index, err
		}
		css := cssCommentPattern.ReplaceAllString(string(contents), "")
		for _, selector := range cssRuleSelectors(css) {
			index.selectors = append(index.selectors, selector)
			for _, class := range cssClassPattern.FindAllStringSubmatch(selector, -1) {
				index.classes[class[1]] = struct{}{}
			}
		}
	}
	return index, nil
}

var (
	cssCommentPattern    = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssClassPattern      = regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])\.([A-Za-z_][A-Za-z0-9_-]*)`)
	chromeClassPattern   = regexp.MustCompile(`\.((?:nav-checkbox|site-header|site-brand|nav-links|nav-toggle|site-header-actions|site-header-link|theme-toggle-form|theme-button|nav-panel|nav-close|nav-overlay))\b`)
	bareChromeTagPattern = regexp.MustCompile(`(^|[\s>+~,(])(header|footer|nav|main)(?:[.#:\[].*|$)`)
)

func cssRuleSelectors(css string) []string {
	var selectors []string
	start := 0
	for index := 0; index < len(css); index++ {
		switch css[index] {
		case '{':
			prelude := strings.TrimSpace(css[start:index])
			if prelude != "" && !strings.HasPrefix(prelude, "@") {
				for _, selector := range strings.Split(prelude, ",") {
					selector = strings.TrimSpace(selector)
					if selector != "" {
						selectors = append(selectors, selector)
					}
				}
			}
			start = index + 1
		case '}':
			start = index + 1
		}
	}
	return selectors
}

func hasBareChromeElementSelector(selector string) bool {
	return bareChromeTagPattern.MatchString(selector)
}

func pageElements(root *html.Node) []*html.Node {
	var result []*html.Node
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode {
			result = append(result, node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)
	return result
}

func countPageNodes(nodes []*html.Node, tag string) int {
	count := 0
	for _, node := range nodes {
		if node.Data == tag {
			count++
		}
	}
	return count
}

func firstPageNode(nodes []*html.Node, tag string) *html.Node {
	for _, node := range nodes {
		if node.Data == tag {
			return node
		}
	}
	return nil
}

func pageAttr(node *html.Node, name string) string {
	if node == nil {
		return ""
	}
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val
		}
	}
	return ""
}

func hasPageAttr(node *html.Node, name, value string) bool { return pageAttr(node, name) == value }

func hasPageClass(node *html.Node, class string) bool {
	for _, candidate := range strings.Fields(pageAttr(node, "class")) {
		if candidate == class {
			return true
		}
	}
	return false
}

func checkNoUnsafePageMarkup(t *testing.T, nodes []*html.Node) {
	t.Helper()
	for _, node := range nodes {
		if node.Data == "style" {
			t.Error("rendered page contains a style element")
		}
		if node.Data == "script" && !(strings.EqualFold(pageAttr(node, "type"), "application/ld+json")) {
			if strings.TrimSpace(pageText(node)) != "" {
				t.Error("rendered page contains an executable inline script")
			}
		}
		for _, attr := range node.Attr {
			name := strings.ToLower(attr.Key)
			if name == "style" {
				t.Error("rendered page contains an inline style attribute")
			}
			if strings.HasPrefix(name, "on") {
				t.Errorf("rendered page contains inline handler %q", name)
			}
		}
	}
}

func pageText(node *html.Node) string {
	var text strings.Builder
	var visit func(*html.Node)
	visit = func(current *html.Node) {
		if current.Type == html.TextNode {
			text.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return text.String()
}

func checkPageImagesFormsTables(t *testing.T, nodes []*html.Node) {
	t.Helper()
	labels := make(map[string]*html.Node)
	for _, node := range nodes {
		if node.Data == "label" {
			if target := pageAttr(node, "for"); target != "" {
				labels[target] = node
			}
		}
	}
	for _, node := range nodes {
		switch node.Data {
		case "img":
			if _, ok := pageAttrPresent(node, "alt"); !ok {
				t.Error("image has no alt attribute")
			}
		case "form":
			if strings.EqualFold(pageAttr(node, "method"), "post") {
				if !formHasCSRF(node) {
					t.Error("POST form has no CSRF token")
				}
			}
		case "input", "select", "textarea":
			if strings.EqualFold(pageAttr(node, "type"), "hidden") || pageAttr(node, "type") == "submit" || pageAttr(node, "type") == "button" {
				continue
			}
			if !pageControlHasLabel(node, labels) {
				t.Errorf("%s control %q has no visible label", node.Data, pageAttr(node, "name"))
			}
		case "table":
			if !hasPageClass(node, "data-table") || !pageAncestorHasClass(node, "table-wrapper") {
				t.Error("table must be table.data-table inside .table-wrapper")
			}
			if firstChildElement(node, "thead") == nil {
				t.Error("data table has no thead")
			}
		}
	}
}

func pageAttrPresent(node *html.Node, name string) (string, bool) {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, name) {
			return attr.Val, true
		}
	}
	return "", false
}

func formHasCSRF(form *html.Node) bool {
	var found bool
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" && strings.EqualFold(pageAttr(node, "type"), "hidden") {
			name := strings.ToLower(pageAttr(node, "name"))
			if name == "csrf" || name == "csrf_token" || name == "_csrf" {
				found = true
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(form)
	return found
}

func pageControlHasLabel(control *html.Node, labels map[string]*html.Node) bool {
	if strings.TrimSpace(pageAttr(control, "aria-label")) != "" {
		return true
	}
	if id := pageAttr(control, "id"); id != "" {
		if label := labels[id]; label != nil && strings.TrimSpace(pageText(label)) != "" {
			return true
		}
	}
	for parent := control.Parent; parent != nil; parent = parent.Parent {
		if parent.Data == "label" {
			return strings.TrimSpace(pageText(parent)) != ""
		}
		if parent.Data == "form" || parent.Data == "body" {
			break
		}
	}
	return false
}

func firstChildElement(node *html.Node, tag string) *html.Node {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == tag {
			return child
		}
	}
	return nil
}

func pageAncestorHasClass(node *html.Node, class string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if hasPageClass(parent, class) {
			return true
		}
	}
	return false
}

func checkPageContainer(t *testing.T, nodes []*html.Node) {
	t.Helper()
	containerCount := 0
	for _, node := range nodes {
		if !hasPageClass(node, "container") {
			continue
		}
		containerCount++
		widths := 0
		for _, modifier := range []string{"container-sm", "container-md", "container-lg"} {
			if hasPageClass(node, modifier) {
				widths++
			}
		}
		if widths != 1 {
			t.Errorf("container must have exactly one width modifier, got %d", widths)
		}
	}
	if containerCount != 1 {
		t.Errorf("page container count = %d, want exactly one", containerCount)
	}
}

func checkPageHeaderAndLinks(t *testing.T, nodes []*html.Node, admin bool, registry *route.PageRegistry) {
	t.Helper()
	var body *html.Node
	for _, node := range nodes {
		if node.Data == "body" {
			body = node
			break
		}
	}
	if body != nil {
		if !admin {
			checkPublicBodyOrder(t, body)
		}
		checkToastFollowsFooter(t, body)
		var firstFocusable []*html.Node
		var visit func(*html.Node)
		visit = func(node *html.Node) {
			if node != body && isFocusablePageNode(node) && len(firstFocusable) < 2 {
				firstFocusable = append(firstFocusable, node)
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				visit(child)
			}
		}
		visit(body)
		if len(firstFocusable) != 2 || !hasPageClass(firstFocusable[0], "skip-link") || !hasPageClass(firstFocusable[1], "skip-link") {
			t.Error("the first two focusable elements must be skip links")
		} else if pageAttr(firstFocusable[0], "href") != "#main-content" || pageAttr(firstFocusable[1], "href") != "#navigation" {
			t.Error("skip links must target #main-content and #navigation in order")
		}
	}
	for _, node := range nodes {
		if node.Data == "header" && pageAttr(node, "class") == "site-header" {
			checkHeaderAllowList(t, node, admin)
		}
		if node.Data == "nav" && hasPageClass(node, "breadcrumb") {
			if countDescendantLinks(node) != 1 {
				t.Error("breadcrumb must contain exactly one parent link")
			}
		}
		if node.Data == "a" {
			href := pageAttr(node, "href")
			if strings.HasPrefix(href, "/") && !strings.HasPrefix(href, "//") {
				parsed, err := url.Parse(href)
				if err != nil || path.Clean(parsed.Path) != parsed.Path || strings.Contains(parsed.Path, "..") {
					t.Errorf("internal link has invalid route %q", href)
				}
				if strings.HasPrefix(parsed.Path, "/server/") && !knownPagePath(registry, parsed.Path) && !isKnownPageAction(parsed.Path) {
					t.Errorf("internal server link %q is not routed", parsed.Path)
				}
			}
		}
	}
}

func checkPublicBodyOrder(t *testing.T, body *html.Node) {
	t.Helper()
	var elements []*html.Node
	for child := body.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			elements = append(elements, child)
		}
	}
	if len(elements) != 12 {
		children := make([]string, 0, len(elements))
		for _, element := range elements {
			children = append(children, element.Data+"."+strings.ReplaceAll(pageAttr(element, "class"), " ", ".")+"#"+pageAttr(element, "id"))
		}
		t.Errorf("public body has %d element children, want 12: %v", len(elements), children)
		return
	}
	checks := []struct {
		index int
		tag   string
		attr  string
		value string
	}{
		{0, "a", "class", "skip-link"}, {1, "a", "class", "skip-link"},
		{2, "div", "class", "banner-dock"}, {3, "input", "class", "nav-checkbox"},
		{4, "header", "class", "site-header"}, {5, "main", "id", "main-content"},
		{6, "footer", "class", "site-footer"}, {7, "div", "class", "nav-panel"},
		{8, "label", "class", "nav-overlay"}, {9, "div", "id", "toast-container"},
		{10, "dialog", "class", "modal"}, {11, "script", "", ""},
	}
	for _, check := range checks {
		node := elements[check.index]
		if node.Data != check.tag || check.attr != "" && pageAttr(node, check.attr) != check.value {
			t.Errorf("public body child %d = <%s %s=%q>, want <%s %s=%q>", check.index+1, node.Data, check.attr, pageAttr(node, check.attr), check.tag, check.attr, check.value)
		}
	}
	if !strings.HasPrefix(pageAttr(elements[11], "src"), "/static/js/app.js?") {
		t.Error("the only and final public body script must load app.js")
	}
}

func checkToastFollowsFooter(t *testing.T, body *html.Node) {
	t.Helper()
	var footer, toast *html.Node
	for child := body.FirstChild; child != nil; child = child.NextSibling {
		if child.Type != html.ElementNode {
			continue
		}
		if child.Data == "footer" {
			footer = child
		}
		if pageAttr(child, "id") == "toast-container" {
			toast = child
		}
	}
	if footer == nil || toast == nil {
		t.Error("page must render a footer and toast region as body children")
		return
	}
	for node := footer.NextSibling; node != nil; node = node.NextSibling {
		if node == toast {
			return
		}
	}
	t.Error("toast region must follow the footer in body order")
}

func isFocusablePageNode(node *html.Node) bool {
	if node.Type != html.ElementNode {
		return false
	}
	if pageAttr(node, "tabindex") == "-1" || strings.EqualFold(pageAttr(node, "aria-hidden"), "true") {
		return false
	}
	switch node.Data {
	case "a":
		return pageAttr(node, "href") != ""
	case "input":
		return !strings.EqualFold(pageAttr(node, "type"), "hidden") && pageAttr(node, "disabled") == ""
	case "button", "select", "textarea":
		return pageAttr(node, "disabled") == ""
	default:
		return false
	}
}

func checkHeaderAllowList(t *testing.T, header *html.Node, admin bool) {
	t.Helper()
	allowed := map[string]bool{"a": true, "nav": true, "label": true, "div": true, "form": true, "button": true, "span": true, "svg": true, "path": true, "input": true, "details": true, "summary": true, "img": true, "ul": true, "li": true, "p": true, "strong": true}
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && !allowed[node.Data] {
			t.Errorf("header contains disallowed <%s>", node.Data)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	for child := header.FirstChild; child != nil; child = child.NextSibling {
		visit(child)
	}
	if !admin && !hasPageClass(header, "site-header") {
		t.Error("public header must use site-header")
	}
	if !admin {
		var children []*html.Node
		for child := header.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == html.ElementNode {
				children = append(children, child)
			}
		}
		want := []struct{ tag, class string }{{"a", "site-brand"}, {"nav", "nav-links"}, {"label", "nav-toggle"}, {"div", "site-header-actions"}}
		if len(children) != len(want) {
			t.Errorf("public header child count = %d, want %d", len(children), len(want))
		} else {
			for index, expected := range want {
				if children[index].Data != expected.tag || !hasPageClass(children[index], expected.class) {
					t.Errorf("public header child %d = <%s class=%q>, want <%s class=%q>", index+1, children[index].Data, pageAttr(children[index], "class"), expected.tag, expected.class)
				}
			}
		}
	}
}

func countDescendantLinks(node *html.Node) int {
	count := 0
	var visit func(*html.Node)
	visit = func(current *html.Node) {
		if current.Type == html.ElementNode && current.Data == "a" {
			count++
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return count
}

func knownPagePath(registry *route.PageRegistry, path string) bool {
	for _, page := range registry.DeclaredPages() {
		segments := strings.Split(strings.Trim(page.Path, "/"), "/")
		for index, segment := range segments {
			if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
				segments[index] = "[^/]+"
			} else if segment == "*" {
				segments[index] = ".+"
			} else {
				segments[index] = regexp.QuoteMeta(segment)
			}
		}
		pattern := "^/" + strings.Join(segments, "/") + "$"
		if matched, _ := regexp.MatchString(pattern, path); matched {
			return true
		}
	}
	return false
}

func isKnownPageAction(path string) bool {
	return strings.HasPrefix(path, "/server/auth/") || strings.HasPrefix(path, "/server/preferences/") || strings.HasPrefix(path, "/server/administration/") || strings.HasPrefix(path, "/server/security/") || strings.HasPrefix(path, "/server/support/")
}
