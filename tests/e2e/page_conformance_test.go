//go:build e2e

package e2e_test

import (
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func assertPageConformance(t *testing.T, pageURL, source string) {
	t.Helper()
	root, err := html.Parse(strings.NewReader(source))
	if err != nil {
		t.Fatalf("parse server-rendered HTML: %v", err)
	}
	counts := map[string]int{"main": 0, "h1": 0}
	labels := make(map[string]bool)
	var nodes []*html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		nodes = append(nodes, node)
		if node.Type == html.ElementNode {
			counts[node.Data]++
			for _, attribute := range node.Attr {
				if attribute.Key == "for" && node.Data == "label" {
					labels[attribute.Val] = true
				}
				if attribute.Key == "style" || strings.HasPrefix(strings.ToLower(attribute.Key), "on") {
					t.Errorf("%s: <%s> contains forbidden %s attribute", pageURL, node.Data, attribute.Key)
				}
			}
			if node.Data == "style" {
				t.Errorf("%s: page contains a <style> element", pageURL)
			}
			if node.Data == "img" && !hasAttribute(node, "alt") {
				t.Errorf("%s: page contains an image without an alt attribute", pageURL)
			}
			if node.Data == "script" && strings.TrimSpace(textContent(node)) != "" && !strings.EqualFold(attributeValue(node, "type"), "application/ld+json") {
				t.Errorf("%s: page contains an executable inline script", pageURL)
			}
			if node.Data == "table" {
				if !hasDescendant(node, "thead") {
					t.Errorf("%s: page contains a table without a thead", pageURL)
				}
				if !hasClass(node.Parent, "table-wrapper") {
					t.Errorf("%s: page contains a table outside .table-wrapper", pageURL)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	if counts["main"] != 1 {
		t.Errorf("%s: page has %d main landmarks, want exactly one", pageURL, counts["main"])
	}
	if counts["h1"] != 1 {
		t.Errorf("%s: page has %d h1 headings, want exactly one", pageURL, counts["h1"])
	}
	body := findElement(root, "body")
	if body != nil {
		first, second := firstElementChild(body), nextElementSibling(firstElementChild(body))
		if first == nil || second == nil || first.Data != "a" || second.Data != "a" || !hasClass(first, "skip-link") || !hasClass(second, "skip-link") {
			t.Errorf("%s: the first two body elements are not the skip links", pageURL)
		}
	}
	if siteHeaders := elementsByClass(root, "site-header"); len(siteHeaders) != 1 {
		t.Errorf("%s: page has %d shared site headers, want exactly one", pageURL, len(siteHeaders))
	}
	if siteHeader := findElementByClass(root, "site-header"); siteHeader != nil && findElementByID(root, "navigation") == nil {
		children := elementChildren(siteHeader)
		if len(children) != 4 || children[0].Data != "a" || !hasClass(children[0], "site-brand") || children[1].Data != "nav" || !hasClass(children[1], "nav-links") || children[2].Data != "label" || !hasClass(children[2], "nav-toggle") || children[3].Data != "div" || !hasClass(children[3], "site-header-actions") {
			t.Errorf("%s: public header elements do not follow the shared brand, navigation, hamburger, and actions order", pageURL)
		}
	}
	if parsedURL, err := url.Parse(pageURL); err == nil {
		path := parsedURL.Path
		if path == "/server/contact" && len(elementsByClass(root, "contact-form")) > 0 {
			assertContactHoneypotConformance(t, root, pageURL)
		}
		for _, hub := range []string{"/server/help", "/server/preferences"} {
			breadcrumb := findElementByClass(root, "breadcrumb")
			if path == hub {
				if breadcrumb != nil {
					t.Errorf("%s: hub page has a breadcrumb", pageURL)
				}
				continue
			}
			if strings.HasPrefix(path, hub+"/") {
				links := elementsByTag(breadcrumb, "a")
				if len(links) != 1 || attributeValue(links[0], "href") != hub {
					t.Errorf("%s: sub-page must have exactly one breadcrumb link to %s", pageURL, hub)
				}
			}
		}
	}
	for _, node := range nodes {
		if node.Type != html.ElementNode {
			continue
		}
		switch node.Data {
		case "input", "select", "textarea":
			if node.Data == "input" && strings.EqualFold(attributeValue(node, "type"), "hidden") {
				continue
			}
			if strings.TrimSpace(attributeValue(node, "aria-label")) != "" || strings.TrimSpace(attributeValue(node, "aria-labelledby")) != "" {
				continue
			}
			if node.Parent != nil && node.Parent.Data == "label" {
				continue
			}
			if id := attributeValue(node, "id"); id != "" && labels[id] {
				continue
			}
			t.Errorf("%s: <%s> form control has no label", pageURL, node.Data)
		case "form":
			if strings.EqualFold(attributeValue(node, "method"), "post") && !hasNamedControl(node, "csrf_token") {
				t.Errorf("%s: POST form has no csrf_token control", pageURL)
			}
		}
	}
}

func assertContactHoneypotConformance(t *testing.T, root *html.Node, pageURL string) {
	t.Helper()
	input := findElementByID(root, "contact-website")
	if input == nil || input.Data != "input" || attributeValue(input, "name") != "website" {
		t.Errorf("%s: contact form is missing its website honeypot input", pageURL)
		return
	}
	if attributeValue(input, "type") != "text" || attributeValue(input, "tabindex") != "-1" || attributeValue(input, "autocomplete") != "off" || hasAttribute(input, "disabled") {
		t.Errorf("%s: contact honeypot does not follow the text/tabindex/autocomplete pattern", pageURL)
	}
	container := input.Parent
	if container == nil || container.Data != "div" || !hasClass(container, "contact-honeypot") || attributeValue(container, "aria-hidden") != "true" {
		t.Errorf("%s: contact honeypot input is not inside its aria-hidden container", pageURL)
		return
	}
	labels := elementsByTag(container, "label")
	if len(labels) != 1 || attributeValue(labels[0], "for") != "contact-website" || strings.TrimSpace(textContent(labels[0])) != "Leave this field empty" {
		t.Errorf("%s: contact honeypot does not have its required label", pageURL)
	}
	var focusable []*html.Node
	var collect func(*html.Node)
	collect = func(node *html.Node) {
		if node.Type == html.ElementNode && isFocusableElement(node) {
			focusable = append(focusable, node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collect(child)
		}
	}
	collect(container)
	if len(focusable) != 1 || focusable[0] != input {
		t.Errorf("%s: aria-hidden honeypot container has focusable descendants other than its removed-from-tab-order input", pageURL)
	}
}

func isFocusableElement(node *html.Node) bool {
	if hasAttribute(node, "disabled") || hasAttribute(node, "hidden") {
		return false
	}
	switch node.Data {
	case "a", "area", "button", "input", "select", "textarea", "summary", "iframe":
		return true
	default:
		return attributeValue(node, "tabindex") != ""
	}
}

func hasAttribute(node *html.Node, name string) bool {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return true
		}
	}
	return false
}

func attributeValue(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return attribute.Val
		}
	}
	return ""
}

func textContent(node *html.Node) string {
	var text strings.Builder
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.TextNode {
			text.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return text.String()
}

func hasDescendant(node *html.Node, tag string) bool {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == tag || hasDescendant(child, tag) {
			return true
		}
	}
	return false
}

func hasClass(node *html.Node, class string) bool {
	if node == nil {
		return false
	}
	for _, value := range strings.Fields(attributeValue(node, "class")) {
		if value == class {
			return true
		}
	}
	return false
}

func hasNamedControl(node *html.Node, name string) bool {
	if node.Type == html.ElementNode && attributeValue(node, "name") == name {
		return true
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if hasNamedControl(child, name) {
			return true
		}
	}
	return false
}

func findElement(node *html.Node, tag string) *html.Node {
	if node.Type == html.ElementNode && node.Data == tag {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findElement(child, tag); found != nil {
			return found
		}
	}
	return nil
}

func elementsByClass(node *html.Node, class string) []*html.Node {
	var found []*html.Node
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.ElementNode && hasClass(current, class) {
			found = append(found, current)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return found
}

func elementsByTag(node *html.Node, tag string) []*html.Node {
	var found []*html.Node
	if node == nil {
		return found
	}
	var walk func(*html.Node)
	walk = func(current *html.Node) {
		if current.Type == html.ElementNode && current.Data == tag {
			found = append(found, current)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(node)
	return found
}

func findElementByClass(node *html.Node, class string) *html.Node {
	if node.Type == html.ElementNode && hasClass(node, class) {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findElementByClass(child, class); found != nil {
			return found
		}
	}
	return nil
}

func findElementByID(node *html.Node, id string) *html.Node {
	if node.Type == html.ElementNode && attributeValue(node, "id") == id {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := findElementByID(child, id); found != nil {
			return found
		}
	}
	return nil
}

func elementChildren(node *html.Node) []*html.Node {
	var children []*html.Node
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			children = append(children, child)
		}
	}
	return children
}

func firstElementChild(node *html.Node) *html.Node {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode {
			return child
		}
	}
	return nil
}

func nextElementSibling(node *html.Node) *html.Node {
	if node == nil {
		return nil
	}
	for sibling := node.NextSibling; sibling != nil; sibling = sibling.NextSibling {
		if sibling.Type == html.ElementNode {
			return sibling
		}
	}
	return nil
}
