package handler

import (
	"html"
	"html/template"
	"net/url"
	"regexp"
	"strings"
)

var supportMarkdownLink = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)

func renderSupportMarkdown(source string) template.HTML {
	return renderSanitizedMarkdown(source, true)
}

func renderDisclosurePolicyMarkdown(source string) template.HTML {
	return renderSanitizedMarkdown(source, false)
}

func renderSanitizedMarkdown(source string, allowExternalLinks bool) template.HTML {
	var output strings.Builder
	lines := strings.Split(strings.ReplaceAll(source, "\r\n", "\n"), "\n")
	paragraph := make([]string, 0)
	list := ""
	code := false
	closeList := func() {
		if list != "" {
			output.WriteString("</" + list + ">")
			list = ""
		}
	}
	flushParagraph := func() {
		if len(paragraph) > 0 {
			output.WriteString("<p>" + renderSupportInline(strings.Join(paragraph, " "), allowExternalLinks) + "</p>")
			paragraph = paragraph[:0]
		}
	}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			flushParagraph()
			closeList()
			if code {
				output.WriteString("</code></pre>")
			} else {
				output.WriteString("<pre><code>")
			}
			code = !code
			continue
		}
		if code {
			output.WriteString(html.EscapeString(line) + "\n")
			continue
		}
		if trimmed == "" {
			flushParagraph()
			closeList()
			continue
		}
		if n := supportMarkdownHeading(trimmed); n > 0 {
			flushParagraph()
			closeList()
			tag := "h" + string(rune('0'+n))
			output.WriteString("<" + tag + ">" + renderSupportInline(strings.TrimSpace(trimmed[n:]), allowExternalLinks) + "</" + tag + ">")
			continue
		}
		if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") || strings.HasPrefix(trimmed, "+ ") {
			flushParagraph()
			if list != "ul" {
				closeList()
				list = "ul"
				output.WriteString("<ul>")
			}
			output.WriteString("<li>" + renderSupportInline(trimmed[2:], allowExternalLinks) + "</li>")
			continue
		}
		if len(trimmed) > 3 && trimmed[0] >= '0' && trimmed[0] <= '9' {
			if index := strings.Index(trimmed, ". "); index > 0 && index < 4 {
				flushParagraph()
				if list != "ol" {
					closeList()
					list = "ol"
					output.WriteString("<ol>")
				}
				output.WriteString("<li>" + renderSupportInline(trimmed[index+2:], allowExternalLinks) + "</li>")
				continue
			}
		}
		paragraph = append(paragraph, trimmed)
	}
	flushParagraph()
	closeList()
	if code {
		output.WriteString("</code></pre>")
	}
	return template.HTML(output.String())
}

func supportMarkdownHeading(line string) int {
	for count := 1; count <= 6; count++ {
		if len(line) > count && strings.HasPrefix(line, strings.Repeat("#", count)+" ") {
			return count
		}
	}
	return 0
}

func renderSupportInline(source string, allowExternalLinks bool) string {
	var output strings.Builder
	cursor := 0
	for _, part := range supportMarkdownLink.FindAllStringSubmatchIndex(source, -1) {
		output.WriteString(html.EscapeString(source[cursor:part[0]]))
		label := source[part[2]:part[3]]
		href := strings.TrimSpace(source[part[4]:part[5]])
		parsed, err := url.Parse(href)
		localLink := err == nil && parsed.Scheme == "" && parsed.Host == "" && strings.HasPrefix(href, "/") && !strings.HasPrefix(href, "//")
		externalLink := err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Host != ""
		if localLink || (allowExternalLinks && externalLink) {
			output.WriteString(`<a href="` + html.EscapeString(href) + `" rel="nofollow noopener">` + html.EscapeString(label) + `</a>`)
		} else {
			output.WriteString(html.EscapeString(label) + " (" + html.EscapeString(href) + ")")
		}
		cursor = part[1]
	}
	output.WriteString(html.EscapeString(source[cursor:]))
	value := output.String()
	value = regexp.MustCompile(`\*\*([^*]+)\*\*`).ReplaceAllString(value, "<strong>$1</strong>")
	value = regexp.MustCompile(`\*([^*]+)\*`).ReplaceAllString(value, "<em>$1</em>")
	value = regexp.MustCompile("`([^`]+)`").ReplaceAllString(value, "<code>$1</code>")
	return value
}
