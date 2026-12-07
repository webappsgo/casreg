package handler

import (
	"strings"
	"testing"
)

func TestRenderSupportMarkdownEscapesContentAndRendersSupportedBlocks(t *testing.T) {
	source := "# Help\n\nA **bold** and *italic* phrase with `code`, [safe](/docs), [external](https://example.test/a), and [unsafe](javascript:alert(1)).\n\n- first\n- second\n1. third\n2. fourth\n\n```\n<script>alert(1)</script>\n```"
	got := string(renderSupportMarkdown(source))
	for _, expected := range []string{
		"<h1>Help</h1>",
		"<strong>bold</strong>",
		"<em>italic</em>",
		"<code>code</code>",
		`<a href="/docs" rel="nofollow noopener">safe</a>`,
		`<a href="https://example.test/a" rel="nofollow noopener">external</a>`,
		"unsafe (javascript:alert(1))",
		"<ul><li>first</li><li>second</li></ul><ol><li>third</li><li>fourth</li></ol>",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
	} {
		if !strings.Contains(got, expected) {
			t.Errorf("renderSupportMarkdown() omitted %q: %s", expected, got)
		}
	}
	if strings.Contains(got, "<script>") || strings.Contains(got, "href=\"javascript:") {
		t.Fatalf("markdown emitted active content: %s", got)
	}
}

func TestRenderSupportMarkdownClosesUnfinishedBlocksAndNormalizesLines(t *testing.T) {
	got := string(renderSupportMarkdown("## Heading\r\nfirst\r\nsecond\r\n\r\n```go\r\n<value>"))
	for _, expected := range []string{"<h2>Heading</h2>", "<p>first second</p>", "<pre><code>&lt;value&gt;\n</code></pre>"} {
		if !strings.Contains(got, expected) {
			t.Errorf("renderSupportMarkdown() omitted %q: %s", expected, got)
		}
	}
	if strings.Contains(got, "<pre><code><value>") {
		t.Fatalf("fenced code was not escaped: %s", got)
	}
}

func TestSupportMarkdownHeadingBoundaries(t *testing.T) {
	for _, test := range []struct {
		input string
		want  int
	}{
		{"# title", 1},
		{"###### title", 6},
		{"####### title", 0},
		{"#title", 0},
		{"", 0},
	} {
		if got := supportMarkdownHeading(test.input); got != test.want {
			t.Errorf("supportMarkdownHeading(%q) = %d, want %d", test.input, got, test.want)
		}
	}
}
