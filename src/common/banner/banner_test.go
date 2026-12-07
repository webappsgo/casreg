package banner

import (
	"strings"
	"testing"
)

func TestRenderLayoutsAndAfterLines(t *testing.T) {
	banner := Banner{
		Groups: [][]Line{{{Plain: "Application · 1.2.3", Fancy: "🚀 Application · 📦 1.2.3"}}, {{Icon: "📡", Plain: "Listening on https://registry.example"}}},
		Micro:  "Application https://registry.example",
		After:  []string{"Setup URL: https://registry.example/setup"},
	}
	tests := []struct {
		name   string
		width  int
		plain  bool
		want   string
		absent string
	}{
		{name: "non-tty", width: 100, plain: true, want: "Application · 1.2.3\n", absent: "╭"},
		{name: "small", width: 39, want: "Application https://registry.example\n", absent: "Listening on"},
		{name: "medium", width: 59, want: "Application · 1.2.3\n", absent: "🚀"},
		{name: "large", width: 79, want: "🚀 Application · 📦 1.2.3\n", absent: "╭"},
		{name: "boxed", width: 100, want: "╭", absent: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := renderAt(banner, test.width, test.plain)
			if !strings.Contains(got, test.want) || !strings.HasSuffix(got, "Setup URL: https://registry.example/setup\n") {
				t.Fatalf("rendered banner = %q", got)
			}
			if test.absent != "" && strings.Contains(got, test.absent) {
				t.Fatalf("rendered banner unexpectedly contains %q: %q", test.absent, got)
			}
		})
	}
}

func TestRenderFallsBackWhenBoxCannotFit(t *testing.T) {
	banner := Banner{Groups: [][]Line{{{Icon: "📡", Plain: "Listening on https://registry.example.com/" + strings.Repeat("long-path/", 12)}}}}
	got := renderAt(banner, 80, false)
	if strings.Contains(got, "╭") || !strings.Contains(got, "📡 Listening on") {
		t.Fatalf("narrow x-large output did not fall back to large layout: %q", got)
	}
}

func TestRenderMicroWrapsLongStartupURL(t *testing.T) {
	banner := Banner{Micro: "app https://example"}
	got := renderAt(banner, 10, false)
	want := "app\nhttps://ex\nample\n"
	if got != want {
		t.Fatalf("micro banner = %q, want %q", got, want)
	}
}

func TestRenderColorDoesNotChangeMicroLayout(t *testing.T) {
	banner := Banner{Micro: "app https://example", Color: true}
	got := renderAt(banner, 10, false)
	want := "\x1b[36mapp\nhttps://ex\nample\n\x1b[0m"
	if got != want {
		t.Fatalf("colored micro banner = %q, want %q", got, want)
	}
}

func TestRenderColorDoesNotChangePlainLayout(t *testing.T) {
	banner := Banner{Groups: [][]Line{{{Icon: "🚀", Plain: "app · 1.2.3", Fancy: "🚀 app · 1.2.3"}}}, Color: true}
	got := renderAt(banner, 100, true)
	want := "\x1b[36mapp · 1.2.3\n\x1b[0m"
	if got != want {
		t.Fatalf("colored plain banner = %q, want %q", got, want)
	}
}
