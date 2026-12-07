package banner

import (
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
	terminalruntime "github.com/webappsgo/casreg/src/common/terminal"
	"github.com/webappsgo/casreg/src/logging"
	"golang.org/x/term"
)

type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

type Banner struct {
	Groups   [][]Line
	Micro    string
	After    []string
	Emoji    bool
	EmojiSet bool
	Color    bool
}

func Render(b Banner) string {
	fd := int(os.Stdout.Fd())
	width := terminalruntime.CurrentSize().Width
	var sizeErr error
	if width < 1 {
		width, _, sizeErr = term.GetSize(fd)
	}
	plain := !isatty.IsTerminal(uintptr(fd)) || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || (b.EmojiSet && !b.Emoji)
	return RenderAt(b, width, plain || sizeErr != nil)
}

func RenderAt(b Banner, width int, plain bool) string {
	var out strings.Builder
	lines := func(fancy bool) {
		for _, group := range b.Groups {
			for _, line := range group {
				if fancy {
					out.WriteString(line.fancy())
				} else {
					out.WriteString(line.Plain)
				}
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case plain:
		lines(false)
	case width < 40:
		out.WriteString(renderMicro(b.Micro, width))
	case width < 60:
		lines(false)
	case width < 80:
		lines(true)
	default:
		if box, ok := renderBox(b.Groups, width); ok {
			out.WriteString(box)
		} else {
			lines(true)
		}
	}
	for _, line := range b.After {
		out.WriteString(line + "\n")
	}
	result := out.String()
	if b.Color {
		return "\x1b[36m" + result + "\x1b[0m"
	}
	return result
}

func renderMicro(value string, width int) string {
	if width < 1 || lipgloss.Width(value) <= width {
		return value + "\n"
	}
	separator := strings.LastIndex(value, " ")
	if separator < 1 {
		return wrapDisplayLine(value, width)
	}
	return wrapDisplayLine(value[:separator], width) + wrapDisplayLine(value[separator+1:], width)
}

func wrapDisplayLine(value string, width int) string {
	var out strings.Builder
	line := make([]rune, 0, width)
	lineWidth := 0
	for _, character := range value {
		characterWidth := lipgloss.Width(string(character))
		if lineWidth > 0 && lineWidth+characterWidth > width {
			out.WriteString(string(line))
			out.WriteByte('\n')
			line = line[:0]
			lineWidth = 0
		}
		line = append(line, character)
		lineWidth += characterWidth
	}
	if len(line) > 0 {
		out.WriteString(string(line))
		out.WriteByte('\n')
	}
	return out.String()
}

func renderAt(b Banner, width int, plain bool) string {
	return RenderAt(b, width, plain)
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, lipgloss.Width(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for index, group := range groups {
		if index > 0 {
			out.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			fancy := line.fancy()
			out.WriteString("│  " + fancy + strings.Repeat(" ", inner-lipgloss.Width(fancy)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}

func Print(b Banner) {
	PrintTo(os.Stdout, b)
}

func PrintTo(destination io.Writer, b Banner) {
	logging.ConsoleMu.Lock()
	defer logging.ConsoleMu.Unlock()
	_, _ = io.WriteString(destination, Render(b))
}
