package cli

import (
	"github.com/charmbracelet/lipgloss"
	"github.com/webappsgo/casreg/src/common/theme"
)

type tuiStyles struct {
	base     lipgloss.Style
	title    lipgloss.Style
	selected lipgloss.Style
	error    lipgloss.Style
	success  lipgloss.Style
	warning  lipgloss.Style
	muted    lipgloss.Style
	border   lipgloss.Style
}

func stylesFromTerminalPalette(p theme.TerminalPalette) tuiStyles {
	return tuiStyles{
		base:     lipgloss.NewStyle().Foreground(lipgloss.Color(p.Foreground)),
		title:    lipgloss.NewStyle().Foreground(lipgloss.Color(p.Primary)).Bold(true),
		selected: lipgloss.NewStyle().Reverse(true),
		error:    lipgloss.NewStyle().Foreground(lipgloss.Color(p.Error)),
		success:  lipgloss.NewStyle().Foreground(lipgloss.Color(p.Success)),
		warning:  lipgloss.NewStyle().Foreground(lipgloss.Color(p.Warning)),
		muted:    lipgloss.NewStyle().Foreground(lipgloss.Color(p.Muted)),
		border:   lipgloss.NewStyle().BorderForeground(lipgloss.Color(p.Border)),
	}
}

func currentTUIStyles(name string) tuiStyles {
	return currentTUIStylesWithColor(name, true)
}

func currentTUIStylesWithColor(name string, enabled bool) tuiStyles {
	if !enabled {
		return tuiStyles{}
	}
	if name == "light" {
		return stylesFromTerminalPalette(theme.TerminalPaletteLight)
	}
	return stylesFromTerminalPalette(theme.TerminalPaletteDark)
}
