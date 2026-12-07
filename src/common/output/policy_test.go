package output

import "testing"

func TestColorEnabledPolicy(t *testing.T) {
	tests := []struct {
		name           string
		isTTY          bool
		terminal       string
		noColor        string
		cliValue       string
		cliExplicit    bool
		configured     bool
		configExplicit bool
		want           bool
	}{
		{name: "pipe", cliValue: "yes", cliExplicit: true},
		{name: "default terminal", isTTY: true, terminal: "xterm", want: true},
		{name: "no color environment", isTTY: true, terminal: "xterm", noColor: "1"},
		{name: "no color blocks explicit config", isTTY: true, terminal: "xterm", noColor: "1", configured: true, configExplicit: true},
		{name: "dumb blocks config", isTTY: true, terminal: "dumb", configured: true, configExplicit: true},
		{name: "CLI yes overrides dumb", isTTY: true, terminal: "dumb", cliValue: "yes", cliExplicit: true, want: true},
		{name: "no color blocks CLI yes", isTTY: true, terminal: "xterm", noColor: "1", cliValue: "yes", cliExplicit: true},
		{name: "CLI no wins", isTTY: true, terminal: "xterm", cliValue: "no", cliExplicit: true, configured: true, configExplicit: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ColorEnabled(test.isTTY, test.terminal, test.noColor, test.cliValue, test.cliExplicit, test.configured, test.configExplicit); got != test.want {
				t.Fatalf("ColorEnabled() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestEmojiEnabledPolicy(t *testing.T) {
	for _, test := range []struct {
		name           string
		isTTY          bool
		terminal       string
		noColor        string
		configured     bool
		configExplicit bool
		want           bool
	}{
		{name: "pipe disabled", configured: true, configExplicit: true},
		{name: "dumb disabled", isTTY: true, terminal: "dumb", configured: true, configExplicit: true},
		{name: "automatic no color", isTTY: true, terminal: "xterm", noColor: "1"},
		{name: "no color blocks explicit config", isTTY: true, terminal: "xterm", noColor: "1", configured: true, configExplicit: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := EmojiEnabled(test.isTTY, test.terminal, test.noColor, test.configured, test.configExplicit); got != test.want {
				t.Fatalf("EmojiEnabled() = %v, want %v", got, test.want)
			}
		})
	}
}
