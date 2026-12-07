package output

// ColorEnabled applies the shared stdout, CLI, terminal, config, and NO_COLOR policy.
func ColorEnabled(isTTY bool, terminal, noColor, cliValue string, cliExplicit, configured, configExplicit bool) bool {
	if !isTTY {
		return false
	}
	if noColor != "" {
		return false
	}
	if cliExplicit && cliValue == "no" {
		return false
	}
	if cliExplicit && cliValue == "yes" {
		return true
	}
	if terminal == "dumb" {
		return false
	}
	if configExplicit {
		return configured
	}
	return true
}

// EmojiEnabled applies the shared stdout, terminal, config, and NO_COLOR policy.
func EmojiEnabled(isTTY bool, terminal, noColor string, configured, configExplicit bool) bool {
	if !isTTY || terminal == "dumb" {
		return false
	}
	if noColor != "" {
		return false
	}
	if configExplicit {
		return configured
	}
	return true
}
