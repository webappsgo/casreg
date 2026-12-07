package app

func isHelpOrVersionRequest(args []string) bool {
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	if len(args) > 0 && (args[0] == "help" || args[0] == "version") {
		return true
	}
	if len(args) > 1 && (args[1] == "help" || args[1] == "version") {
		return true
	}
	for _, argument := range args {
		if argument == "--" {
			return false
		}
		switch argument {
		case "--help", "-h", "--version", "-v", "--help=true", "-h=true", "--version=true", "-v=true":
			return true
		}
	}
	return false
}
