package handler

import "github.com/webappsgo/casreg/src/config"

func applyPageBranding(name, tagline *string, values []string) {
	*name = config.InternalName
	*tagline = ""
	if len(values) > 0 && values[0] != "" {
		*name = values[0]
	}
	if len(values) > 1 {
		*tagline = values[1]
	}
}
