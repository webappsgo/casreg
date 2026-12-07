package handler

import (
	"bytes"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
)

type debugComponentControl struct {
	ID       string
	Kind     string
	Size     string
	State    string
	Label    string
	Value    string
	Help     string
	Invalid  bool
	Disabled bool
	ReadOnly bool
	Hover    bool
	Focus    bool
}

type debugComponentFrame struct {
	Theme     string
	Direction string
}

// DebugComponents renders the shared component library in its documented states.
func DebugComponents(assets fs.FS) http.HandlerFunc {
	page, parseErr := parsePublicShellPage(assets, "debug_components.tmpl")
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if parseErr != nil {
			http.Error(w, "Component gallery unavailable", http.StatusInternalServerError)
			return
		}
		data := debugComponentsTemplateData(r)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var rendered bytes.Buffer
		if err := executePageTemplate(&rendered, page, data); err != nil {
			http.Error(w, "Component gallery unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(rendered.Len()))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(rendered.Bytes())
	}
}

func debugComponentsTemplateData(r *http.Request) map[string]any {
	view := newAuthPageView(nil, r, "Component gallery", "Debug view of the shared interface components and their documented states.")
	view.Mode = "debug"
	view.RegistrationEnabled = false
	view.LoginEnabled = false
	view.PageDescription = view.Description
	data := pageTemplateData(view, resolvedBaseURL(r, nil))
	data["Frames"] = []debugComponentFrame{
		{Theme: "dark", Direction: "ltr"},
		{Theme: "dark", Direction: "rtl"},
		{Theme: "light", Direction: "ltr"},
		{Theme: "light", Direction: "rtl"},
	}
	data["ButtonVariants"] = []string{"primary", "secondary", "danger", "ghost", "icon"}
	data["ButtonSizes"] = []string{"sm", "lg", "xl"}
	data["BadgeVariants"] = []string{"ok", "warning", "error", "info", "neutral", "production", "development", "debug"}
	data["BadgeSizes"] = []string{"sm", "lg"}
	data["AlertVariants"] = []string{"info", "success", "warning", "error"}
	data["Controls"] = debugComponentControls()
	data["InputSizes"] = []string{"sm", "lg"}
	data["ToggleSizes"] = []string{"sm", "lg"}
	data["TileSizes"] = []string{"sm", "lg", "xl"}
	data["EmptyStateSizes"] = []string{"lg", "xl"}
	data["IconSizes"] = []string{"sm", "lg", "xl"}
	data["SiteBannerVariants"] = []string{"info", "success", "warning", "error"}
	data["BlockButtonVariants"] = []string{"primary", "secondary", "danger", "ghost"}
	return data
}

func debugComponentControls() []debugComponentControl {
	var controls []debugComponentControl
	for _, kind := range []string{"input", "select", "textarea"} {
		for _, size := range []string{"sm", "lg"} {
			for _, state := range []string{"default", "hover", "focus", "invalid", "disabled", "read-only"} {
				id := strings.Join([]string{"gallery", kind, size, state}, "-")
				control := debugComponentControl{ID: id, Kind: kind, Size: size, State: state, Label: strings.ToUpper(kind[:1]) + kind[1:] + " · " + size + " · " + state, Value: "Sample value", Help: "State preview for keyboard, pointer, and validation review."}
				control.Hover = state == "hover"
				control.Focus = state == "focus"
				control.Invalid = state == "invalid"
				control.Disabled = state == "disabled"
				control.ReadOnly = state == "read-only"
				controls = append(controls, control)
			}
		}
	}
	return controls
}
