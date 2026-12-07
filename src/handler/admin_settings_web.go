package handler

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
)

var adminHostnameLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// AdminSettingsWebAction validates and persists the server's node-local settings.
func AdminSettingsWebAction(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if middleware.GetServerAdminFromContext(r.Context()) == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Settings form is invalid", http.StatusBadRequest)
			return
		}
		allowed := map[string]bool{"csrf_token": true, "port": true, "mode": true, "fqdn": true, "address": true, "daemonize": true, "pidfile": true}
		for name := range r.Form {
			if !allowed[name] {
				http.Error(w, "Settings form contains an unsupported field", http.StatusBadRequest)
				return
			}
		}
		port := strings.TrimSpace(r.FormValue("port"))
		httpPort, httpsPort, err := config.ParsePortSpec(port)
		if err != nil {
			http.Error(w, "Port must be one value or an HTTP,HTTPS pair with distinct ports from 1 to 65535", http.StatusUnprocessableEntity)
			return
		}
		mode := strings.TrimSpace(r.FormValue("mode"))
		if mode != "production" && mode != "development" && mode != "debug" {
			http.Error(w, "Mode must be production, development, or debug", http.StatusUnprocessableEntity)
			return
		}
		fqdn := strings.TrimSuffix(strings.TrimSpace(r.FormValue("fqdn")), ".")
		if fqdn != "" && !validAdminFQDN(fqdn) {
			http.Error(w, "FQDN must be a valid fully qualified hostname", http.StatusUnprocessableEntity)
			return
		}
		address := strings.TrimSpace(r.FormValue("address"))
		if address == "" || net.ParseIP(strings.Trim(address, "[]")) == nil {
			http.Error(w, "Listen address must be an IPv4 or IPv6 address", http.StatusUnprocessableEntity)
			return
		}
		daemonize, err := postedToggle(r.Form["daemonize"])
		if err != nil {
			http.Error(w, "Daemonize setting is invalid", http.StatusUnprocessableEntity)
			return
		}
		pidfile, err := postedToggle(r.Form["pidfile"])
		if err != nil {
			http.Error(w, "PID file setting is invalid", http.StatusUnprocessableEntity)
			return
		}
		serverSettings := map[string]any{"server": map[string]any{
			"port": port, "mode": mode, "fqdn": fqdn, "address": address,
			"daemonize": daemonize, "pidfile": pidfile,
		}}
		if err := config.WriteSetupConfig(cfg.ConfigDir, serverSettings, nil); err != nil {
			http.Error(w, "Server settings could not be saved", http.StatusInternalServerError)
			return
		}
		restartRequired := httpPort != cfg.Server.Port || httpsPort != cfg.Server.HTTPSPort || mode != cfg.Server.Mode || address != cfg.Server.Host || daemonize != cfg.Server.Daemonize || pidfile != cfg.Server.PIDFileEnabled
		cfg.Server.Port, cfg.Server.HTTPSPort = httpPort, httpsPort
		cfg.Server.Mode, cfg.Server.FQDN, cfg.Server.Host = mode, fqdn, address
		cfg.Server.Daemonize, cfg.Server.PIDFileEnabled = daemonize, pidfile
		cfg.Daemon = daemonize
		notice := "saved"
		if restartRequired {
			notice = "saved-restart"
		}
		location := "/server/" + cfg.Server.AdminPath + "/settings?notice=" + notice
		http.Redirect(w, r, pagePath(r, cfg, location), http.StatusSeeOther)
	}
}

func validAdminFQDN(hostname string) bool {
	if len(hostname) > 253 || net.ParseIP(hostname) != nil {
		return false
	}
	labels := strings.Split(hostname, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !adminHostnameLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func postedToggle(values []string) (bool, error) {
	if len(values) == 0 || len(values) > 2 {
		return false, fmt.Errorf("toggle must have one or two values")
	}
	result := false
	for _, value := range values {
		switch value {
		case "0":
		case "1":
			result = true
		default:
			return false, fmt.Errorf("toggle value must be 0 or 1")
		}
	}
	return result, nil
}
