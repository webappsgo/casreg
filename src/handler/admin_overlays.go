package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	goruntime "runtime"
	"strconv"
	"strings"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"gorm.io/gorm"
)

// OverlayStatus contains operator-safe runtime details for one overlay provider.
type OverlayStatus struct {
	State          string `json:"state"`
	Provider       string `json:"provider,omitempty"`
	BinaryPath     string `json:"binary_path,omitempty"`
	BinaryVersion  string `json:"binary_version,omitempty"`
	SAMAddress     string `json:"sam_address,omitempty"`
	Address        string `json:"onion_address,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds,omitempty"`
	CircuitsActive int    `json:"circuits_active,omitempty"`
}

// OverlayAdminRuntime is implemented by the app runtime to expose lifecycle
// operations without giving handlers access to provider internals.
type OverlayAdminRuntime interface {
	TorAdminStatus() OverlayStatus
	UpdateTorConfig(context.Context, config.TorConfig) error
	RestartTor(context.Context) error
	RegenerateTorAddress(context.Context) (string, error)
	TorVanityStatus() TorVanityStatus
	StartTorVanity(context.Context, string, int) error
	CancelTorVanity(context.Context) error
	ApplyTorVanity(context.Context, string) error
	ImportTorKeys(context.Context, map[string][]byte) error
	I2PAdminStatus() OverlayStatus
	UpdateI2PConfig(context.Context, config.I2PConfig) error
	ValidateI2PConfig(*config.I2PConfig) []config.I2PConfigValidation
	RestartI2P(context.Context) error
	RegenerateI2PAddress(context.Context) (string, error)
}

type TorVanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers"`
	Attempts       uint64   `json:"attempts"`
	Rate           uint64   `json:"rate"`
	ElapsedSeconds int64    `json:"elapsed_seconds"`
	Candidates     []string `json:"candidates"`
}

type overlayPageView struct {
	adminPageView
	Status     OverlayStatus
	Vanity     TorVanityStatus
	MaxWorkers int
	Tor        config.TorConfig
	I2P        config.I2PConfig
}

// AdminOverlayPage renders the authenticated, server-side overlay settings page.
func AdminOverlayPage(cfg *config.Config, db *gorm.DB, assets fs.FS, runtime OverlayAdminRuntime, network string, branding ...string) http.HandlerFunc {
	filename := "server/template/page/admin_overlay.tmpl"
	if network == "i2p" {
		filename = "server/template/page/admin_i2p.tmpl"
	}
	page, parseErr := parseAdminShellPage(assets, filename)
	return func(w http.ResponseWriter, r *http.Request) {
		if parseErr != nil {
			http.Error(w, "Overlay administration page unavailable", http.StatusInternalServerError)
			return
		}
		admin := middleware.GetServerAdminFromContext(r.Context())
		if admin == nil {
			http.Redirect(w, r, pagePath(r, cfg, "/server/auth/login"), http.StatusSeeOther)
			return
		}
		view := overlayPageView{adminPageView: newAdminPageView(cfg, r, admin, ""), Tor: cfg.Server.Tor}
		applyPageBranding(&view.ApplicationName, &view.Tagline, branding)
		if err := loadAdminPreferences(db, admin, &view.adminPageView); err != nil {
			http.Error(w, "Administration preferences are unavailable", http.StatusInternalServerError)
			return
		}
		if runtime != nil {
			if network == "i2p" {
				view.Title, view.Description, view.CurrentPage = "i2p eepsite", "Review and manage the I2P eepsite.", "i2p"
				view.Status, view.I2P = runtime.I2PAdminStatus(), cfg.Server.I2P
			} else {
				view.Title, view.Description, view.CurrentPage = "tor hidden service", "Review and manage the Tor hidden service.", "tor"
				view.Status = runtime.TorAdminStatus()
				view.Status.State = torAdminDisplayState(view.Status.State)
				view.Vanity = runtime.TorVanityStatus()
				view.MaxWorkers = goruntime.NumCPU()
			}
		} else {
			view.Title, view.Description, view.CurrentPage = "Overlay network", "Overlay runtime status is unavailable.", network
		}
		view.Notice = overlayNotice(r.URL.Query().Get("notice"))
		renderAdminTemplate(w, page, view, r, cfg)
	}
}

func overlayNotice(code string) string {
	return map[string]string{
		"saved":   "Overlay settings were applied.",
		"failed":  "The overlay change could not be applied.",
		"invalid": "The submitted settings are invalid.",
		"confirm": "Confirm address replacement by entering REGENERATE.",
	}[code]
}

// AdminOverlayAPI serves authenticated status, validation, and lifecycle actions.
func AdminOverlayAPI(cfg *config.Config, runtime OverlayAdminRuntime, network, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if runtime == nil {
			writeError(w, r, http.StatusServiceUnavailable, "OVERLAY_UNAVAILABLE", "Overlay runtime is unavailable", nil)
			return
		}
		if network == "tor" {
			torOverlayAPI(w, r, cfg, runtime, action)
			return
		}
		i2pOverlayAPI(w, r, cfg, runtime, action)
	}
}

// AdminOverlayWebAction handles CSRF-protected no-JavaScript form mutations.
func AdminOverlayWebAction(cfg *config.Config, runtime OverlayAdminRuntime, network, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if runtime == nil {
			http.Redirect(w, r, overlayPagePath(r, cfg, network, "failed"), http.StatusSeeOther)
			return
		}
		if action == "import" {
			if err := importTorForm(r, runtime); err != nil {
				http.Redirect(w, r, overlayPagePath(r, cfg, network, "failed"), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, overlayPagePath(r, cfg, network, "saved"), http.StatusSeeOther)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Redirect(w, r, overlayPagePath(r, cfg, network, "invalid"), http.StatusSeeOther)
			return
		}
		var err error
		switch action {
		case "update":
			err = updateOverlayFromForm(r, cfg, runtime, network)
		case "restart":
			if network == "tor" {
				err = runtime.RestartTor(r.Context())
			} else {
				err = runtime.RestartI2P(r.Context())
			}
		case "regenerate":
			if r.FormValue("confirm") != "REGENERATE" {
				http.Redirect(w, r, overlayPagePath(r, cfg, network, "confirm"), http.StatusSeeOther)
				return
			}
			if network == "tor" {
				_, err = runtime.RegenerateTorAddress(r.Context())
			} else {
				_, err = runtime.RegenerateI2PAddress(r.Context())
			}
		case "vanity-start":
			err = startVanityFromForm(r, runtime)
		case "vanity-cancel":
			err = runtime.CancelTorVanity(r.Context())
		case "vanity-apply":
			err = runtime.ApplyTorVanity(r.Context(), r.FormValue("address"))
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			var booleanErr booleanRequestError
			if errors.As(err, &booleanErr) {
				http.Error(w, booleanErr.Error(), http.StatusBadRequest)
				return
			}
			http.Redirect(w, r, overlayPagePath(r, cfg, network, "failed"), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, overlayPagePath(r, cfg, network, "saved"), http.StatusSeeOther)
	}
}

func updateOverlayFromForm(r *http.Request, cfg *config.Config, runtime OverlayAdminRuntime, network string) error {
	if network == "tor" {
		input := torConfigJSON(cfg.Server.Tor)
		var err error
		parsed, err := parseFormBool(r, "expose", false)
		if err != nil {
			return err
		}
		input.Expose = config.Bool(parsed)
		input.ContactEmail = r.FormValue("contact_email")
		parsed, err = parseFormBool(r, "use_network", false)
		if err != nil {
			return err
		}
		input.UseNetwork = config.Bool(parsed)
		parsed, err = parseFormBool(r, "allow_user_preference", false)
		if err != nil {
			return err
		}
		input.AllowUserPreference = config.Bool(parsed)
		parsed, err = parseFormBool(r, "safe_logging", false)
		if err != nil {
			return err
		}
		input.SafeLogging = config.Bool(parsed)
		parsed, err = parseFormBool(r, "close_circuit_on_stream_limit", false)
		if err != nil {
			return err
		}
		input.CloseCircuitOnStreamLimit = config.Bool(parsed)
		for _, field := range []struct {
			name string
			dest *int
		}{{"max_circuits", &input.MaxCircuits}, {"circuit_timeout", &input.CircuitTimeout}, {"startup_timeout", &input.StartupTimeout}, {"bootstrap_timeout", &input.BootstrapTimeout}, {"max_streams_per_circuit", &input.MaxStreamsPerCircuit}, {"num_intro_points", &input.NumIntroPoints}, {"virtual_port", &input.VirtualPort}} {
			if value := r.FormValue(field.name); value != "" {
				number, err := strconv.Atoi(value)
				if err != nil {
					return err
				}
				*field.dest = number
			}
		}
		if value := r.FormValue("bandwidth_rate"); value != "" {
			input.BandwidthRate = value
		}
		if value := r.FormValue("bandwidth_burst"); value != "" {
			input.BandwidthBurst = value
		}
		if value := r.FormValue("max_monthly_bandwidth"); value != "" {
			input.MaxMonthlyBandwidth = value
		}
		updated := input.apply(cfg.Server.Tor)
		if validation := config.ValidateTorConfig(&updated); len(validation) != 0 {
			return errors.New("tor settings validation failed")
		}
		return runtime.UpdateTorConfig(r.Context(), updated)
	}
	input := i2pConfigJSON(cfg.Server.I2P)
	var err error
	parsed, err := parseFormBool(r, "enabled", false)
	if err != nil {
		return err
	}
	input.Enabled = config.Bool(parsed)
	parsed, err = parseFormBool(r, "expose", false)
	if err != nil {
		return err
	}
	input.Expose = config.Bool(parsed)
	input.Binary = r.FormValue("binary")
	input.SAMAddress = r.FormValue("sam_address")
	for _, field := range []struct {
		name string
		dest *int
	}{{"virtual_port", &input.VirtualPort}, {"inbound_length", &input.InboundLength}, {"outbound_length", &input.OutboundLength}, {"inbound_quantity", &input.InboundQuantity}, {"outbound_quantity", &input.OutboundQuantity}, {"signature_type", &input.SignatureType}, {"bootstrap_timeout", &input.BootstrapTimeout}} {
		if value := r.FormValue(field.name); value != "" {
			number, err := strconv.Atoi(value)
			if err != nil {
				return err
			}
			*field.dest = number
		}
	}
	updated := input.apply(cfg.Server.I2P)
	if validation := runtime.ValidateI2PConfig(&updated); len(validation) != 0 {
		return errors.New("i2p settings validation failed")
	}
	return runtime.UpdateI2PConfig(r.Context(), updated)
}

func overlayPagePath(r *http.Request, cfg *config.Config, network, notice string) string {
	path := "/server/" + cfg.Server.AdminPath + "/network/" + network
	query := url.Values{"notice": []string{notice}}
	return pagePath(r, cfg, path) + "?" + query.Encode()
}

func startVanityFromForm(r *http.Request, overlayRuntime OverlayAdminRuntime) error {
	prefix := strings.TrimSpace(r.FormValue("prefix"))
	workers := 0
	if value := r.FormValue("workers"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		workers = parsed
	}
	return startTorVanity(r.Context(), overlayRuntime, prefix, workers)
}

func importTorForm(r *http.Request, overlayRuntime OverlayAdminRuntime) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024+1))
	if err != nil || len(body) > 2*1024*1024 {
		return errors.New("tor key upload is invalid or too large")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err := r.ParseMultipartForm(4 * 1024 * 1024); err != nil {
		return err
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	files := make(map[string][]byte)
	for _, field := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname", "archive"} {
		file, _, err := r.FormFile(field)
		if err != nil {
			continue
		}
		contents, readErr := io.ReadAll(io.LimitReader(file, 1024*1024+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || len(contents) == 0 || len(contents) > 1024*1024 {
			return errors.New("tor key upload is invalid or too large")
		}
		files[field] = contents
	}
	if (len(files["hs_ed25519_secret_key"]) == 0 && len(files["archive"]) == 0) || (len(files["hs_ed25519_secret_key"]) != 0 && len(files["archive"]) != 0) {
		return errors.New("upload one secret key file or one key archive")
	}
	hasPublicKey := len(files["hs_ed25519_public_key"]) != 0
	hasHostname := len(files["hostname"]) != 0
	if hasPublicKey != hasHostname {
		return errors.New("upload both the public key and hostname or neither")
	}
	return overlayRuntime.ImportTorKeys(r.Context(), files)
}

func startTorVanity(ctx context.Context, overlayRuntime OverlayAdminRuntime, prefix string, workers int) error {
	if len(prefix) < 1 || len(prefix) > 6 {
		return errors.New("vanity prefix must contain 1 to 6 base32 characters")
	}
	for _, character := range prefix {
		letter := character >= 'a' && character <= 'z'
		digit := character >= '2' && character <= '7'
		if !letter && !digit {
			return errors.New("vanity prefix must use lowercase base32 characters a-z and 2-7")
		}
	}
	if workers == 0 {
		workers = goruntime.NumCPU() - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > goruntime.NumCPU() {
		return errors.New("vanity workers must be between 1 and the logical CPU count")
	}
	return overlayRuntime.StartTorVanity(ctx, prefix, workers)
}

func vanityStatusAPI(w http.ResponseWriter, r *http.Request, overlayRuntime OverlayAdminRuntime) {
	writeSuccess(w, r, http.StatusOK, overlayRuntime.TorVanityStatus())
}

func importTorAPI(w http.ResponseWriter, r *http.Request, overlayRuntime OverlayAdminRuntime) {
	if err := importTorForm(r, overlayRuntime); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "KEY_IMPORT_FAILED", "tor key material could not be imported", nil)
		return
	}
	writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "status": map[string]string{"state": "restarting"}})
}

func torOverlayAPI(w http.ResponseWriter, r *http.Request, cfg *config.Config, runtime OverlayAdminRuntime, action string) {
	switch action {
	case "status":
		writeSuccess(w, r, http.StatusOK, map[string]any{"status": torStatusJSON(runtime.TorAdminStatus()), "config": torConfigJSON(cfg.Server.Tor)})
	case "vanity-status":
		vanityStatusAPI(w, r, runtime)
	case "vanity-start":
		var input struct {
			Prefix  string `json:"prefix"`
			Workers int    `json:"workers"`
		}
		if err := decodeOverlayInput(w, r, &input); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Request body must contain vanity search settings", nil)
			return
		}
		input.Prefix = strings.TrimSpace(input.Prefix)
		status := runtime.TorVanityStatus()
		if status.State == "running" {
			writeError(w, r, http.StatusConflict, "VANITY_RUNNING", "A vanity search is already running for prefix "+status.Prefix, nil)
			return
		}
		if err := startTorVanity(r.Context(), runtime, input.Prefix, input.Workers); err != nil {
			if status := runtime.TorVanityStatus(); status.State == "running" {
				writeError(w, r, http.StatusConflict, "VANITY_RUNNING", "A vanity search is already running for prefix "+status.Prefix, nil)
				return
			}
			writeError(w, r, http.StatusUnprocessableEntity, "VANITY_INVALID", err.Error(), nil)
			return
		}
		writeSuccess(w, r, http.StatusAccepted, runtime.TorVanityStatus())
	case "vanity-cancel":
		if err := runtime.CancelTorVanity(r.Context()); err != nil {
			writeError(w, r, http.StatusConflict, "VANITY_CANCEL_FAILED", "The vanity search could not be cancelled", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, runtime.TorVanityStatus())
	case "vanity-apply":
		var input struct {
			Address string `json:"address"`
		}
		if err := decodeOverlayInput(w, r, &input); err != nil || input.Address == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Request body must contain a candidate onion address", nil)
			return
		}
		if err := runtime.ApplyTorVanity(r.Context(), input.Address); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VANITY_APPLY_FAILED", "The vanity address could not be applied", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "status": map[string]string{"state": "restarting"}})
	case "import":
		importTorAPI(w, r, runtime)
	case "validate", "update":
		var input torAdminPatch
		if err := decodeOverlayInput(w, r, &input); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Request body must be valid Tor settings", nil)
			return
		}
		updated := input.apply(cfg.Server.Tor)
		validation := config.ValidateTorConfig(&updated)
		if len(validation) != 0 {
			if action == "validate" {
				writeSuccess(w, r, http.StatusOK, map[string]any{"valid": false, "errors": validation})
			} else {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "tor settings are invalid", validation)
			}
			return
		}
		if action == "validate" {
			writeSuccess(w, r, http.StatusOK, map[string]any{"valid": true, "errors": []config.TorConfigValidation{}})
			return
		}
		if err := runtime.UpdateTorConfig(r.Context(), updated); err != nil {
			writeError(w, r, http.StatusInternalServerError, "OVERLAY_UPDATE_FAILED", "tor settings could not be saved", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "message": "Configuration saved. Tor restarting...", "status": map[string]string{"state": "restarting"}})
	case "restart":
		if err := runtime.RestartTor(r.Context()); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "OVERLAY_RESTART_FAILED", "tor could not be restarted", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "status": map[string]string{"state": "restarting"}})
	case "regenerate":
		var input struct {
			Confirm string `json:"confirm"`
		}
		if err := decodeOverlayInput(w, r, &input); err != nil || input.Confirm != "REGENERATE" {
			writeError(w, r, http.StatusUnprocessableEntity, "CONFIRMATION_REQUIRED", "Set confirm to REGENERATE to replace the current onion address", nil)
			return
		}
		address, err := runtime.RegenerateTorAddress(r.Context())
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "OVERLAY_REGENERATE_FAILED", "tor address could not be regenerated", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "onion_address": address})
	default:
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Overlay action was not found", nil)
	}
}

func i2pOverlayAPI(w http.ResponseWriter, r *http.Request, cfg *config.Config, runtime OverlayAdminRuntime, action string) {
	switch action {
	case "status":
		writeSuccess(w, r, http.StatusOK, map[string]any{"status": i2pStatusJSON(runtime.I2PAdminStatus()), "config": i2pConfigJSON(cfg.Server.I2P)})
	case "validate", "update":
		var input i2pAdminPatch
		if err := decodeOverlayInput(w, r, &input); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_BODY", "Request body must be valid I2P settings", nil)
			return
		}
		updated := input.apply(cfg.Server.I2P)
		validation := runtime.ValidateI2PConfig(&updated)
		if len(validation) != 0 {
			if action == "validate" {
				writeSuccess(w, r, http.StatusOK, map[string]any{"valid": false, "errors": validation})
			} else {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "i2p settings are invalid", validation)
			}
			return
		}
		if action == "validate" {
			writeSuccess(w, r, http.StatusOK, map[string]any{"valid": true, "errors": []config.I2PConfigValidation{}})
			return
		}
		if err := runtime.UpdateI2PConfig(r.Context(), updated); err != nil {
			writeError(w, r, http.StatusInternalServerError, "OVERLAY_UPDATE_FAILED", "i2p settings could not be saved", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "message": "Configuration saved. I2P restarting...", "status": map[string]string{"state": "restarting"}})
	case "restart":
		if err := runtime.RestartI2P(r.Context()); err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "OVERLAY_RESTART_FAILED", "i2p could not be restarted", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "status": map[string]string{"state": "restarting"}})
	case "regenerate":
		var input struct {
			Confirm string `json:"confirm"`
		}
		if err := decodeOverlayInput(w, r, &input); err != nil || input.Confirm != "REGENERATE" {
			writeError(w, r, http.StatusUnprocessableEntity, "CONFIRMATION_REQUIRED", "Set confirm to REGENERATE to replace the current I2P address", nil)
			return
		}
		address, err := runtime.RegenerateI2PAddress(r.Context())
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "OVERLAY_REGENERATE_FAILED", "i2p address could not be regenerated", nil)
			return
		}
		writeSuccess(w, r, http.StatusOK, map[string]any{"success": true, "eepsite_address": address})
	default:
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Overlay action was not found", nil)
	}
}

type torAdminConfig struct {
	Expose                    config.Bool `json:"expose"`
	ContactEmail              string      `json:"contact_email"`
	UseNetwork                config.Bool `json:"use_network"`
	AllowUserPreference       config.Bool `json:"allow_user_preference"`
	MaxCircuits               int         `json:"max_circuits"`
	CircuitTimeout            int         `json:"circuit_timeout"`
	StartupTimeout            int         `json:"startup_timeout"`
	BootstrapTimeout          int         `json:"bootstrap_timeout"`
	SafeLogging               config.Bool `json:"safe_logging"`
	MaxStreamsPerCircuit      int         `json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit config.Bool `json:"close_circuit_on_stream_limit"`
	BandwidthRate             string      `json:"bandwidth_rate"`
	BandwidthBurst            string      `json:"bandwidth_burst"`
	MaxMonthlyBandwidth       string      `json:"max_monthly_bandwidth"`
	NumIntroPoints            int         `json:"num_intro_points"`
	VirtualPort               int         `json:"virtual_port"`
}

type torAdminPatch struct {
	Expose                    *config.Bool `json:"expose"`
	ContactEmail              *string      `json:"contact_email"`
	UseNetwork                *config.Bool `json:"use_network"`
	AllowUserPreference       *config.Bool `json:"allow_user_preference"`
	MaxCircuits               *int         `json:"max_circuits"`
	CircuitTimeout            *int         `json:"circuit_timeout"`
	StartupTimeout            *int         `json:"startup_timeout"`
	BootstrapTimeout          *int         `json:"bootstrap_timeout"`
	SafeLogging               *config.Bool `json:"safe_logging"`
	MaxStreamsPerCircuit      *int         `json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit *config.Bool `json:"close_circuit_on_stream_limit"`
	BandwidthRate             *string      `json:"bandwidth_rate"`
	BandwidthBurst            *string      `json:"bandwidth_burst"`
	MaxMonthlyBandwidth       *string      `json:"max_monthly_bandwidth"`
	NumIntroPoints            *int         `json:"num_intro_points"`
	VirtualPort               *int         `json:"virtual_port"`
}

func (input torAdminPatch) apply(current config.TorConfig) config.TorConfig {
	if input.Expose != nil {
		current.Expose = bool(*input.Expose)
	}
	if input.ContactEmail != nil {
		current.ContactEmail = *input.ContactEmail
	}
	if input.UseNetwork != nil {
		current.UseNetwork = bool(*input.UseNetwork)
	}
	if input.AllowUserPreference != nil {
		current.AllowUserPreference = bool(*input.AllowUserPreference)
	}
	if input.MaxCircuits != nil {
		current.MaxCircuits = *input.MaxCircuits
	}
	if input.CircuitTimeout != nil {
		current.CircuitTimeout = *input.CircuitTimeout
	}
	if input.StartupTimeout != nil {
		current.StartupTimeout = *input.StartupTimeout
	}
	if input.BootstrapTimeout != nil {
		current.BootstrapTimeout = *input.BootstrapTimeout
	}
	if input.SafeLogging != nil {
		current.SafeLogging = bool(*input.SafeLogging)
	}
	if input.MaxStreamsPerCircuit != nil {
		current.MaxStreamsPerCircuit = *input.MaxStreamsPerCircuit
	}
	if input.CloseCircuitOnStreamLimit != nil {
		current.CloseCircuitOnStreamLimit = bool(*input.CloseCircuitOnStreamLimit)
	}
	if input.BandwidthRate != nil {
		current.BandwidthRate = *input.BandwidthRate
	}
	if input.BandwidthBurst != nil {
		current.BandwidthBurst = *input.BandwidthBurst
	}
	if input.MaxMonthlyBandwidth != nil {
		current.MaxMonthlyBandwidth = *input.MaxMonthlyBandwidth
	}
	if input.NumIntroPoints != nil {
		current.NumIntroPoints = *input.NumIntroPoints
	}
	if input.VirtualPort != nil {
		current.VirtualPort = *input.VirtualPort
	}
	return current
}

func torConfigJSON(cfg config.TorConfig) torAdminConfig {
	return torAdminConfig{
		Expose: config.Bool(cfg.Expose), ContactEmail: cfg.ContactEmail,
		UseNetwork: config.Bool(cfg.UseNetwork), AllowUserPreference: config.Bool(cfg.AllowUserPreference),
		MaxCircuits: cfg.MaxCircuits, CircuitTimeout: cfg.CircuitTimeout,
		StartupTimeout: cfg.StartupTimeout, BootstrapTimeout: cfg.BootstrapTimeout,
		SafeLogging: config.Bool(cfg.SafeLogging), MaxStreamsPerCircuit: cfg.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: config.Bool(cfg.CloseCircuitOnStreamLimit),
		BandwidthRate:             cfg.BandwidthRate, BandwidthBurst: cfg.BandwidthBurst,
		MaxMonthlyBandwidth: cfg.MaxMonthlyBandwidth, NumIntroPoints: cfg.NumIntroPoints,
		VirtualPort: cfg.VirtualPort,
	}
}

func (input torAdminConfig) apply(current config.TorConfig) config.TorConfig {
	current.Expose, current.ContactEmail = bool(input.Expose), input.ContactEmail
	current.UseNetwork, current.AllowUserPreference = bool(input.UseNetwork), bool(input.AllowUserPreference)
	current.MaxCircuits, current.CircuitTimeout = input.MaxCircuits, input.CircuitTimeout
	current.StartupTimeout, current.BootstrapTimeout = input.StartupTimeout, input.BootstrapTimeout
	current.SafeLogging, current.MaxStreamsPerCircuit = bool(input.SafeLogging), input.MaxStreamsPerCircuit
	current.CloseCircuitOnStreamLimit = bool(input.CloseCircuitOnStreamLimit)
	current.BandwidthRate, current.BandwidthBurst = input.BandwidthRate, input.BandwidthBurst
	current.MaxMonthlyBandwidth, current.NumIntroPoints = input.MaxMonthlyBandwidth, input.NumIntroPoints
	current.VirtualPort = input.VirtualPort
	return current
}

type i2pAdminConfig struct {
	Enabled          config.Bool `json:"enabled"`
	Expose           config.Bool `json:"expose"`
	Binary           string      `json:"binary"`
	SAMAddress       string      `json:"sam_address"`
	VirtualPort      int         `json:"virtual_port"`
	InboundLength    int         `json:"inbound_length"`
	OutboundLength   int         `json:"outbound_length"`
	InboundQuantity  int         `json:"inbound_quantity"`
	OutboundQuantity int         `json:"outbound_quantity"`
	SignatureType    int         `json:"signature_type"`
	BootstrapTimeout int         `json:"bootstrap_timeout"`
}

type i2pAdminPatch struct {
	Enabled          *config.Bool `json:"enabled"`
	Expose           *config.Bool `json:"expose"`
	Binary           *string      `json:"binary"`
	SAMAddress       *string      `json:"sam_address"`
	VirtualPort      *int         `json:"virtual_port"`
	InboundLength    *int         `json:"inbound_length"`
	OutboundLength   *int         `json:"outbound_length"`
	InboundQuantity  *int         `json:"inbound_quantity"`
	OutboundQuantity *int         `json:"outbound_quantity"`
	SignatureType    *int         `json:"signature_type"`
	BootstrapTimeout *int         `json:"bootstrap_timeout"`
}

func (input i2pAdminPatch) apply(current config.I2PConfig) config.I2PConfig {
	if input.Enabled != nil {
		current.Enabled = bool(*input.Enabled)
	}
	if input.Expose != nil {
		current.Expose = bool(*input.Expose)
	}
	if input.Binary != nil {
		current.Binary = *input.Binary
	}
	if input.SAMAddress != nil {
		current.SAMAddress = *input.SAMAddress
	}
	if input.VirtualPort != nil {
		current.VirtualPort = *input.VirtualPort
	}
	if input.InboundLength != nil {
		current.InboundLength = *input.InboundLength
	}
	if input.OutboundLength != nil {
		current.OutboundLength = *input.OutboundLength
	}
	if input.InboundQuantity != nil {
		current.InboundQuantity = *input.InboundQuantity
	}
	if input.OutboundQuantity != nil {
		current.OutboundQuantity = *input.OutboundQuantity
	}
	if input.SignatureType != nil {
		current.SignatureType = *input.SignatureType
	}
	if input.BootstrapTimeout != nil {
		current.BootstrapTimeout = *input.BootstrapTimeout
	}
	return current
}

func i2pConfigJSON(cfg config.I2PConfig) i2pAdminConfig {
	return i2pAdminConfig{
		Enabled: config.Bool(cfg.Enabled), Expose: config.Bool(cfg.Expose), Binary: cfg.Binary,
		SAMAddress: cfg.SAMAddress, VirtualPort: cfg.VirtualPort,
		InboundLength: cfg.InboundLength, OutboundLength: cfg.OutboundLength,
		InboundQuantity: cfg.InboundQuantity, OutboundQuantity: cfg.OutboundQuantity,
		SignatureType: cfg.SignatureType, BootstrapTimeout: cfg.BootstrapTimeout,
	}
}

func (input i2pAdminConfig) apply(current config.I2PConfig) config.I2PConfig {
	current.Enabled, current.Expose, current.Binary = bool(input.Enabled), bool(input.Expose), input.Binary
	current.SAMAddress, current.VirtualPort = input.SAMAddress, input.VirtualPort
	current.InboundLength, current.OutboundLength = input.InboundLength, input.OutboundLength
	current.InboundQuantity, current.OutboundQuantity = input.InboundQuantity, input.OutboundQuantity
	current.SignatureType, current.BootstrapTimeout = input.SignatureType, input.BootstrapTimeout
	return current
}

func torStatusJSON(status OverlayStatus) map[string]any {
	return map[string]any{
		"state": torAdminDisplayState(status.State), "binary_path": status.BinaryPath, "binary_version": status.BinaryVersion,
		"onion_address": status.Address, "uptime_seconds": status.UptimeSeconds, "circuits_active": status.CircuitsActive,
	}
}

func torAdminDisplayState(state string) string {
	switch state {
	case "running", "healthy":
		return "connected"
	case "no_provider", "disabled":
		return "not_installed"
	case "error", "unavailable":
		return "error"
	default:
		return state
	}
}

func i2pStatusJSON(status OverlayStatus) map[string]any {
	return map[string]any{
		"state": status.State, "provider": status.Provider, "binary_path": status.BinaryPath,
		"sam_address": status.SAMAddress, "eepsite_address": status.Address, "uptime_seconds": status.UptimeSeconds,
	}
}

func decodeOverlayInput(w http.ResponseWriter, r *http.Request, value any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request contains multiple JSON values")
	}
	return nil
}
