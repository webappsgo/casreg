package handler

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
	"github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/server"
)

type overlayAdminRuntimeStub struct {
	torStatus     OverlayStatus
	i2pStatus     OverlayStatus
	vanityStatus  TorVanityStatus
	torConfig     config.TorConfig
	i2pConfig     config.I2PConfig
	torUpdates    int
	i2pUpdates    int
	restarts      int
	regenerations int
	vanityStarts  int
	vanityCancels int
	vanityApplies int
	keyImports    int
}

func (stub *overlayAdminRuntimeStub) TorAdminStatus() OverlayStatus { return stub.torStatus }
func (stub *overlayAdminRuntimeStub) UpdateTorConfig(_ context.Context, cfg config.TorConfig) error {
	stub.torConfig, stub.torUpdates = cfg, stub.torUpdates+1
	return nil
}
func (stub *overlayAdminRuntimeStub) RestartTor(context.Context) error {
	stub.restarts++
	return nil
}
func (stub *overlayAdminRuntimeStub) RegenerateTorAddress(context.Context) (string, error) {
	stub.regenerations++
	return "newaddress.onion", nil
}
func (stub *overlayAdminRuntimeStub) TorVanityStatus() TorVanityStatus { return stub.vanityStatus }
func (stub *overlayAdminRuntimeStub) StartTorVanity(_ context.Context, prefix string, workers int) error {
	stub.vanityStarts++
	stub.vanityStatus = TorVanityStatus{State: "running", Prefix: prefix, Workers: workers}
	return nil
}
func (stub *overlayAdminRuntimeStub) CancelTorVanity(context.Context) error {
	stub.vanityCancels++
	stub.vanityStatus = TorVanityStatus{State: "idle", Candidates: []string{}}
	return nil
}
func (stub *overlayAdminRuntimeStub) ApplyTorVanity(context.Context, string) error {
	stub.vanityApplies++
	return nil
}
func (stub *overlayAdminRuntimeStub) ImportTorKeys(context.Context, map[string][]byte) error {
	stub.keyImports++
	return nil
}
func (stub *overlayAdminRuntimeStub) I2PAdminStatus() OverlayStatus { return stub.i2pStatus }
func (stub *overlayAdminRuntimeStub) UpdateI2PConfig(_ context.Context, cfg config.I2PConfig) error {
	stub.i2pConfig, stub.i2pUpdates = cfg, stub.i2pUpdates+1
	return nil
}
func (*overlayAdminRuntimeStub) ValidateI2PConfig(cfg *config.I2PConfig) []config.I2PConfigValidation {
	return config.ValidateI2PConfig(cfg)
}
func (stub *overlayAdminRuntimeStub) RestartI2P(context.Context) error {
	stub.restarts++
	return nil
}
func (stub *overlayAdminRuntimeStub) RegenerateI2PAddress(context.Context) (string, error) {
	stub.regenerations++
	return "newaddress.b32.i2p", nil
}

func TestTorAdminStatusUsesDocumentedJSONNames(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{APIVersion: "v1", AdminPath: "administration"}}
	runtime := &overlayAdminRuntimeStub{torStatus: OverlayStatus{State: "connected", BinaryPath: "/usr/bin/tor", BinaryVersion: "0.4.8.9", Address: "example.onion", UptimeSeconds: 42, CircuitsActive: 3}}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/tor", nil)
	AdminOverlayAPI(cfg, runtime, "tor", "status").ServeHTTP(response, request)

	body := response.Body.String()
	for _, expected := range []string{`"onion_address": "example.onion"`, `"binary_path": "/usr/bin/tor"`, `"circuits_active": 3`, `"use_network"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("response missing %s: %s", expected, body)
		}
	}
}

func TestOverlayPagesRenderRuntimeStatusForTorAndI2P(t *testing.T) {
	db, cfg, session, _ := newAdminPageFlow(t)
	runtime := &overlayAdminRuntimeStub{
		torStatus:    OverlayStatus{State: "connected", Address: "service.onion"},
		i2pStatus:    OverlayStatus{State: "running", Address: "service.b32.i2p"},
		vanityStatus: TorVanityStatus{State: "idle", Candidates: []string{}},
	}
	for _, test := range []struct {
		network string
		want    string
	}{
		{network: "tor", want: "service.onion"},
		{network: "i2p", want: "service.b32.i2p"},
	} {
		t.Run(test.network, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/administration/network/"+test.network, nil)
			request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
			response := httptest.NewRecorder()
			protectedAdminPage(cfg, db, AdminOverlayPage(cfg, db, server.Assets, runtime, test.network, "Casreg", "Registry")).ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("overlay page status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/network/tor?notice=saved", nil)
	request.AddCookie(&http.Cookie{Name: middleware.AdminSessionCookie, Value: session})
	response := httptest.NewRecorder()
	protectedAdminPage(cfg, db, AdminOverlayPage(cfg, db, server.Assets, nil, "tor")).ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Overlay runtime status is unavailable.") || overlayNotice("confirm") == "" || overlayNotice("unknown") != "" {
		t.Fatalf("unavailable overlay page status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOverlayFormRejectsInvalidBooleanValues(t *testing.T) {
	cfg := &config.Config{}
	runtime := &overlayAdminRuntimeStub{}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/network/tor", strings.NewReader("expose=maybe"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	AdminOverlayWebAction(cfg, runtime, "tor", "update").ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid boolean status = %d, want %d: %s", response.Code, http.StatusBadRequest, response.Body.String())
	}
	if runtime.torUpdates != 0 {
		t.Fatalf("invalid boolean updated Tor settings %d times", runtime.torUpdates)
	}
}

func TestOverlayWebActionsImportKeysStartVanityAndRequireConfirmation(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{AdminPath: "administration"}}
	runtime := &overlayAdminRuntimeStub{}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("archive", "tor-keys.tar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("archive contents")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/tor/import", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	AdminOverlayWebAction(cfg, runtime, "tor", "import").ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || runtime.keyImports != 1 {
		t.Fatalf("Tor key import status=%d imports=%d location=%q", response.Code, runtime.keyImports, response.Header().Get("Location"))
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/network/tor/vanity", strings.NewReader("prefix=myapp&workers=1"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	AdminOverlayWebAction(cfg, runtime, "tor", "vanity-start").ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || runtime.vanityStarts != 1 || runtime.vanityStatus.Prefix != "myapp" {
		t.Fatalf("Tor vanity form status=%d status=%+v location=%q", response.Code, runtime.vanityStatus, response.Header().Get("Location"))
	}

	request = httptest.NewRequest(http.MethodPost, "/server/administration/network/tor/regenerate", strings.NewReader("confirm=yes"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response = httptest.NewRecorder()
	AdminOverlayWebAction(cfg, runtime, "tor", "regenerate").ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "notice=confirm") || runtime.regenerations != 0 {
		t.Fatalf("unconfirmed Tor regeneration status=%d location=%q count=%d", response.Code, response.Header().Get("Location"), runtime.regenerations)
	}
}

func TestTorAdminValidationDoesNotApplyInvalidSettings(t *testing.T) {
	cfg := &config.Config{}
	runtime := &overlayAdminRuntimeStub{}
	body := strings.NewReader(`{"max_circuits":0,"circuit_timeout":60,"startup_timeout":60,"bootstrap_timeout":180,"safe_logging":true,"max_streams_per_circuit":100,"close_circuit_on_stream_limit":true,"bandwidth_rate":"1 MB","bandwidth_burst":"2 MB","max_monthly_bandwidth":"100 GB","num_intro_points":3,"virtual_port":80}`)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/tor/validate", body)
	response := httptest.NewRecorder()
	AdminOverlayAPI(cfg, runtime, "tor", "validate").ServeHTTP(response, request)

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid": false`) {
		t.Fatalf("validation response = %d %s", response.Code, response.Body.String())
	}
	if runtime.torUpdates != 0 {
		t.Fatalf("invalid settings were applied %d times", runtime.torUpdates)
	}
}

func TestTorAdminUpdatePreservesRuntimeOwnedSettings(t *testing.T) {
	current := config.TorConfig{Binary: "/usr/bin/tor", Expose: true, ContactEmail: "ops@example.test"}
	cfg := &config.Config{Server: config.ServerConfig{Tor: current}}
	runtime := &overlayAdminRuntimeStub{}
	body := strings.NewReader(`{"expose":"affirmative","contact_email":"ops@example.test","use_network":"oui","allow_user_preference":"negative","max_circuits":32,"circuit_timeout":60,"startup_timeout":60,"bootstrap_timeout":180,"safe_logging":"yes","max_streams_per_circuit":100,"close_circuit_on_stream_limit":"true","bandwidth_rate":"1 MB","bandwidth_burst":"2 MB","max_monthly_bandwidth":"100 GB","num_intro_points":3,"virtual_port":80}`)
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/tor", body)
	response := httptest.NewRecorder()
	AdminOverlayAPI(cfg, runtime, "tor", "update").ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("update response = %d %s", response.Code, response.Body.String())
	}
	if runtime.torUpdates != 1 || runtime.torConfig.Binary != current.Binary || !runtime.torConfig.Expose || runtime.torConfig.ContactEmail != current.ContactEmail {
		t.Fatalf("runtime-owned Tor fields were not preserved: %+v", runtime.torConfig)
	}
}

func TestTorAdminPatchKeepsOmittedSettings(t *testing.T) {
	current := config.TorConfig{
		Binary: "/usr/bin/tor", ContactEmail: "ops@example.test", MaxCircuits: 32,
		StartupTimeout: 60, CircuitTimeout: 60, BootstrapTimeout: 180,
		MaxStreamsPerCircuit: 100, BandwidthRate: "1 MB", BandwidthBurst: "2 MB",
		MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80,
	}
	cfg := &config.Config{Server: config.ServerConfig{Tor: current}}
	runtime := &overlayAdminRuntimeStub{}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/tor", strings.NewReader(`{"expose":true}`))
	response := httptest.NewRecorder()
	AdminOverlayAPI(cfg, runtime, "tor", "update").ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("partial update response = %d %s", response.Code, response.Body.String())
	}
	if runtime.torUpdates != 1 || runtime.torConfig.MaxCircuits != current.MaxCircuits || runtime.torConfig.BandwidthRate != current.BandwidthRate || runtime.torConfig.VirtualPort != current.VirtualPort || !runtime.torConfig.Expose {
		t.Fatalf("partial update did not preserve omitted settings: %+v", runtime.torConfig)
	}
}

func TestI2PAdminPatchKeepsOmittedSettings(t *testing.T) {
	current := config.I2PConfig{
		Enabled: true, Expose: true, Binary: "/usr/bin/i2pd", SAMAddress: "127.0.0.1:7656",
		VirtualPort: 80, InboundLength: 3, OutboundLength: 3,
		InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7, BootstrapTimeout: 300,
	}
	cfg := &config.Config{Server: config.ServerConfig{I2P: current}}
	runtime := &overlayAdminRuntimeStub{}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/network/i2p", strings.NewReader(`{"expose":false}`))
	response := httptest.NewRecorder()
	AdminOverlayAPI(cfg, runtime, "i2p", "update").ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("partial update response = %d %s", response.Code, response.Body.String())
	}
	if runtime.i2pUpdates != 1 || runtime.i2pConfig.Binary != current.Binary || runtime.i2pConfig.SAMAddress != current.SAMAddress || runtime.i2pConfig.InboundQuantity != current.InboundQuantity || runtime.i2pConfig.Expose {
		t.Fatalf("partial update did not preserve omitted settings: %+v", runtime.i2pConfig)
	}
}

func TestI2PAdminStatusUsesEepsiteAddressField(t *testing.T) {
	cfg := &config.Config{}
	runtime := &overlayAdminRuntimeStub{i2pStatus: OverlayStatus{State: "running", Provider: "i2pd", BinaryPath: "/usr/bin/i2pd", SAMAddress: "127.0.0.1:7656", Address: "example.b32.i2p"}}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/network/i2p", nil)
	AdminOverlayAPI(cfg, runtime, "i2p", "status").ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"eepsite_address": "example.b32.i2p"`) {
		t.Fatalf("I2P response = %d %s", response.Code, response.Body.String())
	}
}

func TestOverlayRegenerationRequiresTypedConfirmation(t *testing.T) {
	cfg := &config.Config{}
	runtime := &overlayAdminRuntimeStub{}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/tor/regenerate", strings.NewReader(`{"confirm":"yes"}`))
	response := httptest.NewRecorder()
	AdminOverlayAPI(cfg, runtime, "tor", "regenerate").ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || runtime.regenerations != 0 {
		t.Fatalf("confirmation response = %d; regeneration count = %d", response.Code, runtime.regenerations)
	}
}

func TestTorVanityValidationRejectsInvalidPrefixBeforeStarting(t *testing.T) {
	cfg := &config.Config{}
	runtime := &overlayAdminRuntimeStub{}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/tor/vanity", strings.NewReader(`{"prefix":"a09","workers":1}`))
	response := httptest.NewRecorder()
	AdminOverlayAPI(cfg, runtime, "tor", "vanity-start").ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || runtime.vanityStarts != 0 {
		t.Fatalf("vanity response = %d; starts = %d", response.Code, runtime.vanityStarts)
	}
}

func TestTorVanityStartDefaultsWorkerCountAndReportsStatus(t *testing.T) {
	cfg := &config.Config{}
	runtime := &overlayAdminRuntimeStub{}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/network/tor/vanity", strings.NewReader(`{"prefix":"myapp"}`))
	response := httptest.NewRecorder()
	AdminOverlayAPI(cfg, runtime, "tor", "vanity-start").ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || runtime.vanityStarts != 1 || runtime.vanityStatus.State != "running" || runtime.vanityStatus.Workers < 1 {
		t.Fatalf("vanity response = %d %s; status = %+v", response.Code, response.Body.String(), runtime.vanityStatus)
	}
}
