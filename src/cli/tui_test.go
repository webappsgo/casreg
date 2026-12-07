package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/webappsgo/casreg/tests/testutil"
)

func TestTUISetupDiscoversServerAndChecksOptionalToken(t *testing.T) {
	token := testutil.Credential(t, "usr_")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			if got := r.Header.Get("Authorization"); got != "Bearer "+token {
				t.Errorf("discovery authorization=%q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"casreg","version":"1.2.3","api":{"current_version":"v2"}}}`))
		case "/api/v2/server/auth/check":
			if got := r.Header.Get("Authorization"); got != "Bearer "+token {
				t.Errorf("token check authorization=%q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"kind":"user"}}`))
		default:
			t.Errorf("unexpected setup request path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	model := clientTUI{serverURL: server.URL, config: defaultClientConfig()}
	model.config.Auth.Token = token
	message := model.testConnection()().(clientTUISetupResult)
	if message.err != nil || message.info != "casreg v1.2.3" {
		t.Fatalf("connection result=%+v", message)
	}
}

func TestTUISetupCanSkipTokenValidation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("unexpected setup request path %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"casreg"}}`))
	}))
	defer server.Close()
	message := (clientTUI{serverURL: server.URL, config: defaultClientConfig()}).testConnection()().(clientTUISetupResult)
	if message.err != nil || message.info != "casreg" {
		t.Fatalf("connection result=%+v", message)
	}
}

func TestTUISetupSavesSelectedProfilesWithoutClearingDefaultToken(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	paths, err := defaultClientPaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureClientDirectories(paths); err != nil {
		t.Fatal(err)
	}
	defaultConfig := defaultClientConfig()
	keptToken := testutil.Credential(t, "usr_")
	defaultConfig.Auth.Token = keptToken
	if err := saveClientConfig(paths.Config, defaultConfig); err != nil {
		t.Fatal(err)
	}
	customPath := filepath.Join(root, "custom.yml")
	model := clientTUI{serverURL: "https://registry.example.com", configPath: customPath, config: defaultClientConfig(), setupSave: true, setupDefault: true}
	model.config.Auth.Token = ""
	if err := model.finishSetup(); err != nil {
		t.Fatal(err)
	}
	custom, err := loadClientConfig(customPath)
	if err != nil {
		t.Fatal(err)
	}
	if custom.Server.Primary != model.serverURL {
		t.Fatalf("custom profile server=%q", custom.Server.Primary)
	}
	updatedDefault, err := loadClientConfig(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if updatedDefault.Server.Primary != model.serverURL || updatedDefault.Auth.Token != keptToken {
		t.Fatalf("default profile lost existing settings: %+v", updatedDefault)
	}
	if info, err := os.Stat(customPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("custom profile permissions=%v error=%v", info, err)
	}
}

func TestTUISetupRejectsInvalidToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"casreg"}}`))
			return
		}
		if r.URL.Path == "/api/v1/server/auth/check" {
			http.Error(w, `{"ok":false}`, http.StatusUnauthorized)
			return
		}
		t.Errorf("unexpected setup request path %s", r.URL.Path)
		http.NotFound(w, r)
	}))
	defer server.Close()
	model := clientTUI{serverURL: server.URL, config: defaultClientConfig()}
	model.config.Auth.Token = testutil.Credential(t, "usr_")
	message := model.testConnection()().(clientTUISetupResult)
	if message.err == nil || !strings.Contains(message.err.Error(), "invalid or expired") {
		t.Fatalf("invalid token result=%+v", message)
	}
}

func TestTUIWindowResultAndSetupOptionTransitions(t *testing.T) {
	model := newTestTUI("menu")
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 0, Height: 0})
	model = updated.(clientTUI)
	if model.width != 0 || model.height != 0 || model.list.Width() != 1 || model.input.Width != 1 {
		t.Fatalf("minimum window bounds not applied: width=%d height=%d list=%dx%d input=%d", model.width, model.height, model.list.Width(), model.list.Height(), model.input.Width)
	}
	updated, _ = model.Update(clientTUIResult{})
	model = updated.(clientTUI)
	if model.mode != "results" {
		t.Fatalf("empty result mode = %q", model.mode)
	}
	item, ok := model.list.SelectedItem().(clientTUIItem)
	if !ok || item.title != "No results" {
		t.Fatalf("empty result item = %#v", model.list.SelectedItem())
	}

	model = newTestTUI("setup-options")
	model.setup = true
	model.setupInfo = "casreg v1"
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	model = updated.(clientTUI)
	if model.setupChoice != 1 || !model.setupDefault {
		t.Fatalf("setup second option did not toggle: choice=%d default=%t", model.setupChoice, model.setupDefault)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{' '}})
	model = updated.(clientTUI)
	if model.setupDefault {
		t.Fatal("space did not toggle the selected setup option")
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	model = updated.(clientTUI)
	if model.mode != "token" {
		t.Fatalf("setup escape mode = %q, want token", model.mode)
	}
}

func TestTUICommandMenuMatchesServerCommandInventory(t *testing.T) {
	want := []string{"health", "login", "logout", "list", "search", "push", "pull", "copy", "tag", "rm", "get"}
	items := tuiMenuItems()
	commands := make([]string, 0, len(want))
	for _, entry := range items {
		item, ok := entry.(clientTUIItem)
		if !ok {
			t.Fatalf("unexpected menu item type %T", entry)
		}
		if item.command != "" {
			commands = append(commands, item.command)
		}
	}
	if strings.Join(commands, ",") != strings.Join(want, ",") {
		t.Fatalf("TUI command order=%v, want %v", commands, want)
	}
}

func TestTUIPushAndPullScreensSelectOCIOrIncus(t *testing.T) {
	for _, command := range []string{"push", "pull"} {
		model := newTestTUI("menu")
		selectTUICommand(&model, command)
		updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
		model = updated.(clientTUI)
		if model.mode != "form" || model.action != command {
			t.Fatalf("%s menu transition: mode=%q action=%q", command, model.mode, model.action)
		}
		model.input.SetValue("incus")
		updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
		model = updated.(clientTUI)
		if model.imageType != "incus" {
			t.Fatalf("%s screen image type=%q", command, model.imageType)
		}
		wantPrompt := "Metadata archive: "
		if command == "pull" {
			wantPrompt = "Incus image reference: "
		}
		if model.input.Prompt != wantPrompt {
			t.Fatalf("%s incus prompt=%q, want %q", command, model.input.Prompt, wantPrompt)
		}
	}
}

func TestTUIFormAllowsTypingQuitCharacter(t *testing.T) {
	model := newTestTUI("form")
	model.beginForm("get", "API path: ", "/api/v1/users/me")
	model.input.Focus()
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	model = updated.(clientTUI)
	if model.mode != "form" || model.input.Value() != "q" {
		t.Fatalf("q key did not remain text input: mode=%q value=%q", model.mode, model.input.Value())
	}
}

func TestTUIListFormUsesSelectedUserOrOrganizationContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/orgs/acme/registries/example/repositories" || r.URL.Query().Get("limit") != "7" {
			t.Errorf("list request path/query = %s", r.URL.String())
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":[{"name":"team/image"}]}`)
	}))
	defer server.Close()
	model := newTestTUI("form")
	model.serverURL = server.URL
	model.userContext = "+acme"
	model.config.Defaults.Limit = 7
	model.beginForm("list", "Resource: ", "registries")
	model.submitListValue("repositories")
	command := model.submitListValue("example")
	if command == nil || model.mode != "loading" {
		t.Fatalf("list form mode=%q command nil=%t", model.mode, command == nil)
	}
	result := command().(clientTUIResult)
	if result.err != nil || len(result.items) != 1 {
		t.Fatalf("list form result=%+v", result)
	}
}

func TestTUIFetchJSONDisplaysServerErrorMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, `{"ok":false,"error":{"code":"FORBIDDEN","message":"Permission denied for this resource"}}`)
	}))
	defer server.Close()
	model := newTestTUI("menu")
	model.serverURL = server.URL
	_, err := model.fetchJSON("/api/v1/users/me")
	if err == nil || err.Error() != "Permission denied for this resource" {
		t.Fatalf("API error = %v", err)
	}
}

func TestTUIRevokedTokenOffersReloginOrQuitAndRetainsPendingAction(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	paths, err := defaultClientPaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureClientDirectories(paths); err != nil {
		t.Fatal(err)
	}
	config := defaultClientConfig()
	config.Auth.Token = testutil.Credential(t, "usr_")
	if err := saveClientConfig(paths.Config, config); err != nil {
		t.Fatal(err)
	}
	model := newTestTUI("loading")
	model.configPath = paths.Config
	model.config = config
	model.action = "push"
	model.formArgs = []string{"/tmp/layout"}
	model.formStep = 1
	model.imageType = "oci"
	model.input.Prompt = "Destination image: "
	model.input.SetValue("registry.example.com/team/image:tag")
	updated, _ := model.Update(clientTUIResult{err: errTUIRevokedToken})
	model = updated.(clientTUI)
	if model.mode != "revoked" || !strings.Contains(model.View(), "Your session has been revoked") {
		t.Fatalf("revoked state=%q view=%q", model.mode, model.View())
	}
	draftPath := filepath.Join(filepath.Dir(paths.Config), "draft", "revoked-session.json")
	if info, err := os.Stat(draftPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("pending action draft permissions=%v error=%v", info, err)
	}
	if model.config.Auth.Token != "" {
		t.Fatal("revoked token remained in TUI state")
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	model = updated.(clientTUI)
	if model.mode != "form" || model.action != "login" {
		t.Fatalf("re-login transition mode=%q action=%q", model.mode, model.action)
	}
	newToken := testutil.Credential(t, "usr_")
	model.input.SetValue(newToken)
	model.config.Auth.Token = newToken
	updated, _ = model.Update(clientTUISetupResult{info: "casreg"})
	model = updated.(clientTUI)
	if model.mode != "form" || model.action != "push" || model.formStep != 1 || model.imageType != "oci" || model.formArgs[0] != "/tmp/layout" {
		t.Fatalf("pending action was not restored: mode=%q action=%q step=%d type=%q args=%v", model.mode, model.action, model.formStep, model.imageType, model.formArgs)
	}
	if model.input.Value() != "registry.example.com/team/image:tag" {
		t.Fatalf("pending input was not restored: %q", model.input.Value())
	}
}

func TestTUISearchFetchAndResultErrorTransitions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/search" || r.URL.Query().Get("q") != "alpine arm" || r.URL.Query().Get("limit") != "9" {
			t.Errorf("search request = %s", r.URL.String())
		}
		if r.Header.Get("Authorization") != "Bearer tui-token" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":[{"name":"z-image"},{"name":"a-image"}]}`)
	}))
	defer server.Close()
	model := newTestTUI("menu")
	model.serverURL = server.URL
	model.config.Server.APIVersion = "v2"
	model.config.Defaults.Limit = 9
	model.config.Auth.Token = "tui-token"
	selectTUICommand(&model, "search")
	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(clientTUI)
	if model.mode != "search" {
		t.Fatalf("search menu selection mode=%q", model.mode)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(clientTUI)
	if !strings.Contains(model.message, "search term") {
		t.Fatalf("empty search message=%q", model.message)
	}
	model.input.SetValue("alpine arm")
	updated, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(clientTUI)
	if model.mode != "loading" || command == nil {
		t.Fatalf("search submission mode=%q command nil=%t", model.mode, command == nil)
	}
	message := command().(clientTUIResult)
	if message.err != nil || len(message.items) != 2 {
		t.Fatalf("search result=%+v", message)
	}
	updated, _ = model.Update(message)
	model = updated.(clientTUI)
	first, ok := model.list.SelectedItem().(clientTUIItem)
	if model.mode != "results" || !ok || first.title != "a-image" {
		t.Fatalf("sorted result mode=%q first=%+v", model.mode, first)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if updated.(clientTUI).mode != "menu" {
		t.Fatalf("results escape mode=%q", updated.(clientTUI).mode)
	}

	model = newTestTUI("menu")
	updated, _ = model.Update(clientTUIResult{err: fmt.Errorf("request failed")})
	if updated.(clientTUI).mode != "menu" || !strings.Contains(updated.(clientTUI).message, "request failed") {
		t.Fatalf("result error transition=%+v", updated.(clientTUI))
	}
}

func TestTUIFormsConfirmRemovalAndCancelSafely(t *testing.T) {
	model := newTestTUI("form")
	model.beginForm("rm", "Image reference: ", "registry/repo:tag")
	model.input.Focus()
	model.input.SetValue("registry.example.com/team/image:tag")
	updated, command := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(clientTUI)
	if command != nil || model.formStep != 1 || model.mode != "form" || !strings.Contains(model.message, "cannot be undone") {
		t.Fatalf("remove did not request confirmation: %+v", model)
	}
	model.input.SetValue("remove")
	updated, command = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(clientTUI)
	if command != nil || model.mode != "menu" || !strings.Contains(model.message, "cancelled") {
		t.Fatalf("wrong removal confirmation did not cancel: mode=%q message=%q", model.mode, model.message)
	}
}

func TestTUIFetchJSONValidatesPathsStatusesAndPayloads(t *testing.T) {
	model := newTestTUI("menu")
	for _, path := range []string{"/outside", "https://attacker.example.com/api/v1/users"} {
		if _, err := model.fetchJSON(path); err == nil {
			t.Errorf("fetchJSON accepted unsafe path %q", path)
		}
	}
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{name: "HTTP failure", body: `{"error":"failed"}`, status: http.StatusForbidden},
		{name: "malformed body", body: "not-json", status: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = fmt.Fprint(w, test.body)
			}))
			defer server.Close()
			model.serverURL = server.URL
			if _, err := model.fetchJSON("/api/v1/users/me"); err == nil {
				t.Fatal("fetchJSON accepted a failed response")
			}
		})
	}
}

func TestTUIViewRespondsToNarrowTerminal(t *testing.T) {
	model := newTestTUI("server")
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 24, Height: 8})
	model = updated.(clientTUI)
	view := model.View()
	if strings.Contains(view, "↑/↓ move") || strings.Contains(view, "casreg · Image registry") {
		t.Fatalf("narrow view retained desktop chrome: %q", view)
	}
	if !strings.Contains(view, "Terminal too small") {
		t.Fatalf("narrow view did not explain the minimum size: %q", view)
	}
	updated, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	model = updated.(clientTUI)
	if model.tooSmall || !strings.Contains(model.View(), "Server URL") {
		t.Fatalf("normal-sized view did not recover after resize: %+v", model)
	}
}

func selectTUICommand(model *clientTUI, command string) {
	for index, entry := range model.list.Items() {
		if item, ok := entry.(clientTUIItem); ok && item.command == command {
			model.list.Select(index)
			return
		}
	}
	panic("TUI command not found: " + command)
}

func newTestTUI(mode string) clientTUI {
	input := textinput.New()
	input.Prompt = "Server URL: "
	menu := list.New(tuiMenuItems(), list.NewDefaultDelegate(), 80, 12)
	return clientTUI{list: menu, input: input, mode: mode, config: defaultClientConfig(), styles: currentTUIStyles("dark")}
}

func TestTUIConfiguredProfileSavesAfterDefaultProfile(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, ".config"))
	model := newTestTUI("setup-options")
	model.serverURL = "https://registry.example.com"
	model.configPath = filepath.Join(root, "missing-parent", "custom.yml")
	model.setupSave = true
	model.setupDefault = true
	if err := model.finishSetup(); err != nil {
		t.Fatal(err)
	}
	custom, err := loadClientConfig(model.configPath)
	if err != nil || custom.Server.Primary != model.serverURL {
		t.Fatalf("custom profile=%+v err=%v", custom.Server, err)
	}
	paths, err := defaultClientPaths()
	if err != nil {
		t.Fatal(err)
	}
	defaultConfig, err := loadClientConfig(paths.Config)
	if err != nil || defaultConfig.Server.Primary != model.serverURL {
		t.Fatalf("default profile=%+v err=%v", defaultConfig.Server, err)
	}
	if defaultConfig.Defaults.Limit != 20 {
		t.Fatalf("default profile defaults were not preserved: limit=%d", defaultConfig.Defaults.Limit)
	}
}
