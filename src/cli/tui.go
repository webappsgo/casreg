package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-isatty"
	commonbanner "github.com/webappsgo/casreg/src/common/banner"
	terminaloutput "github.com/webappsgo/casreg/src/common/output"
)

type clientTUIItem struct {
	title       string
	description string
	command     string
}

func (item clientTUIItem) Title() string       { return item.title }
func (item clientTUIItem) Description() string { return item.description }
func (item clientTUIItem) FilterValue() string { return item.title + " " + item.description }

type clientTUI struct {
	list          list.Model
	input         textinput.Model
	mode          string
	banner        commonbanner.Banner
	config        clientConfig
	configPath    string
	serverURL     string
	language      string
	userContext   string
	imageType     string
	width         int
	height        int
	tooSmall      bool
	message       string
	styles        tuiStyles
	setup         bool
	setupSave     bool
	setupDefault  bool
	setupChoice   int
	setupInfo     string
	action        string
	formArgs      []string
	formStep      int
	revokedMode   string
	revokedAction string
	revokedArgs   []string
	revokedStep   int
	revokedType   string
	revokedValue  string
	revokedPrompt string
}

func clientStartupBanner(name, version, server, user string, config clientConfig) commonbanner.Banner {
	serverLabel := server
	if serverLabel == "" {
		serverLabel = "Not configured"
	}
	banner := commonbanner.Banner{Micro: name + " " + serverLabel}
	plainName := name + " · " + version
	banner.Groups = append(banner.Groups,
		[]commonbanner.Line{{Plain: plainName, Fancy: "🚀 " + name + " · 📦 " + version}},
	)
	serverLine := commonbanner.Line{Plain: "Server: " + serverLabel, Icon: "📡"}
	lines := []commonbanner.Line{serverLine}
	if user != "" && (config.Auth.Token != "" || config.Auth.TokenFile != "") {
		lines = append(lines, commonbanner.Line{Plain: "Signed in as: " + user, Icon: "👤"})
	}
	banner.Groups = append(banner.Groups, lines)
	if config.Output.Emoji != nil {
		banner.Emoji = clientEmojiEnabled(true, os.Getenv("TERM"), os.Getenv("NO_COLOR"), config.Output.Emoji)
		banner.EmojiSet = true
	}
	return banner
}

var errTUIRevokedToken = errors.New("your session has been revoked")

type clientTUIResult struct {
	items []list.Item
	err   error
}

type clientTUISetupResult struct {
	info       string
	apiVersion string
	err        error
}

func runTUI(stdout, stderr io.Writer, config clientConfig, configPath, server, user, language, cliColor string, cliColorExplicit bool) int {
	if !isatty.IsTerminal(os.Stdin.Fd()) || !isatty.IsTerminal(os.Stdout.Fd()) || os.Getenv("TERM") == "dumb" {
		return reportError(stderr, 2, "interactive mode unavailable", errors.New("configure server.primary in cli.yml or pass a command"))
	}
	if server == "" {
		server = config.Server.Primary
	}
	colorEnabled := terminaloutput.ColorEnabled(
		stdout == os.Stdout && isatty.IsTerminal(os.Stdout.Fd()), os.Getenv("TERM"), os.Getenv("NO_COLOR"),
		cliColor, cliColorExplicit, config.Output.Color == "yes", config.Output.ColorSet,
	)
	banner := clientStartupBanner(binaryName(), Version, server, user, config)
	banner.Color = colorEnabled
	commonbanner.PrintTo(stdout, banner)
	if configPath == "" {
		paths, err := defaultClientPaths()
		if err != nil {
			return reportError(stderr, 74, "resolve client paths", err)
		}
		configPath = paths.Config
	}
	input := textinput.New()
	input.Prompt = "Server URL: "
	input.Placeholder = "https://registry.example"
	input.CharLimit = 2048
	_ = input.Cursor.SetMode(cursor.CursorBlink)
	items := tuiMenuItems()
	if server == "" {
		items = []list.Item{clientTUIItem{title: "Connect to a server", description: "Enter a server URL to begin"}}
	}
	menu := list.New(items, list.NewDefaultDelegate(), 80, 12)
	menu.SetShowTitle(false)
	menu.SetShowStatusBar(false)
	menu.SetShowHelp(false)
	menu.SetFilteringEnabled(true)
	menu.DisableQuitKeybindings()
	model := clientTUI{list: menu, input: input, config: config, configPath: configPath, serverURL: server, language: language, userContext: user, banner: banner, styles: currentTUIStylesWithColor(config.TUI.Theme, colorEnabled), setupSave: true}
	if server == "" {
		model.mode = "server"
		model.setup = true
		model.message = "No server configured. Enter a server URL to connect."
		return runClientTUI(model, stderr)
	}
	model.mode = "menu"
	return runClientTUI(model, stderr)
}

func runClientTUI(model clientTUI, stderr io.Writer) int {
	program := tea.NewProgram(model, tea.WithInput(os.Stdin), tea.WithOutput(os.Stdout), tea.WithAltScreen())
	if _, err := program.Run(); err != nil {
		return reportError(stderr, 1, "run client interface", err)
	}
	return 0
}

func tuiMenuItems() []list.Item {
	return []list.Item{
		clientTUIItem{command: "health", title: "Health", description: "Check server health"},
		clientTUIItem{command: "login", title: "Login", description: "Validate and save an API token"},
		clientTUIItem{command: "logout", title: "Logout", description: "Remove the saved API token"},
		clientTUIItem{command: "list", title: "List resources", description: "List registries, repositories, or tags"},
		clientTUIItem{command: "search", title: "Search", description: "Find public OCI and Incus images"},
		clientTUIItem{command: "push", title: "Push image", description: "Publish an OCI or Incus image"},
		clientTUIItem{command: "pull", title: "Pull image", description: "Download an OCI or Incus image"},
		clientTUIItem{command: "copy", title: "Copy image", description: "Copy an image to another reference"},
		clientTUIItem{command: "tag", title: "Tag image", description: "Add a tag at another reference"},
		clientTUIItem{command: "rm", title: "Remove image", description: "Remove an image after confirmation"},
		clientTUIItem{command: "get", title: "Get API resource", description: "Read a versioned API path"},
		clientTUIItem{title: "Help", description: "Show keyboard controls and CLI commands"},
		clientTUIItem{title: "Quit", description: "Exit casreg"},
	}
}

func (model clientTUI) Init() tea.Cmd {
	if model.mode == "server" {
		return model.input.Focus()
	}
	return nil
}

func (model clientTUI) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message := message.(type) {
	case tea.WindowSizeMsg:
		model.width = message.Width
		model.height = message.Height
		model.tooSmall = message.Width < 40 || message.Height < 10
		height := message.Height - 7
		if model.width < 40 || model.height < 10 {
			height = message.Height - 2
		}
		if height < 3 {
			height = 1
		}
		listWidth := message.Width
		if listWidth < 1 {
			listWidth = 1
		}
		model.list.SetSize(listWidth, height)
		model.input.Width = message.Width - 16
		if model.input.Width < 1 {
			model.input.Width = 1
		}
		return model, nil
	case clientTUIResult:
		if message.err != nil {
			if errors.Is(message.err, errTUIRevokedToken) {
				model.revokedMode = model.mode
				model.revokedAction = model.action
				model.revokedArgs = append([]string(nil), model.formArgs...)
				model.revokedStep = model.formStep
				model.revokedType = model.imageType
				model.revokedValue = model.input.Value()
				model.revokedPrompt = model.input.Prompt
				if err := saveRevokedTUIDraft(model.configPath, model); err != nil {
					model.message = model.styles.error.Render("Your session has been revoked; saving the pending action failed: " + err.Error())
				}
				if err := clearCachedToken(model.configPath); err != nil {
					model.message = model.styles.error.Render("Your session has been revoked; clearing the cached token failed: " + err.Error())
				} else {
					model.config.Auth.Token = ""
					model.config.Auth.TokenFile = ""
				}
				model.mode = "revoked"
				model.message = "Your session has been revoked. Please log in again."
				return model, nil
			}
			model.message = model.styles.error.Render(message.err.Error())
			model.mode = "menu"
			return model, nil
		}
		if len(message.items) == 0 {
			message.items = []list.Item{clientTUIItem{title: "No results", description: "Nothing matched this request"}}
		}
		model.list.SetItems(message.items)
		model.list.ResetSelected()
		model.mode = "results"
		model.message = "Press / to filter, Esc to return"
		return model, nil
	case clientTUISetupResult:
		if message.err != nil {
			if model.setup {
				model.mode = "token"
			} else {
				model.mode = "form"
			}
			model.message = model.styles.error.Render(message.err.Error())
			return model, model.input.Focus()
		}
		if message.apiVersion != "" {
			model.config.Server.APIVersion = message.apiVersion
		}
		if model.setup {
			model.mode = "setup-options"
			model.setupInfo = message.info
			model.message = model.styles.success.Render("Connection verified: " + message.info)
			return model, nil
		}
		if model.action == "login" {
			if err := saveClientConfig(model.configPath, model.config); err != nil {
				model.mode = "menu"
				model.message = model.styles.error.Render(err.Error())
				return model, nil
			}
			if model.revokedMode != "" {
				model.mode = model.revokedMode
				if model.mode == "loading" {
					model.mode = "form"
				}
				model.action = model.revokedAction
				model.formArgs = append([]string(nil), model.revokedArgs...)
				model.formStep = model.revokedStep
				model.imageType = model.revokedType
				model.input.Prompt = model.revokedPrompt
				model.input.SetValue(model.revokedValue)
				model.revokedMode = ""
				model.message = model.styles.success.Render("API token saved. Your pending action is ready to resume.")
			} else {
				model.mode = "results"
				model.list.SetItems([]list.Item{clientTUIItem{title: "Authenticated", description: message.info}})
				model.message = model.styles.success.Render("API token saved.")
			}
			return model, nil
		}
		return model, nil
	case tea.KeyMsg:
		if model.mode == "revoked" {
			switch strings.ToLower(message.String()) {
			case "r", "enter":
				model.beginForm("login", "API token: ", "token is hidden")
				model.input.EchoMode = textinput.EchoPassword
				model.input.EchoCharacter = '•'
				model.message = "Enter a new API token to re-authenticate."
				return model, model.input.Focus()
			case "q", "esc", "ctrl+c":
				return model, tea.Quit
			}
			return model, nil
		}
		if message.String() == "ctrl+c" || message.String() == "q" && (model.mode == "menu" || model.mode == "results" || model.mode == "help") {
			return model, tea.Quit
		}
		switch model.mode {
		case "server", "search", "token", "form":
			if message.String() == "esc" && model.mode == "search" {
				model.mode = "menu"
				model.message = ""
				return model, nil
			}
			if message.String() == "esc" && model.mode == "token" && model.setup {
				model.mode = "server"
				model.input.Prompt = "Server URL: "
				model.input.Placeholder = "https://registry.example"
				model.input.EchoMode = textinput.EchoNormal
				model.input.Reset()
				model.message = "Enter the server URL to connect."
				return model, model.input.Focus()
			}
			if message.String() == "esc" && model.mode == "form" {
				model.mode = "menu"
				model.message = ""
				model.input.EchoMode = textinput.EchoNormal
				return model, nil
			}
			if message.String() == "enter" {
				value := strings.TrimSpace(model.input.Value())
				if model.mode == "server" {
					server, err := validateServerURL(value)
					if err != nil {
						model.message = model.styles.error.Render(err.Error())
						return model, nil
					}
					model.serverURL = server.String()
					model.input.Prompt = "API token (optional): "
					model.input.Placeholder = "Leave blank for public access"
					model.input.EchoMode = textinput.EchoPassword
					model.input.EchoCharacter = '•'
					model.input.Reset()
					model.mode = "token"
					model.message = "Enter an API token, or leave it blank."
					return model, model.input.Focus()
				}
				if model.mode == "token" {
					if value != "" {
						model.config.Auth.Token = value
					}
					model.mode = "testing"
					model.message = "Testing server connection…"
					return model, model.testConnection()
				}
				if model.action == "search" {
					if value == "" {
						model.message = model.styles.warning.Render("Enter a search term.")
						return model, nil
					}
					model.mode = "loading"
					return model, model.search(value)
				}
				if model.action == "list" {
					command := model.submitListValue(value)
					return model, command
				}
				if (model.action == "push" || model.action == "pull") && model.imageType == "" {
					if value != "oci" && value != "incus" {
						model.message = model.styles.warning.Render("Choose oci or incus.")
						return model, nil
					}
					model.imageType = value
					model.setImagePrompt()
					model.message = ""
					return model, model.input.Focus()
				}
				return model, model.submitFormValue(value)
			}
			var command tea.Cmd
			model.input, command = model.input.Update(message)
			return model, command
		case "setup-options":
			switch message.String() {
			case "up", "k", "down", "j", "tab":
				model.setupChoice = (model.setupChoice + 1) % 3
			case "1":
				model.setupChoice = 0
				model.setupSave = !model.setupSave
			case "2":
				model.setupChoice = 1
				model.setupDefault = !model.setupDefault
			case " ":
				switch model.setupChoice {
				case 0:
					model.setupSave = !model.setupSave
				case 1:
					model.setupDefault = !model.setupDefault
				}
			case "enter":
				if err := model.finishSetup(); err != nil {
					model.message = model.styles.error.Render(err.Error())
					return model, nil
				}
				model.setup = false
				model.mode = "menu"
				model.list.SetItems(tuiMenuItems())
				model.message = model.styles.success.Render("Connected to " + model.serverURL)
			case "esc":
				model.mode = "token"
				model.message = "Enter an API token, or leave it blank."
				return model, model.input.Focus()
			}
			return model, nil
		case "help":
			if message.String() == "esc" || message.String() == "enter" {
				model.mode = "menu"
				return model, nil
			}
		case "results":
			if message.String() == "esc" {
				model.mode = "menu"
				model.list.SetItems(tuiMenuItems())
				model.message = ""
				return model, nil
			}
		case "menu":
			if message.String() == "?" {
				model.mode = "help"
				return model, nil
			}
			if message.String() == "enter" {
				item, ok := model.list.SelectedItem().(clientTUIItem)
				if !ok {
					return model, nil
				}
				switch item.command {
				case "search":
					model.action = "search"
					model.mode = "search"
					model.input.Prompt = "Search: "
					model.input.Placeholder = "image name, operating system, architecture"
					model.input.Reset()
					return model, model.input.Focus()
				case "list":
					model.beginForm("list", "Resource (registries/repositories/tags): ", "registries")
					return model, model.input.Focus()
				case "health":
					model.mode = "loading"
					return model, model.load("/api/" + model.apiVersion() + "/server/healthz")
				case "login":
					model.beginForm("login", "API token: ", "token is hidden")
					model.input.EchoMode = textinput.EchoPassword
					model.input.EchoCharacter = '•'
					return model, model.input.Focus()
				case "logout":
					if err := clearCachedToken(model.configPath); err != nil {
						model.message = model.styles.error.Render(err.Error())
					} else {
						model.config.Auth.Token = ""
						model.message = model.styles.success.Render("Authentication token removed.")
					}
					return model, nil
				case "get":
					model.beginForm("get", "Absolute API path: ", "/api/v1/path")
					return model, model.input.Focus()
				case "push", "pull":
					model.beginForm(item.command, "Image type (oci/incus): ", "oci")
					return model, model.input.Focus()
				case "copy", "tag":
					model.beginForm(item.command, "Source image: ", "registry.example/team/image:tag")
					return model, model.input.Focus()
				case "rm":
					model.beginForm("rm", "Image reference to remove: ", "registry.example/team/image:tag")
					return model, model.input.Focus()
				case "":
					switch item.title {
					case "Help":
						model.mode = "help"
						return model, nil
					case "Quit":
						return model, tea.Quit
					default:
						break
					}
				default:
					break
				}
			}
		}
	}
	var command tea.Cmd
	model.list, command = model.list.Update(message)
	return model, command
}

func saveRevokedTUIDraft(configPath string, model clientTUI) error {
	if configPath == "" {
		return errors.New("client configuration path is unavailable")
	}
	type draft struct {
		Action    string   `json:"action"`
		Mode      string   `json:"mode"`
		Arguments []string `json:"arguments,omitempty"`
		Step      int      `json:"step"`
		ImageType string   `json:"image_type,omitempty"`
		Prompt    string   `json:"prompt,omitempty"`
		Value     string   `json:"value,omitempty"`
	}
	contents, err := json.Marshal(draft{
		Action: model.action, Mode: model.mode, Arguments: append([]string(nil), model.formArgs...),
		Step: model.formStep, ImageType: model.imageType, Prompt: model.input.Prompt, Value: model.input.Value(),
	})
	if err != nil {
		return fmt.Errorf("encode pending action: %w", err)
	}
	contents = append(contents, '\n')
	directory := filepath.Join(filepath.Dir(configPath), "draft")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create draft directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("protect draft directory: %w", err)
	}
	path := filepath.Join(directory, "revoked-session.json")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		return fmt.Errorf("save pending action: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("protect pending action: %w", err)
	}
	return nil
}

func (model clientTUI) View() string {
	width := model.width
	if width < 1 {
		width = 40
	}
	content := model.list.View()
	switch model.mode {
	case "server", "search", "token":
		content = model.input.View()
	case "testing":
		content = "Testing the server and validating the API token…"
	case "setup-options":
		checked := func(value bool) string {
			if value {
				return "[x]"
			}
			return "[ ]"
		}
		first := "  "
		second := "  "
		continueLine := "  "
		if model.setupChoice == 0 {
			first = "> "
		}
		if model.setupChoice == 1 {
			second = "> "
		}
		if model.setupChoice == 2 {
			continueLine = "> "
		}
		content = fmt.Sprintf("Server: %s\n%s%s Save to configuration\n%s%s Set as default server\n%sContinue to the client\n\nServer identity: %s", model.serverURL, first, checked(model.setupSave), second, checked(model.setupDefault), continueLine, model.setupInfo)
	case "loading":
		content = "Loading server data…"
	case "help":
		content = "↑/↓ or j/k  Move through items\nEnter         Open the selected item\n/             Filter results\n?             Show this help\nEsc           Return to the previous screen\nq or Ctrl+C   Quit\n\nCommands: login, logout, health, search, list, get, push, pull, copy, tag, rm\n"
	case "revoked":
		content = "Your session has been revoked. Please log in again.\n\n[R] Re-login\n[Q] Quit"
	case "form":
		content = model.input.View()
	}
	if model.tooSmall {
		content = model.styles.error.Render("Terminal too small. Resize to at least 40 columns by 10 rows to use the client TUI.")
	}
	header := commonbanner.RenderAt(model.banner, model.width, !clientEmojiEnabled(true, os.Getenv("TERM"), os.Getenv("NO_COLOR"), model.config.Output.Emoji))
	footer := model.styles.muted.Render("↑/↓ move  Enter select  / filter  ? help  q quit")
	if model.tooSmall {
		header = ""
		footer = ""
	}
	if model.mode == "server" {
		footer = model.styles.muted.Render("Enter a server URL to save the initial connection")
	}
	if model.mode == "token" {
		footer = model.styles.muted.Render("Enter token  Enter to test  Leave blank for anonymous access")
	}
	if model.mode == "setup-options" {
		footer = model.styles.muted.Render("↑/↓ or Tab selects  Space toggles  1/2 toggles  Enter continues  Esc edits token")
	}
	if model.mode == "search" {
		footer = model.styles.muted.Render("Enter searches public images  Esc returns")
	}
	if model.mode == "form" {
		footer = model.styles.muted.Render("Enter submits  Esc returns to the menu")
	}
	if model.message != "" {
		footer = model.message
	}
	lines := make([]string, 0, 3)
	if header != "" {
		lines = append(lines, header)
	}
	lines = append(lines, content)
	if footer != "" {
		lines = append(lines, footer)
	}
	return model.styles.base.Width(width).Render(strings.Join(lines, "\n\n"))
}

func (model *clientTUI) beginForm(action, prompt, placeholder string) {
	model.action = action
	model.imageType = ""
	model.formArgs = nil
	model.formStep = 0
	model.mode = "form"
	model.input.Prompt = prompt
	model.input.Placeholder = placeholder
	model.input.EchoMode = textinput.EchoNormal
	model.input.Reset()
	model.message = ""
}

func (model *clientTUI) submitListValue(value string) tea.Cmd {
	value = strings.TrimSpace(value)
	if model.formStep == 0 {
		if value != "registries" && value != "repositories" && value != "tags" {
			model.message = model.styles.warning.Render("Choose registries, repositories, or tags.")
			return nil
		}
		model.formArgs = []string{value}
		if value == "registries" {
			model.mode = "loading"
			model.message = "Loading…"
			return model.runFormAction()
		}
		model.formStep = 1
		model.input.Reset()
		if value == "repositories" {
			model.input.Prompt = "Registry name (optional): "
			model.input.Placeholder = "Leave blank for all repositories"
		} else {
			model.input.Prompt = "Registry name: "
			model.input.Placeholder = "example"
		}
		model.message = ""
		return model.input.Focus()
	}
	resource := model.formArgs[0]
	if resource == "repositories" {
		if value != "" {
			model.formArgs = append(model.formArgs, value)
		}
		model.mode = "loading"
		model.message = "Loading…"
		return model.runFormAction()
	}
	if model.formStep == 1 {
		if value == "" {
			model.message = model.styles.warning.Render("A registry name is required.")
			return nil
		}
		model.formArgs = append(model.formArgs, value)
		model.formStep = 2
		model.input.Prompt = "Repository name: "
		model.input.Placeholder = "team/image"
		model.input.Reset()
		model.message = ""
		return model.input.Focus()
	}
	if value == "" {
		model.message = model.styles.warning.Render("A repository name is required.")
		return nil
	}
	model.formArgs = append(model.formArgs, value)
	model.mode = "loading"
	model.message = "Loading…"
	return model.runFormAction()
}

func (model *clientTUI) setImagePrompt() {
	model.input.Reset()
	if model.action == "push" {
		if model.imageType == "incus" {
			model.input.Prompt = "Metadata archive: "
			model.input.Placeholder = "/path/to/lxd.tar.xz"
			return
		}
		model.input.Prompt = "OCI layout directory: "
		model.input.Placeholder = "/path/to/layout"
		return
	}
	if model.imageType == "incus" {
		model.input.Prompt = "Incus image reference: "
		model.input.Placeholder = "casreg:oracle/7/default"
		return
	}
	model.input.Prompt = "Image reference: "
	model.input.Placeholder = "registry.example/team/image:tag"
}

func (model *clientTUI) submitFormValue(value string) tea.Cmd {
	value = strings.TrimSpace(value)
	if (model.action == "push" || model.action == "pull") && model.imageType == "" {
		if value != "oci" && value != "incus" {
			model.message = model.styles.warning.Render("Choose oci or incus.")
			return nil
		}
		model.imageType = value
		model.setImagePrompt()
		model.message = ""
		return model.input.Focus()
	}
	if value == "" {
		model.message = model.styles.warning.Render("A value is required.")
		return nil
	}
	if model.action == "login" {
		model.config.Auth.Token = value
		model.mode = "testing"
		model.message = "Validating API token…"
		return model.testConnection()
	}
	if model.action == "rm" && model.formStep == 0 {
		model.formArgs = append(model.formArgs, value)
		model.formStep = 1
		model.input.Prompt = "Type REMOVE to confirm: "
		model.input.Placeholder = "REMOVE"
		model.input.Reset()
		model.message = model.styles.warning.Render("Image deletion cannot be undone.")
		return nil
	}
	if model.action == "rm" && value != "REMOVE" {
		model.mode = "menu"
		model.message = "Removal cancelled."
		return nil
	}
	model.formArgs = append(model.formArgs, value)
	required := 1
	switch model.action {
	case "tags", "push", "pull", "copy", "tag":
		required = 2
	}
	if model.action == "push" && model.imageType == "incus" {
		required = 3
	}
	if model.action == "rm" {
		model.formArgs = model.formArgs[:1]
	}
	if len(model.formArgs) < required {
		model.formStep++
		model.input.Reset()
		switch model.action {
		case "push":
			if model.imageType == "incus" && model.formStep == 1 {
				model.input.Prompt = "Rootfs archive: "
				model.input.Placeholder = "/path/to/rootfs.squashfs"
			} else if model.imageType == "incus" {
				model.input.Prompt = "Destination Incus alias: "
				model.input.Placeholder = "casreg:oracle/7/default"
			} else {
				model.input.Prompt = "Destination image reference: "
				model.input.Placeholder = "registry.example/team/image:tag"
			}
		case "pull":
			if model.imageType == "incus" {
				model.input.Prompt = "Local download directory: "
				model.input.Placeholder = "/path/to/image"
			} else {
				model.input.Prompt = "Local OCI layout directory: "
				model.input.Placeholder = "/path/to/layout"
			}
		case "copy", "tag":
			model.input.Prompt = "Destination image reference: "
			model.input.Placeholder = "registry.example/team/image:tag"
		}
		return nil
	}
	model.mode = "loading"
	model.message = "Working…"
	return model.runFormAction()
}

func (model clientTUI) runFormAction() tea.Cmd {
	return func() tea.Msg {
		if model.action == "list" {
			args := model.formArgs
			path, err := clientResourcePath(model.userContext, args[0], model.apiVersion(), args[1:])
			if err != nil {
				return clientTUIResult{err: err}
			}
			values := url.Values{}
			if model.config.Defaults.Limit > 0 {
				values.Set("limit", fmt.Sprint(model.config.Defaults.Limit))
			}
			if encoded := values.Encode(); encoded != "" {
				path += "?" + encoded
			}
			items, err := model.fetchJSON(path)
			return clientTUIResult{items: items, err: err}
		}
		if model.action == "repositories" || model.action == "tags" {
			args := model.formArgs
			if model.action == "repositories" {
				args = args[:1]
			}
			path, err := clientResourcePath(model.userContext, model.action, model.apiVersion(), args)
			if err != nil {
				return clientTUIResult{err: err}
			}
			items, err := model.fetchJSON(path)
			return clientTUIResult{items: items, err: err}
		}
		if model.action == "get" {
			if err := validateRequestPath(model.formArgs[0]); err != nil {
				return clientTUIResult{err: err}
			}
			items, err := model.fetchJSON(model.formArgs[0])
			return clientTUIResult{items: items, err: err}
		}
		server, err := validateServerURL(model.serverURL)
		if err != nil {
			return clientTUIResult{err: err}
		}
		var output, diagnostic strings.Builder
		options := clientOptions{server: model.serverURL, configPath: model.configPath, output: model.config.Output.Format, imageType: model.imageType, token: model.config.Auth.Token, user: model.userContext, lang: model.language}
		code := runImageCommand(model.action, model.formArgs, &output, &diagnostic, server, options, model.config)
		if code != 0 {
			return clientTUIResult{err: errors.New(strings.TrimSpace(diagnostic.String()))}
		}
		return clientTUIResult{items: []list.Item{clientTUIItem{title: "Completed", description: strings.TrimSpace(output.String())}}}
	}
}

func (model clientTUI) testConnection() tea.Cmd {
	serverURL := model.serverURL
	token := model.config.Auth.Token
	apiVersion := model.apiVersion()
	return func() tea.Msg {
		server, err := validateServerURL(serverURL)
		if err != nil {
			return clientTUISetupResult{err: err}
		}
		request := func(path string, withToken bool) (*http.Response, error) {
			target := *server
			target.Path = strings.TrimRight(server.Path, "/") + path
			req, err := http.NewRequest(http.MethodGet, target.String(), nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Accept-Language", model.language)
			req.Header.Set("User-Agent", projectName+"-cli/"+Version)
			if withToken && token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			return (&http.Client{Timeout: 30 * time.Second}).Do(req)
		}
		response, err := request("/api/autodiscover", true)
		if err != nil {
			return clientTUISetupResult{err: fmt.Errorf("server connection failed: %w", err)}
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return clientTUISetupResult{err: fmt.Errorf("server discovery returned HTTP %d", response.StatusCode)}
		}
		var envelope struct {
			OK   bool `json:"ok"`
			Data struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				API     struct {
					CurrentVersion string `json:"current_version"`
				} `json:"api"`
			} `json:"data"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&envelope); err != nil {
			return clientTUISetupResult{err: fmt.Errorf("read server discovery: %w", err)}
		}
		if !envelope.OK {
			return clientTUISetupResult{err: errors.New("server discovery returned an invalid response")}
		}
		if token != "" {
			serverAPIVersion := envelope.Data.API.CurrentVersion
			if serverAPIVersion == "" {
				serverAPIVersion = apiVersion
			}
			auth, err := request("/api/"+serverAPIVersion+"/server/auth/check", true)
			if err != nil {
				return clientTUISetupResult{err: fmt.Errorf("token validation failed: %w", err)}
			}
			defer func() { _ = auth.Body.Close() }()
			if auth.StatusCode == http.StatusUnauthorized {
				return clientTUISetupResult{err: errors.New("API token is invalid or expired")}
			}
			if auth.StatusCode < 200 || auth.StatusCode >= 300 {
				return clientTUISetupResult{err: fmt.Errorf("token validation returned HTTP %d", auth.StatusCode)}
			}
		}
		name := strings.TrimSpace(envelope.Data.Name)
		if name == "" {
			name = "casreg server"
		}
		if envelope.Data.Version != "" {
			name += " v" + envelope.Data.Version
		}
		return clientTUISetupResult{info: name, apiVersion: envelope.Data.API.CurrentVersion}
	}
}

func (model *clientTUI) finishSetup() error {
	if !model.setupSave && !model.setupDefault {
		return nil
	}
	model.config.Server.Primary = model.serverURL
	if model.setupSave {
		if err := saveClientConfig(model.configPath, model.config); err != nil {
			return err
		}
	}
	if model.setupDefault {
		paths, err := defaultClientPaths()
		if err != nil {
			return err
		}
		defaultConfig, err := loadClientConfig(paths.Config)
		if err != nil {
			return err
		}
		defaultConfig.Server.Primary = model.serverURL
		if model.config.Auth.Token != "" {
			defaultConfig.Auth.Token = model.config.Auth.Token
		}
		if err := saveClientConfig(paths.Config, defaultConfig); err != nil {
			return err
		}
	}
	return nil
}

func (model clientTUI) apiVersion() string {
	if model.config.Server.APIVersion == "" {
		return "v1"
	}
	return model.config.Server.APIVersion
}

func (model clientTUI) load(path string) tea.Cmd {
	return func() tea.Msg {
		items, err := model.fetchJSON(path)
		return clientTUIResult{items: items, err: err}
	}
}

func (model clientTUI) search(query string) tea.Cmd {
	return func() tea.Msg {
		values := url.Values{"q": {query}}
		if model.config.Defaults.Limit > 0 {
			values.Set("limit", fmt.Sprint(model.config.Defaults.Limit))
		}
		path := "/api/" + model.apiVersion() + "/search?" + values.Encode()
		items, err := model.fetchJSON(path)
		return clientTUIResult{items: items, err: err}
	}
}

func (model clientTUI) fetchJSON(path string) ([]list.Item, error) {
	server, err := validateServerURL(model.serverURL)
	if err != nil {
		return nil, err
	}
	requestPath, err := url.ParseRequestURI(path)
	if err != nil || !strings.HasPrefix(requestPath.Path, "/api/") {
		return nil, errors.New("client API path is invalid")
	}
	target := *server
	target.Path = strings.TrimRight(server.Path, "/") + requestPath.Path
	target.RawQuery = requestPath.RawQuery
	request, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", model.language)
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	token, err := resolveToken(clientOptions{configPath: model.configPath}, model.config)
	if err != nil {
		return nil, err
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := (&http.Client{Timeout: 30 * time.Second}).Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return nil, fmt.Errorf("read server error: %w", readErr)
		}
		if response.StatusCode == http.StatusUnauthorized && isRevokedToken(data) {
			return nil, errTUIRevokedToken
		}
		var envelope struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(data, &envelope) == nil {
			if message := strings.TrimSpace(envelope.Error.Message); message != "" {
				return nil, errors.New(message)
			}
			if message := strings.TrimSpace(envelope.Message); message != "" {
				return nil, errors.New(message)
			}
		}
		return nil, fmt.Errorf("server returned HTTP %d", response.StatusCode)
	}
	var value any
	decoder := json.NewDecoder(io.LimitReader(response.Body, 10<<20))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if object, ok := value.(map[string]any); ok {
		if data, exists := object["data"]; exists {
			value = data
		}
	}
	items := make([]list.Item, 0)
	switch value := value.(type) {
	case []any:
		for _, row := range value {
			items = append(items, jsonItem(row))
		}
	default:
		items = append(items, jsonItem(value))
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].FilterValue() < items[j].FilterValue() })
	return items, nil
}

func jsonItem(value any) list.Item {
	if object, ok := value.(map[string]any); ok {
		title := "Result"
		for _, key := range []string{"name", "username", "id", "status"} {
			if field, exists := object[key]; exists {
				title = fmt.Sprint(field)
				break
			}
		}
		encoded, err := json.Marshal(object)
		if err == nil {
			return clientTUIItem{title: title, description: string(encoded)}
		}
		return clientTUIItem{title: title, description: "Server response"}
	}
	encoded, err := json.Marshal(value)
	if err == nil {
		return clientTUIItem{title: string(encoded), description: "Server response"}
	}
	return clientTUIItem{title: "Result", description: "Server response"}
}
