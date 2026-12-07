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
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/webappsgo/casreg/src/common/i18n"
	terminaloutput "github.com/webappsgo/casreg/src/common/output"
	globalconfig "github.com/webappsgo/casreg/src/config"
	"golang.org/x/term"
)

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildDate    = "N/A"
	OfficialSite = ""
)

const (
	projectName = "casreg"
	projectOrg  = "webappsgo"
)

// Execute runs the standalone client and server-dispatched client commands.
func Execute() {
	if code := Run(os.Args[1:], os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

// Run parses and executes one headless CLI command.
func Run(args []string, stdout, stderr io.Writer) int {
	if _, ok := CommandHelp(args, "shell"); ok {
		return WriteShellHelp(stdout, binaryName())
	}
	options := clientOptions{color: "auto"}
	root := &cobra.Command{Use: binaryName(), SilenceErrors: true, SilenceUsage: true, Args: cobra.ArbitraryArgs}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetHelpFunc(func(_ *cobra.Command, _ []string) {
		language := i18n.ResolveOutputLanguage(options.lang, "", os.Getenv("LC_ALL"), os.Getenv("LANG"))
		_ = writeHelp(stdout, language)
	})
	flags := root.PersistentFlags()
	flags.StringVar(&options.server, "server", options.server, "Server origin")
	flags.StringVar(&options.token, "token", "", "API token")
	flags.StringVar(&options.tokenFile, "token-file", "", "Read API token from a private file")
	flags.StringVar(&options.config, "config", "", "Select a YAML configuration profile")
	flags.StringVar(&options.output, "output", options.output, "Output format: json, table, or plain")
	flags.IntVar(&options.limit, "limit", 0, "Limit list and search results (1-1000)")
	flags.StringVar(&options.user, "user", "", "Select a user or organization context")
	flags.StringVar(&options.imageType, "type", "", "Filter image type: oci or incus")
	flags.StringVar(&options.osFilter, "os", "", "Filter by operating system")
	flags.StringVar(&options.archFilter, "architecture", "", "Filter by processor architecture")
	flags.StringVar(&options.color, "color", options.color, "Color output: auto, on, off, or a truthy/falsey value")
	flags.StringVar(&options.lang, "lang", "", "Language for output")
	registerBoolFlag(flags, "force", &options.force, "Confirm destructive operations without a prompt")
	registerBoolFlag(flags, "debug", &options.debug, "Enable debug output")
	shell := flags.String("shell", "", "Print shell completions or init commands")
	showVersion := false
	registerBoolFlagP(flags, "version", "v", &showVersion, "Show version and exit")
	flags.SetInterspersed(true)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return err })
	root.PersistentPreRunE = func(_ *cobra.Command, _ []string) error {
		options.serverFlag = flags.Changed("server")
		options.tokenFlag = flags.Changed("token")
		options.outputFlag = flags.Changed("output")
		options.colorFlag = flags.Changed("color")
		options.debugFlag = flags.Changed("debug")
		if options.limit < 0 || options.limit > 1000 {
			return errors.New("--limit must be between 1 and 1000")
		}
		if options.colorFlag {
			color, _, err := globalconfig.ParseOutputColor(options.color)
			if err != nil {
				return errors.New("--color must be auto or a truthy/falsey value")
			}
			options.color = color
		}
		return nil
	}
	root.RunE = func(_ *cobra.Command, positionals []string) error {
		if showVersion {
			return cliExit{code: writeVersion(stdout)}
		}
		if *shell != "" {
			return cliExit{code: RunClientShellCommand(append([]string{*shell}, positionals...), stdout, stderr, binaryName())}
		}
		command := ""
		if len(positionals) > 0 {
			command = "search"
		}
		return cliExit{code: runWithOptions(command, positionals, options, stdout, stderr)}
	}
	for _, name := range []string{"health", "login", "logout", "get", "list", "search", "push", "pull", "copy", "tag", "rm"} {
		commandName := name
		root.AddCommand(&cobra.Command{Use: commandName, Args: cobra.ArbitraryArgs, RunE: func(_ *cobra.Command, positionals []string) error {
			return cliExit{code: runWithOptions(commandName, positionals, options, stdout, stderr)}
		}})
	}
	root.AddCommand(&cobra.Command{Use: "version", Args: cobra.NoArgs, RunE: func(_ *cobra.Command, _ []string) error {
		return cliExit{code: writeVersion(stdout)}
	}})
	root.SetArgs(args)
	err := root.Execute()
	if err == nil {
		return 0
	}
	var exit cliExit
	if errors.As(err, &exit) {
		return exit.code
	}
	_, _ = fmt.Fprintf(stderr, "%s: %v\nRun '%s --help' for usage.\n", binaryName(), err, binaryName())
	return 2
}

type cliBoolFlagValue struct {
	target *bool
}

func (value *cliBoolFlagValue) String() string {
	if value == nil || value.target == nil {
		return "false"
	}
	return strconv.FormatBool(*value.target)
}

func (value *cliBoolFlagValue) Set(raw string) error {
	parsed, err := globalconfig.ParseBool(raw, false)
	if err != nil {
		return err
	}
	*value.target = parsed
	return nil
}

func (value *cliBoolFlagValue) Type() string { return "bool" }

func registerBoolFlag(flags *pflag.FlagSet, name string, target *bool, usage string) {
	flags.Var(&cliBoolFlagValue{target: target}, name, usage)
	flags.Lookup(name).NoOptDefVal = "true"
}

func registerBoolFlagP(flags *pflag.FlagSet, name, shorthand string, target *bool, usage string) {
	flags.VarP(&cliBoolFlagValue{target: target}, name, shorthand, usage)
	flags.Lookup(name).NoOptDefVal = "true"
}

type cliExit struct{ code int }

func (e cliExit) Error() string { return "client command failed" }

func runWithOptions(command string, positionals []string, options clientOptions, stdout, stderr io.Writer) int {
	if command == "" && len(positionals) > 0 {
		command = "search"
	}
	if command == "search" && len(positionals) == 0 {
		return reportError(stderr, 2, "search query required", errors.New("provide one or more search terms"))
	}
	paths, err := defaultClientPaths()
	if err != nil {
		return reportError(stderr, 74, "resolve client paths", err)
	}
	if err := ensureClientDirectories(paths); err != nil {
		return reportError(stderr, 74, "initialize client directories", err)
	}
	configPath, err := resolveConfigPath(options.config, paths)
	if err != nil {
		return reportError(stderr, 78, "resolve config file", err)
	}
	config, err := loadClientConfig(configPath)
	if err != nil {
		return reportError(stderr, 78, "load client config", err)
	}
	options.configPath = configPath
	options.lang = i18n.ResolveOutputLanguage(options.lang, config.Defaults.Lang, os.Getenv("LC_ALL"), os.Getenv("LANG"))
	if raw, exists := os.LookupEnv("CASREG_OUTPUT_COLOR"); exists {
		color, explicit, colorErr := globalconfig.ParseOutputColor(raw)
		if colorErr != nil {
			_, _ = fmt.Fprintln(stderr, "Warning: invalid CASREG_OUTPUT_COLOR; using configured output preference")
		} else {
			config.Output.Color = color
			config.Output.ColorSet = explicit
		}
	}
	if !options.serverFlag && strings.TrimSpace(os.Getenv("CASREG_SERVER_PRIMARY")) != "" {
		options.server = strings.TrimSpace(os.Getenv("CASREG_SERVER_PRIMARY"))
		options.serverEnv = true
	}
	if value := strings.TrimSpace(os.Getenv("CASREG_SERVER_TIMEOUT")); value != "" {
		config.Server.Timeout = value
	}
	if value := strings.TrimSpace(os.Getenv("CASREG_TOKEN")); value != "" && !options.tokenFlag {
		options.envToken = value
	} else if value := strings.TrimSpace(os.Getenv("TOKEN")); value != "" && !options.tokenFlag {
		options.envToken = value
	}
	if value := strings.TrimSpace(os.Getenv("CASREG_OUTPUT_FORMAT")); value != "" && !options.outputFlag {
		options.output = value
	}
	if value, exists := os.LookupEnv("CASREG_OUTPUT_EMOJI"); exists {
		if enabled, err := globalconfig.ParseBool(value, false); err == nil {
			config.Output.Emoji = &enabled
		}
	}
	if value := strings.ToLower(strings.TrimSpace(os.Getenv("CASREG_DEBUG"))); value != "" && !options.debugFlag {
		options.debug = globalconfig.ParseBoolOrDefault("CASREG_DEBUG", value, config.Debug)
	} else if !options.debugFlag {
		options.debug = config.Debug
	}
	if command == "" {
		if options.token != "" {
			config.Auth.Token = options.token
		}
		if options.tokenFile != "" {
			config.Auth.TokenFile = options.tokenFile
		}
		server := ""
		if _, selected, _, resolveErr := resolveClientServer(options, config); resolveErr == nil {
			server = selected
		} else if options.serverFlag || options.serverEnv {
			return reportError(stderr, 69, "server autodiscovery failed", resolveErr)
		}
		return runTUI(stdout, stderr, config, configPath, server, options.user, options.lang, options.color, options.colorFlag)
	}
	if options.limit == 0 {
		options.limit = config.Defaults.Limit
	}
	if options.output == "" {
		options.output = config.Output.Format
	}
	if options.output != "json" && options.output != "table" && options.output != "plain" {
		_, _ = fmt.Fprintf(stderr, "%s: --output must be json, table, or plain\n", binaryName())
		return 2
	}
	baseURL, selectedServer, tried, err := resolveClientServer(options, config)
	if err != nil {
		if options.serverFlag || options.serverEnv || strings.TrimSpace(os.Getenv("DOMAIN")) != "" {
			return reportError(stderr, 69, "server autodiscovery failed", err)
		}
		if command == "" {
			return runTUI(stdout, stderr, config, configPath, "", options.user, options.lang, options.color, options.colorFlag)
		}
		return reportError(stderr, 69, "no server resolved", fmt.Errorf("tried %s; configure --server, CASREG_SERVER_PRIMARY, DOMAIN, or cli.yml", strings.Join(tried, ", ")))
	}
	options.server = selectedServer
	if options.serverFlag && (config.Server.Primary == "" || !serverURLPassesAutodiscoverLanguage(config.Server.Primary, config.Server.Timeout, options.lang)) {
		config.Server.Primary = selectedServer
		if err := saveClientConfig(configPath, config); err != nil {
			return reportError(stderr, 74, "save client config", err)
		}
	}
	if !options.serverFlag && !options.serverEnv && selectedServer != "" && selectedServer != strings.TrimRight(config.Server.Primary, "/") {
		for _, cluster := range config.Server.Cluster {
			candidate, candidateErr := validateServerURL(strings.TrimSpace(cluster))
			if candidateErr == nil && candidate.String() == selectedServer {
				config.Server.Primary = selectedServer
				if err := saveClientConfig(configPath, config); err != nil {
					_, _ = fmt.Fprintf(stderr, "Warning: could not save the working cluster server: %v\n", err)
				}
				break
			}
		}
	}
	switch command {
	case "health":
		if len(positionals) != 0 {
			_, _ = fmt.Fprintf(stderr, "%s: health takes no arguments\n", binaryName())
			return 2
		}
		return request(stdout, stderr, baseURL, options, config, http.MethodGet, "/api/"+config.Server.APIVersion+"/server/healthz")
	case "login":
		if len(positionals) != 0 {
			return reportError(stderr, 2, "invalid login arguments", errors.New("use --token or enter the token at the prompt"))
		}
		token, err := readLoginToken(options.token, stderr)
		if err != nil {
			return reportError(stderr, 77, "read API token", err)
		}
		if token == "" {
			return reportError(stderr, 2, "API token required", errors.New("provide a token with --token or standard input"))
		}
		config.Auth.Token = token
		if err := saveClientConfig(configPath, config); err != nil {
			return reportError(stderr, 74, "save client config", err)
		}
		_, err = fmt.Fprintf(stdout, "%s Authentication token saved.\n", clientStatusPrefix(clientEmojiEnabled(stdout == os.Stdout && isatty.IsTerminal(os.Stdout.Fd()), os.Getenv("TERM"), os.Getenv("NO_COLOR"), config.Output.Emoji)))
		if err != nil {
			return reportError(stderr, 74, "write login result", err)
		}
		return 0
	case "logout":
		config.Auth.Token = ""
		if err := saveClientConfig(configPath, config); err != nil {
			return reportError(stderr, 74, "save client config", err)
		}
		if err := os.Remove(paths.Token); err != nil && !errors.Is(err, os.ErrNotExist) {
			return reportError(stderr, 74, "remove token file", err)
		}
		_, err := io.WriteString(stdout, "Authentication token removed.\n")
		if err != nil {
			return reportError(stderr, 74, "write logout result", err)
		}
		return 0
	case "get":
		if len(positionals) != 1 {
			_, _ = fmt.Fprintf(stderr, "%s: get requires one absolute API path\n", binaryName())
			return 2
		}
		if err := validateRequestPath(positionals[0]); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName(), err)
			return 2
		}
		return request(stdout, stderr, baseURL, options, config, http.MethodGet, positionals[0])
	case "list":
		if len(positionals) > 3 {
			return reportError(stderr, 2, "invalid list arguments", errors.New("list accepts a resource type, registry, and repository"))
		}
		resource := "registries"
		if len(positionals) == 1 {
			resource = positionals[0]
		}
		if resource != "registries" && resource != "repositories" && resource != "tags" {
			return reportError(stderr, 2, "invalid list resource", errors.New("use registries, repositories, or tags"))
		}
		return runList(stdout, stderr, baseURL, options, config, resource, positionals[1:])
	case "search":
		if len(positionals) == 0 {
			return reportError(stderr, 2, "search query required", errors.New("provide one or more search terms"))
		}
		return runSearch(stdout, stderr, baseURL, options, config, strings.Join(positionals, " "))
	case "push", "pull", "copy", "tag", "rm":
		if command == "rm" && !options.force {
			if len(positionals) != 1 {
				return reportError(stderr, 2, "invalid image command arguments", errors.New("rm requires one image reference"))
			}
			confirmed, err := confirmImageRemoval(positionals[0], stderr)
			if err != nil {
				return reportError(stderr, 74, "confirm image removal", err)
			}
			if !confirmed {
				return 0
			}
		}
		return runImageCommand(command, positionals, stdout, stderr, baseURL, options, config)
	default:
		_, _ = fmt.Fprintf(stderr, "%s: unknown command %q\nRun '%s --help' for usage.\n", binaryName(), command, binaryName())
		return 2
	}
}

type clientOptions struct {
	server     string
	serverFlag bool
	serverEnv  bool
	token      string
	envToken   string
	tokenFlag  bool
	tokenFile  string
	config     string
	configPath string
	output     string
	outputFlag bool
	user       string
	imageType  string
	osFilter   string
	archFilter string
	lang       string
	limit      int
	color      string
	colorFlag  bool
	debug      bool
	debugFlag  bool
	force      bool
}

func writeHelp(out io.Writer, language string) int {
	serverDefault := "cli.yml"
	if strings.TrimSpace(OfficialSite) != "" {
		serverDefault = OfficialSite
	}
	help := strings.ReplaceAll(`casreg-cli - terminal client for casreg

Usage:
  casreg-cli [--server URL] [--token TOKEN] health
  casreg-cli [--server URL] [--token TOKEN] list [registries|repositories|tags] [REGISTRY] [REPOSITORY]
  casreg-cli [--server URL] [--token TOKEN] search TERMS...
  casreg-cli [--server URL] [--token TOKEN] push OCI_LAYOUT IMAGE
  casreg-cli [--server URL] [--token TOKEN] pull IMAGE OCI_LAYOUT
  casreg-cli [--server URL] [--token TOKEN] --type incus push METADATA ROOTFS casreg:ALIAS
  casreg-cli [--server URL] [--token TOKEN] --type incus pull casreg:ALIAS DIRECTORY
  casreg-cli [--server URL] [--token TOKEN] copy SOURCE_IMAGE DESTINATION_IMAGE
  casreg-cli [--server URL] [--token TOKEN] tag SOURCE_IMAGE DESTINATION_IMAGE
  casreg-cli [--server URL] [--token TOKEN] rm IMAGE
  casreg-cli login [--token TOKEN]
  casreg-cli logout
  casreg-cli get /api/v1/path
  casreg-cli --help | --version

Commands:
  health       Check the server health endpoint
  login TOKEN  Save an API token to the private client config
  logout       Remove the saved API token
  list         List registries, repositories, or tags
  search       Search public images by name and platform
  push         Publish an OCI layout or Incus metadata/rootfs pair
  pull         Download an OCI layout or Incus metadata/rootfs pair
  copy, tag    Copy an image or add a tag/alias
  rm           Delete an OCI manifest or Incus image
  get PATH     Send an authenticated GET request to an absolute API path

Options:
  --server URL       Server origin (default: {server_default})
  --token TOKEN      API token
  --token-file FILE  Read the API token from a private file
  --config FILE      Select a YAML configuration profile
  --output FORMAT    Output format: json, table, or plain
  --limit N          Limit list and search results (1-1000)
  --user NAME        Select a user or organization context
  --type TYPE        Filter image type: oci or incus
  --os NAME          Filter by operating system
  --architecture NAME Filter by processor architecture
  --force            Confirm destructive operations without a prompt
  --shell completions [SHELL]  Print shell completions
  --shell init [SHELL]         Print shell init command
  --shell --help               Show shell integration help
  --debug                      Enable debug output
  --color {auto|on|off}        Color output (default: auto; accepts truthy/falsey values)
  --lang CODE                  Language for output (default: auto from LANG)
  --help, -h         Show help
  --version, -v      Show version

When no arguments are supplied in a terminal, the full-screen TUI starts.
The TUI redraws the screen and is not the screen-reader path. Run a CLI
command directly for plain, line-oriented output that works with screen readers.`, "casreg-cli", binaryName())
	help = strings.ReplaceAll(help, "{server_default}", serverDefault)
	help = strings.Replace(help, "casreg-cli - terminal client for casreg", binaryName()+" - "+i18n.Translate(language, "cli.help_title"), 1)
	help = strings.Replace(help, "Usage:", i18n.Translate(language, "cli.help_usage"), 1)
	help = strings.Replace(help, "Commands:", i18n.Translate(language, "cli.help_commands"), 1)
	help = strings.Replace(help, "Options:", i18n.Translate(language, "cli.help_options"), 1)
	help = strings.Replace(help, "When no arguments are supplied in a terminal, the full-screen TUI starts.\nThe TUI redraws the screen and is not the screen-reader path. Run a CLI\ncommand directly for plain, line-oriented output that works with screen readers.", i18n.Translate(language, "cli.help_tui")+"\n"+i18n.Translate(language, "cli.help_accessibility"), 1)
	_, err := io.WriteString(out, help)
	if err != nil {
		return 1
	}
	return 0
}

func confirmImageRemoval(reference string, stderr io.Writer) (bool, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return false, errors.New("rm requires --force when standard input is not an interactive terminal")
	}
	if _, err := fmt.Fprintf(stderr, "Remove image %s? This cannot be undone. [y/N] ", reference); err != nil {
		return false, err
	}
	var answer string
	if _, err := fmt.Fscanln(os.Stdin, &answer); err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
}

func writeVersion(out io.Writer) int {
	name := binaryName()
	commit := CommitID
	if len(commit) > 7 {
		commit = commit[:7]
	}
	if _, err := fmt.Fprintf(out, "%s %s (%s)\nBuilt: %s\nGo: %s\nOS/Arch: %s/%s\n", name, Version, commit, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH); err != nil {
		return 1
	}
	return 0
}

func binaryName() string {
	name := filepath.Base(os.Args[0])
	if name == "." || name == string(filepath.Separator) || name == "" {
		return projectName + "-cli"
	}
	return name
}

func validateServerURL(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("server must be an http or https origin without credentials, query, or fragment")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed, nil
}

func resolveClientServer(options clientOptions, config clientConfig) (*url.URL, string, []string, error) {
	type candidate struct {
		value    string
		explicit bool
	}
	var candidates []candidate
	if options.serverFlag && strings.TrimSpace(options.server) != "" {
		candidates = append(candidates, candidate{value: options.server, explicit: true})
	} else if options.serverEnv && strings.TrimSpace(options.server) != "" {
		candidates = append(candidates, candidate{value: options.server, explicit: true})
	}
	if !options.serverFlag && !options.serverEnv {
		if value := strings.TrimSpace(os.Getenv("CASREG_SERVER_PRIMARY")); value != "" {
			candidates = append(candidates, candidate{value: value, explicit: true})
		}
	}
	if !options.serverFlag && !options.serverEnv && strings.TrimSpace(os.Getenv("DOMAIN")) != "" {
		domains := globalconfig.ValidDomainEntries(os.Getenv("DOMAIN"), globalconfig.IsDevelopmentMode(os.Getenv("MODE")))
		if len(domains) > 0 {
			value := domains[0]
			port := strings.TrimSpace(os.Getenv("PORT"))
			scheme := "https"
			if port == "80" {
				scheme = "http"
			}
			if port != "" {
				value = scheme + "://" + value + ":" + port
			} else {
				value = scheme + "://" + value
			}
			candidates = append(candidates, candidate{value: value, explicit: true})
		}
	}
	if !options.serverFlag && !options.serverEnv && strings.TrimSpace(config.Server.Primary) != "" {
		candidates = append(candidates, candidate{value: config.Server.Primary})
	}
	if !options.serverFlag && !options.serverEnv {
		for _, value := range config.Server.Cluster {
			candidates = append(candidates, candidate{value: value})
		}
	}
	if !options.serverFlag && !options.serverEnv && strings.TrimSpace(OfficialSite) != "" {
		candidates = append(candidates, candidate{value: OfficialSite})
	}
	tried := make([]string, 0, len(candidates))
	var failures []string
	for _, candidate := range candidates {
		parsed, err := validateServerURL(strings.TrimSpace(candidate.value))
		if err == nil {
			value := parsed.String()
			duplicate := false
			for _, prior := range tried {
				if prior == value {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			tried = append(tried, value)
			if serverURLPassesAutodiscoverLanguage(value, config.Server.Timeout, options.lang) {
				return parsed, value, tried, nil
			}
			err = errors.New("GET /api/autodiscover did not identify this project")
		} else {
			tried = append(tried, candidate.value)
		}
		failures = append(failures, fmt.Sprintf("%s: %v", candidate.value, err))
		if candidate.explicit {
			return nil, "", tried, fmt.Errorf("%s", strings.Join(failures, "; "))
		}
	}
	if len(failures) == 0 {
		failures = append(failures, "no configured server candidates")
	}
	return nil, "", tried, errors.New(strings.Join(failures, "; "))
}

func serverURLPassesAutodiscoverLanguage(value, timeoutValue, language string) bool {
	baseURL, err := validateServerURL(value)
	if err != nil {
		return false
	}
	timeout, err := time.ParseDuration(timeoutValue)
	if err != nil || timeout <= 0 {
		timeout = 30 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	target := *baseURL
	target.Path = strings.TrimRight(baseURL.Path, "/") + "/api/autodiscover"
	request, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return false
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", language)
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return false
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&envelope); err != nil {
		return false
	}
	return envelope.OK && envelope.Data.Name == projectName
}

func validateRequestPath(path string) error {
	parsed, err := url.ParseRequestURI(path)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/api/") || strings.Contains(strings.ToLower(parsed.RawQuery), "token=") {
		return errors.New("request path must be an absolute /api/ path and cannot contain token credentials")
	}
	return nil
}

func request(stdout, stderr io.Writer, baseURL *url.URL, options clientOptions, config clientConfig, method, path string) int {
	token, err := resolveToken(options, config)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName(), err)
		return 2
	}
	requestPath, _ := url.ParseRequestURI(path)
	target := *baseURL
	target.Path = strings.TrimRight(baseURL.Path, "/") + requestPath.Path
	target.RawQuery = requestPath.RawQuery
	req, err := http.NewRequest(method, target.String(), nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: create request: %v\n", binaryName(), err)
		return 2
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", i18n.ResolveOutputLanguage(options.lang, config.Defaults.Lang, os.Getenv("LC_ALL"), os.Getenv("LANG")))
	req.Header.Set("User-Agent", projectName+"-cli/"+Version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	timeout, err := time.ParseDuration(config.Server.Timeout)
	if err != nil || timeout <= 0 {
		return reportError(stderr, 78, "invalid server timeout", errors.New("server.timeout must be a positive duration"))
	}
	client := &http.Client{Timeout: timeout}
	if options.debug {
		_, _ = fmt.Fprintf(stderr, "debug: %s %s\n", method, target.String())
	}
	response, selectedServer, err := doWithClusterFailover(client, req, baseURL, config.Server.Cluster)
	if err != nil {
		return reportError(stderr, 69, "request failed", err)
	}
	if options.debug {
		_, _ = fmt.Fprintf(stderr, "debug: response HTTP %d from %s\n", response.StatusCode, selectedServer)
	}
	if selectedServer != baseURL.String() && !options.serverFlag && !options.serverEnv {
		config.Server.Primary = selectedServer
		if err := saveClientConfig(options.configPath, config); err != nil {
			_, _ = fmt.Fprintf(stderr, "Warning: could not save the working cluster server: %v\n", err)
		}
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: close response: %v\n", binaryName(), err)
		}
	}()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return reportError(stderr, 74, "read server error", readErr)
		}
		if response.StatusCode == http.StatusUnauthorized && isRevokedToken(body) {
			if err := clearCachedToken(options.configPath); err != nil {
				return reportError(stderr, 74, "clear revoked token", err)
			}
			_, _ = fmt.Fprintf(stderr, "error: your API token has been revoked. Run '%s login' to re-authenticate.\n", binaryName())
			return 77
		}
		return reportError(stderr, statusExitCode(response.StatusCode), "server request failed", fmt.Errorf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body))))
	}
	if err := writeResponseColor(stdout, response.Body, options.output, clientColorEnabled(stdout, options, config.Output.Color, config.Output.ColorSet)); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: read response: %v\n", binaryName(), err)
		return 1
	}
	return 0
}

func doWithClusterFailover(client *http.Client, request *http.Request, primary *url.URL, cluster []string) (*http.Response, string, error) {
	servers := make([]*url.URL, 0, len(cluster)+1)
	servers = append(servers, primary)
	seen := map[string]struct{}{primary.String(): {}}
	for _, value := range cluster {
		server, err := validateServerURL(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		if _, exists := seen[server.String()]; exists {
			continue
		}
		seen[server.String()] = struct{}{}
		servers = append(servers, server)
	}
	var lastResponse *http.Response
	var lastError error
	for index, server := range servers {
		clone := request.Clone(request.Context())
		target := *request.URL
		requestPath := strings.TrimPrefix(request.URL.Path, strings.TrimRight(primary.Path, "/"))
		target.Path = strings.TrimRight(server.Path, "/") + requestPath
		clone.URL = &target
		response, err := client.Do(clone)
		if err != nil {
			lastError = err
			continue
		}
		lastResponse = response
		if response.StatusCode < http.StatusInternalServerError || index == len(servers)-1 {
			return response, server.String(), nil
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		_ = response.Body.Close()
		response.Body = io.NopCloser(strings.NewReader(string(body)))
	}
	if lastResponse != nil {
		return lastResponse, primary.String(), nil
	}
	return nil, primary.String(), lastError
}

func resolveToken(options clientOptions, config clientConfig) (string, error) {
	if options.token != "" {
		return options.token, nil
	}
	if options.tokenFile != "" {
		return readToken(options.tokenFile)
	}
	if options.envToken != "" {
		return options.envToken, nil
	}
	if config.Auth.Token != "" {
		return config.Auth.Token, nil
	}
	paths, err := defaultClientPaths()
	if err != nil {
		return "", err
	}
	if config.Auth.TokenFile != "" {
		path := config.Auth.TokenFile
		if !filepath.IsAbs(path) {
			path = filepath.Join(paths.ConfigDir, path)
		}
		return readToken(path)
	}
	return readToken(paths.Token)
}

func readToken(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("read token file: %w", err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("inspect token file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("token file permissions are too loose; set mode 0600")
	}
	contents, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(contents) > 4096 {
		return "", errors.New("token file could not be read or is too large")
	}
	return strings.TrimSpace(string(contents)), nil
}

func readLoginToken(flagToken string, stderr io.Writer) (string, error) {
	if flagToken != "" {
		return strings.TrimSpace(flagToken), nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		contents, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
		if err != nil || len(contents) > 4096 {
			return "", errors.New("standard input could not be read or is too large")
		}
		return strings.TrimSpace(string(contents)), nil
	}
	if _, err := io.WriteString(stderr, "API token: "); err != nil {
		return "", err
	}
	contents, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = io.WriteString(stderr, "\n")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(contents)), nil
}

func clientColorEnabled(stdout io.Writer, options clientOptions, configValue any, configExplicit bool) bool {
	configured, _, err := globalconfig.ParseOutputColor(configValue)
	if err != nil {
		configured = "auto"
	}
	return terminaloutput.ColorEnabled(
		stdout == os.Stdout && isatty.IsTerminal(os.Stdout.Fd()), os.Getenv("TERM"), os.Getenv("NO_COLOR"),
		options.color, options.colorFlag, configured == "yes", configExplicit,
	)
}

func clientEmojiEnabled(isTTY bool, terminal, noColor string, configured *bool) bool {
	return terminaloutput.EmojiEnabled(isTTY, terminal, noColor, configured != nil && *configured, configured != nil)
}

func clientStatusPrefix(emoji bool) string {
	if emoji {
		return "✅"
	}
	return "[OK]"
}
