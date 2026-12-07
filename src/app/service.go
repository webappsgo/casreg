package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/casreg/src/config"
)

var serviceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

type serviceManager int

const (
	serviceManagerSystemd serviceManager = iota + 1
	serviceManagerOpenRC
	serviceManagerUserSystemd
)

func runServiceCommand(cfg *config.Config, out, errOut io.Writer) error {
	if runtime.GOOS == "windows" {
		return runWindowsServiceCommand(cfg, out, errOut)
	}
	command := cfg.Service
	if command == "--help" {
		return writeServiceHelp(out)
	}
	if !validServiceCommand(command) {
		return fmt.Errorf("invalid --service command %q; run --service --help", command)
	}
	manager, err := detectServiceManager()
	if err != nil {
		if command == "--install" && os.Geteuid() != 0 {
			_, _ = fmt.Fprintln(errOut, "No per-user service manager is available; start the server with --daemon or ask an administrator to install the system service.")
			return nil
		}
		return err
	}
	if command == "--install" {
		return installService(cfg, manager, out)
	}
	if manager == serviceManagerUserSystemd && os.Geteuid() == 0 {
		return errors.New("a system service manager is not available")
	}
	if err := authorizeServiceOperation(manager); err != nil {
		return err
	}
	if command == "--uninstall" {
		if err := confirmServiceUninstall(os.Stdin, out); err != nil {
			return err
		}
		if err := validateServiceRemovalPaths(cfg, manager); err != nil {
			return err
		}
	}
	return controlService(manager, cfg, command, out)
}

func confirmServiceUninstall(input io.Reader, output io.Writer) error {
	if _, err := fmt.Fprint(output, "This will delete ALL service data, configuration, and a service account created by this application. Continue? [y/N] "); err != nil {
		return err
	}
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil && len(answer) == 0 {
		return errors.New("service uninstall canceled: confirmation was not received")
	}
	confirmed, parseErr := config.ParseBool(answer, false)
	if parseErr != nil || !confirmed {
		return errors.New("service uninstall canceled")
	}
	return nil
}

func validServiceCommand(command string) bool {
	switch command {
	case "start", "restart", "stop", "reload", "--install", "--uninstall", "--disable":
		return true
	default:
		return false
	}
}

func detectServiceManager() (serviceManager, error) {
	if os.Geteuid() != 0 {
		if _, err := exec.LookPath("systemctl"); err == nil && os.Getenv("XDG_RUNTIME_DIR") != "" {
			return serviceManagerUserSystemd, nil
		}
		return 0, errors.New("no per-user service manager is available")
	}
	if _, err := os.Stat("/run/openrc/softlevel"); err == nil {
		if _, lookupErr := exec.LookPath("rc-service"); lookupErr == nil {
			return serviceManagerOpenRC, nil
		}
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		return serviceManagerSystemd, nil
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		return serviceManagerOpenRC, nil
	}
	return 0, errors.New("no supported service manager was found")
}

func authorizeServiceOperation(manager serviceManager) error {
	if manager != serviceManagerUserSystemd && os.Geteuid() != 0 {
		return errors.New("permission denied: manage the system service as root or with administrator privileges")
	}
	return nil
}

func installService(cfg *config.Config, manager serviceManager, out io.Writer) error {
	if !serviceNamePattern.MatchString(strings.ToLower(config.InternalName)) || !serviceNamePattern.MatchString(strings.ToLower(config.InternalOrg)) {
		return errors.New("internal service name or organization is invalid")
	}
	if manager == serviceManagerUserSystemd {
		return installUserSystemd(cfg, out)
	}
	paths := systemServicePaths()
	createdAccount, err := ensurePlatformServiceAccount(paths)
	if err != nil {
		return err
	}
	if err := prepareServiceDirectories(paths); err != nil {
		return err
	}
	if createdAccount {
		if err := writeServiceFile(serviceAccountMarkerPath(), []byte("created\n"), 0o600); err != nil {
			return fmt.Errorf("record service account ownership: %w", err)
		}
	}
	if manager == serviceManagerOpenRC {
		if err := installOpenRC(cfg, paths); err != nil {
			return err
		}
		if err := runServiceTool("rc-update", "add", config.InternalName, "default"); err != nil {
			return err
		}
		if err := runServiceTool("rc-service", config.InternalName, "start"); err != nil {
			return err
		}
		_, err := fmt.Fprintf(out, "Installed and started OpenRC service %s.\n", config.InternalName)
		return err
	}
	if err := installSystemd(cfg, paths); err != nil {
		return err
	}
	if err := runServiceTool("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := runServiceTool("systemctl", "enable", "--now", config.InternalName+".service"); err != nil {
		return err
	}
	if err := runServiceTool("systemctl", "is-active", "--quiet", config.InternalName+".service"); err != nil {
		statusErr := runServiceTool("systemctl", "status", "--no-pager", config.InternalName+".service")
		return errors.Join(err, statusErr)
	}
	_, err = fmt.Fprintf(out, "Installed and started systemd service %s.\n", config.InternalName)
	return err
}

type servicePaths struct {
	config         string
	data           string
	database       string
	cache          string
	logs           string
	backup         string
	pidFile        string
	managerPIDFile string
}

func systemServicePaths() servicePaths {
	root := filepath.Join("/var", "lib", config.InternalOrg, config.InternalName)
	return servicePaths{
		config:         filepath.Join("/etc", config.InternalOrg, config.InternalName),
		data:           root,
		database:       filepath.Join(root, "db"),
		cache:          filepath.Join("/var", "cache", config.InternalOrg, config.InternalName),
		logs:           filepath.Join("/var", "log", config.InternalOrg, config.InternalName),
		backup:         filepath.Join(root, "backup"),
		pidFile:        filepath.Join("/run", config.InternalOrg, config.InternalName, config.InternalName+".pid"),
		managerPIDFile: filepath.Join("/run", config.InternalOrg+"-"+config.InternalName+".pid"),
	}
}

func prepareServiceDirectories(paths servicePaths) error {
	parents := []string{
		filepath.Dir(paths.config), filepath.Dir(paths.data), filepath.Dir(paths.cache),
		filepath.Dir(paths.logs), filepath.Dir(paths.pidFile),
	}
	for _, directory := range parents {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return fmt.Errorf("create service organization directory %s: %w", directory, err)
		}
		if err := os.Chmod(directory, 0o755); err != nil {
			return fmt.Errorf("set service organization directory permissions: %w", err)
		}
	}
	managedDirectories := []string{paths.config, paths.data, paths.cache, paths.logs, paths.backup, filepath.Dir(paths.pidFile)}
	for _, directory := range managedDirectories {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return fmt.Errorf("create service directory %s: %w", directory, err)
		}
	}
	protectedDirectories := []string{filepath.Join(paths.config, "security"), filepath.Join(paths.config, "ssl"), filepath.Join(paths.config, "tor"), filepath.Join(paths.data, "security")}
	for _, directory := range protectedDirectories {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return fmt.Errorf("create protected service directory %s: %w", directory, err)
		}
	}
	for _, directory := range managedDirectories {
		if err := chownServiceTree(directory, serviceUID(), serviceGID()); err != nil {
			return fmt.Errorf("set service path ownership for %s: %w", directory, err)
		}
	}
	for _, directory := range managedDirectories {
		if err := os.Chmod(directory, 0o755); err != nil {
			return fmt.Errorf("set service directory permissions: %w", err)
		}
	}
	for _, directory := range protectedDirectories {
		if err := os.Chmod(directory, 0o700); err != nil {
			return fmt.Errorf("set protected service directory permissions: %w", err)
		}
	}
	return nil
}

func chownServiceTree(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
		return nil
	})
}

func serviceUID() int {
	account, err := user.Lookup(strings.ToLower(config.InternalName))
	if err != nil {
		return os.Getuid()
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return os.Getuid()
	}
	return uid
}

func serviceGID() int {
	account, err := user.Lookup(strings.ToLower(config.InternalName))
	if err != nil {
		return os.Getgid()
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return os.Getgid()
	}
	return gid
}

func serviceArguments(cfg *config.Config, paths servicePaths) []string {
	binary, err := os.Executable()
	if err != nil {
		binary = "casreg"
	}
	return []string{binary, "--config", paths.config, "--data", paths.data, "--cache", paths.cache, "--log", paths.logs, "--backup", paths.backup, "--pid", paths.pidFile, "--address", cfg.Server.Host, "--port", strconv.Itoa(cfg.Server.Port)}
}

func serviceAccountMarkerPath() string {
	return filepath.Join("/etc", config.InternalOrg, "."+config.InternalName+"-service-account-created")
}

func serviceRemovalPaths(cfg *config.Config, manager serviceManager) []string {
	if manager == serviceManagerUserSystemd {
		home := os.Getenv("HOME")
		return []string{
			filepath.Join(home, ".config", config.InternalOrg, config.InternalName),
			filepath.Join(home, ".local", "share", config.InternalOrg, config.InternalName),
			filepath.Join(home, ".cache", config.InternalOrg, config.InternalName),
			filepath.Join(home, ".local", "log", config.InternalOrg, config.InternalName),
			filepath.Join(home, ".config", "systemd", "user", config.InternalName+".service"),
		}
	}
	return []string{cfg.ConfigDir, cfg.DataDir, cfg.CacheDir, cfg.LogDir, cfg.BackupDir, cfg.PIDFile}
}

func validateServiceRemovalPaths(cfg *config.Config, manager serviceManager) error {
	for _, path := range serviceRemovalPaths(cfg, manager) {
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("resolve service removal path: %w", err)
		}
		absolute = filepath.Clean(absolute)
		if absolute == string(filepath.Separator) {
			return fmt.Errorf("refusing unsafe service removal path %q", path)
		}
		if workingDirectory, err := os.Getwd(); err == nil {
			if relative, relErr := filepath.Rel(absolute, workingDirectory); relErr == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				return fmt.Errorf("refusing to remove a service path containing the current working directory")
			}
		}
		if home, err := os.UserHomeDir(); err == nil && absolute == filepath.Clean(home) {
			return fmt.Errorf("refusing to remove the home directory")
		}
		if info, err := os.Lstat(absolute); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to remove service path symlink %q", absolute)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect service removal path %q: %w", absolute, err)
		}
	}
	return nil
}

func removeServiceData(cfg *config.Config, manager serviceManager) error {
	for _, path := range serviceRemovalPaths(cfg, manager) {
		if path == "" {
			continue
		}
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to remove service path symlink %q", path)
		}
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove service data %q: %w", path, err)
		}
	}
	if manager != serviceManagerUserSystemd {
		if err := removeCreatedServiceAccount(); err != nil {
			return err
		}
	}
	return nil
}

func removeCreatedServiceAccount() error {
	marker := serviceAccountMarkerPath()
	contents, err := os.ReadFile(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read service account ownership marker: %w", err)
	}
	if strings.TrimSpace(string(contents)) != "created" {
		return errors.New("service account ownership marker is invalid; refusing to delete the account")
	}
	if err := os.Remove(marker); err != nil {
		return fmt.Errorf("remove service account ownership marker: %w", err)
	}
	if _, err := user.Lookup(config.InternalName); err != nil {
		return nil
	}
	userTool, userArgs, groupTool, groupArgs := "userdel", []string{config.InternalName}, "groupdel", []string{config.InternalName}
	if _, err := exec.LookPath(userTool); err != nil {
		userTool, userArgs, groupTool, groupArgs = "deluser", []string{config.InternalName}, "delgroup", []string{config.InternalName}
	}
	if output, err := exec.Command(userTool, userArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("remove service account: %w: %s", err, strings.TrimSpace(string(output)))
	}
	if _, err := user.LookupGroup(config.InternalName); err == nil {
		if output, err := exec.Command(groupTool, groupArgs...).CombinedOutput(); err != nil {
			return fmt.Errorf("remove service group: %w: %s", err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func installSystemd(cfg *config.Config, paths servicePaths) error {
	unitPath := filepath.Join("/etc/systemd/system", config.InternalName+".service")
	return writeServiceFile(unitPath, []byte(systemdServiceUnit(cfg, paths)), 0o644)
}

func systemdServiceUnit(cfg *config.Config, paths servicePaths) string {
	return "[Unit]\nDescription=" + config.InternalName + " server\nAfter=network-online.target\nWants=network-online.target\n\n" +
		"[Service]\nType=simple\nExecStart=" + systemdArguments(serviceArguments(cfg, paths)) +
		"\nExecReload=/bin/kill -HUP $MAINPID\nRestart=on-failure\nRestartSec=5\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=true\nProtectHome=true\nReadWritePaths=" +
		strings.Join([]string{paths.config, paths.data, paths.cache, paths.logs, paths.backup, filepath.Dir(paths.pidFile)}, " ") +
		"\nRuntimeDirectory=" + filepath.Join(config.InternalOrg, config.InternalName) + "\nRuntimeDirectoryMode=0755\n\n[Install]\nWantedBy=multi-user.target\n"
}

func installOpenRC(cfg *config.Config, paths servicePaths) error {
	return writeServiceFile(filepath.Join("/etc/init.d", config.InternalName), []byte(openRCServiceScript(cfg, paths)), 0o755)
}

func openRCServiceScript(cfg *config.Config, paths servicePaths) string {
	arguments := serviceArguments(cfg, paths)
	quoted := make([]string, 0, len(arguments)-1)
	for _, argument := range arguments[1:] {
		quoted = append(quoted, shellQuote(argument))
	}
	script := "#!/sbin/openrc-run\nname=" + shellQuote(config.InternalName) + "\ndescription=" + shellQuote(config.InternalName+" server") +
		"\ncommand=" + shellQuote(arguments[0]) + "\ncommand_args=" + shellQuote(strings.Join(quoted, " ")) +
		"\ncommand_background=true\nretry=\"TERM/45/KILL/5\"\npidfile=" + shellQuote(paths.managerPIDFile) +
		"\noutput_log=" + shellQuote(filepath.Join(paths.logs, "server.log")) + "\nerror_log=" + shellQuote(filepath.Join(paths.logs, "server-error.log")) +
		"\nstart_pre() {\n  checkpath --directory --mode 0755 " + shellQuote(filepath.Dir(filepath.Dir(paths.pidFile))) + " || return 1\n" +
		"  checkpath --directory --owner " + config.InternalName + ":" + config.InternalName + " --mode 0755 " + shellQuote(filepath.Dir(paths.pidFile)) + "\n}\n" +
		"\nextra_commands=reload\nreload() {\n  ebegin \"Reloading " + config.InternalName + "\"\n  start-stop-daemon --signal HUP --pidfile \"$pidfile\"\n  eend $?\n}\n"
	return script
}

func installUserSystemd(cfg *config.Config, out io.Writer) error {
	home := os.Getenv("HOME")
	if home == "" {
		return errors.New("HOME is required to install a user service")
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0o700); err != nil {
		return fmt.Errorf("create user service directory: %w", err)
	}
	paths := servicePaths{
		config: filepath.Join(home, ".config", config.InternalOrg, config.InternalName),
		data:   filepath.Join(home, ".local", "share", config.InternalOrg, config.InternalName),
		cache:  filepath.Join(home, ".cache", config.InternalOrg, config.InternalName),
		logs:   filepath.Join(home, ".local", "log", config.InternalOrg, config.InternalName),
		backup: filepath.Join(home, ".local", "share", "Backups", config.InternalOrg, config.InternalName),
	}
	paths.pidFile = filepath.Join(paths.data, config.InternalName+".pid")
	for _, directory := range []string{paths.config, paths.data, paths.cache, paths.logs, paths.backup} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return fmt.Errorf("create user service directory: %w", err)
		}
	}
	arguments := serviceArguments(cfg, paths)
	unit := "[Unit]\nDescription=" + config.InternalName + " server\nAfter=network-online.target\n\n[Service]\nType=simple\nExecStart=" + systemdArguments(arguments) +
		"\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=default.target\n"
	if err := writeServiceFile(filepath.Join(unitDir, config.InternalName+".service"), []byte(unit), 0o600); err != nil {
		return err
	}
	if err := runServiceTool("systemctl", "--user", "daemon-reload"); err != nil {
		return err
	}
	if err := runServiceTool("systemctl", "--user", "enable", "--now", config.InternalName+".service"); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "Installed and started user systemd service %s.\n", config.InternalName)
	return err
}

func systemdArguments(arguments []string) string {
	quoted := make([]string, 0, len(arguments))
	for _, argument := range arguments {
		quoted = append(quoted, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(argument)+`"`)
	}
	return strings.Join(quoted, " ")
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func writeServiceFile(path string, contents []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return fmt.Errorf("create service configuration directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".casreg-service-*")
	if err != nil {
		return fmt.Errorf("create temporary service file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set service file mode: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write service file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync service file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close service file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install service file: %w", err)
	}
	return nil
}

func controlService(manager serviceManager, cfg *config.Config, action string, out io.Writer) error {
	if manager == serviceManagerSystemd || manager == serviceManagerUserSystemd {
		arguments := []string{}
		if manager == serviceManagerUserSystemd {
			arguments = append(arguments, "--user")
		}
		switch action {
		case "--uninstall", "--disable":
			_ = runServiceTool("systemctl", append(arguments, "stop", config.InternalName+".service")...)
			if err := runServiceTool("systemctl", append(arguments, "disable", config.InternalName+".service")...); err != nil {
				return err
			}
			if action == "--uninstall" {
				path := systemdUnitPath(manager)
				if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("remove systemd service file: %w", err)
				}
				if err := runServiceTool("systemctl", append(arguments, "daemon-reload")...); err != nil {
					return err
				}
			}
		default:
			if action == "reload" {
				action = "restart"
			}
			if err := runServiceTool("systemctl", append(arguments, action, config.InternalName+".service")...); err != nil {
				return err
			}
		}
	} else {
		switch action {
		case "--uninstall", "--disable":
			_ = runServiceTool("rc-service", config.InternalName, "stop")
			_ = runServiceTool("rc-update", "del", config.InternalName, "default")
			if action == "--uninstall" {
				if err := os.Remove(filepath.Join("/etc/init.d", config.InternalName)); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("remove OpenRC service file: %w", err)
				}
			}
		default:
			if err := runServiceTool("rc-service", config.InternalName, action); err != nil {
				return err
			}
		}
	}
	if action == "--uninstall" {
		if err := removeServiceData(cfg, manager); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(out, "Service %s: %s.\n", config.InternalName, action)
	return err
}

func systemdUnitPath(manager serviceManager) string {
	if manager == serviceManagerUserSystemd {
		return filepath.Join(os.Getenv("HOME"), ".config", "systemd", "user", config.InternalName+".service")
	}
	return filepath.Join("/etc/systemd/system", config.InternalName+".service")
}

func runServiceTool(name string, arguments ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, name, arguments...)
	output, err := command.CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message != "" {
			return fmt.Errorf("%s %s: %w: %s", name, strings.Join(arguments, " "), err, message)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(arguments, " "), err)
	}
	return nil
}

func writeServiceHelp(out io.Writer) error {
	_, err := io.WriteString(out, `Service management

Usage:
  casreg --service start|restart|stop|reload
  casreg --service --install|--uninstall|--disable
  casreg --service --help

Install detects systemd or OpenRC. Root installs a system service; a regular
user installs a per-user systemd service when available.
`)
	return err
}
