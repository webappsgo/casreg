package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/casreg/src/config"
)

func TestServiceCommandValidationAndHelp(t *testing.T) {
	for _, command := range []string{"start", "restart", "stop", "reload", "--install", "--uninstall", "--disable"} {
		if !validServiceCommand(command) {
			t.Errorf("validServiceCommand(%q) = false", command)
		}
	}
	for _, command := range []string{"", "install", "--help", "../../casreg"} {
		if validServiceCommand(command) {
			t.Errorf("validServiceCommand(%q) = true", command)
		}
	}
	var output bytes.Buffer
	if err := runServiceCommand(&config.Config{Service: "--help"}, &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Usage:") || !strings.Contains(output.String(), "--uninstall") {
		t.Fatalf("service help is incomplete: %s", output.String())
	}
}

func TestWriteCommandHelpCoversEveryServerCommand(t *testing.T) {
	tests := []struct {
		command string
		want    string
	}{
		{command: "shell", want: "completions"},
		{command: "service", want: "--install"},
		{command: "maintenance", want: "backup"},
		{command: "update", want: "branch {stable|beta|devel}"},
	}
	for _, test := range tests {
		t.Run(test.command, func(t *testing.T) {
			var output bytes.Buffer
			if err := writeCommandHelp(test.command, &output); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), test.want) {
				t.Fatalf("%s help omits %q: %s", test.command, test.want, output.String())
			}
		})
	}
}

func TestServiceUninstallRequiresExplicitConfirmation(t *testing.T) {
	for _, answer := range []string{"", "n\n", "no\n", "invalid\n"} {
		if err := confirmServiceUninstall(strings.NewReader(answer), &bytes.Buffer{}); err == nil {
			t.Errorf("uninstall confirmation accepted %q", answer)
		}
	}
	var prompt bytes.Buffer
	if err := confirmServiceUninstall(strings.NewReader("affirmative\n"), &prompt); err != nil {
		t.Fatalf("uninstall confirmation rejected an accepted truthy value: %v", err)
	}
	if !strings.Contains(prompt.String(), "delete ALL service data") {
		t.Fatalf("uninstall prompt omits destructive effect: %q", prompt.String())
	}
}

func TestValidateServiceRemovalPathsRejectsBroadTargets(t *testing.T) {
	cfg := &config.Config{ConfigDir: t.TempDir(), DataDir: "/", CacheDir: t.TempDir(), LogDir: t.TempDir(), BackupDir: t.TempDir(), PIDFile: filepath.Join(t.TempDir(), "casreg.pid")}
	if err := validateServiceRemovalPaths(cfg, serviceManagerSystemd); err == nil {
		t.Fatal("service removal accepted the filesystem root")
	}
	cfg.DataDir = t.TempDir()
	cfg.ConfigDir, _ = os.Getwd()
	if err := validateServiceRemovalPaths(cfg, serviceManagerSystemd); err == nil {
		t.Fatal("service removal accepted the current working directory")
	}
}

func TestChownServiceTreeDoesNotFollowSymbolicLinks(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "linked")); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	if err := chownServiceTree(root, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("linked target changed: %v", err)
	}
}

func TestSystemdArgumentsEscapeEachArgument(t *testing.T) {
	got := systemdArguments([]string{"/opt/casreg server", "--config", `/etc/casreg/"quoted"`})
	want := `"/opt/casreg server" "--config" "/etc/casreg/\"quoted\""`
	if got != want {
		t.Fatalf("systemdArguments() = %q, want %q", got, want)
	}
}

func TestWriteServiceFileUsesRequestedModeAndContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "systemd", "casreg.service")
	if err := writeServiceFile(path, []byte("[Service]\nExecStart=/usr/bin/casreg\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("service file mode = %o, want 640", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "[Service]\nExecStart=/usr/bin/casreg\n" {
		t.Fatalf("service file contents = %q", contents)
	}
}

func TestPrepareServiceDirectoriesAppliesManagedPermissions(t *testing.T) {
	root := t.TempDir()
	paths := servicePaths{
		config:  filepath.Join(root, "etc", "casreg"),
		data:    filepath.Join(root, "var", "lib", "casreg"),
		cache:   filepath.Join(root, "var", "cache", "casreg"),
		logs:    filepath.Join(root, "var", "log", "casreg"),
		backup:  filepath.Join(root, "var", "lib", "casreg", "backup"),
		pidFile: filepath.Join(root, "run", "casreg", "casreg.pid"),
	}
	if err := prepareServiceDirectories(paths); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{paths.config, paths.data, paths.cache, paths.logs, paths.backup, filepath.Dir(paths.pidFile)} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Errorf("managed directory %s mode = %o, want 755", directory, info.Mode().Perm())
		}
	}
	for _, directory := range []string{
		filepath.Join(paths.config, "security"), filepath.Join(paths.config, "ssl"),
		filepath.Join(paths.config, "tor"), filepath.Join(paths.data, "security"),
	} {
		info, err := os.Stat(directory)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Errorf("protected directory %s mode = %o, want 700", directory, info.Mode().Perm())
		}
	}
}

func TestServicePathsAndArguments(t *testing.T) {
	paths := systemServicePaths()
	if paths.config != filepath.Join("/etc", config.InternalOrg, config.InternalName) || paths.pidFile != filepath.Join("/run", config.InternalOrg, config.InternalName, config.InternalName+".pid") {
		t.Fatalf("systemServicePaths() = %+v", paths)
	}
	if paths.managerPIDFile != filepath.Join("/run", config.InternalOrg+"-"+config.InternalName+".pid") {
		t.Fatalf("OpenRC supervisor PID path = %q", paths.managerPIDFile)
	}
	arguments := serviceArguments(&config.Config{Server: config.ServerConfig{Host: "127.0.0.1", Port: 8080}}, paths)
	if len(arguments) != 17 || arguments[0] == "" || arguments[1] != "--config" || arguments[len(arguments)-2] != "--port" || arguments[len(arguments)-1] != "8080" {
		t.Fatalf("serviceArguments() = %#v", arguments)
	}
	if got := systemdUnitPath(serviceManagerSystemd); got != filepath.Join("/etc/systemd/system", config.InternalName+".service") {
		t.Fatalf("systemdUnitPath() = %q", got)
	}
}

func TestOpenRCServiceUsesSeparateSupervisorAndServerPIDFiles(t *testing.T) {
	paths := systemServicePaths()
	script := openRCServiceScript(&config.Config{}, paths)
	for _, expected := range []string{
		"command_background=true",
		"command=",
		"pidfile=" + shellQuote(paths.managerPIDFile),
		"--pid",
		paths.pidFile,
		"start-stop-daemon --signal HUP --pidfile \"$pidfile\"",
	} {
		if !strings.Contains(script, expected) {
			t.Errorf("OpenRC script missing %q: %s", expected, script)
		}
	}
	if strings.Contains(script, "command_user=") {
		t.Fatal("OpenRC starts as the unprivileged account and cannot bind privileged ports")
	}
	if paths.managerPIDFile == paths.pidFile {
		t.Fatal("OpenRC supervisor PID file shares the server PID path")
	}
}

func TestSystemdServiceStartsElevatedForPrivilegeDropAfterBinding(t *testing.T) {
	unit := systemdServiceUnit(&config.Config{}, systemServicePaths())
	if !strings.Contains(unit, "ExecStart=") || !strings.Contains(unit, "ProtectSystem=true") {
		t.Fatalf("systemd unit is missing its command or required sandbox: %s", unit)
	}
	for _, directive := range []string{"User=", "Group=", "ProtectSystem=strict"} {
		if strings.Contains(unit, directive) {
			t.Errorf("systemd unit prevents the binary's root startup phase with %q", directive)
		}
	}
}

func TestInstallUserSystemdWritesUnitAndEnablesService(t *testing.T) {
	home := t.TempDir()
	bin := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "systemctl.log")
	systemctl := filepath.Join(bin, "systemctl")
	if err := os.WriteFile(systemctl, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("PATH", bin)
	t.Setenv("SYSTEMCTL_LOG", logPath)
	var output bytes.Buffer
	cfg := &config.Config{Server: config.ServerConfig{Host: "127.0.0.1", Port: 8123}}
	if err := installUserSystemd(cfg, &output); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(home, ".config", "systemd", "user", config.InternalName+".service")
	unit, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"[Service]", "ExecStart=", "--port", "8123", "WantedBy=default.target"} {
		if !strings.Contains(string(unit), expected) {
			t.Errorf("user systemd unit missing %q", expected)
		}
	}
	commands, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"--user daemon-reload", "--user enable --now " + config.InternalName + ".service"} {
		if !strings.Contains(string(commands), expected) {
			t.Errorf("systemctl calls missing %q: %s", expected, commands)
		}
	}
	if !strings.Contains(output.String(), "Installed and started user systemd service") {
		t.Fatalf("install output = %q", output.String())
	}
}

func TestControlServiceUsesExpectedManagerCommands(t *testing.T) {
	bin := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "service-tool.log")
	for _, tool := range []string{"systemctl", "rc-service", "rc-update"} {
		path := filepath.Join(bin, tool)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> \"$SERVICE_TOOL_LOG\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	t.Setenv("SERVICE_TOOL_LOG", logPath)
	for _, test := range []struct {
		manager serviceManager
		action  string
		want    string
	}{
		{manager: serviceManagerSystemd, action: "reload", want: "restart " + config.InternalName + ".service"},
		{manager: serviceManagerUserSystemd, action: "stop", want: "--user stop " + config.InternalName + ".service"},
		{manager: serviceManagerOpenRC, action: "start", want: "rc-service " + config.InternalName + " start"},
	} {
		var output bytes.Buffer
		if err := controlService(test.manager, &config.Config{}, test.action, &output); err != nil {
			t.Fatalf("controlService(%d, %q): %v", test.manager, test.action, err)
		}
		if !strings.Contains(output.String(), "Service "+config.InternalName) {
			t.Errorf("control output = %q", output.String())
		}
		commands, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(commands), test.want) {
			t.Errorf("service commands missing %q: %s", test.want, commands)
		}
	}
}

func TestDetectServiceManagerWithIsolatedPath(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if os.Geteuid() == 0 {
		manager, err := detectServiceManager()
		if err != nil || manager != serviceManagerSystemd {
			t.Fatalf("detectServiceManager() = (%d, %v), want systemd", manager, err)
		}
	}
	if err := authorizeServiceOperation(serviceManagerSystemd); err != nil && os.Geteuid() == 0 {
		t.Fatalf("root could not authorize system service operation: %v", err)
	}
}
