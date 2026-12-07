//go:build !windows

package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
)

const (
	serviceIDMin       = 200
	serviceIDMaxLinux  = 899
	serviceIDMaxDarwin = 399
)

type unixServiceIdentity struct {
	name string
	uid  int
	gid  int
}

var serviceReservedIDs = map[int]struct{}{
	65534: {}, 999: {}, 998: {}, 997: {}, 996: {}, 995: {}, 994: {}, 993: {}, 992: {}, 991: {}, 990: {},
	989: {}, 988: {}, 987: {}, 986: {}, 985: {}, 984: {}, 983: {}, 982: {}, 981: {}, 980: {},
	101: {}, 102: {}, 103: {}, 104: {}, 105: {}, 106: {}, 107: {}, 108: {}, 109: {}, 110: {},
	170: {}, 171: {}, 172: {}, 173: {}, 174: {}, 175: {}, 176: {}, 177: {}, 178: {}, 179: {},
}

// prepareUnixSystemRuntime provisions the fixed system account and its paths while still root.
func prepareUnixSystemRuntime(paths servicePaths) (unixServiceIdentity, error) {
	if os.Geteuid() != 0 {
		return unixServiceIdentity{}, errors.New("system runtime preparation requires root")
	}
	name := strings.ToLower(config.InternalName)
	if !serviceNamePattern.MatchString(name) {
		return unixServiceIdentity{}, fmt.Errorf("invalid service account name %q", name)
	}
	identity, err := ensureUnixServiceIdentity(name, paths.data)
	if err != nil {
		return unixServiceIdentity{}, err
	}
	if err := setupUnixSystemDirectories(paths, identity); err != nil {
		return unixServiceIdentity{}, err
	}
	return identity, nil
}

// PrepareCommandPrivileges moves privileged CLI and maintenance commands to the
// service account before configuration loading can create or update files.
func PrepareCommandPrivileges(args []string) (bool, error) {
	if isHelpOrVersionRequest(args) {
		return false, nil
	}
	startedElevated := isElevatedUser()
	if !startedElevated || os.Geteuid() != 0 || !needsServiceAccount(args) {
		return startedElevated, nil
	}
	paths, err := config.ResolveCommandDirectories(args)
	if err != nil {
		return false, err
	}
	servicePaths := servicePaths{config: paths.ConfigDir, data: paths.DataDir, database: paths.DatabaseDir, cache: paths.CacheDir, logs: paths.LogDir, backup: paths.BackupDir, pidFile: paths.PIDFile}
	identity, err := prepareUnixSystemRuntime(servicePaths)
	if err != nil {
		return false, fmt.Errorf("prepare command service identity and paths: %w", err)
	}
	for _, value := range []struct {
		name string
		path string
	}{{"CONFIG_DIR", paths.ConfigDir}, {"DATA_DIR", paths.DataDir}, {"CACHE_DIR", paths.CacheDir}, {"DATABASE_DIR", paths.DatabaseDir}, {"LOG_DIR", paths.LogDir}, {"BACKUP_DIR", paths.BackupDir}, {"PID_FILE", paths.PIDFile}} {
		if err := os.Setenv(value.name, value.path); err != nil {
			return false, fmt.Errorf("set command %s: %w", value.name, err)
		}
	}
	if err := dropUnixPrivileges(identity); err != nil {
		return false, fmt.Errorf("drop command privileges: %w", err)
	}
	if err := os.Setenv("HOME", paths.DataDir); err != nil {
		return false, fmt.Errorf("set service home directory: %w", err)
	}
	return true, nil
}

func needsServiceAccount(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "serve" {
		args = args[1:]
	}
	if len(args) == 0 {
		return false
	}
	if !strings.HasPrefix(args[0], "-") {
		if args[0] == "help" || args[0] == "version" || len(args) > 1 && (args[1] == "--help" || args[1] == "-h" || args[1] == "help") {
			return false
		}
		return true
	}
	for index, argument := range args {
		value := ""
		found := false
		if strings.HasPrefix(argument, "--maintenance=") {
			value, found = strings.TrimPrefix(argument, "--maintenance="), true
		} else if argument == "--maintenance" && index+1 < len(args) {
			value, found = args[index+1], true
		}
		if found {
			if value == "update" {
				return !maintenanceUpdateRequiresRoot(args, index)
			}
			switch value {
			case "backup", "restore", "mode", "setup", "setup-token", "pgp", "security", "secret", "token", "data", "compliance", "scheduler", "email", "tor":
				return true
			}
		}
	}
	return false
}

func maintenanceUpdateRequiresRoot(args []string, flagIndex int) bool {
	actionIndex := flagIndex + 1
	if strings.HasPrefix(args[flagIndex], "--maintenance=") {
		actionIndex = flagIndex
	}
	if actionIndex+1 >= len(args) {
		return true
	}
	return args[actionIndex+1] == "yes"
}

func ensurePlatformServiceAccount(paths servicePaths) (bool, error) {
	name := strings.ToLower(config.InternalName)
	created := false
	if _, err := user.Lookup(name); err != nil {
		if !isUnknownUser(err) {
			return false, fmt.Errorf("look up service account %q: %w", name, err)
		}
		created = true
	}
	if _, err := ensureUnixServiceIdentity(name, paths.data); err != nil {
		return false, err
	}
	return created, nil
}

func ensureUnixServiceIdentity(name, home string) (unixServiceIdentity, error) {
	account, err := user.Lookup(name)
	if err == nil {
		uid, uidErr := strconv.Atoi(account.Uid)
		gid, gidErr := strconv.Atoi(account.Gid)
		shell, shellErr := lookupUnixAccountShell(name)
		if uidErr != nil || gidErr != nil || shellErr != nil || uid < 1 || uid > 999 || gid < 1 || gid > 999 || !isNoLoginShell(shell) {
			return unixServiceIdentity{}, fmt.Errorf("existing account %q is not a reusable system account; refusing to take it over", name)
		}
		group, groupErr := user.LookupGroupId(account.Gid)
		if groupErr != nil || group.Gid == "0" {
			return unixServiceIdentity{}, fmt.Errorf("existing service account %q has an unsafe primary group", name)
		}
		return unixServiceIdentity{name: name, uid: uid, gid: gid}, nil
	}
	if !errors.Is(err, user.UnknownUserError(name)) && !isUnknownUser(err) {
		return unixServiceIdentity{}, fmt.Errorf("look up service account %q: %w", name, err)
	}
	id, err := findUnixServiceID()
	if err != nil {
		return unixServiceIdentity{}, err
	}
	if err := createUnixServiceAccount(name, id, home); err != nil {
		return unixServiceIdentity{}, err
	}
	account, err = user.Lookup(name)
	if err != nil {
		return unixServiceIdentity{}, fmt.Errorf("verify created service account %q: %w", name, err)
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil || uid != id || gid != id {
		return unixServiceIdentity{}, fmt.Errorf("created service account %q does not have matching UID/GID %d", name, id)
	}
	return unixServiceIdentity{name: name, uid: uid, gid: gid}, nil
}

func isNoLoginShell(shell string) bool {
	base := filepath.Base(strings.TrimSpace(shell))
	return base == "nologin" || base == "false"
}

func lookupUnixAccountShell(name string) (string, error) {
	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+name, "UserShell").Output()
		if err != nil {
			return "", err
		}
		fields := strings.Fields(string(output))
		if len(fields) != 2 {
			return "", errors.New("could not read account shell")
		}
		return fields[1], nil
	}
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) == 7 && fields[0] == name {
			return fields[6], nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("account %q is not present in /etc/passwd", name)
}

func isUnknownUser(err error) bool {
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return true
	}
	var unknownID user.UnknownUserIdError
	return errors.As(err, &unknownID)
}

func findUnixServiceID() (int, error) {
	max := serviceIDMaxLinux
	if runtime.GOOS == "darwin" {
		max = serviceIDMaxDarwin
	}
	for id := max; id >= serviceIDMin; id-- {
		if _, reserved := serviceReservedIDs[id]; reserved {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(id)); err == nil {
			continue
		} else if !isUnknownUser(err) {
			return 0, fmt.Errorf("check service UID %d: %w", id, err)
		}
		if _, err := user.LookupGroupId(strconv.Itoa(id)); err == nil {
			continue
		} else if !isUnknownGroup(err) {
			return 0, fmt.Errorf("check service GID %d: %w", id, err)
		}
		return id, nil
	}
	return 0, fmt.Errorf("no available service UID/GID in %d-%d", serviceIDMin, max)
}

func isUnknownGroup(err error) bool {
	var unknown user.UnknownGroupIdError
	return errors.As(err, &unknown)
}

func createUnixServiceAccount(name string, id int, home string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run := func(tool string, args ...string) error {
		path, err := exec.LookPath(tool)
		if err != nil {
			return err
		}
		output, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(output)))
		}
		return nil
	}
	switch runtime.GOOS {
	case "linux":
		if _, err := exec.LookPath("groupadd"); err == nil {
			if err := run("groupadd", "--system", "--gid", strconv.Itoa(id), name); err != nil {
				return fmt.Errorf("create service group: %w", err)
			}
			if err := run("useradd", "--system", "--uid", strconv.Itoa(id), "--gid", strconv.Itoa(id), "--home-dir", home, "--no-create-home", "--shell", findNoLoginShell(), "--comment", name+" service account", name); err != nil {
				return fmt.Errorf("create service account: %w", err)
			}
			return nil
		}
		if err := run("addgroup", "-S", "-g", strconv.Itoa(id), name); err != nil {
			return fmt.Errorf("create service group: %w", err)
		}
		if err := run("adduser", "-S", "-D", "-H", "-u", strconv.Itoa(id), "-G", name, "-h", home, "-s", findNoLoginShell(), "-g", name+" service account", name); err != nil {
			return fmt.Errorf("create service account: %w", err)
		}
		return nil
	case "darwin":
		if err := run("dscl", ".", "-create", "/Groups/"+name, "PrimaryGroupID", strconv.Itoa(id)); err != nil {
			return fmt.Errorf("create service group: %w", err)
		}
		if err := run("dscl", ".", "-create", "/Groups/"+name, "Password", "*"); err != nil {
			return fmt.Errorf("secure service group: %w", err)
		}
		for _, args := range [][]string{{".", "-create", "/Users/" + name}, {".", "-create", "/Users/" + name, "UniqueID", strconv.Itoa(id)}, {".", "-create", "/Users/" + name, "PrimaryGroupID", strconv.Itoa(id)}, {".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"}, {".", "-create", "/Users/" + name, "RealName", name + " service account"}, {".", "-create", "/Users/" + name, "NFSHomeDirectory", home}, {".", "-create", "/Users/" + name, "Password", "*"}, {".", "-create", "/Users/" + name, "IsHidden", "1"}} {
			if err := run("dscl", args...); err != nil {
				return fmt.Errorf("create service account: %w", err)
			}
		}
		return nil
	case "freebsd":
		if err := run("pw", "groupadd", "-n", name, "-g", strconv.Itoa(id)); err != nil {
			return fmt.Errorf("create service group: %w", err)
		}
		if err := run("pw", "useradd", "-n", name, "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", home, "-s", "/usr/sbin/nologin", "-c", name+" service account"); err != nil {
			return fmt.Errorf("create service account: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("automatic service account creation is unsupported on %s", runtime.GOOS)
	}
}

func findNoLoginShell() string {
	for _, path := range []string{"/usr/sbin/nologin", "/sbin/nologin"} {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	return "/bin/false"
}

func setupUnixSystemDirectories(paths servicePaths, identity unixServiceIdentity) error {
	general := []string{paths.config, paths.data, paths.cache, paths.logs, filepath.Dir(paths.pidFile), filepath.Join(paths.config, "ssl"), filepath.Join(paths.config, "tor"), filepath.Join(paths.config, "i2p"), filepath.Join(paths.data, "db"), filepath.Join(paths.data, "security"), filepath.Join(paths.data, "tor"), filepath.Join(paths.data, "tor", "site")}
	if err := os.MkdirAll(paths.backup, 0o755); err != nil {
		return fmt.Errorf("create system backup directory %s: %w", paths.backup, err)
	}
	if paths.database != "" && !unixPathWithin(paths.database, paths.data) {
		general = append(general, paths.database)
	}
	for _, directory := range general {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return fmt.Errorf("create system directory %s: %w", directory, err)
		}
	}
	for _, directory := range general {
		var ownershipErr error
		if filepath.Clean(directory) == filepath.Clean(paths.data) {
			ownershipErr = chownServiceTreeExcept(directory, identity.uid, identity.gid, paths.backup)
		} else {
			ownershipErr = chownServiceTree(directory, identity.uid, identity.gid)
		}
		if ownershipErr != nil {
			return fmt.Errorf("set ownership on %s: %w", directory, ownershipErr)
		}
		if err := os.Chmod(directory, 0o755); err != nil {
			return fmt.Errorf("set permissions on %s: %w", directory, err)
		}
	}
	if err := os.Chown(paths.backup, identity.uid, identity.gid); err != nil {
		logrus.WithFields(logrus.Fields{"path": paths.backup, "error": err}).Warn("Backup directory ownership could not be changed; checking service-user access after privilege drop")
	}
	if err := os.Chmod(paths.backup, 0o755); err != nil {
		return fmt.Errorf("set backup directory permissions: %w", err)
	}
	private := []string{filepath.Join(paths.config, "ssl"), filepath.Join(paths.config, "tor"), filepath.Join(paths.config, "i2p"), filepath.Join(paths.config, "server.d"), filepath.Join(paths.data, "assets"), filepath.Join(paths.data, "security"), filepath.Join(paths.data, "tor")}
	for _, directory := range private {
		if err := chmodPrivateTree(directory); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, file := range []string{filepath.Join(paths.config, "server.yml"), filepath.Join(paths.config, "secrets.yml")} {
		if err := os.Chmod(file, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("set private file permissions on %s: %w", file, err)
		}
	}
	return nil
}

func chownServiceTreeExcept(root string, uid, gid int, excluded string) error {
	excluded = filepath.Clean(excluded)
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if filepath.Clean(path) == excluded {
			return filepath.SkipDir
		}
		if entry.Type()&os.ModeSymlink != 0 || (!entry.IsDir() && !entry.Type().IsRegular()) {
			return nil
		}
		return os.Chown(path, uid, gid)
	})
}

func unixPathWithin(path, parent string) bool {
	relative, err := filepath.Rel(parent, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func probeBackupDirectory(path string) error {
	probe, err := os.CreateTemp(path, ".casreg-backup-probe-*")
	if err != nil {
		return err
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return err
	}
	if err := os.Remove(probePath); err != nil {
		return err
	}
	return nil
}

func backupDirectoryOwner(info os.FileInfo) (uint32, uint32, bool) {
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return owner.Uid, owner.Gid, true
}

func chmodPrivateTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		mode := os.FileMode(0o600)
		if entry.IsDir() {
			mode = 0o700
		} else if !entry.Type().IsRegular() {
			return nil
		}
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("set private path permissions on %s: %w", path, err)
		}
		return nil
	})
}

// dropUnixPrivileges irreversibly switches this process to its service identity.
func dropUnixPrivileges(identity unixServiceIdentity) error {
	if os.Geteuid() != 0 {
		return errors.New("privilege drop requires an elevated process")
	}
	if identity.uid <= 0 || identity.gid <= 0 {
		return errors.New("refusing to drop privileges to an invalid service identity")
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("clear supplementary groups: %w", err)
	}
	if err := syscall.Setgid(identity.gid); err != nil {
		return fmt.Errorf("set service GID: %w", err)
	}
	if err := syscall.Setuid(identity.uid); err != nil {
		return fmt.Errorf("set service UID: %w", err)
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 || os.Getgid() != identity.gid || os.Getegid() != identity.gid || os.Getuid() != identity.uid || os.Geteuid() != identity.uid {
		return errors.New("service privilege drop verification failed")
	}
	return nil
}
