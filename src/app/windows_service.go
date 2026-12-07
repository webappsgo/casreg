//go:build windows

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/webappsgo/casreg/src/config"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type windowsServiceRunFunc func(context.Context, *config.Config) error

type windowsServiceHost struct {
	ctx    context.Context
	cfg    *config.Config
	run    windowsServiceRunFunc
	once   sync.Once
	errMu  sync.Mutex
	runErr error
}

// RunWindowsService reports handled=false for an interactive process. A
// caller in the main app path should return when handled is true.
func RunWindowsService(ctx context.Context, cfg *config.Config, run windowsServiceRunFunc) (handled bool, err error) {
	serviceProcess, err := svc.IsWindowsService()
	if err != nil {
		return false, fmt.Errorf("detect Windows service process: %w", err)
	}
	if !serviceProcess {
		return false, nil
	}
	if cfg == nil || run == nil {
		return true, errors.New("Windows service configuration and runner are required")
	}
	host := &windowsServiceHost{ctx: ctx, cfg: cfg, run: run}
	if err := svc.Run(strings.ToLower(config.InternalName), host); err != nil {
		return true, fmt.Errorf("run Windows service: %w", err)
	}
	host.errMu.Lock()
	defer host.errMu.Unlock()
	return true, host.runErr
}

func (host *windowsServiceHost) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending, WaitHint: uint32((30 * time.Second) / time.Millisecond)}
	ctx, cancel := context.WithCancel(host.ctx)
	defer cancel()
	runResult := make(chan error, 1)
	go func() { runResult <- host.run(ctx, host.cfg) }()
	statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-runResult:
			host.setRunError(err)
			statuses <- svc.Status{State: svc.Stopped}
			if err != nil {
				return false, 1
			}
			return false, 0
		case <-host.ctx.Done():
			return host.stopRun(cancel, runResult, statuses)
		case request, ok := <-requests:
			if !ok {
				return host.stopRun(cancel, runResult, statuses)
			}
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			case svc.Stop, svc.Shutdown:
				return host.stopRun(cancel, runResult, statuses)
			}
		}
	}
}

func (host *windowsServiceHost) stopRun(cancel context.CancelFunc, result <-chan error, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StopPending, WaitHint: uint32((30 * time.Second) / time.Millisecond)}
	cancel()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case err := <-result:
		host.setRunError(err)
		statuses <- svc.Status{State: svc.Stopped}
		if err != nil {
			return false, 1
		}
		return false, 0
	case <-timer.C:
		host.setRunError(errors.New("server did not stop within the Windows service shutdown deadline"))
		statuses <- svc.Status{State: svc.Stopped}
		return false, 1
	}
}

func (host *windowsServiceHost) setRunError(err error) {
	host.once.Do(func() {
		host.errMu.Lock()
		host.runErr = err
		host.errMu.Unlock()
	})
}

type windowsServicePaths struct {
	binaryDir  string
	binaryPath string
	configDir  string
	dataDir    string
	cacheDir   string
	logDir     string
	backupDir  string
}

func resolveWindowsServicePaths() (windowsServicePaths, error) {
	if !serviceNamePattern.MatchString(strings.ToLower(config.InternalName)) || !serviceNamePattern.MatchString(strings.ToLower(config.InternalOrg)) {
		return windowsServicePaths{}, errors.New("Windows service organization or name is invalid")
	}
	programFiles := os.Getenv("ProgramFiles")
	programData := os.Getenv("ProgramData")
	if programFiles == "" || programData == "" {
		return windowsServicePaths{}, errors.New("Program Files and ProgramData paths are required")
	}
	paths := windowsServicePaths{
		binaryDir: filepath.Join(programFiles, config.InternalOrg, config.InternalName),
		configDir: filepath.Join(programData, config.InternalOrg, config.InternalName, "config"),
		dataDir:   filepath.Join(programData, config.InternalOrg, config.InternalName, "data"),
		cacheDir:  filepath.Join(programData, config.InternalOrg, config.InternalName, "cache"),
		logDir:    filepath.Join(programData, config.InternalOrg, config.InternalName, "logs"),
		backupDir: filepath.Join(programData, "Backups", config.InternalOrg, config.InternalName),
	}
	paths.binaryPath = filepath.Join(paths.binaryDir, config.InternalName+".exe")
	return paths, nil
}

func installWindowsService(cfg *config.Config, out io.Writer) error {
	if cfg == nil {
		return errors.New("service configuration is required")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("installing the Windows service requires an elevated administrator prompt")
	}
	paths, err := resolveWindowsServicePaths()
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	if existing, err := manager.OpenService(strings.ToLower(config.InternalName)); err == nil {
		_ = existing.Close()
		return errors.New("Windows service is already installed")
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve service executable: %w", err)
	}
	serviceArgs := []string{"--config", paths.configDir, "--data", paths.dataDir, "--cache", paths.cacheDir, "--log", paths.logDir, "--backup", paths.backupDir}
	service, err := manager.CreateService(strings.ToLower(config.InternalName), paths.binaryPath, mgr.Config{
		DisplayName:      config.InternalName,
		Description:      config.InternalName + " server",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: "NT SERVICE\\" + strings.ToLower(config.InternalName),
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, serviceArgs...)
	if err != nil {
		return fmt.Errorf("create Windows virtual-service-account service: %w", err)
	}
	serviceCreated := true
	defer func() {
		_ = service.Close()
		if serviceCreated {
			_ = service.Delete()
		}
	}()
	serviceSID, err := windowsServiceAccountSID()
	if err != nil {
		return err
	}
	if err := installWindowsServiceFiles(executable, paths, serviceSID); err != nil {
		return err
	}
	if err := service.Start(); err != nil {
		return fmt.Errorf("start Windows service: %w", err)
	}
	if err := waitForWindowsServiceState(context.Background(), service, svc.Running); err != nil {
		return err
	}
	serviceCreated = false
	_, err = fmt.Fprintf(out, "Installed and started Windows service %s.\n", config.InternalName)
	return err
}

func runWindowsServiceCommand(cfg *config.Config, out, errOut io.Writer) error {
	command := cfg.Service
	if command == "--help" {
		return writeServiceHelp(out)
	}
	if !validServiceCommand(command) {
		return fmt.Errorf("invalid --service command %q; run --service --help", command)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows service management requires an elevated administrator prompt")
	}
	if command == "--install" {
		return installWindowsService(cfg, out)
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer func() { _ = manager.Disconnect() }()
	service, err := manager.OpenService(strings.ToLower(config.InternalName))
	if err != nil {
		return fmt.Errorf("open Windows service %s: %w", config.InternalName, err)
	}
	defer func() { _ = service.Close() }()
	if command == "--uninstall" {
		if err := confirmServiceUninstall(os.Stdin, out); err != nil {
			return err
		}
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State != svc.Stopped {
			if _, err := service.Control(svc.Stop); err != nil {
				return err
			}
			if err := waitForWindowsServiceState(context.Background(), service, svc.Stopped); err != nil {
				return err
			}
		}
		if err := service.Delete(); err != nil {
			return fmt.Errorf("remove Windows service: %w", err)
		}
		_ = service.Close()
		paths, err := resolveWindowsServicePaths()
		if err != nil {
			return err
		}
		for _, path := range []string{paths.binaryDir, filepath.Dir(paths.configDir), paths.backupDir} {
			if err := os.RemoveAll(path); err != nil {
				return fmt.Errorf("remove Windows service data: %w", err)
			}
		}
		_, err = fmt.Fprintf(out, "Removed Windows service %s and its files.\n", config.InternalName)
		return err
	}
	if command == "--disable" {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State != svc.Stopped {
			if _, err := service.Control(svc.Stop); err != nil {
				return err
			}
			if err := waitForWindowsServiceState(context.Background(), service, svc.Stopped); err != nil {
				return err
			}
		}
		serviceConfig, err := service.Config()
		if err != nil {
			return err
		}
		serviceConfig.StartType = mgr.StartDisabled
		if err := service.UpdateConfig(serviceConfig); err != nil {
			return fmt.Errorf("disable Windows service: %w", err)
		}
		return nil
	}
	switch command {
	case "stop":
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		if _, err := service.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop Windows service: %w", err)
		}
		return waitForWindowsServiceState(context.Background(), service, svc.Stopped)
	case "start":
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Running {
			return nil
		}
		if err := service.Start(); err != nil {
			return fmt.Errorf("start Windows service: %w", err)
		}
	case "restart", "reload":
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State != svc.Stopped {
			if _, err := service.Control(svc.Stop); err != nil {
				return fmt.Errorf("stop Windows service: %w", err)
			}
			if err := waitForWindowsServiceState(context.Background(), service, svc.Stopped); err != nil {
				return err
			}
		}
		if err := service.Start(); err != nil {
			return fmt.Errorf("start Windows service: %w", err)
		}
	default:
		return fmt.Errorf("unsupported Windows service command %q", command)
	}
	_, err = fmt.Fprintf(out, "Requested Windows service %s.\n", command)
	return err
}

func queryWindowsServiceStatus() windowsServiceStatus {
	manager, err := mgr.Connect()
	if err != nil {
		return windowsServiceStatus{state: "unknown", failure: windowsServiceFailureClass(err)}
	}
	defer func() { _ = manager.Disconnect() }()

	service, err := manager.OpenService(strings.ToLower(config.InternalName))
	if err != nil {
		return windowsServiceStatus{state: "unknown", failure: windowsServiceFailureClass(err)}
	}
	defer func() { _ = service.Close() }()

	status, err := service.Query()
	if err != nil {
		return windowsServiceStatus{state: "unknown", failure: windowsServiceFailureClass(err)}
	}
	return windowsServiceStatus{state: windowsServiceStateName(status.State)}
}

func windowsServiceFailureClass(err error) string {
	var code syscall.Errno
	if errors.As(err, &code) {
		switch uint32(code) {
		case 5:
			return "access denied"
		case 1060:
			return "service not installed"
		case 1722:
			return "service manager unavailable"
		}
	}
	return "query failed"
}

func windowsServiceStateName(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start pending"
	case svc.StopPending:
		return "stop pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue pending"
	case svc.PausePending:
		return "pause pending"
	case svc.Paused:
		return "paused"
	default:
		return "unknown"
	}
}

func installWindowsServiceFiles(source string, paths windowsServicePaths, serviceSID *windows.SID) error {
	if err := os.MkdirAll(paths.binaryDir, 0o700); err != nil {
		return fmt.Errorf("create Windows service binary directory: %w", err)
	}
	if err := applyWindowsDirectoryACL(paths.binaryDir, serviceSID, false); err != nil {
		return err
	}
	for _, path := range []string{paths.configDir, paths.dataDir, paths.cacheDir, paths.logDir, paths.backupDir, filepath.Join(paths.dataDir, "update"), filepath.Join(paths.dataDir, "security"), filepath.Join(paths.dataDir, "db")} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("create Windows service directory: %w", err)
		}
		if err := applyWindowsDirectoryACL(path, serviceSID, true); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(paths.binaryPath); err == nil {
		return errors.New("Windows service binary destination already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect Windows service binary destination: %w", err)
	}
	sourceInfo, err := os.Lstat(source)
	if err != nil || !sourceInfo.Mode().IsRegular() || sourceInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("service source executable must be a regular non-symlink file")
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open service executable: %w", err)
	}
	defer func() { _ = input.Close() }()
	temporary, err := os.CreateTemp(paths.binaryDir, ".service-install-")
	if err != nil {
		return fmt.Errorf("create service executable: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if _, err := io.Copy(temporary, input); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("copy service executable: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync service executable: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, paths.binaryPath); err != nil {
		return fmt.Errorf("publish service executable: %w", err)
	}
	if err := applyWindowsFileACL(paths.binaryPath, serviceSID); err != nil {
		return err
	}
	return nil
}

func applyWindowsDirectoryACL(path string, serviceSID *windows.SID, serviceWrite bool) error {
	rights := "GRGX"
	if serviceWrite {
		rights = "FA"
	}
	sid := serviceSID.String()
	sddl := "D:P(A;OICI;" + rights + ";;;" + sid + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	security, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build protected service ACL: %w", err)
	}
	dacl, _, err := security.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("apply protected service ACL: %w", err)
	}
	return nil
}

func applyWindowsFileACL(path string, serviceSID *windows.SID) error {
	return applyWindowsDirectoryACL(path, serviceSID, false)
}
