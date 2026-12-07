package app

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cretz/bine/control"
	"github.com/pires/go-proxyproto"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	"golang.org/x/net/proxy"
)

var (
	torControlPortPattern   = regexp.MustCompile(`^PORT=(127\.0\.0\.1:[0-9]{1,5})\n$`)
	torHostnamePattern      = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)
	errTorDescriptorTimeout = errors.New("tor descriptor upload timeout")
)

type torHealth struct {
	enabled  bool
	running  bool
	state    string
	status   string
	hostname string
}

type TorManager struct {
	mu        sync.RWMutex
	cfg       config.TorConfig
	handler   http.Handler
	configDir string
	dataDir   string
	logDir    string
	ctx       context.Context
	cancel    context.CancelFunc
	parent    context.Context
	started   bool
	service   *torService
	state     torHealth
	done      chan struct{}
	vanityMu  sync.Mutex
	vanity    torVanityState
}

type torService struct {
	cmd          *exec.Cmd
	processDone  chan struct{}
	processErr   error
	processMu    sync.RWMutex
	control      *control.Conn
	eventCancel  context.CancelFunc
	eventErr     chan error
	events       chan control.Event
	onionAddress string
	binaryPath   string
	startedAt    time.Time
	dialer       proxy.ContextDialer
	backend      net.Listener
	backendHTTP  *http.Server
	logFile      *os.File
	closeOnce    sync.Once
	closeErr     error
}

type torAuthFailure struct{ err error }

func (failure *torAuthFailure) Error() string { return failure.err.Error() }
func (failure *torAuthFailure) Unwrap() error { return failure.err }

func NewTorManager(parent context.Context, cfg config.TorConfig, configDir, dataDir, logDir string) *TorManager {
	if parent == nil {
		parent = context.Background()
	}
	if logDir == "" && dataDir != "" {
		logDir = filepath.Join(dataDir, "logs")
	}
	ctx, cancel := context.WithCancel(parent)
	manager := &TorManager{
		cfg: cfg, configDir: configDir, dataDir: dataDir, logDir: logDir, parent: parent,
		ctx: ctx, cancel: cancel, done: make(chan struct{}), state: torHealth{state: "no_provider", status: "disabled"},
	}
	if _, err := resolveTorBinary(cfg.Binary); err == nil {
		manager.state = torHealth{enabled: true, state: "starting", status: "starting"}
	} else {
		logrus.WithError(err).Info("tor binary not found, hidden service disabled")
		close(manager.done)
	}
	return manager
}

func (manager *TorManager) Start(handler http.Handler) {
	manager.mu.Lock()
	if !manager.state.enabled {
		manager.mu.Unlock()
		return
	}
	if manager.started {
		select {
		case <-manager.done:
			manager.ctx, manager.cancel = context.WithCancel(manager.parent)
			manager.done = make(chan struct{})
			manager.started = false
		default:
			manager.mu.Unlock()
			return
		}
	}
	manager.started = true
	if handler != nil {
		manager.handler = handler
	}
	if manager.handler == nil {
		manager.mu.Unlock()
		return
	}
	handler = manager.handler
	manager.mu.Unlock()
	logrus.Info("Starting Tor hidden service")
	go manager.run(handler)
}

func (manager *TorManager) AdminStatus() torHealth {
	return manager.Health()
}

func (manager *TorManager) UpdateConfig(cfg config.TorConfig) error {
	manager.mu.Lock()
	manager.cfg = cfg
	service := manager.service
	manager.mu.Unlock()
	if service != nil {
		return service.Close()
	}
	manager.Start(nil)
	return nil
}

func (manager *TorManager) Restart() error {
	manager.mu.RLock()
	service := manager.service
	manager.mu.RUnlock()
	if service == nil {
		manager.Start(nil)
		return nil
	}
	return service.Close()
}

func (manager *TorManager) RegenerateAddress(ctx context.Context) (string, error) {
	if err := manager.replaceTorKeys(ctx, ""); err != nil {
		return "", err
	}
	return manager.waitForTorAddress(ctx, "")
}

func (manager *TorManager) configuration() config.TorConfig {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return manager.cfg
}

func (manager *TorManager) run(handler http.Handler) {
	defer close(manager.done)
	startupFinished := make(chan struct{})
	go func() {
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		select {
		case <-manager.ctx.Done():
		case <-startupFinished:
		case <-timer.C:
			logrus.Info("Tor: connecting...")
		}
	}()
	service, err := startTorService(manager.ctx, manager.configuration(), manager.configDir, manager.dataDir, manager.logDir, handler)
	close(startupFinished)
	if err != nil {
		if manager.ctx.Err() == nil {
			logrus.WithError(err).Warn("tor hidden service unavailable")
			manager.setState(torHealth{enabled: true, state: "error", status: "unavailable"})
		}
		return
	}
	manager.mu.Lock()
	manager.service = service
	manager.mu.Unlock()
	manager.setState(torHealth{enabled: true, running: true, state: "running", status: "healthy", hostname: service.onionAddress})
	logrus.Infof("Tor: %s", service.onionAddress)

	restartDelays := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}
	healthTicker := time.NewTicker(30 * time.Second)
	defer healthTicker.Stop()
	for {
		restart := false
		select {
		case <-manager.ctx.Done():
			_ = service.Close()
			return
		case <-service.processDone:
			logrus.WithError(service.processError()).Warn("tor process exited unexpectedly; attempting restart")
			restart = true
		case err := <-service.eventErr:
			if manager.ctx.Err() != nil {
				_ = service.Close()
				return
			}
			logrus.WithError(err).Warn("tor control connection lost; attempting restart")
			restart = true
		case <-healthTicker.C:
			if _, err := service.control.GetInfo("version"); err != nil {
				logrus.WithError(err).Warn("tor control health check failed; attempting restart")
				restart = true
			}
		}
		if !restart {
			continue
		}
		manager.setState(torHealth{enabled: true, state: "starting", status: "starting"})
		_ = service.Close()
		manager.mu.Lock()
		manager.service = nil
		manager.mu.Unlock()
		for attempt, delay := range restartDelays {
			timer := time.NewTimer(delay)
			select {
			case <-manager.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			restarted, restartErr := startTorService(manager.ctx, manager.configuration(), manager.configDir, manager.dataDir, manager.logDir, handler)
			if restartErr != nil {
				logrus.WithError(restartErr).WithField("attempt", attempt+1).Warn("tor restart failed")
				continue
			}
			service = restarted
			manager.mu.Lock()
			manager.service = service
			manager.mu.Unlock()
			manager.setState(torHealth{enabled: true, running: true, state: "running", status: "healthy", hostname: service.onionAddress})
			break
		}
		if service == nil || !service.running() {
			manager.setState(torHealth{enabled: true, state: "error", status: "unavailable"})
			return
		}
	}
}

func (manager *TorManager) Close() error {
	manager.cancel()
	manager.mu.RLock()
	service := manager.service
	started := manager.started
	manager.mu.RUnlock()
	var closeErr error
	if service != nil {
		closeErr = service.Close()
	}
	if started {
		<-manager.done
	} else {
		select {
		case <-manager.done:
		default:
		}
	}
	return closeErr
}

func (manager *TorManager) Health() torHealth {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	health := manager.state
	if !manager.cfg.Expose {
		health.hostname = ""
	}
	return health
}

func (manager *TorManager) OnionAddress() string {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.service == nil {
		return ""
	}
	return manager.service.onionAddress
}

func (manager *TorManager) setState(state torHealth) {
	manager.mu.Lock()
	manager.state = state
	manager.mu.Unlock()
}

func (service *torService) processError() error {
	service.processMu.RLock()
	defer service.processMu.RUnlock()
	return service.processErr
}

func (service *torService) running() bool {
	select {
	case <-service.processDone:
		return false
	default:
		return true
	}
}

func (service *torService) Close() error {
	service.closeOnce.Do(func() {
		if service.eventCancel != nil {
			service.eventCancel()
		}
		if service.control != nil {
			_ = service.control.Signal("SHUTDOWN")
			_ = service.control.Close()
		}
		if service.backendHTTP != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := service.backendHTTP.Shutdown(ctx); err != nil {
				service.closeErr = err
				_ = service.backendHTTP.Close()
			}
			cancel()
		}
		if service.backend != nil {
			_ = service.backend.Close()
		}
		if service.cmd != nil && service.cmd.Process != nil {
			select {
			case <-service.processDone:
			case <-time.After(10 * time.Second):
				if err := signalTorProcess(service.cmd.Process); err != nil && service.closeErr == nil {
					service.closeErr = err
				}
				select {
				case <-service.processDone:
				case <-time.After(5 * time.Second):
					if err := service.cmd.Process.Kill(); err != nil && service.closeErr == nil {
						service.closeErr = err
					}
					<-service.processDone
				}
			}
		}
		if service.logFile != nil {
			if err := service.logFile.Close(); err != nil && service.closeErr == nil {
				service.closeErr = err
			}
		}
	})
	return service.closeErr
}

func resolveTorBinary(configured string) (string, error) {
	if configured != "" {
		info, err := os.Stat(configured)
		if err != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("configured Tor binary is unavailable")
		}
		return configured, nil
	}
	if path, err := exec.LookPath("tor"); err == nil {
		return path, nil
	}
	for _, candidate := range []string{"/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor", "/opt/homebrew/bin/tor", `C:\Program Files\Tor\tor.exe`} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("tor executable not found")
}

func startTorService(ctx context.Context, cfg config.TorConfig, configDir, dataDir, logDir string, handler http.Handler) (*torService, error) {
	service, err := startTorServiceOnce(ctx, cfg, configDir, dataDir, logDir, handler)
	var authentication *torAuthFailure
	if !errors.As(err, &authentication) || ctx.Err() != nil {
		return service, err
	}
	cookie := filepath.Join(dataDir, "tor", "control_auth_cookie")
	if removeErr := os.Remove(cookie); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove stale Tor control cookie after authentication failure: %w", removeErr)
	}
	logrus.Warn("tor control authentication failed; restarting once with a fresh cookie")
	return startTorServiceOnce(ctx, cfg, configDir, dataDir, logDir, handler)
}

func startTorServiceOnce(ctx context.Context, cfg config.TorConfig, configDir, dataDir, logDir string, handler http.Handler) (*torService, error) {
	binary, err := resolveTorBinary(cfg.Binary)
	if err != nil {
		return nil, err
	}
	if err := ensureTorDirectories(configDir, dataDir); err != nil {
		return nil, fmt.Errorf("prepare Tor directories: %w", err)
	}
	backend, backendPort, err := listenTorBackend()
	if err != nil {
		return nil, err
	}
	proxyListener := &proxyproto.Listener{
		Listener:          backend,
		ReadHeaderTimeout: 10 * time.Second,
		Policy: func(upstream net.Addr) (proxyproto.Policy, error) {
			host, _, err := net.SplitHostPort(upstream.String())
			if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
				return proxyproto.REJECT, fmt.Errorf("tor backend upstream must be loopback")
			}
			return proxyproto.REQUIRE, nil
		},
		ValidateHeader: func(header *proxyproto.Header) error {
			if header.Command != proxyproto.PROXY || header.TransportProtocol != proxyproto.TCPv6 {
				return fmt.Errorf("tor backend requires a TCP6 PROXY header")
			}
			if source, ok := header.SourceAddr.(*net.TCPAddr); !ok || source.IP.To16() == nil || source.IP.To4() != nil {
				return fmt.Errorf("tor backend requires a TCP6 source address")
			}
			return nil
		},
	}
	backendProxy := &torCircuitListener{Listener: proxyListener}
	service := &torService{binaryPath: binary, backend: backendProxy, processDone: make(chan struct{}), eventErr: make(chan error, 1), startedAt: time.Now().UTC()}
	service.backendHTTP = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := service.backendHTTP.Serve(backendProxy); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			logrus.WithError(err).Warn("tor backend listener stopped")
		}
	}()

	torDataDir := filepath.Join(dataDir, "tor")
	hsDir := filepath.Join(torDataDir, "site")
	torrcPath := filepath.Join(configDir, "tor", "torrc")
	controlPath := filepath.Join(torDataDir, "control_port")
	logPath := filepath.Join(logDir, "tor.log")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("create Tor log directory: %w", err)
	}
	if err := enforceTorPrivate(logDir, 0o700); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("secure Tor log directory: %w", err)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("open Tor log: %w", err)
	}
	if err := enforceTorPrivate(logPath, 0o600); err != nil {
		_ = logFile.Close()
		_ = service.Close()
		return nil, fmt.Errorf("secure Tor log: %w", err)
	}
	service.logFile = logFile
	if err := writeTorConfig(torrcPath, renderTorConfig(cfg, torDataDir, hsDir, backendPort, os.Getpid())); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("write Tor configuration: %w", err)
	}
	if err := os.Remove(controlPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		_ = service.Close()
		return nil, fmt.Errorf("remove stale Tor control-port file: %w", err)
	}
	service.cmd = exec.Command(binary, "-f", torrcPath)
	service.cmd.Stdout = logFile
	service.cmd.Stderr = logFile
	if err := service.cmd.Start(); err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("start Tor process: %w", err)
	}
	go func() {
		err := service.cmd.Wait()
		service.processMu.Lock()
		service.processErr = err
		service.processMu.Unlock()
		close(service.processDone)
	}()

	startupTimeout := time.Duration(cfg.StartupTimeout) * time.Second
	if startupTimeout <= 0 {
		startupTimeout = 60 * time.Second
	}
	controlAddr, err := waitTorControlPort(ctx, service, controlPath, startupTimeout)
	if err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("tor control-port startup (%s): %w", torrcPath, err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", controlAddr)
	cancel()
	if err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("connect to Tor control port: %w", err)
	}
	service.control = control.NewConn(textproto.NewConn(conn))
	if err := service.control.Authenticate(""); err != nil {
		_ = service.Close()
		var protocolErr *textproto.Error
		if errors.As(err, &protocolErr) && protocolErr.Code == control.StatusErrBadAuthentication {
			return nil, &torAuthFailure{err: err}
		}
		return nil, fmt.Errorf("authenticate to Tor control port: %w", err)
	}
	bootstrapTimeout := time.Duration(cfg.BootstrapTimeout) * time.Second
	if bootstrapTimeout <= 0 {
		bootstrapTimeout = 180 * time.Second
	}
	bootstrapCtx, bootstrapCancel := context.WithTimeout(ctx, bootstrapTimeout)
	defer bootstrapCancel()
	if err := bootstrapTor(ctx, bootstrapCtx, service, cfg); err != nil {
		_ = service.Close()
		return nil, err
	}
	service.onionAddress, err = waitTorHostname(bootstrapCtx, service, filepath.Join(hsDir, "hostname"), bootstrapTimeout)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	for _, name := range []string{"hostname", "hs_ed25519_secret_key", "hs_ed25519_public_key", "tor.pid", "control_auth_cookie", "control_port"} {
		path := filepath.Join(torDataDir, name)
		if name == "hostname" || strings.HasPrefix(name, "hs_") {
			path = filepath.Join(hsDir, name)
		}
		if _, err := os.Stat(path); err == nil {
			if err := enforceTorPrivate(path, 0o600); err != nil {
				_ = service.Close()
				return nil, fmt.Errorf("secure Tor runtime file: %w", err)
			}
		}
	}
	if cfg.UseNetwork || cfg.AllowUserPreference {
		service.dialer, err = torSocksDialer(service.control)
		if err != nil {
			logrus.WithError(err).Warn("tor outbound dialer unavailable; hidden service remains active")
		}
	}
	if err := waitTorDescriptor(ctx, service, 60*time.Second); err != nil {
		if errors.Is(err, errTorDescriptorTimeout) {
			logrus.WithError(err).Warn("tor hidden-service descriptor upload timed out")
		} else {
			_ = service.Close()
			return nil, fmt.Errorf("monitor Tor hidden-service descriptor upload: %w", err)
		}
	}
	return service, nil
}

func waitTorControlPort(ctx context.Context, service *torService, file string, timeout time.Duration) (string, error) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-service.processDone:
			return "", fmt.Errorf("tor exited before opening control port: %w", service.processError())
		default:
		}
		contents, err := os.ReadFile(file)
		if err == nil {
			if matches := torControlPortPattern.FindSubmatch(contents); matches != nil {
				_, portText, splitErr := net.SplitHostPort(string(matches[1]))
				port, parseErr := strconv.Atoi(portText)
				if splitErr == nil && parseErr == nil && port > 0 && port <= 65535 {
					return string(matches[1]), nil
				}
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-deadline.C:
			return "", fmt.Errorf("control_port file not ready after %s", timeout)
		case <-ticker.C:
		}
	}
}

func bootstrapTor(ctx, bootstrapCtx context.Context, service *torService, cfg config.TorConfig) error {
	events := make(chan control.Event, 64)
	service.events = events
	if err := service.control.AddEventListener(events, control.EventCodeStatusClient, control.EventCodeHSDesc); err != nil {
		return fmt.Errorf("subscribe to Tor startup events: %w", err)
	}
	eventCtx, cancel := context.WithCancel(ctx)
	service.eventCancel = cancel
	go func() { service.eventErr <- service.control.HandleEvents(eventCtx) }()
	if err := service.control.SetConf(control.NewKeyVal("DisableNetwork", "0")); err != nil {
		return fmt.Errorf("enable Tor network: %w", err)
	}
	if values, err := service.control.GetInfo("status/bootstrap-phase"); err == nil && torBootstrapComplete(values) {
		return nil
	}
	timeout := time.Duration(cfg.BootstrapTimeout) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-bootstrapCtx.Done():
			return bootstrapCtx.Err()
		case err := <-service.eventErr:
			return fmt.Errorf("tor control events ended during bootstrap: %w", err)
		case <-timer.C:
			return fmt.Errorf("tor bootstrap timeout after %s", timeout)
		case event := <-events:
			status, ok := event.(*control.StatusEvent)
			if !ok || status.Type != control.EventCodeStatusClient || status.Action != "BOOTSTRAP" {
				continue
			}
			if status.Severity == "WARN" || status.Severity == "ERR" {
				logrus.WithFields(logrus.Fields{"severity": status.Severity, "reason": status.Arguments["REASON"]}).Debug("tor bootstrap reported a recoverable condition")
				continue
			}
			if status.Arguments["PROGRESS"] == "100" {
				return nil
			}
		}
	}
}

func torBootstrapComplete(values []*control.KeyVal) bool {
	for _, value := range values {
		if value.Key == "status/bootstrap-phase" && strings.Contains(value.Val, "PROGRESS=100") {
			return true
		}
	}
	return false
}

func waitTorHostname(ctx context.Context, service *torService, path string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if contents, err := os.ReadFile(path); err == nil {
			hostname := strings.TrimSpace(string(contents))
			if torHostnamePattern.MatchString(hostname) {
				return hostname, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-service.processDone:
			return "", fmt.Errorf("tor exited before writing a valid hidden-service hostname: %w", service.processError())
		case <-deadline.C:
			return "", fmt.Errorf("tor hidden-service hostname was not ready after %s", timeout)
		case <-ticker.C:
		}
	}
}

func waitTorDescriptor(ctx context.Context, service *torService, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-service.eventErr:
			return err
		case event := <-serviceEvents(service):
			if desc, ok := event.(*control.HSDescEvent); ok && desc.Action == "UPLOADED" {
				return nil
			}
		case <-deadline.C:
			return fmt.Errorf("%w: not confirmed within %s", errTorDescriptorTimeout, timeout)
		}
	}
}

func serviceEvents(service *torService) <-chan control.Event { return service.events }

func torSocksDialer(conn *control.Conn) (proxy.ContextDialer, error) {
	values, err := conn.GetInfo("net/listeners/socks")
	if err != nil {
		return nil, err
	}
	for _, value := range values {
		for _, candidate := range strings.Fields(strings.Trim(value.Val, `"`)) {
			host, port, err := net.SplitHostPort(candidate)
			if err != nil || !net.ParseIP(host).IsLoopback() {
				continue
			}
			if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
				continue
			}
			dialer, err := proxy.SOCKS5("tcp", candidate, nil, proxy.Direct)
			if err != nil {
				return nil, err
			}
			contextDialer, ok := dialer.(proxy.ContextDialer)
			if !ok {
				return nil, fmt.Errorf("tor SOCKS dialer does not support context cancellation")
			}
			return contextDialer, nil
		}
	}
	return nil, fmt.Errorf("tor did not report a loopback SOCKS listener")
}

func listenTorBackend() (net.Listener, int, error) {
	for attempt := 0; attempt < 100; attempt++ {
		port, err := torBackendPort()
		if err != nil {
			return nil, 0, err
		}
		listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			return listener, port, nil
		}
	}
	return nil, 0, fmt.Errorf("no available Tor backend port in 64000-64999")
}

type torCircuitListener struct{ net.Listener }

func (listener *torCircuitListener) Accept() (net.Conn, error) {
	connection, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	address, ok := connection.RemoteAddr().(*net.TCPAddr)
	if !ok || address.IP.To16() == nil || address.IP.To4() != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("tor PROXY source is not an IPv6 circuit address")
	}
	return torCircuitConn{Conn: connection, remote: torCircuitAddr{ID: binary.BigEndian.Uint32(address.IP[12:16])}}, nil
}

type torCircuitConn struct {
	net.Conn
	remote torCircuitAddr
}

func (connection torCircuitConn) RemoteAddr() net.Addr { return connection.remote }

type torCircuitAddr struct{ ID uint32 }

func (address torCircuitAddr) Network() string { return "tor" }
func (address torCircuitAddr) String() string  { return fmt.Sprintf("tor:%d", address.ID) }

func torBackendPort() (int, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(1000))
	if err != nil {
		return 0, err
	}
	return 64000 + int(value.Int64()), nil
}

func renderTorConfig(cfg config.TorConfig, dataDir, hsDir string, backendPort, pid int) []byte {
	socks := "SocksPort 0"
	if cfg.UseNetwork || cfg.AllowUserPreference {
		socks = "SocksPort 127.0.0.1:auto\nSocksPolicy accept 127.0.0.1"
	}
	safeLogging := "0"
	if cfg.SafeLogging {
		safeLogging = "1"
	}
	closeCircuit := "0"
	if cfg.CloseCircuitOnStreamLimit {
		closeCircuit = "1"
	}
	accounting := ""
	if cfg.MaxMonthlyBandwidth != "" && cfg.MaxMonthlyBandwidth != "unlimited" {
		accounting = "AccountingStart month 1 00:00\nAccountingMax " + cfg.MaxMonthlyBandwidth + "\n"
	}
	logLevel := "notice"
	if cfg.SafeLogging && logrus.GetLevel() == logrus.DebugLevel {
		logLevel = "debug"
	}
	content := fmt.Sprintf("DataDirectory %s\nControlPort 127.0.0.1:auto\nControlPortWriteToFile %s\nCookieAuthentication 1\nDisableNetwork 1\n__OwningControllerProcess %d\n%s\nSafeLogging %s\nLog %s stdout\nExitRelay 0\nExitPolicy reject *:*\nORPort 0\nDirPort 0\nPublishServerDescriptor 0\nVanguardsLiteEnabled 1\nHiddenServiceSingleHopMode 0\nFetchDirInfoEarly 1\nFetchDirInfoExtraEarly 1\nDisableDebuggerAttachment 1\nMaxCircuitDirtiness 600\nMaxClientCircuitsPending %d\nLearnCircuitBuildTimeout 0\nCircuitBuildTimeout %d\nBandwidthRate %s\nBandwidthBurst %s\n%sHiddenServiceDir %s\nHiddenServiceVersion 3\nHiddenServiceNumIntroductionPoints %d\nHiddenServiceMaxStreams %d\nHiddenServiceMaxStreamsCloseCircuit %s\nHiddenServicePort %d 127.0.0.1:%d\nHiddenServiceExportCircuitID haproxy\n",
		quoteTorValue(dataDir), quoteTorValue(filepath.Join(dataDir, "control_port")), pid, socks, safeLogging, logLevel, cfg.MaxCircuits, cfg.CircuitTimeout, cfg.BandwidthRate, cfg.BandwidthBurst, accounting, quoteTorValue(hsDir), cfg.NumIntroPoints, cfg.MaxStreamsPerCircuit, closeCircuit, cfg.VirtualPort, backendPort)
	return []byte(content)
}

func quoteTorValue(value string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
	return `"` + escaped + `"`
}

func writeTorConfig(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := enforceTorPrivate(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("tor configuration path is not a regular file")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".torrc-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return enforceTorPrivate(path, 0o600)
}

func ensureTorDirectories(configDir, dataDir string) error {
	if strings.TrimSpace(configDir) == "" || strings.TrimSpace(dataDir) == "" {
		return fmt.Errorf("tor config and data directories must be configured")
	}
	dirs := []string{
		filepath.Join(configDir, "tor"),
		filepath.Join(dataDir, "tor"),
		filepath.Join(dataDir, "tor", "site"),
	}
	for _, dir := range dirs {
		if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("tor directory must not be a symlink")
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := enforceTorPrivate(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func enforceTorPrivate(path string, mode os.FileMode) error {
	if _, err := os.Lstat(path); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("tor path must not be a symlink")
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := os.Chmod(path, mode); err != nil && (info.Mode().Perm()&0o077 != 0 || !errors.Is(err, fs.ErrPermission)) {
		return fmt.Errorf("enforce Tor permissions: %w", err)
	}
	info, err = os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		probe, err := os.CreateTemp(path, ".tor-probe-*")
		if err != nil {
			return fmt.Errorf("tor directory is not writable: %w", err)
		}
		name := probe.Name()
		if err := probe.Close(); err != nil {
			_ = os.Remove(name)
			return err
		}
		return os.Remove(name)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("tor file is not usable: %w", err)
	}
	return file.Close()
}

func (service *torService) String() string {
	return fmt.Sprintf("tor service %s", service.binaryPath)
}
