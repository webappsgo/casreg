package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
)

const (
	i2pBase64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~"
	i2pDefaultSAM     = "127.0.0.1:7656"
)

var i2pBase64 = base64.NewEncoding(i2pBase64Alphabet)
var errI2PNoProvider = errors.New("no I2P provider available")

type i2pHealth struct {
	enabled  bool
	running  bool
	state    string
	status   string
	hostname string
	provider string
}

type I2PManager struct {
	mu            sync.RWMutex
	cfg           config.I2PConfig
	configDir     string
	dataDir       string
	logDir        string
	ctx           context.Context
	cancel        context.CancelFunc
	started       bool
	state         i2pHealth
	probeFailures int
	service       *i2pService
	handler       http.Handler
	done          chan struct{}
}

type i2pService struct {
	provider    string
	samAddress  string
	address     string
	control     net.Conn
	forward     net.Conn
	backend     net.Listener
	server      *http.Server
	command     *exec.Cmd
	processDone chan struct{}
	logFile     *os.File
	closeOnce   sync.Once
}

type i2pClientListener struct{ net.Listener }

func (listener *i2pClientListener) Accept() (net.Conn, error) {
	connection, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return i2pClientConn{Conn: connection}, nil
}

type i2pClientConn struct{ net.Conn }

func (connection i2pClientConn) RemoteAddr() net.Addr { return i2pClientAddr{} }

type i2pClientAddr struct{}

func (i2pClientAddr) Network() string { return "i2p" }
func (i2pClientAddr) String() string  { return "i2p" }

func NewI2PManager(parent context.Context, cfg config.I2PConfig, configDir, dataDir, logDir string) *I2PManager {
	if logDir == "" && dataDir != "" {
		logDir = filepath.Join(dataDir, "logs")
	}
	ctx, cancel := context.WithCancel(parent)
	state := i2pHealth{state: "disabled", status: "disabled", provider: "none"}
	if cfg.Enabled {
		state = i2pHealth{enabled: true, state: "starting", status: "starting", provider: "none"}
	}
	return &I2PManager{cfg: cfg, configDir: configDir, dataDir: dataDir, logDir: logDir, ctx: ctx, cancel: cancel, state: state, done: make(chan struct{})}
}

// Start returns immediately so first-run reseeding never delays the HTTP listener.
func (manager *I2PManager) Start(handler http.Handler) {
	manager.mu.Lock()
	manager.handler = handler
	if manager.started || !manager.cfg.Enabled {
		manager.mu.Unlock()
		return
	}
	manager.started = true
	manager.mu.Unlock()
	go manager.run(handler)
}

func (manager *I2PManager) run(handler http.Handler) {
	defer close(manager.done)
	backoffs := []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
	for attempt := 0; manager.ctx.Err() == nil; attempt++ {
		service, err := startI2PService(manager.ctx, manager.cfg, manager.configDir, manager.dataDir, manager.logDir, handler, manager.setLifecycle)
		if err == nil {
			manager.mu.Lock()
			manager.service = service
			manager.state = i2pHealth{enabled: true, running: true, state: "running", status: "healthy", hostname: service.address, provider: service.provider}
			manager.mu.Unlock()
			logrus.WithField("provider", service.provider).Info("I2P eepsite is running")
			attempt = 0
			lost := service.lost()
			probeTicker := time.NewTicker(30 * time.Second)
			for {
				select {
				case <-manager.ctx.Done():
					probeTicker.Stop()
					_ = service.Close()
					return
				case <-lost:
					_ = service.Close()
					manager.mu.Lock()
					manager.service = nil
					manager.state = i2pHealth{enabled: true, state: "starting", status: "starting", provider: service.provider}
					manager.mu.Unlock()
					goto serviceEnded
				case <-probeTicker.C:
					if service.provider != "sam" {
						continue
					}
					probeCtx, cancel := context.WithTimeout(manager.ctx, 5*time.Second)
					probeErr := probeI2PSAM(probeCtx, service.samAddress)
					cancel()
					manager.mu.Lock()
					if probeErr == nil {
						manager.probeFailures = 0
					} else {
						manager.probeFailures++
					}
					failures := manager.probeFailures
					manager.mu.Unlock()
					if failures >= 3 {
						_ = service.Close()
						manager.mu.Lock()
						manager.service = nil
						manager.state = i2pHealth{enabled: true, state: "error", status: "unavailable", provider: service.provider}
						manager.mu.Unlock()
						goto serviceEnded
					}
				}
			}
		serviceEnded:
			probeTicker.Stop()
		} else if errors.Is(err, errI2PNoProvider) {
			manager.mu.Lock()
			manager.state = i2pHealth{state: "no_provider", status: "disabled", provider: "none"}
			manager.mu.Unlock()
			logrus.WithError(err).Warn("no I2P provider")
			return
		} else {
			logrus.WithError(err).Warn("I2P provider unavailable")
			manager.mu.Lock()
			manager.state = i2pHealth{enabled: true, state: "error", status: "unavailable", provider: manager.state.provider}
			manager.mu.Unlock()
		}
		if attempt >= len(backoffs) {
			return
		}
		timer := time.NewTimer(backoffs[attempt])
		select {
		case <-manager.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		manager.mu.Lock()
		manager.state = i2pHealth{enabled: true, state: "starting", status: "starting", provider: manager.state.provider}
		manager.mu.Unlock()
	}
}

func (manager *I2PManager) setLifecycle(state, provider string) {
	status := "starting"
	if state == "running" {
		status = "healthy"
	}
	manager.mu.Lock()
	manager.state = i2pHealth{enabled: true, running: state == "running", state: state, status: status, provider: provider}
	manager.mu.Unlock()
}

func (service *i2pService) lost() <-chan struct{} {
	lost := make(chan struct{})
	go func() {
		forwardClosed := make(chan struct{})
		go func() {
			var b [1]byte
			_, _ = service.forward.Read(b[:])
			close(forwardClosed)
		}()
		controlClosed := make(chan struct{})
		go func() {
			if service.control == nil {
				<-forwardClosed
			} else {
				var b [1]byte
				_, _ = service.control.Read(b[:])
			}
			close(controlClosed)
		}()
		if service.processDone == nil {
			select {
			case <-forwardClosed:
			case <-controlClosed:
			}
			close(lost)
			return
		}
		select {
		case <-service.processDone:
		case <-forwardClosed:
		case <-controlClosed:
		}
		close(lost)
	}()
	return lost
}

func (service *i2pService) Close() error {
	service.closeOnce.Do(func() {
		if service.forward != nil {
			_ = service.forward.Close()
		}
		if service.control != nil {
			_ = service.control.Close()
		}
		if service.server != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := service.server.Shutdown(ctx); err != nil {
				_ = service.server.Close()
			}
			cancel()
		}
		if service.backend != nil {
			_ = service.backend.Close()
		}
		if service.command != nil && service.command.Process != nil {
			_ = signalTorProcess(service.command.Process)
			select {
			case <-service.processDone:
			case <-time.After(10 * time.Second):
				_ = service.command.Process.Kill()
				<-service.processDone
			}
		}
		if service.logFile != nil {
			_ = service.logFile.Close()
		}
	})
	return nil
}

func (manager *I2PManager) Health() i2pHealth {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	state := manager.state
	if !manager.cfg.Expose || state.status != "healthy" {
		state.hostname = ""
	}
	return state
}

func (manager *I2PManager) EepsiteAddress() string {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	if manager.service == nil {
		return ""
	}
	return manager.service.address
}

func (manager *I2PManager) Close() error {
	manager.cancel()
	manager.mu.RLock()
	service, started := manager.service, manager.started
	manager.mu.RUnlock()
	if service != nil {
		_ = service.Close()
	}
	if started {
		<-manager.done
	}
	return nil
}

func (manager *I2PManager) UpdateConfig(ctx context.Context, cfg config.I2PConfig) error {
	if failures := config.ValidateI2PConfig(&cfg); len(failures) != 0 {
		return fmt.Errorf("invalid I2P setting %s", failures[0].Field)
	}
	manager.mu.Lock()
	service := manager.service
	manager.service = nil
	manager.cfg = cfg
	manager.state = i2pHealth{state: "disabled", status: "disabled", provider: "none"}
	if cfg.Enabled {
		manager.state = i2pHealth{enabled: true, state: "starting", status: "starting", provider: "none"}
	}
	started := manager.started
	manager.mu.Unlock()
	if service != nil {
		_ = service.Close()
	}
	manager.mu.Lock()
	select {
	case <-manager.done:
		manager.started = false
		manager.done = make(chan struct{})
		started = false
	default:
	}
	manager.mu.Unlock()
	if cfg.Enabled && !started {
		manager.Start(manager.handler)
	}
	_ = ctx
	return nil
}

func (manager *I2PManager) Restart(ctx context.Context) error {
	manager.mu.Lock()
	service := manager.service
	manager.service = nil
	cfg, handler := manager.cfg, manager.handler
	manager.state = i2pHealth{enabled: cfg.Enabled, state: "starting", status: "starting", provider: "none"}
	manager.mu.Unlock()
	if service != nil {
		_ = service.Close()
	}
	if !cfg.Enabled {
		manager.mu.Lock()
		manager.state = i2pHealth{state: "disabled", status: "disabled", provider: "none"}
		manager.mu.Unlock()
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	manager.mu.Lock()
	select {
	case <-manager.done:
		manager.started = false
		manager.done = make(chan struct{})
	default:
	}
	manager.mu.Unlock()
	manager.Start(handler)
	_ = handler
	return nil
}

func (manager *I2PManager) RestartIfUnavailable(ctx context.Context) error {
	manager.mu.RLock()
	enabled := manager.cfg.Enabled
	state := manager.state.state
	service := manager.service
	done := manager.done
	manager.mu.RUnlock()
	if !enabled || service != nil || (state != "error" && state != "no_provider") {
		return nil
	}
	select {
	case <-done:
		return manager.Restart(ctx)
	default:
		return nil
	}
}

func (manager *I2PManager) RegenerateAddress(ctx context.Context) (string, error) {
	manager.mu.Lock()
	cfg := manager.cfg
	service := manager.service
	manager.service = nil
	manager.mu.Unlock()
	if service != nil {
		_ = service.Close()
	}
	if !cfg.Enabled {
		return "", errors.New("I2P is disabled")
	}
	keyPath := filepath.Join(manager.dataDir, "i2p", "site", "site-keys.dat")
	if err := os.Remove(keyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	manager.mu.Lock()
	select {
	case <-manager.done:
		manager.started = false
		manager.done = make(chan struct{})
	default:
	}
	manager.mu.Unlock()
	manager.Start(manager.handler)
	timeout := cfg.BootstrapTimeout
	if timeout < 30 || timeout > 600 {
		timeout = 300
	}
	timer := time.NewTimer(time.Duration(timeout+70) * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		manager.mu.RLock()
		service := manager.service
		manager.mu.RUnlock()
		if service != nil && service.address != "" {
			return service.address, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			return "", errors.New("I2P address regeneration timed out")
		case <-ticker.C:
		}
	}
}

func startI2PService(ctx context.Context, cfg config.I2PConfig, configDir, dataDir, logDir string, handler http.Handler, state func(string, string)) (*i2pService, error) {
	if !cfg.Enabled {
		return nil, errI2PNoProvider
	}
	if cfg.SAMAddress == "" {
		cfg.SAMAddress = i2pDefaultSAM
	}
	if err := ensureI2PDirectories(configDir, dataDir); err != nil {
		return nil, err
	}
	configPath := filepath.Join(configDir, "i2p")
	dataPath := filepath.Join(dataDir, "i2p")
	keysPath := filepath.Join(dataPath, "site", "site-keys.dat")
	binary, binaryErr := resolveI2PBinary(cfg.Binary)
	provider, samAddress := "i2pd", cfg.SAMAddress
	if binaryErr == nil {
		port, err := randomLoopbackPort()
		if err != nil {
			return nil, err
		}
		samAddress = net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	} else {
		provider = "sam"
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := (&net.Dialer{}).DialContext(probeCtx, "tcp", samAddress)
		cancel()
		if err != nil {
			return nil, errI2PNoProvider
		}
		_ = conn.Close()
	}
	if state != nil {
		state("starting", provider)
	}
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on I2P backend: %w", err)
	}
	service := &i2pService{provider: provider, samAddress: samAddress, backend: backend}
	service.server = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := service.server.Serve(&i2pClientListener{Listener: backend}); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			logrus.WithError(err).Warn("I2P backend stopped")
		}
	}()
	if provider == "i2pd" {
		if err := startI2PD(ctx, service, binary, configPath, dataPath, logDir, samAddress); err != nil {
			_ = service.Close()
			return nil, err
		}
	}
	control, reader, err := i2pSAMDial(ctx, samAddress)
	if err != nil {
		_ = service.Close()
		return nil, fmt.Errorf("connect I2P SAM control: %w", err)
	}
	service.control = control
	key, err := i2pPrivateKey(ctx, control, reader, keysPath, cfg.SignatureType)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	destination, err := i2pDestinationBytes(key)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	service.address = i2pAddress(destination)
	if cfg.BootstrapTimeout <= 0 {
		cfg.BootstrapTimeout = 300
	}
	if cfg.BootstrapTimeout > 600 {
		_ = service.Close()
		return nil, errors.New("I2P bootstrap timeout exceeds 600 seconds")
	}
	id := fmt.Sprintf("site-%d", os.Getpid())
	if state != nil {
		state("building", provider)
	}
	var values map[string]string
	for attempt := 0; attempt < 2; attempt++ {
		command := fmt.Sprintf("SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d", id, key, cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity)
		values, err = i2pSAMCommand(ctx, control, reader, time.Duration(cfg.BootstrapTimeout)*time.Second, command)
		if err != nil {
			_ = service.Close()
			return nil, fmt.Errorf("SESSION CREATE: %w", err)
		}
		if values["RESULT"] == "OK" {
			break
		}
		if values["RESULT"] != "DUPLICATED_ID" || attempt != 0 {
			_ = service.Close()
			return nil, fmt.Errorf("SESSION CREATE failed: %s", values["RESULT"])
		}
		id = fmt.Sprintf("%s-%d", id, time.Now().UnixNano())
	}
	forward, forwardReader, err := i2pSAMDial(ctx, samAddress)
	if err != nil {
		_ = service.Close()
		return nil, err
	}
	values, err = i2pSAMCommand(ctx, forward, forwardReader, 10*time.Second, fmt.Sprintf("STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, backend.Addr().(*net.TCPAddr).Port))
	if err != nil || values["RESULT"] != "OK" {
		_ = forward.Close()
		_ = service.Close()
		return nil, errors.New("STREAM FORWARD failed")
	}
	service.forward = forward
	if state != nil {
		state("running", provider)
	}
	return service, nil
}

func resolveI2PBinary(configured string) (string, error) {
	if configured != "" {
		info, err := os.Stat(configured)
		if err != nil || !info.Mode().IsRegular() {
			return "", errors.New("configured i2pd binary is unavailable")
		}
		return configured, nil
	}
	if path, err := exec.LookPath("i2pd"); err == nil {
		return path, nil
	}
	for _, path := range []string{"/usr/bin/i2pd", "/usr/sbin/i2pd", "/usr/local/bin/i2pd", "/opt/homebrew/bin/i2pd"} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", errors.New("i2pd binary not found")
}

func ensureI2PDirectories(configDir, dataDir string) error {
	if strings.TrimSpace(configDir) == "" || strings.TrimSpace(dataDir) == "" {
		return errors.New("I2P config and data directories must be configured")
	}
	for _, path := range []string{filepath.Join(configDir, "i2p"), filepath.Join(dataDir, "i2p"), filepath.Join(dataDir, "i2p", "site")} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return err
		}
		if err := enforceTorPrivate(path, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func randomLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func startI2PD(ctx context.Context, service *i2pService, binary, configPath, dataPath, logDir, samAddress string) error {
	portText, _, _ := net.SplitHostPort(samAddress)
	_ = portText
	_, portText, err := net.SplitHostPort(samAddress)
	if err != nil {
		return err
	}
	var port int
	if _, err := fmt.Sscan(portText, &port); err != nil {
		return err
	}
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return err
	}
	logPath := filepath.Join(logDir, "i2pd.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	service.logFile = logFile
	confPath := filepath.Join(configPath, "i2pd.conf")
	if err := writeI2PConfig(confPath, renderI2PDConfig(port, logPath)); err != nil {
		return err
	}
	tunnelsPath := filepath.Join(configPath, "tunnels.conf")
	if err := writeI2PConfig(tunnelsPath, nil); err != nil {
		return err
	}
	tunnelsDir := filepath.Join(configPath, "tunnels.d")
	if err := os.MkdirAll(tunnelsDir, 0o700); err != nil {
		return err
	}
	pidPath := filepath.Join(dataPath, "i2pd.pid")
	if err := reapStaleI2PD(pidPath); err != nil {
		return err
	}
	service.command = exec.Command(binary, "--conf", confPath, "--tunconf", tunnelsPath, "--tunnelsdir", tunnelsDir, "--datadir", dataPath, "--pidfile", pidPath)
	service.command.Stdout, service.command.Stderr = logFile, logFile
	service.processDone = make(chan struct{})
	if err := service.command.Start(); err != nil {
		return fmt.Errorf("start i2pd: %w", err)
	}
	go func() { _ = service.command.Wait(); close(service.processDone) }()
	deadline, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		conn, _, err := i2pSAMDial(deadline, samAddress)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-service.processDone:
			return errors.New("i2pd exited before its SAM port opened")
		case <-deadline.Done():
			return fmt.Errorf("i2pd SAM port did not open; see %s", logPath)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func reapStaleI2PD(pidPath string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	info, err := os.Lstat(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("i2pd pid file is not a regular file")
	}
	contents, err := os.ReadFile(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var pid int
	if _, err := fmt.Sscan(strings.TrimSpace(string(contents)), &pid); err != nil || pid < 2 || pid == os.Getpid() {
		return nil
	}
	comm, err := os.ReadFile(filepath.Join("/proc", fmt.Sprint(pid), "comm"))
	if err != nil || strings.TrimSpace(string(comm)) != "i2pd" {
		return nil
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return nil
	}
	if err := process.Signal(os.Signal(nil)); err != nil {
		return nil
	}
	if err := process.Kill(); err != nil {
		return err
	}
	return nil
}

func parseI2PSAMReply(line string) (string, string, map[string]string) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return "", "", nil
	}
	values := make(map[string]string, len(fields)-2)
	for _, field := range fields[2:] {
		key, value, ok := strings.Cut(field, "=")
		if ok {
			values[key] = strings.Trim(value, `"`)
		}
	}
	return fields[0], fields[1], values
}

func i2pSAMCommand(ctx context.Context, conn net.Conn, reader *bufio.Reader, timeout time.Duration, command string) (map[string]string, error) {
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-finished:
		}
	}()
	if _, err := fmt.Fprintln(conn, command); err != nil {
		return nil, err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	_, _, values := parseI2PSAMReply(line)
	return values, nil
}

func i2pSAMDial(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	values, err := i2pSAMCommand(ctx, conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil || values["RESULT"] != "OK" {
		_ = conn.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("SAM HELLO failed: %w", err)
		}
		return nil, nil, fmt.Errorf("SAM HELLO rejected: %s", values["RESULT"])
	}
	return conn, reader, nil
}

func probeI2PSAM(ctx context.Context, address string) error {
	connection, reader, err := i2pSAMDial(ctx, address)
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	values, err := i2pSAMCommand(ctx, connection, reader, 5*time.Second, "QUIT")
	if err != nil {
		return err
	}
	if values["RESULT"] != "OK" {
		return errors.New("SAM QUIT probe was rejected")
	}
	return nil
}

func i2pDestinationBytes(private string) ([]byte, error) {
	decoded, err := i2pBase64.DecodeString(private)
	if err != nil || len(decoded) < 387 {
		return nil, errors.New("invalid I2P destination key")
	}
	length := 387 + int(binary.BigEndian.Uint16(decoded[385:387]))
	if len(decoded) < length {
		return nil, errors.New("truncated I2P destination key")
	}
	return decoded[:length], nil
}

func i2pAddress(destination []byte) string {
	hash := sha256.Sum256(destination)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash[:])) + ".b32.i2p"
}

func i2pPrivateKey(ctx context.Context, control net.Conn, reader *bufio.Reader, keyPath string, signature int) (string, error) {
	if info, err := os.Lstat(keyPath); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return "", fmt.Errorf("invalid I2P key file %s: expected a regular file", keyPath)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if contents, err := os.ReadFile(keyPath); err == nil {
		if err := enforceTorPrivate(keyPath, 0o600); err != nil {
			return "", fmt.Errorf("secure I2P key file %s: %w", keyPath, err)
		}
		key := string(contents)
		if _, err := i2pDestinationBytes(key); err != nil {
			return "", fmt.Errorf("invalid I2P key file %s: %w", keyPath, err)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	values, err := i2pSAMCommand(ctx, control, reader, 10*time.Second, fmt.Sprintf("DEST GENERATE SIGNATURE_TYPE=%d", signature))
	if err != nil {
		return "", err
	}
	key := values["PRIV"]
	if _, err := i2pDestinationBytes(key); err != nil {
		return "", errors.New("SAM generated an invalid I2P destination key")
	}
	tmp, err := os.CreateTemp(filepath.Dir(keyPath), ".site-keys-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if _, err := tmp.WriteString(key); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(name, keyPath); err != nil {
		return "", err
	}
	directory, err := os.Open(filepath.Dir(keyPath))
	if err != nil {
		return "", err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return "", err
	}
	if err := directory.Close(); err != nil {
		return "", err
	}
	return key, nil
}

func writeI2PConfig(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".i2pd-*.conf")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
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
	return os.Rename(name, path)
}

func renderI2PDConfig(samPort int, logPath string) []byte {
	return []byte(fmt.Sprintf("daemon = false\nipv4 = true\nipv6 = false\nnotransit = true\nfloodfill = false\nlog = file\nlogfile = %s\nloglevel = warn\n\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = true\naddress = 127.0.0.1\nport = %d\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n[upnp]\nenabled = false\n", logPath, samPort))
}
