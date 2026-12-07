package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/config"
	appmiddleware "github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/model"
	"gorm.io/gorm"
)

type startupServeResult struct {
	index int
	err   error
}

type startupServerSet struct {
	servers   []*http.Server
	listeners []net.Listener
	serveErr  chan startupServeResult
}

type startupDatabaseError struct {
	phase string
	err   error
}

func (err startupDatabaseError) Error() string { return err.err.Error() }

func (err startupDatabaseError) Unwrap() error { return err.err }

func initializeDatabaseForStartup(cfg *config.Config) (*gorm.DB, error) {
	if cfg.Database.URLInvalid {
		return nil, startupDatabaseError{phase: "connection", err: errors.New("database URL is invalid")}
	}
	db, err := model.InitDatabase(cfg)
	if err != nil {
		return nil, startupDatabaseError{phase: "connection", err: err}
	}
	if err := model.RunMigrations(db); err != nil {
		closeDatabase(db)
		return nil, startupDatabaseError{phase: "migration", err: err}
	}
	return db, nil
}

func startupDatabaseRetryConfig(current *config.Config) (*config.Config, error) {
	if current == nil || current.ConfigDir == "" {
		return nil, errors.New("startup configuration directory is unavailable")
	}
	reloaded, err := config.LoadFromDir(current.ConfigDir)
	if err != nil {
		return nil, errors.New("startup configuration could not be reloaded")
	}
	if reloaded.SecretsUnreadable {
		return nil, errors.New("startup database credentials are unavailable")
	}
	if (current.Database.URLInvalid || current.Database.URL != "" || current.Database.Type != "sqlite") && reloaded.Database.URL == "" && reloaded.Database.Type == "sqlite" {
		return nil, errors.New("saved database connection is unavailable")
	}
	retryConfig := *current
	retryConfig.Database = reloaded.Database
	return &retryConfig, nil
}

func maintenanceMetadata(cfg *config.Config, startedAt time.Time) MaintenanceMetadata {
	return MaintenanceMetadata{
		ApplicationName: cfg.Application.Name,
		Tagline:         cfg.Application.Tagline,
		Description:     cfg.Application.Description,
		Version:         cfg.Version,
		Commit:          cfg.CommitID,
		BuildDate:       buildDate(cfg),
		StartedAt:       startedAt,
		AdminPath:       cfg.Server.AdminPath,
		BaseURLPrefix:   cfg.Server.BaseURL,
		Timezone:        cfg.Server.Timezone,
	}
}

type switchableHTTPHandler struct {
	value atomic.Value
}

func (handler *switchableHTTPHandler) Set(next http.Handler) {
	if next == nil {
		next = http.NotFoundHandler()
	}
	handler.value.Store(next)
}

func (handler *switchableHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	next, ok := handler.value.Load().(http.Handler)
	if !ok || next == nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	next.ServeHTTP(w, r)
}

func startStartupMaintenance(cfg *config.Config, existing net.Listener, state *MaintenanceState, metadata MaintenanceMetadata) (*startupServerSet, *switchableHTTPHandler, error) {
	baseHandler := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "Server startup is in progress", http.StatusServiceUnavailable)
	}))
	mutable := &switchableHTTPHandler{}
	mutable.Set(MaintenanceHandler(baseHandler, state, cfg.Server.Mode, cfg.Server.APIVersion, cfg.Server.Maintenance.SelfHealing.RetryInterval, metadata))
	servers := []*http.Server{configuredHTTPServer(cfg, appmiddleware.RequestLimits(cfg)(mutable))}
	listeners := make([]net.Listener, 0, 2)
	if existing != nil {
		listeners = append(listeners, existing)
	} else {
		httpsOnly := cfg.Server.HTTPSPort == 0 && (cfg.Server.SSLEnabled || cfg.Server.Port == 443)
		httpsEnabled := httpsOnly || cfg.Server.HTTPSPort != 0
		var tlsConfig *tls.Config
		if httpsEnabled {
			if !cfg.Server.LetsEncrypt.Enabled {
				if _, _, err := serverTLSConfig(cfg); err != nil {
					return nil, nil, fmt.Errorf("configure HTTPS listener: %w", err)
				}
			}
			tlsConfig = newACMERuntime(cfg).TLSConfig()
		}
		address := serverListenAddress(cfg.Server.Host, cfg.Server.Port)
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return nil, nil, fmt.Errorf("listen on %s: %w", address, err)
		}
		if httpsOnly {
			listener = tls.NewListener(listener, tlsConfig)
		} else if cfg.Server.HTTPSPort != 0 {
			servers[0].Handler = dualPortHTTPRedirect(cfg, mutable)
			httpsAddress := serverListenAddress(cfg.Server.Host, cfg.Server.HTTPSPort)
			httpsListener, listenErr := net.Listen("tcp", httpsAddress)
			if listenErr != nil {
				_ = listener.Close()
				return nil, nil, fmt.Errorf("listen on %s: %w", httpsAddress, listenErr)
			}
			listeners = append(listeners, listener)
			listeners = append(listeners, tls.NewListener(httpsListener, tlsConfig))
			servers = append(servers, configuredHTTPServer(cfg, appmiddleware.RequestLimits(cfg)(mutable)))
			listener = nil
		}
		if listener != nil {
			listeners = append(listeners, listener)
		}
	}
	if len(listeners) != len(servers) {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		return nil, nil, errors.New("maintenance listener configuration is inconsistent")
	}
	set := &startupServerSet{servers: servers, listeners: listeners, serveErr: make(chan startupServeResult, len(servers))}
	for index, server := range servers {
		currentListener := listeners[index]
		go func(index int, server *http.Server, listener net.Listener) {
			set.serveErr <- startupServeResult{index: index, err: server.Serve(listener)}
		}(index, server, currentListener)
	}
	logrus.Info("Maintenance listener started for database recovery")
	return set, mutable, nil
}

func waitForStartupRecovery(ctx context.Context, cfg *config.Config, state *MaintenanceState, stateGeneration uint64, set *startupServerSet, retry func(context.Context) error) error {
	retryInterval := cfg.Server.Maintenance.SelfHealing.RetryInterval
	if retryInterval <= 0 {
		retryInterval = defaultMaintenanceRetryInterval
	}
	maxAttempts := cfg.Server.Maintenance.SelfHealing.MaxAttempts
	if maxAttempts < 0 {
		maxAttempts = 0
	}
	for {
		timer := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case result := <-set.serveErr:
			timer.Stop()
			return fmt.Errorf("maintenance listener %d stopped: %w", result.index, result.err)
		case <-timer.C:
		}
		err := retry(ctx)
		if state.RecordAttempt(stateGeneration, err == nil, time.Now().UTC(), retryInterval, uint64(maxAttempts)) {
			return nil
		}
		if err != nil {
			logrus.Warn("Database recovery attempt failed")
		}
		snapshot := state.Snapshot()
		if snapshot.SelfHealing.Exhausted {
			logrus.WithFields(logrus.Fields{"reason": snapshot.Reason, "attempts": snapshot.SelfHealing.Attempts}).Error("Database self-healing attempts exhausted; operator restart required")
			return waitForMaintenanceRestart(ctx, set)
		}
	}
}

func shutdownStartupSet(set *startupServerSet) {
	if set == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, server := range set.servers {
		if err := server.Shutdown(ctx); err != nil {
			_ = server.Close()
		}
	}
}

func waitForMaintenanceRestart(ctx context.Context, set *startupServerSet) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case result := <-set.serveErr:
		if errors.Is(result.err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("maintenance listener %d stopped: %w", result.index, result.err)
	}
}
