package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	gql "github.com/graphql-go/graphql"
	"github.com/mattn/go-isatty"
	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/cli"
	terminaloutput "github.com/webappsgo/casreg/src/common/output"
	terminalruntime "github.com/webappsgo/casreg/src/common/terminal"
	"github.com/webappsgo/casreg/src/config"
	publicgraphql "github.com/webappsgo/casreg/src/graphql"
	"github.com/webappsgo/casreg/src/handler"
	applogging "github.com/webappsgo/casreg/src/logging"
	appmiddleware "github.com/webappsgo/casreg/src/middleware"
	"github.com/webappsgo/casreg/src/mode"
	"github.com/webappsgo/casreg/src/model"
	"github.com/webappsgo/casreg/src/route"
	"github.com/webappsgo/casreg/src/scheduler"
	"github.com/webappsgo/casreg/src/securitydata"
	"github.com/webappsgo/casreg/src/securitykey"
	"github.com/webappsgo/casreg/src/server"
	serverbanner "github.com/webappsgo/casreg/src/server/banner"
	"github.com/webappsgo/casreg/src/server/metrics"
	"github.com/webappsgo/casreg/src/storage"
	"github.com/webappsgo/casreg/src/support"
	"gorm.io/gorm"
)

func Run(ctx context.Context, cfg *config.Config) error {
	mode.SetAppMode(cfg.Server.Mode)
	if cfg.DebugExplicit {
		mode.SetDebugEnabled(cfg.Server.Debug)
	}
	startedElevated := isElevatedUser() || cfg != nil && cfg.StartedElevated
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	entry := func(runCtx context.Context, runCfg *config.Config) error {
		return runEntryWithStartedElevated(runCtx, runCfg, startedElevated)
	}
	handled, serviceErr := RunWindowsService(ctx, cfg, entry)
	if serviceErr != nil {
		return serviceErr
	}
	if handled {
		return nil
	}
	return entry(ctx, cfg)
}

func runEntryWithStartedElevated(ctx context.Context, cfg *config.Config, startedElevated bool) error {
	err := runWithStartedElevatedAndPrivilegeDrop(ctx, cfg, nil, nil, startedElevated, true)
	if !errors.Is(err, errRestartServer) {
		return err
	}
	executable, execErr := os.Executable()
	if execErr != nil {
		return fmt.Errorf("resolve executable for restart: %w", execErr)
	}
	return restartUpdatedProcess(executable, stripUpdateArguments(os.Args[1:]))
}

func run(ctx context.Context, cfg *config.Config, listener net.Listener, ready chan<- struct{}) error {
	return runWithStartedElevated(ctx, cfg, listener, ready, isElevatedUser())
}

func runWithStartedElevated(ctx context.Context, cfg *config.Config, listener net.Listener, ready chan<- struct{}, startedElevated bool) error {
	return runWithStartedElevatedAndPrivilegeDrop(ctx, cfg, listener, ready, startedElevated, false)
}

func runWithStartedElevatedAndPrivilegeDrop(ctx context.Context, cfg *config.Config, listener net.Listener, ready chan<- struct{}, startedElevated, allowPrivilegeDrop bool) error {
	if cfg.Action == "cli" {
		cli.Execute()
		return nil
	}
	if cfg.Action == "command-help" {
		return writeCommandHelp(cfg.CommandHelp, os.Stdout)
	}
	if cfg.Shell != "" {
		if _, ok := cli.CommandHelp(append([]string{cfg.Shell}, cfg.Arguments...), "shell"); ok {
			return codeError(cli.WriteShellHelp(os.Stdout, filepath.Base(os.Args[0])))
		}
		return codeError(cli.RunShellCommand(append([]string{cfg.Shell}, cfg.Arguments...), os.Stdout, os.Stderr, filepath.Base(os.Args[0])))
	}
	if cfg.ShowVersion {
		return writeVersion(cfg, os.Stdout)
	}
	if cfg.Help {
		return writeHelp(cfg, os.Stdout)
	}
	if cfg.Action == "status" {
		return runStatus(cfg, os.Stdout)
	}
	if cfg.Service != "" {
		return runServiceCommand(cfg, os.Stdout, os.Stderr)
	}
	if cfg.Maintenance == "setup-token" {
		return runSetupTokenCommand(cfg, os.Stdout, isElevatedUser() || cfg.StartedElevated, isatty.IsTerminal(os.Stdout.Fd()))
	}
	if cfg.Maintenance == "mode" {
		return runMaintenanceModeCommand(cfg, os.Stdout)
	}
	if cfg.Maintenance == "update" {
		if cfg.Update == "" {
			cfg.Update = "yes"
			if len(cfg.Arguments) > 0 {
				cfg.Update = cfg.Arguments[0]
				cfg.Arguments = cfg.Arguments[1:]
			}
		}
		cfg.Maintenance = ""
	}
	if cfg.Maintenance != "" {
		return fmt.Errorf("maintenance command %q is not implemented", cfg.Maintenance)
	}
	if cfg.Update != "" {
		executable, err := os.Executable()
		if err != nil {
			return fmt.Errorf("resolve running executable: %w", err)
		}
		return runUpdateCommand(ctx, cfg, cfg.Update, http.DefaultClient, "https://api.github.com", executable, os.Args[1:], os.Stdout)
	}
	var updateOutbox *updateLifecycleOutbox
	var updateResult startupUpdateResult
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		var outboxErr error
		updateOutbox, outboxErr = currentUpdateLifecycleOutbox()
		if outboxErr != nil {
			return outboxErr
		}
		var updateErr error
		updateResult, updateErr = processStartupServerUpdate(ctx, cfg, nil)
		if updateErr != nil {
			return fmt.Errorf("process pending server update: %w", updateErr)
		}
		if updateResult.Reexec {
			attemptEnv := strings.ToUpper(config.InternalName) + "_UPDATE_ATTEMPT"
			if err := os.Setenv(attemptEnv, updateResult.AttemptVersion); err != nil {
				return fmt.Errorf("set server update attempt marker: %w", err)
			}
			return errRestartServer
		}
	}
	terminalCtx, stopTerminalWatcher := context.WithCancel(ctx)
	defer stopTerminalWatcher()
	if size, err := terminalruntime.StartResizeWatcher(terminalCtx); err == nil && cfg.Server.Debug {
		logrus.WithFields(logrus.Fields{"width": size.Width, "height": size.Height}).Debug("Terminal size detected")
	}
	var systemIdentity *unixServiceIdentity
	var systemPaths servicePaths
	if allowPrivilegeDrop && runtime.GOOS != "windows" && startedElevated && os.Geteuid() == 0 {
		systemPaths = servicePaths{
			config: cfg.ConfigDir, data: cfg.DataDir, database: cfg.DatabaseDir,
			cache: cfg.CacheDir, logs: cfg.LogDir, backup: cfg.BackupDir,
			pidFile: cfg.PIDFile,
		}
		identity, err := prepareUnixSystemRuntime(systemPaths)
		if err != nil {
			return fmt.Errorf("prepare Unix service identity and paths: %w", err)
		}
		systemIdentity = &identity
	}
	if err := ensureDataDirectory(cfg.DataDir); err != nil {
		return fmt.Errorf("prepare application data directory: %w", err)
	}
	if err := migrateBrandingAssets(cfg.ConfigDir, cfg.DataDir); err != nil {
		return fmt.Errorf("migrate branding assets: %w", err)
	}
	logHook, closeLogging, err := setupLogging(cfg)
	if err != nil {
		return err
	}
	defer closeLogging()
	if err := flushUpdateLifecycleAudit(updateOutbox, logHook); err != nil {
		return fmt.Errorf("write pending update lifecycle audit: %w", err)
	}
	if usesPIDFile(cfg) {
		if err := WritePIDFile(cfg.PIDFile, isElevatedUser()); err != nil {
			return fmt.Errorf("prepare server PID file: %w", err)
		}
		defer func() {
			if err := RemovePIDFile(cfg.PIDFile); err != nil {
				logrus.WithError(err).Error("Failed to remove server PID file")
			}
		}()
		if systemIdentity != nil {
			if err := os.Chown(cfg.PIDFile, systemIdentity.uid, systemIdentity.gid); err != nil {
				return fmt.Errorf("assign server PID file to service account: %w", err)
			}
		}
	}
	startedAt := time.Now()
	processActions := make(chan processAction, 1)
	maintenanceState := &MaintenanceState{}
	logrus.WithFields(logrus.Fields{"version": cfg.Version, "commit": cfg.CommitID, "built": buildDate(cfg)}).Info("casreg starting")
	var startupSet *startupServerSet
	var startupSwitcher *switchableHTTPHandler
	readyClosed := false
	db, startupErr := initializeDatabaseForStartup(cfg)
	if startupErr != nil {
		reason := "database_connection"
		message := "Database connection is unavailable."
		var databaseError startupDatabaseError
		if errors.As(startupErr, &databaseError) && databaseError.phase == "migration" {
			reason, message = "database_migration", "A database schema migration could not be completed."
		}
		if cfg.Database.URLInvalid {
			reason, message = "database_configuration", "The configured database URL is invalid."
		}
		logrus.WithField("reason", reason).Error("Database initialization failed; entering maintenance mode")
		maintenanceState.Enter(reason, message, time.Now().UTC(), cfg.Server.Maintenance.SelfHealing.RetryInterval)
		generation := maintenanceState.Generation()
		metadata := maintenanceMetadata(cfg, startedAt)
		startupSet, startupSwitcher, err = startStartupMaintenance(cfg, listener, maintenanceState, metadata)
		if err != nil {
			return fmt.Errorf("start database maintenance listener: %w", err)
		}
		if ready != nil {
			close(ready)
			readyClosed = true
		}
		retry := func(retryCtx context.Context) error {
			retryConfig, reloadErr := startupDatabaseRetryConfig(cfg)
			if reloadErr != nil {
				return reloadErr
			}
			recoveredDB, retryErr := initializeDatabaseForStartup(retryConfig)
			if retryErr != nil {
				return retryErr
			}
			cfg.Database = retryConfig.Database
			db = recoveredDB
			return nil
		}
		if err := waitForStartupRecovery(ctx, cfg, maintenanceState, generation, startupSet, retry); err != nil {
			shutdownStartupSet(startupSet)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return fmt.Errorf("database maintenance stopped: %w", err)
		}
	}
	if err := initializeClusterAPIKey(cfg, db); err != nil {
		closeDatabase(db)
		return fmt.Errorf("initialize cluster automation credential: %w", err)
	}
	if runtime.GOOS == "windows" {
		updateResult, err = processStartupServerUpdate(ctx, cfg, db)
		if err != nil {
			closeDatabase(db)
			return fmt.Errorf("process pending server update: %w", err)
		}
	}
	if err := persistUpdateLifecycleDatabase(updateOutbox, cfg, db); err != nil {
		closeDatabase(db)
		return fmt.Errorf("persist pending update lifecycle events: %w", err)
	}
	var readinessWatchdog *updateReadinessWatchdog
	if updateResult.WatchdogVersion != "" {
		readinessWatchdog, err = startUpdateReadinessWatchdog(cfg.DataDir, updateResult.WatchdogVersion, func() {
			logrus.WithField("version", updateResult.WatchdogVersion).Error("Server update failed readiness within 60 seconds")
			os.Exit(1)
		})
		if err != nil {
			closeDatabase(db)
			return fmt.Errorf("start update readiness watchdog: %w", err)
		}
	}
	if updateResult.ServiceRestarted {
		closeDatabase(db)
		return nil
	}
	if startupSet != nil {
		defer shutdownStartupSet(startupSet)
	}
	if err := model.ImportLegacyAppSecrets(db, cfg.LegacyAppSecrets()); err != nil {
		closeDatabase(db)
		return fmt.Errorf("import legacy application secrets: %w", err)
	}
	if err := cfg.CompleteLegacyAppSecretMigration(); err != nil {
		closeDatabase(db)
		return fmt.Errorf("complete legacy application secret migration: %w", err)
	}
	if _, err := model.GetOrCreateAppSecret(db, "installation_secret"); err != nil {
		closeDatabase(db)
		return fmt.Errorf("initialize installation secret: %w", err)
	}
	securityKeys, err := securitykey.NewManager(cfg, db)
	if err != nil {
		closeDatabase(db)
		return fmt.Errorf("initialize security key manager: %w", err)
	}
	if err := securityKeys.Recover(); err != nil {
		closeDatabase(db)
		return fmt.Errorf("recover security key rotation: %w", err)
	}
	if cfg.Scheduler.ClusterMode {
		if err := startClusterSecretSync(ctx, cfg, db); err != nil {
			closeDatabase(db)
			return fmt.Errorf("initialize cluster secret synchronization: %w", err)
		}
	}
	stats := metrics.NewStats()
	if err := stats.Start(db); err != nil {
		closeDatabase(db)
		return fmt.Errorf("initialize request statistics: %w", err)
	}
	defer func() {
		if err := stats.Stop(); err != nil {
			logrus.WithError(err).Error("Failed to flush request statistics")
		}
		closeDatabase(db)
	}()
	if err := handler.MigrateAdminPreferences(db); err != nil {
		return fmt.Errorf("migrate administrator preferences: %w", err)
	}
	for _, samlErr := range handler.InitializeSAMLProviderService(ctx, cfg, db) {
		logrus.WithError(samlErr).Error("SAML service-provider initialization failed")
	}
	setupToken, err := initializeSetupToken(cfg, db)
	if err != nil {
		return fmt.Errorf("initialize first-run setup: %w", err)
	}
	if secret, err := model.GetOrCreateAppSecret(db, "cookie_signing_key"); err != nil {
		return fmt.Errorf("initialize session signing key: %w", err)
	} else {
		cfg.Security.JWTSecret = string(secret)
	}
	if secret, err := model.GetOrCreateAppSecret(db, "csrf_token_secret"); err != nil {
		return fmt.Errorf("initialize CSRF signing key: %w", err)
	} else {
		cfg.Security.CSRFSecret = string(secret)
	}
	store, err := initStorage(cfg)
	if err != nil {
		return fmt.Errorf("initialize storage: %w", err)
	}
	blocklists, blocklistErr := securitydata.NewBlocklistManager(cfg.DataDir, cfg.Security.Blocklists, cfg.Security.TrustedIPs)
	if blocklistErr != nil {
		logrus.WithError(blocklistErr).Error("Blocklist service is unavailable")
	}
	geoip, geoipErr := securitydata.NewGeoIPManager(cfg.DataDir, cfg.GeoIP)
	if geoipErr != nil {
		logrus.WithError(geoipErr).Error("GeoIP service is unavailable")
	}
	acmeRuntime := newACMERuntime(cfg)
	acmeRuntime.db = db
	if err := acmeRuntime.ValidateDNSProvider(); err != nil {
		logrus.WithError(err).Error("Let's Encrypt DNS provider configuration is invalid")
	}
	exporter := metrics.NewExporter(cfg.Version, cfg.CommitID, buildDate(cfg), startedAt, db, cfg)
	var listeners []net.Listener
	sched := scheduler.New(cfg, db, store)
	sched.SetObserver(exporter)
	sched.SetClusterRemovedHandler(func() error { return cleanupRemovedClusterNode(cfg, db, maintenanceState) })
	if err := sched.RegisterCoreTasks(); err != nil {
		return fmt.Errorf("register core scheduled tasks: %w", err)
	}
	if err := registerUpdateCheckTask(sched, cfg, db, startedElevated, processActions); err != nil {
		return fmt.Errorf("register server update check task: %w", err)
	}
	if err := sched.RegisterSecurityDataTasks(blocklists, geoip); err != nil {
		return fmt.Errorf("register network security data tasks: %w", err)
	}
	publicIPRefreshSchedule, publicIPRefreshEnabled := publicIPRefreshSettings(cfg)
	if publicIPRefreshEnabled {
		if err := handler.RefreshPublicIPHosts(); err != nil {
			logrus.WithError(err).Warn("Public IP address refresh failed during startup")
		}
	}
	if err := sched.Register("public_ip_refresh", "Public IP address refresh", publicIPRefreshSchedule, "local", publicIPRefreshEnabled, func(context.Context) error {
		return handler.RefreshPublicIPHosts()
	}); err != nil {
		return fmt.Errorf("register public IP address refresh task: %w", err)
	}
	if hasEnabledSAMLProvider(cfg) {
		if err := sched.RegisterSAMLRotationTask(func(taskCtx context.Context) error {
			return handler.RotateSAMLProviderCertificates(taskCtx, cfg, db, time.Now().UTC())
		}); err != nil {
			return fmt.Errorf("register SAML certificate rotation task: %w", err)
		}
	}
	if err := sched.Register("log_rotation", "Log rotation", "0 0 * * *", "local", true, func(context.Context) error {
		if logHook == nil {
			return nil
		}
		return logHook.RotateDue()
	}); err != nil {
		return fmt.Errorf("register log rotation task: %w", err)
	}
	if err := sched.Register("ssl_renewal", "SSL certificate renewal", "0 3 * * *", "global", true, acmeRuntime.EnsureCertificate); err != nil {
		return fmt.Errorf("register SSL renewal task: %w", err)
	}
	healthRuntime := newHealthRuntime(cfg, db, sched)
	healthRuntime.updateActions = newAdminUpdateActions(cfg, startedElevated, processActions)
	healthRuntime.maintenance = maintenanceState
	healthRuntime.acme = acmeRuntime
	healthRuntime.blocklists, healthRuntime.geoip = blocklists, geoip
	if blocklists != nil {
		blocklists.SetHealthCheckRefresh(healthRuntime.refreshDatasetChecksNow)
	}
	if geoip != nil {
		geoip.SetHealthCheckRefresh(healthRuntime.refreshDatasetChecksNow)
	}
	if err := healthRuntime.registerProjectStats(stats); err != nil {
		_ = healthRuntime.Close()
		return fmt.Errorf("register project statistics: %w", err)
	}
	if healthRuntime.tor != nil && healthRuntime.tor.Health().enabled {
		if err := sched.Register("tor_health", "Tor connectivity check", "@every 10m", "local", true, func(taskCtx context.Context) error {
			if err := taskCtx.Err(); err != nil {
				return err
			}
			state := healthRuntime.tor.Health()
			if !state.running || state.status != "healthy" {
				return fmt.Errorf("tor is %s", state.status)
			}
			return nil
		}); err != nil {
			_ = healthRuntime.Close()
			return fmt.Errorf("register Tor health check: %w", err)
		}
	}
	if err := sched.Register("health_stats", "Aggregate statistics refresh", "@every 1m", "local", true, healthRuntime.refreshProjectStats); err != nil {
		_ = healthRuntime.Close()
		return fmt.Errorf("register aggregate statistics refresh: %w", err)
	}
	if err := sched.Register("health_probe", "Health component probes", "@every "+healthRefreshInterval.String(), "local", true, func(taskCtx context.Context) error {
		healthRuntime.refresh(taskCtx)
		return nil
	}); err != nil {
		_ = healthRuntime.Close()
		return fmt.Errorf("register health probes: %w", err)
	}
	if err := sched.Register("healthcheck_self", "Server health self-check", "@every 5m", "local", true, func(taskCtx context.Context) error {
		return checkLocalServerHealth(taskCtx, cfg, listeners)
	}); err != nil {
		_ = healthRuntime.Close()
		return fmt.Errorf("register server health self-check: %w", err)
	}
	if cfg.Server.I2P.Enabled {
		if err := sched.Register("i2p_health", "I2P provider recovery", "@every 10m", "local", true, healthRuntime.RestartI2PIfUnavailable); err != nil {
			_ = healthRuntime.Close()
			return fmt.Errorf("register I2P health recovery: %w", err)
		}
	}
	defer func() {
		sched.Stop()
		if err := healthRuntime.Close(); err != nil {
			logrus.WithError(err).Warn("Failed to close health cache client")
		}
	}()
	router, err := NewRouter(cfg, db, store, stats, exporter, startedAt, healthRuntime)
	if err != nil {
		return err
	}
	var servers []*http.Server
	var serveErr chan startupServeResult
	if startupSet != nil {
		startupSwitcher.Set(router)
		servers, listeners, serveErr = startupSet.servers, startupSet.listeners, startupSet.serveErr
	} else {
		server := configuredHTTPServer(cfg, router)
		servers = []*http.Server{server}
		listeners = make([]net.Listener, 0, 2)
		if listener == nil {
			httpsOnly := cfg.Server.HTTPSPort == 0 && (cfg.Server.SSLEnabled || cfg.Server.Port == 443)
			httpsEnabled := httpsOnly || cfg.Server.HTTPSPort != 0
			var tlsConfig *tls.Config
			if httpsEnabled {
				var source string
				if !cfg.Server.LetsEncrypt.Enabled {
					_, source, err = serverTLSConfig(cfg)
				} else {
					source = "ACME-managed or configured certificate"
				}
				if err != nil {
					return fmt.Errorf("configure HTTPS listener: %w", err)
				}
				tlsConfig = acmeRuntime.TLSConfig()
				logrus.WithField("certificate", source).Info("Using server TLS certificate")
			}
			address := serverListenAddress(cfg.Server.Host, cfg.Server.Port)
			listener, err = net.Listen("tcp", address)
			if err != nil {
				return fmt.Errorf("listen on %s: %w", address, err)
			}
			if httpsOnly {
				listener = tls.NewListener(listener, tlsConfig)
			} else if cfg.Server.HTTPSPort != 0 {
				server.Handler = dualPortHTTPRedirect(cfg, router)
				httpsAddress := serverListenAddress(cfg.Server.Host, cfg.Server.HTTPSPort)
				httpsListener, listenErr := net.Listen("tcp", httpsAddress)
				if listenErr != nil {
					_ = listener.Close()
					return fmt.Errorf("listen on %s: %w", httpsAddress, listenErr)
				}
				listeners = append(listeners, listener)
				listeners = append(listeners, tls.NewListener(httpsListener, tlsConfig))
				servers = append(servers, configuredHTTPServer(cfg, router))
				listener = nil
			}
		}
		if listener != nil {
			listeners = append(listeners, listener)
		}
		serveErr = make(chan startupServeResult, len(servers))
	}
	if systemIdentity != nil {
		if err := setupUnixSystemDirectories(systemPaths, *systemIdentity); err != nil {
			return fmt.Errorf("finalize Unix service path ownership: %w", err)
		}
		if err := dropUnixPrivileges(*systemIdentity); err != nil {
			return fmt.Errorf("drop Unix service privileges: %w", err)
		}
		if err := os.Setenv("HOME", cfg.DataDir); err != nil {
			return fmt.Errorf("set service home directory: %w", err)
		}
		if err := probeBackupDirectory(cfg.BackupDir); err != nil {
			fields := logrus.Fields{"path": cfg.BackupDir, "error": err.Error(), "service_user": systemIdentity.name}
			if info, statErr := os.Stat(cfg.BackupDir); statErr == nil {
				fields["mode"] = info.Mode().Perm().String()
				if uid, gid, ok := backupDirectoryOwner(info); ok {
					fields["owner_uid"], fields["owner_gid"] = uid, gid
				}
			} else {
				fields["stat_error"] = statErr.Error()
			}
			logrus.WithFields(fields).Error("Configured backup directory is not writable by the service user")
		}
	}
	automatedJoin, automatedJoinErr := handler.AutomatedClusterJoinRequired(cfg, db)
	if automatedJoinErr != nil {
		logrus.WithError(automatedJoinErr).Error("Automated cluster join could not inspect the local node registry")
	} else if automatedJoin {
		maintenanceState.Enter("cluster_join", "This node is waiting to join its configured cluster.", time.Now().UTC(), 5*time.Second)
	}
	for index, currentServer := range servers {
		currentListener := listeners[index]
		go func(index int, server *http.Server, listener net.Listener) {
			serveErr <- startupServeResult{index: index, err: server.Serve(listener)}
		}(index, currentServer, currentListener)
	}
	if cfg.ClusterAPIKey != "" && cfg.ClusterAPIServer != "" && automatedJoinErr == nil {
		go retryAutomatedClusterJoin(ctx, cfg, db, maintenanceState, &clusterBootstrapApplier{maintenance: maintenanceState})
	}
	sched.Start()
	if err := healthRuntime.refreshProjectStats(ctx); err != nil {
		logrus.WithError(err).Warn("Initial aggregate statistics refresh failed")
	}
	healthRuntime.refresh(ctx)
	healthRuntime.StartTor(router)
	healthRuntime.StartI2P(router)
	logUnresolvedPublicOrigin(handler.NewPublicPages(cfg, db, server.Assets))
	logServerStartup(cfg, listeners)
	printServerStartupBanner(cfg, db, healthRuntime, setupToken != "", listeners)
	if setupToken != "" && isatty.IsTerminal(os.Stdout.Fd()) {
		_, _ = fmt.Fprintf(os.Stdout, "Setup Token: %s\n", setupToken)
	}
	if readinessWatchdog != nil {
		if err := checkLocalServerReadiness(listeners, cfg); err != nil {
			return fmt.Errorf("local server readiness check failed: %w", err)
		}
		if err := readinessWatchdog.markUpdateServerReady(cfg.DataDir, updateResult.WatchdogVersion); err != nil {
			return fmt.Errorf("mark server update ready: %w", err)
		}
	}
	if ready != nil && !readyClosed {
		close(ready)
	}
	if blocklists != nil && cfg.Security.Blocklists.Enabled {
		go func() {
			for _, result := range blocklists.UpdateAll(ctx, false) {
				if result.Status == "error" {
					logrus.WithFields(logrus.Fields{"source": result.ID, "code": result.ErrorCode}).Warn("Initial blocklist update failed")
				}
			}
		}()
	}
	if geoip != nil {
		needsUpdate := false
		for _, database := range geoip.Databases() {
			if database.Status != "active" {
				needsUpdate = true
				break
			}
		}
		if needsUpdate {
			go func() {
				for _, result := range geoip.UpdateAll(ctx) {
					if result.Status == "error" {
						logrus.WithFields(logrus.Fields{"source": result.ID, "code": result.ErrorCode}).Warn("Initial GeoIP database update failed")
					}
				}
			}()
		}
	}
	if cfg.Server.LetsEncrypt.Enabled && (cfg.Server.HTTPSPort != 0 || cfg.Server.SSLEnabled || cfg.Server.Port == 443) {
		go func() {
			if err := acmeRuntime.EnsureCertificate(ctx); err != nil {
				logrus.WithError(err).Error("Let's Encrypt certificate request failed")
			}
		}()
	}
	select {
	case result := <-serveErr:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, currentServer := range servers {
			_ = currentServer.Shutdown(shutdownCtx)
		}
		for range len(servers) - 1 {
			<-serveErr
		}
		if errors.Is(result.err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve HTTP listener %d: %w", result.index, result.err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, currentServer := range servers {
			if err := currentServer.Shutdown(shutdownCtx); err != nil {
				_ = currentServer.Close()
				return fmt.Errorf("graceful shutdown: %w", err)
			}
		}
		for range len(servers) {
			result := <-serveErr
			if result.err != nil && !errors.Is(result.err, http.ErrServerClosed) {
				return fmt.Errorf("serve HTTP listener %d during shutdown: %w", result.index, result.err)
			}
		}
		return nil
	case action := <-processActions:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, currentServer := range servers {
			if err := currentServer.Shutdown(shutdownCtx); err != nil {
				_ = currentServer.Close()
				return fmt.Errorf("graceful shutdown before process action: %w", err)
			}
		}
		for range len(servers) {
			result := <-serveErr
			if result.err != nil && !errors.Is(result.err, http.ErrServerClosed) {
				return fmt.Errorf("serve HTTP listener %d during process action: %w", result.index, result.err)
			}
		}
		if action == processActionApplyUpdate {
			return commandExitError{code: 75, err: errors.New("staged update requires a supervised restart")}
		}
		return errRestartServer
	}
}

func publicIPRefreshSettings(cfg *config.Config) (string, bool) {
	defaults := config.SchedulerTaskConfig{Enabled: true, Schedule: "@every 12h"}
	if cfg == nil {
		return defaults.Schedule, defaults.Enabled
	}
	task, exists := cfg.Scheduler.Tasks["public_ip_refresh"]
	if !exists {
		task = defaults
	}
	if strings.TrimSpace(task.Schedule) == "" {
		task.Schedule = defaults.Schedule
	}
	return task.Schedule, task.Enabled
}

func initializeClusterAPIKey(cfg *config.Config, db *gorm.DB) error {
	if cfg == nil || db == nil {
		return errors.New("cluster database is unavailable")
	}
	if cfg.ClusterAPIServer != "" && cfg.ClusterAPIKey == "" {
		logrus.Error("CLUSTER_API_SERVER is set without CLUSTER_API_KEY; automated join is disabled")
	}
	keyStateExists, err := model.HasClusterAPIKeyState(db)
	if err != nil {
		return err
	}
	keyHash, err := model.GetClusterAPIKeyHash(db)
	if err != nil {
		return err
	}
	if !keyStateExists && cfg.FirstRun && cfg.ClusterAPIKey != "" && cfg.ClusterAPIServer == "" {
		if err := model.SetClusterAPIKeyHash(db, model.HashToken(cfg.ClusterAPIKey)); err != nil {
			return err
		}
		keyHash = model.HashToken(cfg.ClusterAPIKey)
	}
	if keyHash != "" {
		logrus.Warn("CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
	}
	return nil
}

func retryAutomatedClusterJoin(ctx context.Context, cfg *config.Config, db *gorm.DB, state *MaintenanceState, applier handler.ClusterBootstrapApplier) {
	delay := 5 * time.Second
	var nextWarning time.Time
	for {
		if ctx.Err() != nil {
			return
		}
		snapshot := state.Snapshot()
		if !snapshot.Active || snapshot.Reason != "cluster_join" {
			joining, err := handler.AutomatedClusterJoinRequired(cfg, db)
			if err != nil {
				logrus.WithError(err).Warn("Could not inspect cluster membership")
			} else if joining {
				state.Enter("cluster_join", "This node is waiting to join its configured cluster.", time.Now().UTC(), delay)
			} else {
				if waitContext(ctx, 30*time.Second) != nil {
					return
				}
				continue
			}
		}
		complete, err := handler.TryAutomatedClusterJoin(ctx, cfg, db, applier)
		if complete {
			state.Reset()
			delay = 30 * time.Second
			nextWarning = time.Time{}
			if waitContext(ctx, delay) != nil {
				return
			}
			continue
		}
		now := time.Now().UTC()
		if err == nil {
			err = errors.New("automated cluster join is not complete")
		}
		state.Enter("cluster_join", automatedJoinMaintenanceMessage(err), now, delay)
		if nextWarning.IsZero() || !now.Before(nextWarning) {
			logrus.WithFields(logrus.Fields{"url": cfg.ClusterAPIServer, "reason": err.Error()}).Warn("Automated cluster join is waiting")
			nextWarning = now.Add(5 * time.Minute)
		}
		generation := state.Generation()
		state.RecordAttempt(generation, false, now, delay, 0)
		if waitContext(ctx, delay) != nil {
			return
		}
		if delay < 5*time.Minute {
			delay *= 2
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
		}
	}
}

func waitContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func automatedJoinMaintenanceMessage(err error) string {
	if errors.Is(err, model.ErrClusterNodeExists) || strings.Contains(strings.ToLower(err.Error()), "node_exists") || strings.Contains(strings.ToLower(err.Error()), "node-exists") {
		return "The configured node ID or hostname is already registered. Change the node identity before the next join attempt."
	}
	if strings.Contains(strings.ToLower(err.Error()), "node identity id is invalid") {
		return "The configured node ID is invalid. Set a valid node ID in node settings before joining."
	}
	if strings.Contains(strings.ToLower(err.Error()), "public_url") {
		return "The node Public URL is unresolved. Save a valid Public URL in node settings before joining."
	}
	if strings.Contains(strings.ToLower(err.Error()), "hostname is invalid") {
		return "The node hostname is invalid. Configure server.fqdn before joining."
	}
	return "This node is waiting to join its configured cluster."
}

func serverListenAddress(host string, port int) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func configuredHTTPServer(cfg *config.Config, handler http.Handler) *http.Server {
	readTimeout := 30 * time.Second
	writeTimeout := 30 * time.Second
	idleTimeout := 120 * time.Second
	if cfg != nil {
		if cfg.Server.Limits.ReadTimeout > 0 {
			readTimeout = cfg.Server.Limits.ReadTimeout
		}
		if cfg.Server.Limits.WriteTimeout > 0 {
			writeTimeout = cfg.Server.Limits.WriteTimeout
		}
		if cfg.Server.Limits.IdleTimeout > 0 {
			idleTimeout = cfg.Server.Limits.IdleTimeout
		}
	}
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
	}
}

func ensureDataDirectory(path string) error {
	if path == "" {
		return fmt.Errorf("data directory is not configured")
	}
	mode := os.FileMode(0o755)
	if os.Geteuid() != 0 {
		mode = 0o700
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func NewRouter(cfg *config.Config, db *gorm.DB, store storage.Storage, stats *metrics.Stats, exporter *metrics.Exporter, startedAt time.Time, healthProviders ...handler.HealthRuntimeProvider) (http.Handler, error) {
	return newRouter(cfg, db, store, stats, exporter, startedAt, nil, healthProviders...)
}

// NewRouterWithAPIOperations returns the router and the route-derived API
// registry used to generate the committed OpenAPI snapshot.
func NewRouterWithAPIOperations(cfg *config.Config, db *gorm.DB, store storage.Storage, stats *metrics.Stats, exporter *metrics.Exporter, startedAt time.Time, healthProviders ...handler.HealthRuntimeProvider) (http.Handler, *handler.APIOperationRegistry, error) {
	var operations *handler.APIOperationRegistry
	router, err := newRouter(cfg, db, store, stats, exporter, startedAt, &operations, healthProviders...)
	return router, operations, err
}

type inspectableHandlerRouter struct {
	chi.Router
	handler http.Handler
}

func (r *inspectableHandlerRouter) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	r.handler.ServeHTTP(w, request)
}

func newRouter(cfg *config.Config, db *gorm.DB, store storage.Storage, stats *metrics.Stats, exporter *metrics.Exporter, startedAt time.Time, operationsOut **handler.APIOperationRegistry, healthProviders ...handler.HealthRuntimeProvider) (http.Handler, error) {
	if cfg.Organizations.CreationMode == "" {
		cfg.Organizations.Enabled = true
		cfg.Organizations.CreationMode = "open"
	}
	server.SetBuildInfo(cfg.Version, cfg.CommitID)
	var sched *scheduler.Scheduler
	if len(healthProviders) > 0 {
		if provider, ok := healthProviders[0].(interface{ Scheduler() *scheduler.Scheduler }); ok {
			sched = provider.Scheduler()
		}
	}
	var overlayRuntime handler.OverlayAdminRuntime
	if len(healthProviders) > 0 && healthProviders[0] != nil {
		overlayRuntime, _ = healthProviders[0].(handler.OverlayAdminRuntime)
	}
	var acmeProvider *acmeRuntime
	var blocklistManager *securitydata.BlocklistManager
	var geoipManager *securitydata.GeoIPManager
	var maintenanceState *MaintenanceState
	var updateActions adminUpdateActions
	if len(healthProviders) > 0 && healthProviders[0] != nil {
		if provider, ok := healthProviders[0].(interface{ ACMERuntime() *acmeRuntime }); ok {
			acmeProvider = provider.ACMERuntime()
		}
		if provider, ok := healthProviders[0].(interface {
			BlocklistManager() *securitydata.BlocklistManager
		}); ok {
			blocklistManager = provider.BlocklistManager()
		}
		if provider, ok := healthProviders[0].(interface {
			GeoIPManager() *securitydata.GeoIPManager
		}); ok {
			geoipManager = provider.GeoIPManager()
		}
		if provider, ok := healthProviders[0].(interface{ MaintenanceState() *MaintenanceState }); ok {
			maintenanceState = provider.MaintenanceState()
		}
		if provider, ok := healthProviders[0].(interface{ AdminUpdateActions() adminUpdateActions }); ok {
			updateActions = provider.AdminUpdateActions()
		}
	}
	webAssets := server.Assets
	docsAssets := support.Assets
	apiOperations := handler.NewAPIOperationRegistry(cfg.Server.APIVersion)
	torAdminMounted := overlayRuntime != nil && overlayRuntime.TorAdminStatus().Provider == "tor"
	routeRegistry := route.NewRouteRegistry(map[string]bool{
		"debug.enabled":                       cfg.Server.Debug,
		"healthz.root.enabled":                cfg.Server.HealthzRootEnabled,
		"metrics.root.enabled":                cfg.Server.Metrics.RootEnabled,
		"organizations.enabled":               cfg.Users.Enabled && cfg.Organizations.Enabled,
		"organizations.creation.enabled":      cfg.Users.Enabled && cfg.Organizations.Enabled && cfg.Organizations.CreationMode != "disabled",
		"organizations.invites.enabled":       cfg.Users.Enabled && cfg.Organizations.Enabled && cfg.Organizations.CreationMode == "invite",
		"organizations.user_creation.enabled": cfg.Users.Enabled && cfg.Organizations.Enabled && (cfg.Organizations.CreationMode == "open" || cfg.Organizations.CreationMode == "invite"),
		"users.enabled":                       cfg.Users.Enabled,
		"auth.oidc.enabled":                   hasEnabledOIDCProvider(cfg),
		"auth.ldap.enabled":                   hasEnabledLDAPProvider(cfg),
		"auth.saml.enabled":                   hasEnabledSAMLProvider(cfg),
		"auth.external.enabled":               hasEnabledOIDCProvider(cfg) || hasEnabledLDAPProvider(cfg) || hasEnabledSAMLProvider(cfg),
		"overlay.tor":                         torAdminMounted,
	}, cfg.Server.AdminPath)
	pages := handler.NewPublicPages(cfg, db, webAssets, cfg.Version, buildDate(cfg))
	pages.SetAPIOperationRegistry(apiOperations)
	torAddressProvider := func() string {
		if len(healthProviders) > 0 && healthProviders[0] != nil {
			if provider, ok := healthProviders[0].(interface{ TorOnionAddress() string }); ok {
				return provider.TorOnionAddress()
			}
		}
		return ""
	}
	pages.SetTorAddressProvider(torAddressProvider)
	i2pAddressProvider := func() string {
		if len(healthProviders) > 0 && healthProviders[0] != nil {
			if provider, ok := healthProviders[0].(interface{ I2PEepsiteAddress() string }); ok {
				return provider.I2PEepsiteAddress()
			}
		}
		return ""
	}
	pages.SetI2PAddressProvider(i2pAddressProvider)
	pages.SetPageRegistry(routeRegistry.Pages())
	r := route.Wrap(routeRegistry, chi.NewRouter())
	r.Use(handler.AdminTorMounted(torAdminMounted))
	r.NotFound(pages.ErrorPage(http.StatusNotFound))
	r.Use(appmiddleware.RequestLimits(cfg))
	r.Use(chimiddleware.RequestID, appmiddleware.BuildStamp, stats.Middleware, exporter.Middleware, appmiddleware.ProxyHeaders(cfg), handler.PrivacySignalMiddleware(cfg, db), handler.LanguageResolver(cfg), appmiddleware.NonessentialCookieFilter(cfg.Web.Headers.HonorDNT), appmiddleware.OverlayRequest(torAddressProvider, i2pAddressProvider))
	r.Use(func(next http.Handler) http.Handler { return handler.RedirectFlash(cfg, next) })
	r.Use(appmiddleware.IPSecurity(db), appmiddleware.BlocklistSecurity(cfg, blocklistManager))
	if cfg.RateLimit.Enabled {
		r.Use(appmiddleware.RateLimit(cfg, exporter))
	}
	r.Use(appmiddleware.GeoIPSecurity(cfg, geoipManager, torAddressProvider))
	r.Use(appmiddleware.OnionLocation(cfg, torAddressProvider), appmiddleware.Logging)
	r.Use(appmiddleware.InFlightSubmissions(cfg))
	r.Use(appmiddleware.RecoveryWithRenderer(func(w http.ResponseWriter, request *http.Request, status int) {
		pages.ErrorPage(status).ServeHTTP(w, request)
	}))
	r.Use(appmiddleware.Security(cfg, db), appmiddleware.CORSWithDB(cfg, db, torAddressProvider), appmiddleware.Compression, handler.PWAHTML(cfg), handler.ConsentBanner(cfg), handler.LanguagePreferenceCookie(cfg), appmiddleware.PasswordChangeGate(db))
	if acmeProvider != nil {
		r.Get("/.well-known/acme-challenge/{token}", acmeProvider.ServeHTTPChallenge)
	}
	debugOperatorToken := appmiddleware.OperatorToken(cfg.ConfigDir, func(w http.ResponseWriter, request *http.Request, status int) {
		pages.ErrorPage(status).ServeHTTP(w, request)
	})
	r.With(debugOperatorToken).Get("/debug/error500", pages.ErrorPage(http.StatusInternalServerError))
	r.With(debugOperatorToken).Get("/debug/components", handler.DebugComponents(server.Assets))
	pageAuth := appmiddleware.OptionalAuth(cfg, db, exporter)
	userSecurity := func(next http.Handler) http.Handler {
		return pageAuth(appmiddleware.RequireUserPermission(db)(next))
	}
	serverRoot := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.TrimRight(cfg.Server.BaseURL, "/")+"/server/about", http.StatusMovedPermanently)
	})
	r.With(pageAuth).Get("/server", serverRoot)
	r.With(pageAuth).Head("/server", handler.HeadOnly(serverRoot))
	for _, page := range []struct {
		path string
		fn   http.HandlerFunc
	}{{"/", pages.Home()}, {"/server/about", pages.About()}, {"/server/privacy", pages.Privacy()}, {"/server/terms", pages.Terms()}, {"/server/help", pages.Help()}, {"/search", pages.Search()}, {"/server/security", pages.SecurityOverview()}, {"/server/security/policy", pages.SecurityPolicy()}, {"/server/security/thanks", pages.SecurityThanks()}} {
		r.With(pageAuth).Get(page.path, page.fn)
		r.With(pageAuth).Head(page.path, handler.HeadOnly(page.fn))
	}
	securityReportStatus := handler.SecurityReportStatusPage(cfg, db, webAssets)
	r.Get("/server/security/report/{tracking_id}", securityReportStatus)
	r.Head("/server/security/report/{tracking_id}", handler.HeadOnly(securityReportStatus))
	contactPage := handler.ContactPage(cfg, db, webAssets, false)
	r.Get("/server/contact", contactPage)
	r.Head("/server/contact", handler.HeadOnly(contactPage))
	r.Post("/server/contact", contactPage)
	dpoPage := handler.DPOPage(cfg, webAssets, false)
	r.With(pageAuth).Get("/server/dpo", dpoPage)
	r.With(pageAuth).Head("/server/dpo", handler.HeadOnly(dpoPage))
	contentRestriction := appmiddleware.GeoIPContentSecurity(geoipManager, torAddressProvider, handler.PublicRepositoryResourceID(db))
	r.With(pageAuth, contentRestriction).Get("/images/{registry}/*", pages.ImageDetail())
	r.With(pageAuth, contentRestriction).Head("/images/{registry}/*", handler.HeadOnly(pages.ImageDetail()))
	avatarFiles := handler.UserAvatarFile(db, store)
	r.With(pageAuth).Get("/uploads/avatars/{filename}", avatarFiles)
	r.With(pageAuth).Head("/uploads/avatars/{filename}", handler.HeadOnly(avatarFiles))
	var health http.HandlerFunc
	if len(healthProviders) > 0 && healthProviders[0] != nil {
		health = handler.HealthHandlerWithRuntimeProviderAndConfig(cfg, cfg.Version, cfg.CommitID, buildDate(cfg), startedAt, db, store, webAssets, mode.GetAppModeString(), cfg.Application.Name, cfg.Application.Tagline, healthProviders[0], stats)
	} else {
		health = handler.HealthHandlerWithBrandingAndConfig(cfg, cfg.Version, cfg.CommitID, buildDate(cfg), startedAt, db, store, webAssets, mode.GetAppModeString(), cfg.Application.Name, cfg.Application.Tagline, stats)
	}
	registerHealthRoutes(r, cfg.Server.HealthzRootEnabled, health)
	autodiscover := handler.Autodiscover(cfg, torAddressProvider, i2pAddressProvider)
	graphqlResolvers := map[string]publicgraphql.Resolver{
		"apiRoot":                               graphQLAPIResolver(autodiscover, "/api/"+cfg.Server.APIVersion, nil),
		"health":                                graphQLAPIResolver(health, "/api/"+cfg.Server.APIVersion+"/server/healthz", nil),
		"about":                                 graphQLAPIResolver(pages.JSONPage(pages.About()), "/api/"+cfg.Server.APIVersion+"/server/about", nil),
		"privacy":                               graphQLAPIResolver(pages.JSONPage(pages.Privacy()), "/api/"+cfg.Server.APIVersion+"/server/privacy", nil),
		"terms":                                 graphQLAPIResolver(pages.JSONPage(pages.Terms()), "/api/"+cfg.Server.APIVersion+"/server/terms", nil),
		"help":                                  graphQLAPIResolver(pages.JSONPage(pages.Help()), "/api/"+cfg.Server.APIVersion+"/server/help", nil),
		"dpo":                                   graphQLAPIResolver(handler.DPOPage(cfg, webAssets, true), "/api/"+cfg.Server.APIVersion+"/server/dpo", nil),
		"apiV1SupportDocs":                      graphQLAPIResolverWithQuery(handler.SupportArticles(cfg, db), "/api/"+cfg.Server.APIVersion+"/support/docs", nil, map[string]string{"category": "category", "q": "q", "state": "state"}),
		"apiV1SupportDocsById":                  graphQLAPIResolver(handler.SupportArticleByID(db), "/api/"+cfg.Server.APIVersion+"/support/docs/{id}", map[string]string{"id": "id"}),
		"apiV1SupportChatStatus":                graphQLAPIResolver(handler.SupportChatStatus(cfg, db), "/api/"+cfg.Server.APIVersion+"/support/chat/status", nil),
		"apiV1Search":                           graphQLAPIResolverWithQuery(pages.SearchAPI, "/api/"+cfg.Server.APIVersion+"/search", nil, map[string]string{"q": "q", "type": "type", "os": "os", "architecture": "architecture", "page": "page", "perPage": "per_page"}),
		"apiV1DiscoverySpotlight":               graphQLAPIResolverWithQuery(pages.DiscoveryAPI("spotlight"), "/api/"+cfg.Server.APIVersion+"/discovery/spotlight", nil, map[string]string{"page": "page", "perPage": "per_page"}),
		"apiV1DiscoveryNewest":                  graphQLAPIResolverWithQuery(pages.DiscoveryAPI("newest"), "/api/"+cfg.Server.APIVersion+"/discovery/newest", nil, map[string]string{"page": "page", "perPage": "per_page"}),
		"apiV1DiscoveryMostPulled":              graphQLAPIResolverWithQuery(pages.DiscoveryAPI("most-pulled"), "/api/"+cfg.Server.APIVersion+"/discovery/most-pulled", nil, map[string]string{"page": "page", "perPage": "per_page"}),
		"apiV1RegistriesByRegistry":             graphQLAPIResolver(handler.GetRegistry(db), "/api/"+cfg.Server.APIVersion+"/registries/{registry}", map[string]string{"registry": "registry"}),
		"apiV1RegistriesByRegistryRepositories": graphQLAPIResolver(handler.ListRepositories(db), "/api/"+cfg.Server.APIVersion+"/registries/{registry}/repositories", map[string]string{"registry": "registry"}),
		"apiV1RegistriesByRegistryRepositoriesByRepository":               graphQLAPIResolver(handler.GetRepository(db), "/api/"+cfg.Server.APIVersion+"/registries/{registry}/repositories/{repository}", map[string]string{"registry": "registry", "repository": "repository"}),
		"apiV1RegistriesByRegistryRepositoriesByRepositoryTags":           graphQLAPIResolver(handler.ListTags(db), "/api/"+cfg.Server.APIVersion+"/registries/{registry}/repositories/{repository}/tags", map[string]string{"registry": "registry", "repository": "repository"}),
		"apiV1RegistriesByRegistryRepositoriesByRepositoryTagsByTagScans": graphQLAPIResolver(handler.GetScanResults(db), "/api/"+cfg.Server.APIVersion+"/registries/{registry}/repositories/{repository}/tags/{tag}/scans", map[string]string{"registry": "registry", "repository": "repository", "tag": "tag"}),
		"apiV1UsersByUsername":   graphQLAPIResolver(handler.PublicUserProfile(cfg, db, webAssets, true), "/api/"+cfg.Server.APIVersion+"/users/{username}", map[string]string{"username": "username"}),
		"apiV1OrgsBySlug":        graphQLAPIResolver(handler.PublicOrganizationProfile(cfg, db, webAssets, true), "/api/"+cfg.Server.APIVersion+"/orgs/{slug}", map[string]string{"slug": "slug"}),
		"apiV1OrgsBySlugMembers": graphQLAPIResolver(handler.PublicOrganizationMembers(db), "/api/"+cfg.Server.APIVersion+"/orgs/{slug}/members", map[string]string{"slug": "slug"}),
	}
	organizationsEnabled := cfg.Users.Enabled && cfg.Organizations.Enabled
	graphqlSchema, err := publicgraphql.NewSchemaForLanguage(cfg.I18n.DefaultLanguage, graphqlResolvers, organizationsEnabled)
	if err != nil {
		return nil, fmt.Errorf("build public GraphQL schema: %w", err)
	}
	graphqlAPI := handler.GraphQLAPIWithSchemaFactory(func(language string) (gql.Schema, error) {
		if language == cfg.I18n.DefaultLanguage {
			return graphqlSchema, nil
		}
		return publicgraphql.NewSchemaForLanguage(language, graphqlResolvers, organizationsEnabled)
	}, cfg.I18n.DefaultLanguage)
	graphqlPage := pages.GraphQLExplorer("/api/" + cfg.Server.APIVersion + "/server/graphql")
	r.Get("/server/docs/graphql", graphqlPage)
	r.Head("/server/docs/graphql", handler.HeadOnly(graphqlPage))
	swaggerPage := pages.SwaggerExplorer("/api/" + cfg.Server.APIVersion + "/server/swagger")
	r.Get("/server/docs/swagger", swaggerPage)
	r.Head("/server/docs/swagger", handler.HeadOnly(swaggerPage))
	r.Get("/static/css/graphql-theme.css", handler.GraphQLThemeCSSHandler())
	r.Get("/static/css/runtime.css", handler.RuntimeCSSHandler(cfg))
	r.Head("/static/css/runtime.css", handler.HeadOnly(handler.RuntimeCSSHandler(cfg)))
	r.Get("/static/css/swagger-theme.css", handler.SwaggerThemeCSSHandler())
	r.Head("/static/css/swagger-theme.css", handler.HeadOnly(handler.SwaggerThemeCSSHandler()))
	localeJSON := handler.LocaleJSON()
	r.Get("/locales/{lang}.json", localeJSON)
	r.Head("/locales/{lang}.json", handler.HeadOnly(localeJSON))
	apiRoot := "/api/" + cfg.Server.APIVersion
	routeRegistry.Add(r, route.Route{Method: http.MethodGet, Path: "/api/autodiscover", Kind: route.KindAPI, OperationID: "getAutodiscover", Summary: "Public API discovery metadata", Response: handler.AutodiscoverData{}, Handler: autodiscover})
	redirectAPIBase := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		location := apiRoot
		if request.URL.RawQuery != "" {
			location += "?" + request.URL.RawQuery
		}
		http.Redirect(w, request, location, http.StatusMovedPermanently)
	})
	r.Get("/server/docs", handler.DocumentationPageWithConfig(cfg, docsAssets, webAssets, cfg.Application.Name, cfg.Application.Tagline))
	r.Get("/server/docs/{id}", handler.DocumentationPageWithConfig(cfg, docsAssets, webAssets, cfg.Application.Name, cfg.Application.Tagline))
	supportDocsPage := handler.SupportKnowledgePage(cfg, db)
	r.Get("/support/docs", supportDocsPage)
	r.Head("/support/docs", handler.HeadOnly(supportDocsPage))
	r.With(userSecurity).Post("/support/docs", supportDocsPage)
	r.Get("/support/docs/{id}", supportDocsPage)
	r.Head("/support/docs/{id}", handler.HeadOnly(supportDocsPage))
	r.With(userSecurity).Post("/support/docs/{id}", supportDocsPage)
	r.Get("/support/verify", handler.VerifyGuestSupportTicket(cfg, db))
	r.Head("/support/verify", handler.HeadOnly(handler.VerifyGuestSupportTicket(cfg, db)))
	r.Post("/support/verify", handler.ReplyToGuestSupportTicket(cfg, db))
	r.With(pageAuth).Get("/server/preferences", pages.Preferences())
	r.With(pageAuth).Head("/server/preferences", handler.HeadOnly(pages.Preferences()))
	r.With(pageAuth).Post("/server/preferences", pages.Preferences())
	r.With(pageAuth).Post("/server/consent", handler.ConsentHandler(cfg, db))
	r.Post("/server/ccpa", handler.PublicCCPAOptOut(cfg))
	r.Post("/server/announcements/dismiss", handler.PublicAnnouncementDismiss(cfg, db))
	r.Get("/server/preferences/sync", handler.GuestPreferencesSync(cfg))
	r.Head("/server/preferences/sync", handler.HeadOnly(handler.GuestPreferencesSync(cfg)))
	r.Post("/server/preferences/sync", handler.GuestPreferencesSyncForm(cfg))
	r.Get("/server/preferences/sync/import", handler.GuestPreferencesSyncImport(cfg))
	staticAssets, err := fs.Sub(webAssets, "server/static")
	if err != nil {
		return nil, fmt.Errorf("load static assets: %w", err)
	}
	r.Handle("/static/*", handler.StaticHandler(staticAssets))
	favicon := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		assetRequest := request.Clone(request.Context())
		assetURL := *request.URL
		assetURL.Path = "/static/icons/favicon-32.png"
		assetRequest.URL = &assetURL
		handler.StaticHandler(staticAssets).ServeHTTP(w, assetRequest)
	})
	r.Get("/favicon.ico", favicon)
	r.Head("/favicon.ico", handler.HeadOnly(favicon))
	r.Get("/manifest.json", handler.PWAManifest(cfg))
	r.Get("/sw.js", handler.PWAServiceWorker(cfg))
	securityPublicKey := handler.PublicSecurityKey(cfg)
	r.Get("/.well-known/pgp-key.asc", securityPublicKey)
	r.Head("/.well-known/pgp-key.asc", handler.HeadOnly(securityPublicKey))
	if cfg.Server.Metrics.Enabled {
		registerMetricsRoutes(r, cfg, exporter)
	}
	serverLoginPage := handler.ServerAdminLogin(cfg, db, exporter)
	r.Get("/server/auth/login", serverLoginPage)
	r.Head("/server/auth/login", handler.HeadOnly(serverLoginPage))
	r.Post("/server/auth/login", serverLoginPage)
	r.Get("/server/auth/passkey", serverLoginPage)
	r.Head("/server/auth/passkey", handler.HeadOnly(serverLoginPage))
	r.Post("/server/auth/passkey/challenge", handler.ServerPasskeyLogin(cfg, db, "challenge", false))
	r.Post("/server/auth/passkey/verify", handler.ServerPasskeyLogin(cfg, db, "verify", false))
	r.Get("/server/auth/password/forgot", handler.PasswordResetPage(cfg, db, webAssets, false))
	r.Post("/server/auth/password/forgot", handler.PasswordResetPage(cfg, db, webAssets, false))
	r.Get("/server/auth/password/reset/{token}", handler.PasswordResetPage(cfg, db, webAssets, true))
	r.Post("/server/auth/password/reset/{token}", handler.PasswordResetPage(cfg, db, webAssets, true))
	passwordChangeRequired := handler.PasswordChangeRequired(cfg, db, webAssets)
	r.Get("/server/auth/password/change-required", passwordChangeRequired)
	r.Head("/server/auth/password/change-required", handler.HeadOnly(passwordChangeRequired))
	r.Post("/server/auth/password/change-required", passwordChangeRequired)
	r.Get("/server/auth/username/forgot", handler.UsernameReminderPage(cfg, db, webAssets))
	r.Post("/server/auth/username/forgot", handler.UsernameReminderPage(cfg, db, webAssets))
	supportTicketListPage := handler.SupportTicketsPage(cfg, db, webAssets)
	r.With(userSecurity).Get("/support/tickets", supportTicketListPage)
	r.With(userSecurity).Head("/support/tickets", handler.HeadOnly(supportTicketListPage))
	r.With(userSecurity).Post("/support/tickets", supportTicketListPage)
	r.With(userSecurity).Post("/support/mode", handler.SupportModePage(cfg, db))
	r.With(userSecurity).Get("/support/tickets/{id}", handler.SupportTicketPage(cfg, db, webAssets, ""))
	r.With(userSecurity).Head("/support/tickets/{id}", handler.HeadOnly(handler.SupportTicketPage(cfg, db, webAssets, "")))
	r.With(userSecurity).Post("/support/tickets/{id}/comments", handler.SupportTicketPage(cfg, db, webAssets, "comment"))
	r.With(userSecurity).Post("/support/tickets/{id}/reopen", handler.SupportTicketPage(cfg, db, webAssets, "reopen"))
	r.With(userSecurity).Post("/support/tickets/{id}/resolve", handler.SupportTicketPage(cfg, db, webAssets, "resolve"))
	r.With(userSecurity).Get("/users/security/password", handler.UserPasswordPage(cfg, db, webAssets))
	r.With(userSecurity).Head("/users/security/password", handler.HeadOnly(handler.UserPasswordPage(cfg, db, webAssets)))
	r.With(userSecurity).Post("/users/security/password", handler.UserPasswordPage(cfg, db, webAssets))
	r.With(userSecurity).Get("/users/security/sessions", handler.UserSessionsPage(cfg, db, webAssets))
	r.With(userSecurity).Head("/users/security/sessions", handler.HeadOnly(handler.UserSessionsPage(cfg, db, webAssets)))
	r.With(userSecurity).Post("/users/security/sessions/{session_id}/revoke", handler.UserSessionsPage(cfg, db, webAssets))
	userPasskeysPage := handler.UserPasskeysPage(cfg, db, webAssets, "")
	r.With(userSecurity).Get("/users/security/passkeys", userPasskeysPage)
	r.With(userSecurity).Head("/users/security/passkeys", handler.HeadOnly(userPasskeysPage))
	r.With(userSecurity).Post("/users/security/passkeys/registration/start", handler.UserPasskeysPage(cfg, db, webAssets, "start"))
	r.With(userSecurity).Post("/users/security/passkeys/registration/complete", handler.UserPasskeysPage(cfg, db, webAssets, "complete"))
	r.With(userSecurity).Post("/users/security/passkeys/{passkey_id}/revoke", handler.UserPasskeysPage(cfg, db, webAssets, "revoke"))
	r.With(userSecurity).Get("/.well-known/change-password", handler.ChangePasswordWellKnown(cfg))
	r.With(userSecurity).Head("/.well-known/change-password", handler.HeadOnly(handler.ChangePasswordWellKnown(cfg)))
	userProfilePage := handler.UserProfilePage(cfg, db, webAssets, store)
	r.With(userSecurity).Get("/users", userProfilePage)
	r.With(userSecurity).Head("/users", handler.HeadOnly(userProfilePage))
	r.With(userSecurity).Post("/users", userProfilePage)
	publicUserProfilePage := handler.PublicUserProfile(cfg, db, webAssets, false)
	r.With(pageAuth).Get("/users/{username}", publicUserProfilePage)
	r.With(pageAuth).Head("/users/{username}", handler.HeadOnly(publicUserProfilePage))
	publicOrganizationProfilePage := handler.PublicOrganizationProfile(cfg, db, webAssets, false)
	r.With(pageAuth).Get("/orgs/{slug}", publicOrganizationProfilePage)
	r.With(pageAuth).Head("/orgs/{slug}", handler.HeadOnly(publicOrganizationProfilePage))
	if cfg.Organizations.Enabled {
		for _, item := range []struct {
			path    string
			section string
		}{{"/orgs", "list"}, {"/orgs/new", "new"}, {"/orgs/{slug}/settings", "settings"}, {"/orgs/{slug}/members", "members"}, {"/orgs/{slug}/members/invite", "invite"}, {"/orgs/{slug}/tokens", "tokens"}, {"/orgs/{slug}/security", "security"}, {"/orgs/{slug}/security/sessions", "sessions"}, {"/orgs/{slug}/security/audit/export", "audit_export"}} {
			page := handler.OrganizationManagementPage(cfg, db, webAssets, item.section)
			r.With(userSecurity).Get(item.path, page)
			r.With(userSecurity).Head(item.path, handler.HeadOnly(page))
		}
		r.With(userSecurity).Post("/orgs", handler.OrganizationManagementWebAction(cfg, db, "create"))
		r.With(userSecurity).Post("/orgs/{slug}/settings", handler.OrganizationManagementWebAction(cfg, db, "settings"))
		r.With(userSecurity).Post("/orgs/{slug}/transfer", handler.OrganizationManagementWebAction(cfg, db, "transfer"))
		r.With(userSecurity).Post("/orgs/{slug}/delete", handler.OrganizationManagementWebAction(cfg, db, "delete"))
		r.With(userSecurity).Post("/orgs/{slug}/members/invite", handler.OrganizationManagementWebAction(cfg, db, "invite"))
		r.With(userSecurity).Post("/orgs/{slug}/members/{member_id}/role", handler.OrganizationManagementWebAction(cfg, db, "member-role"))
		r.With(userSecurity).Post("/orgs/{slug}/members/{member_id}/remove", handler.OrganizationManagementWebAction(cfg, db, "member-remove"))
		r.With(userSecurity).Post("/orgs/{slug}/members", handler.OrganizationManagementWebAction(cfg, db, "member-add"))
		r.With(userSecurity).Post("/orgs/{slug}/members/leave", handler.OrganizationManagementWebAction(cfg, db, "leave"))
		r.With(userSecurity).Post("/orgs/{slug}/invites/{invite_id}/revoke", handler.OrganizationManagementWebAction(cfg, db, "invite-revoke"))
		r.With(userSecurity).Post("/orgs/{slug}/tokens", handler.OrganizationManagementWebAction(cfg, db, "token-create"))
		r.With(userSecurity).Post("/orgs/{slug}/tokens/{token_id}/rotate", handler.OrganizationManagementWebAction(cfg, db, "token-rotate"))
		r.With(userSecurity).Post("/orgs/{slug}/tokens/{token_id}/revoke", handler.OrganizationManagementWebAction(cfg, db, "token-revoke"))
		r.With(userSecurity).Post("/orgs/{slug}/security/sessions/{session_id}/revoke", handler.OrganizationManagementWebAction(cfg, db, "session-revoke"))
		auditExportDownload := handler.DownloadOrganizationAuditExport(cfg, db)
		r.With(userSecurity).Get("/orgs/{slug}/security/audit/export/{export_id}", auditExportDownload)
		r.With(userSecurity).Head("/orgs/{slug}/security/audit/export/{export_id}", handler.HeadOnly(auditExportDownload))
		organizationAuditPage := handler.OrganizationAuditPage(cfg, db, webAssets)
		r.With(userSecurity).Get("/orgs/{slug}/security/audit", organizationAuditPage)
		r.With(userSecurity).Head("/orgs/{slug}/security/audit", handler.HeadOnly(organizationAuditPage))
		r.With(userSecurity).Post("/orgs/{slug}/security/audit/export", handler.OrganizationAuditExportWebAction(cfg, db))
	}
	userSettingsPage := handler.UserSettingsPage(cfg, db, webAssets)
	r.With(userSecurity).Get("/users/settings", userSettingsPage)
	r.With(userSecurity).Head("/users/settings", handler.HeadOnly(userSettingsPage))
	r.With(userSecurity).Post("/users/settings", userSettingsPage)
	for _, section := range []string{"privacy", "appearance", "notifications"} {
		path := "/users/settings/" + section
		r.With(userSecurity).Get(path, userSettingsPage)
		r.With(userSecurity).Head(path, handler.HeadOnly(userSettingsPage))
		r.With(userSecurity).Post(path, userSettingsPage)
	}
	userDataPage := handler.UserPrivacyDataPage(cfg, db, webAssets)
	r.With(userSecurity).Get("/users/data/export", userDataPage)
	r.With(userSecurity).Head("/users/data/export", handler.HeadOnly(userDataPage))
	r.With(userSecurity).Get("/users/data/export/{id}", handler.DownloadUserDataExport(cfg, db))
	userPrivacyRequestPage := handler.UserPrivacyRequestPage(cfg, db, webAssets)
	r.With(userSecurity).Get("/users/data/requests/{request_id}", userPrivacyRequestPage)
	r.With(userSecurity).Head("/users/data/requests/{request_id}", handler.HeadOnly(userPrivacyRequestPage))
	r.With(userSecurity).Post("/users/data/export", handler.UserPrivacyDataWebAction(cfg, db, "export"))
	r.With(userSecurity).Post("/users/data/delete", handler.UserPrivacyDataWebAction(cfg, db, "delete"))
	r.With(userSecurity).Post("/users/data/delete/{request_id}/cancel", handler.UserPrivacyDataWebAction(cfg, db, "cancel"))
	userConsentsPage := handler.UserConsentsPage(cfg, db, webAssets)
	r.With(userSecurity).Get("/users/consents", userConsentsPage)
	r.With(userSecurity).Head("/users/consents", handler.HeadOnly(userConsentsPage))
	r.With(userSecurity).Post("/users/consents", userConsentsPage)
	r.Get("/users/data/requests/{request_id}/status", handler.DeletionStatusCapabilityPage(cfg, db, webAssets))
	r.Head("/users/data/requests/{request_id}/status", handler.HeadOnly(handler.DeletionStatusCapabilityPage(cfg, db, webAssets)))
	r.Post("/users/data/requests/{request_id}/status", handler.DeletionStatusCapabilityPage(cfg, db, webAssets))
	userEmailSettingsPage := handler.UserEmailSettingsPage(cfg, db, webAssets)
	r.With(userSecurity).Get("/users/settings/email", userEmailSettingsPage)
	r.With(userSecurity).Head("/users/settings/email", handler.HeadOnly(userEmailSettingsPage))
	for path, action := range map[string]string{
		"/users/settings/email/account":             "account",
		"/users/settings/email/notification":        "notification",
		"/users/settings/email/notification/remove": "notification/remove",
		"/users/settings/email/use-account":         "use-account",
	} {
		r.With(userSecurity).Post(path, handler.UserEmailSettingsAction(cfg, db, action))
	}
	tokensPage := handler.UserTokensPage(cfg, db, webAssets)
	r.With(userSecurity).Get("/users/tokens", tokensPage)
	r.With(userSecurity).Head("/users/tokens", handler.HeadOnly(tokensPage))
	r.With(userSecurity).Post("/users/tokens", tokensPage)
	r.With(userSecurity).Post("/users/tokens/{token_id}/delete", tokensPage)
	r.With(userSecurity).Post("/users/tokens/{token_id}/rotate", tokensPage)
	userNotifications := handler.UserNotificationCenter(cfg, db, webAssets)
	r.With(userSecurity).Get("/users/notifications", userNotifications)
	r.With(userSecurity).Get("/users/notifications/ws", handler.UserNotificationWebSocket(db, false, cfg))
	r.With(userSecurity).Head("/users/notifications", handler.HeadOnly(userNotifications))
	r.With(userSecurity).Post("/users/notifications/{notification_id}/read", handler.UserNotificationWebAction(cfg, db, "read"))
	r.With(userSecurity).Post("/users/notifications/read-all", handler.UserNotificationWebAction(cfg, db, "read-all"))
	r.With(userSecurity).Post("/users/notifications/clear", handler.UserNotificationWebAction(cfg, db, "clear"))
	for _, path := range []string{"/users/security", "/users/security/2fa", "/users/security/recovery"} {
		r.With(userSecurity).Get(path, handler.UserSecurityPage(cfg, db, webAssets, ""))
		r.With(userSecurity).Head(path, handler.HeadOnly(handler.UserSecurityPage(cfg, db, webAssets, "")))
	}
	for path, action := range map[string]string{
		"/users/security/2fa/start": "start", "/users/security/2fa/verify": "verify",
		"/users/security/recovery-keys/ack": "ack", "/users/security/2fa/disable": "disable",
		"/users/security/recovery/regenerate": "regenerate",
	} {
		r.With(userSecurity).Post(path, handler.UserSecurityPage(cfg, db, webAssets, action))
	}
	twoFactor := handler.ServerAuth2FA(cfg, db, webAssets)
	r.Get("/server/auth/2fa", twoFactor)
	r.Post("/server/auth/2fa", twoFactor)
	recoveryUse := handler.ServerAuthRecovery(cfg, db, false)
	r.Get("/server/auth/recovery/use", recoveryUse)
	r.Head("/server/auth/recovery/use", handler.HeadOnly(recoveryUse))
	r.Post("/server/auth/recovery/use", recoveryUse)
	registrationPage := handler.ServerRegistrationPage(cfg, db, webAssets)
	r.Get("/server/auth/register", registrationPage)
	r.Head("/server/auth/register", handler.HeadOnly(registrationPage))
	r.Post("/server/auth/register", registrationPage)
	r.Get("/server/auth/verify/{token}", handler.VerifyEmailPage(cfg, db, webAssets))
	r.Head("/server/auth/verify/{token}", handler.HeadOnly(handler.VerifyEmailPage(cfg, db, webAssets)))
	r.Post("/server/auth/verify/{token}", handler.VerifyEmailPage(cfg, db, webAssets))
	r.Post("/server/auth/logout", handler.ServerAdminLogout(cfg, db))
	registerBrowserExternalAuthRoutes(r, cfg, db, pageAuth)
	dashboard := handler.AdminDashboardWithStats(cfg, db, webAssets, stats, cfg.Application.Name, cfg.Application.Tagline)
	adminLanding := handler.ServerAdminLanding(cfg, db, webAssets, dashboard)
	r.Get("/server/"+cfg.Server.AdminPath, adminLanding)
	r.Head("/server/"+cfg.Server.AdminPath, handler.HeadOnly(adminLanding))
	setupBase := "/server/" + cfg.Server.AdminPath + "/setup"
	setupPage := handler.ServerAdminSetup(cfg, db, webAssets)
	r.Get(setupBase, setupPage)
	r.Post(setupBase, setupPage)
	r.Head(setupBase, handler.HeadOnly(setupPage))
	for _, action := range []string{"account", "token", "config", "security", "services", "complete"} {
		r.Post(setupBase+"/"+action, handler.ServerAdminSetupWebAction(cfg, db, webAssets, action))
	}
	for _, action := range []string{"setup", "verify", "recovery-keys/ack"} {
		r.Post(setupBase+"/totp/"+action, handler.ServerAdminSetupTOTP(cfg, db, webAssets, action))
	}
	activationPage := handler.UserActivationPageWithConfig(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
	r.Get("/server/auth/activate/{token}", activationPage)
	r.Head("/server/auth/activate/{token}", handler.HeadOnly(activationPage))
	r.Post("/server/auth/activate/{token}", activationPage)
	serverInvitePage := handler.InviteAcceptancePage(cfg, db, webAssets, model.InviteKindServer)
	r.Get("/server/auth/invite/server/{token}", serverInvitePage)
	r.Head("/server/auth/invite/server/{token}", handler.HeadOnly(serverInvitePage))
	r.Post("/server/auth/invite/server/{token}", serverInvitePage)
	if cfg.Users.Enabled {
		userInvitePage := handler.InviteAcceptancePage(cfg, db, webAssets, model.InviteKindUser)
		r.Get("/server/auth/invite/user/{token}", userInvitePage)
		r.Head("/server/auth/invite/user/{token}", handler.HeadOnly(userInvitePage))
		r.Post("/server/auth/invite/user/{token}", userInvitePage)
	}
	r.Group(func(r chi.Router) {
		r.Use(appmiddleware.AdminAuthenticate(cfg, db))
		r.Use(appmiddleware.RequireServerAdmin)
		maintenancePage := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			snapshot := maintenanceState.Snapshot()
			if !snapshot.Active {
				http.NotFound(w, request)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(maintenanceDashboardHTMLForRequest(request, snapshot, MaintenanceMetadata{
				ApplicationName: cfg.Application.Name,
				Description:     cfg.Application.Description,
				BaseURLPrefix:   cfg.Server.BaseURL,
				Timezone:        cfg.Server.Timezone,
			})))
		})
		maintenancePath := "/server/" + cfg.Server.AdminPath + "/maintenance"
		r.Get(maintenancePath, maintenancePage)
		r.Head(maintenancePath, handler.HeadOnly(maintenancePage))
		adminsPath := "/server/" + cfg.Server.AdminPath + "/admins"
		adminsPage := handler.ServerAdminsPage(cfg, db, webAssets)
		r.Get(adminsPath, adminsPage)
		r.Head(adminsPath, handler.HeadOnly(adminsPage))
		adminInvitesPath := adminsPath + "/invite"
		adminInvitesPage := handler.ServerAdminInvitesPage(cfg, db, webAssets)
		r.Get(adminInvitesPath, adminInvitesPage)
		r.Head(adminInvitesPath, handler.HeadOnly(adminInvitesPage))
		r.Post(adminInvitesPath, handler.ServerAdminInviteWebAction(cfg, db))
		r.Post(adminsPath+"/invites/{id}/revoke", handler.ServerAdminInviteRevokeWebAction(cfg, db))
		r.Post(adminsPath+"/{username}/disable", handler.AdminAccountWebAction(cfg, db, "disable"))
		r.Post(adminsPath+"/{username}/enable", handler.AdminAccountWebAction(cfg, db, "enable"))
		r.Post(adminsPath+"/{username}/delete", handler.AdminAccountWebAction(cfg, db, "delete"))
		nodesPagePath := "/server/" + cfg.Server.AdminPath + "/nodes"
		clusterApplier := &clusterBootstrapApplier{maintenance: maintenanceState}
		nodesPage := handler.AdminNodesPage(cfg, db, webAssets, "list")
		r.Get(nodesPagePath, nodesPage)
		r.Head(nodesPagePath, handler.HeadOnly(nodesPage))
		addNodePage := handler.AdminNodesPage(cfg, db, webAssets, "add")
		r.Get(nodesPagePath+"/add", addNodePage)
		r.Head(nodesPagePath+"/add", handler.HeadOnly(addNodePage))
		r.Post(nodesPagePath+"/add", addNodePage)
		r.Post(nodesPagePath+"/add/join", handler.AdminNodesPage(cfg, db, webAssets, "add-join", clusterApplier))
		nodeSettingsPage := handler.AdminNodesPage(cfg, db, webAssets, "settings")
		r.Get(nodesPagePath+"/settings", nodeSettingsPage)
		r.Head(nodesPagePath+"/settings", handler.HeadOnly(nodeSettingsPage))
		r.Post(nodesPagePath+"/settings", nodeSettingsPage)
		nodeRemovePage := handler.AdminNodesPage(cfg, db, webAssets, "remove", clusterApplier)
		r.Get(nodesPagePath+"/remove", nodeRemovePage)
		r.Head(nodesPagePath+"/remove", handler.HeadOnly(nodeRemovePage))
		r.Post(nodesPagePath+"/remove", nodeRemovePage)
		nodeDetailPage := handler.AdminNodesPage(cfg, db, webAssets, "detail")
		r.Get(nodesPagePath+"/{node}", nodeDetailPage)
		r.Head(nodesPagePath+"/{node}", handler.HeadOnly(nodeDetailPage))
		if cfg.Users.Enabled {
			invitesPath := "/server/" + cfg.Server.AdminPath + "/users/invites"
			userInvitesPage := handler.UserInvitesPage(cfg, db, webAssets)
			r.Get(invitesPath, userInvitesPage)
			r.Head(invitesPath, handler.HeadOnly(userInvitesPage))
			r.Post(invitesPath, handler.UserInviteWebAction(cfg, db, "create"))
			r.Post(invitesPath+"/{id}/revoke", handler.UserInviteWebAction(cfg, db, "revoke"))
		}
		sslPage := handler.AdminSSLPage(cfg, db, webAssets, acmeProvider)
		r.Get("/server/"+cfg.Server.AdminPath+"/ssl", sslPage)
		r.Head("/server/"+cfg.Server.AdminPath+"/ssl", handler.HeadOnly(sslPage))
		r.Post("/server/"+cfg.Server.AdminPath+"/ssl", handler.AdminSSLWebAction(cfg, acmeProvider, db))
		r.Post("/server/"+cfg.Server.AdminPath+"/ssl/dns-credentials", handler.AdminDNSCredentialsWeb(cfg, db, acmeProvider))
		r.Post("/server/"+cfg.Server.AdminPath+"/ssl/renew", handler.AdminSSLWebRenew(cfg, db, acmeProvider))
		emailPath := "/server/" + cfg.Server.AdminPath + "/email"
		emailPage := handler.AdminEmailPage(cfg, db, webAssets)
		r.Get(emailPath, emailPage)
		r.Head(emailPath, handler.HeadOnly(emailPage))
		r.Post(emailPath, handler.AdminEmailWebAction(cfg, db, "save"))
		r.Post(emailPath+"/test", handler.AdminEmailWebAction(cfg, db, "test"))
		compliancePath := "/server/" + cfg.Server.AdminPath + "/compliance"
		compliancePage := handler.AdminCompliancePage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		r.Get(compliancePath, compliancePage)
		r.Head(compliancePath, handler.HeadOnly(compliancePage))
		r.Post(compliancePath+"/standards", handler.AdminComplianceStandardsWeb(cfg, db))
		r.Post(compliancePath+"/report", handler.AdminComplianceReportWebAction(cfg, db))
		r.Get(compliancePath+"/report/{report_id}", handler.AdminComplianceReportWeb(cfg, db))
		breachesPath := compliancePath + "/breaches"
		for _, declaration := range []route.Page{
			{Path: breachesPath, TitleKey: "admin_compliance.breaches.title", DescriptionKey: "admin_compliance.breaches.description", Title: "Compliance breaches", Description: "Review and report security breaches.", Order: 10000},
			{Path: breachesPath + "/{breach_id}", TitleKey: "admin_compliance.breach.title", DescriptionKey: "admin_compliance.breaches.description", Title: "Breach details", Description: "Review breach status and aggregate impact.", Order: 10001},
			{Path: breachesPath + "/{breach_id}/investigate", TitleKey: "admin_compliance.investigate.title", DescriptionKey: "admin_compliance.breaches.description", Title: "Investigate breach", Description: "Review investigation details and timeline.", Order: 10002},
		} {
			_ = routeRegistry.Pages().Register(declaration)
		}
		breachesPage := handler.AdminComplianceBreachesPage(cfg, db, webAssets)
		r.Get(breachesPath, breachesPage)
		r.Head(breachesPath, handler.HeadOnly(breachesPage))
		r.Post(breachesPath, handler.AdminComplianceBreachWebAction(cfg, db, "create"))
		breachPage := handler.AdminComplianceBreachDetailPage(cfg, db, webAssets, false)
		investigationPage := handler.AdminComplianceBreachDetailPage(cfg, db, webAssets, true)
		r.Get(breachesPath+"/{breach_id}", breachPage)
		r.Head(breachesPath+"/{breach_id}", handler.HeadOnly(breachPage))
		r.Post(breachesPath+"/{breach_id}", handler.AdminComplianceBreachWebAction(cfg, db, "update"))
		r.Get(breachesPath+"/{breach_id}/investigate", investigationPage)
		r.Head(breachesPath+"/{breach_id}/investigate", handler.HeadOnly(investigationPage))
		r.Post(breachesPath+"/{breach_id}/investigate", handler.AdminComplianceBreachWebAction(cfg, db, "investigate"))
		for _, action := range []string{"contain", "notify", "resolve"} {
			r.Post(breachesPath+"/{breach_id}/"+action, handler.AdminComplianceBreachWebAction(cfg, db, action))
		}
		reportPage := handler.AdminComplianceBreachReportWeb(cfg, db)
		r.Get(breachesPath+"/{breach_id}/report", reportPage)
		announcementsPath := "/server/" + cfg.Server.AdminPath + "/announcements"
		r.Get(announcementsPath, handler.AdminAnnouncementsPage(cfg, db, webAssets))
		r.Post(announcementsPath, handler.AdminAnnouncementsPage(cfg, db, webAssets))
		footerPath := "/server/" + cfg.Server.AdminPath + "/footer"
		r.Get(footerPath, handler.AdminFooterPage(cfg, db, webAssets))
		r.Post(footerPath, handler.AdminFooterPage(cfg, db, webAssets))
		pagesPath := "/server/" + cfg.Server.AdminPath + "/pages"
		r.Get(pagesPath, handler.AdminPagesPage(cfg, db, webAssets))
		for _, page := range []string{"about", "privacy", "contact", "help", "terms"} {
			r.Get(pagesPath+"/"+page, handler.AdminPagesPage(cfg, db, webAssets))
			r.Post(pagesPath+"/"+page, handler.AdminPagesPage(cfg, db, webAssets))
			r.Post(pagesPath+"/"+page+"/preview", handler.AdminPagePreviewWeb(cfg, db, webAssets))
			r.Post(pagesPath+"/"+page+"/delete", handler.AdminPageResetWeb(cfg, db))
		}
		for _, section := range []string{"web", "robots", "security", "well-known"} {
			settingsSuffix := "/web"
			if section != "web" {
				settingsSuffix += "/" + section
			}
			settingsPath := "/server/" + cfg.Server.AdminPath + settingsSuffix
			settingsPage := handler.AdminWebSettingsPage(cfg, db, webAssets, section)
			r.Get(settingsPath, settingsPage)
			r.Post(settingsPath, settingsPage)
		}
		for path, section := range map[string]string{
			"/settings":      "settings",
			"/branding":      "branding",
			"/privacy":       "privacy",
			"/notifications": "notifications",
			"/updates":       "updates",
			"/security":      "security",
			"/security/auth": "auth",
		} {
			page := handler.AdminConfigurationPage(cfg, db, webAssets, section)
			r.Get("/server/"+cfg.Server.AdminPath+path, page)
			r.Head("/server/"+cfg.Server.AdminPath+path, handler.HeadOnly(page))
		}
		for _, family := range []string{"oidc", "ldap", "saml"} {
			providerBase := "/server/" + cfg.Server.AdminPath + "/security/auth/" + family
			providerList := handler.AdminExternalAuthPage(cfg, db, webAssets, family, "list")
			providerNew := handler.AdminExternalAuthPage(cfg, db, webAssets, family, "new")
			providerDetail := handler.AdminExternalAuthPage(cfg, db, webAssets, family, "detail")
			r.Get(providerBase, providerList)
			r.Head(providerBase, handler.HeadOnly(providerList))
			r.Get(providerBase+"/new", providerNew)
			r.Head(providerBase+"/new", handler.HeadOnly(providerNew))
			r.Get(providerBase+"/{provider}", providerDetail)
			r.Head(providerBase+"/{provider}", handler.HeadOnly(providerDetail))
			r.Post(providerBase+"/new", handler.AdminExternalAuthWebAction(cfg, db, "create", family))
			r.Post(providerBase+"/{provider}", handler.AdminExternalAuthWebAction(cfg, db, "update", family))
			r.Post(providerBase+"/{provider}/enabled", handler.AdminExternalAuthWebAction(cfg, db, "enabled", family))
			r.Post(providerBase+"/{provider}/test", handler.AdminExternalAuthWebAction(cfg, db, "test", family))
			r.Post(providerBase+"/{provider}/remove", handler.AdminExternalAuthWebAction(cfg, db, "remove", family))
			if family == "saml" {
				r.Post(providerBase+"/{provider}/certificate", handler.AdminExternalAuthWebAction(cfg, db, "certificate", family))
				r.Get(providerBase+"/{provider}/metadata", handler.AdminExternalAuthWebAction(cfg, db, "metadata", family))
			}
		}
		r.Post("/server/"+cfg.Server.AdminPath+"/settings", handler.AdminSettingsWebAction(cfg))
		r.Post("/server/"+cfg.Server.AdminPath+"/branding", handler.AdminAreaSettingsWebAction(cfg, "branding"))
		r.Post("/server/"+cfg.Server.AdminPath+"/privacy", handler.AdminAreaSettingsWebAction(cfg, "privacy"))
		r.Post("/server/"+cfg.Server.AdminPath+"/notifications", handler.AdminAreaSettingsWebAction(cfg, "notifications"))
		r.Post("/server/"+cfg.Server.AdminPath+"/updates", handler.AdminAreaSettingsWebAction(cfg, "updates"))
		r.Post("/server/"+cfg.Server.AdminPath+"/security/auth", handler.AdminAuthSettingsWebAction(cfg))
		backupPagePath := "/server/" + cfg.Server.AdminPath + "/backup"
		backupPage := handler.AdminBackupPage(cfg, db, webAssets, sched)
		r.Get(backupPagePath, backupPage)
		r.Head(backupPagePath, handler.HeadOnly(backupPage))
		r.Post(backupPagePath, handler.AdminBackupWebAction(cfg, db, sched, "create"))
		r.Post(backupPagePath+"/settings", handler.AdminBackupWebAction(cfg, db, sched, "settings"))
		r.Post(backupPagePath+"/password", handler.AdminBackupWebAction(cfg, db, sched, "password"))
		r.Post(backupPagePath+"/password/remove", handler.AdminBackupWebAction(cfg, db, sched, "password/remove"))
		r.Post(backupPagePath+"/test", handler.AdminBackupWebAction(cfg, db, sched, "test"))
		r.Post(backupPagePath+"/restore", handler.AdminBackupWebAction(cfg, db, sched, "restore"))
		r.Post(backupPagePath+"/{id}/delete", handler.AdminBackupWebAction(cfg, db, sched, "delete"))
		emailTemplatesPath := "/server/" + cfg.Server.AdminPath + "/email/templates"
		emailTemplatesPage := handler.AdminEmailTemplatesPage(cfg, db, webAssets, false)
		emailTemplatePage := handler.AdminEmailTemplatesPage(cfg, db, webAssets, true)
		r.Get(emailTemplatesPath, emailTemplatesPage)
		r.Head(emailTemplatesPath, handler.HeadOnly(emailTemplatesPage))
		r.Get(emailTemplatesPath+"/{name}", emailTemplatePage)
		r.Head(emailTemplatesPath+"/{name}", handler.HeadOnly(emailTemplatePage))
		r.Post(emailTemplatesPath+"/{name}", handler.AdminEmailTemplateWebAction(cfg, db, "save", webAssets))
		for _, action := range []string{"reset", "preview", "test"} {
			r.Post(emailTemplatesPath+"/{name}/"+action, handler.AdminEmailTemplateWebAction(cfg, db, action, webAssets))
		}
		securitySettingsPagePath := "/server/" + cfg.Server.AdminPath + "/security/settings"
		firewallPagePath := "/server/" + cfg.Server.AdminPath + "/security/firewall"
		firewallPage := handler.AdminConfigurationPage(cfg, db, webAssets, "security")
		r.Get(firewallPagePath, firewallPage)
		r.Head(firewallPagePath, handler.HeadOnly(firewallPage))
		securitySettingsPage := handler.AdminSecuritySettingsPage(cfg, db, webAssets, false)
		r.Get(securitySettingsPagePath, securitySettingsPage)
		r.Head(securitySettingsPagePath, handler.HeadOnly(securitySettingsPage))
		r.Post(securitySettingsPagePath, securitySettingsPage)
		rateLimitPagePath := "/server/" + cfg.Server.AdminPath + "/security/ratelimit"
		rateLimitPage := handler.AdminSecuritySettingsPage(cfg, db, webAssets, true)
		r.Get(rateLimitPagePath, rateLimitPage)
		r.Head(rateLimitPagePath, handler.HeadOnly(rateLimitPage))
		r.Post(rateLimitPagePath, rateLimitPage)
		for _, action := range []string{"check", "apply", "dismiss"} {
			r.Post("/server/"+cfg.Server.AdminPath+"/updates/"+action, handler.AdminUpdateActionsWeb(cfg, db, action, updateActions.check, updateActions.apply, updateActions.restart))
		}
		r.Post("/server/"+cfg.Server.AdminPath+"/restart", handler.AdminUpdateActionsWeb(cfg, db, "restart", updateActions.check, updateActions.apply, updateActions.restart))
		storagePage := handler.AdminStoragePage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		storagePath := "/server/" + cfg.Server.AdminPath + "/storage"
		r.Get(storagePath, storagePage)
		r.Head(storagePath, handler.HeadOnly(storagePage))
		r.Post(storagePath, storagePage)
		infoPath := "/server/" + cfg.Server.AdminPath + "/info"
		infoPage := handler.AdminInfoPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		r.Get(infoPath, infoPage)
		r.Head(infoPath, handler.HeadOnly(infoPage))
		logsPath := "/server/" + cfg.Server.AdminPath + "/logs"
		logsPage := handler.AdminLogsPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		logViewPage := handler.AdminLogViewPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		r.Get(logsPath, logsPage)
		r.Head(logsPath, handler.HeadOnly(logsPage))
		r.Get(logsPath+"/audit", logViewPage)
		r.Head(logsPath+"/audit", handler.HeadOnly(logViewPage))
		r.Get(logsPath+"/{type}", logViewPage)
		r.Head(logsPath+"/{type}", handler.HeadOnly(logViewPage))
		r.Get(logsPath+"/{type}/download", handler.AdminLogsDownloadAPI(cfg, db))
		r.Post(logsPath+"/{type}/clear", handler.AdminLogsClearWebAction(cfg, db))
		adminProfile := "/server/" + cfg.Server.AdminPath + "/{username}/profile"
		profilePage := handler.AdminConfigurationPage(cfg, db, webAssets, "profile")
		r.Get(adminProfile, profilePage)
		r.Head(adminProfile, handler.HeadOnly(profilePage))
		r.Post(adminProfile, handler.AdminProfileWebAction(cfg, db))
		r.Post(adminProfile+"/password", handler.AdminProfilePasswordWebAction(cfg, db))
		r.Post(adminProfile+"/token", handler.AdminProfileTokenWebAction(cfg, db, false))
		r.Post(adminProfile+"/token/existing", handler.AdminProfileTokenWebAction(cfg, db, true))
		adminNotifications := "/server/" + cfg.Server.AdminPath + "/{username}/notifications"
		adminNotificationPreferences := adminNotifications + "/preferences"
		r.Get(adminNotifications, handler.AdminNotificationCenter(cfg, db, webAssets))
		r.Get(adminNotifications+"/ws", handler.AdminNotificationWebSocket(db, false, cfg))
		r.Head(adminNotifications, handler.HeadOnly(handler.AdminNotificationCenter(cfg, db, webAssets)))
		adminNotificationPreferencesPage := handler.AdminNotificationPreferencesPage(cfg, db, webAssets)
		r.Get(adminNotificationPreferences, adminNotificationPreferencesPage)
		r.Head(adminNotificationPreferences, handler.HeadOnly(adminNotificationPreferencesPage))
		r.Post(adminNotificationPreferences, handler.AdminNotificationPreferencesWebAction(cfg, db))
		r.Post(adminNotifications+"/{notification_id}/read", handler.AdminNotificationWebAction(cfg, db, "read"))
		r.Post(adminNotifications+"/read-all", handler.AdminNotificationWebAction(cfg, db, "read-all"))
		r.Post(adminNotifications+"/clear", handler.AdminNotificationWebAction(cfg, db, "clear"))
		networkPagePath := "/server/" + cfg.Server.AdminPath + "/network"
		networkPage := handler.AdminNetworkPage(cfg, db, webAssets)
		r.Get(networkPagePath, networkPage)
		r.Head(networkPagePath, handler.HeadOnly(networkPage))
		r.Post(networkPagePath, handler.AdminNetworkWebAction(cfg))
		networks := []string{"i2p"}
		if overlayRuntime != nil && overlayRuntime.TorAdminStatus().Provider == "tor" {
			networks = append(networks, "tor")
		}
		for _, network := range networks {
			overlayPath := "/server/" + cfg.Server.AdminPath + "/network/" + network
			overlayPage := handler.AdminOverlayPage(cfg, db, webAssets, overlayRuntime, network, cfg.Application.Name, cfg.Application.Tagline)
			r.Get(overlayPath, overlayPage)
			r.Head(overlayPath, handler.HeadOnly(overlayPage))
			r.Post(overlayPath, handler.AdminOverlayWebAction(cfg, overlayRuntime, network, "update"))
			if network == "i2p" {
				r.Post(overlayPath+"/validate", handler.AdminI2PValidateWeb(cfg, overlayRuntime))
			}
			r.Post(overlayPath+"/restart", handler.AdminOverlayWebAction(cfg, overlayRuntime, network, "restart"))
			r.Post(overlayPath+"/regenerate", handler.AdminOverlayWebAction(cfg, overlayRuntime, network, "regenerate"))
			if network == "tor" {
				r.Post(overlayPath+"/vanity", handler.AdminOverlayWebAction(cfg, overlayRuntime, network, "vanity-start"))
				r.Post(overlayPath+"/vanity/cancel", handler.AdminOverlayWebAction(cfg, overlayRuntime, network, "vanity-cancel"))
				r.Post(overlayPath+"/vanity/apply", handler.AdminOverlayWebAction(cfg, overlayRuntime, network, "vanity-apply"))
				r.Post(overlayPath+"/import", handler.AdminOverlayWebAction(cfg, overlayRuntime, network, "import"))
			}
		}
		blocklistsPagePath := "/server/" + cfg.Server.AdminPath + "/network/blocklists"
		blocklistsPage := handler.AdminBlocklistsPage(cfg, db, webAssets, blocklistManager, "")
		r.Get(blocklistsPagePath, blocklistsPage)
		r.Head(blocklistsPagePath, handler.HeadOnly(blocklistsPage))
		r.Post(blocklistsPagePath, handler.AdminBlocklistsPage(cfg, db, webAssets, blocklistManager, "settings"))
		r.Post(blocklistsPagePath+"/update", handler.AdminBlocklistsPage(cfg, db, webAssets, blocklistManager, "update"))
		r.Post(blocklistsPagePath+"/update/{name}", handler.AdminBlocklistsPage(cfg, db, webAssets, blocklistManager, "update-source"))
		r.Post(blocklistsPagePath+"/sources", handler.AdminBlocklistsPage(cfg, db, webAssets, blocklistManager, "source-create"))
		r.Post(blocklistsPagePath+"/sources/{id}", handler.AdminBlocklistsPage(cfg, db, webAssets, blocklistManager, "source-update"))
		r.Post(blocklistsPagePath+"/sources/{id}/remove", handler.AdminBlocklistsPage(cfg, db, webAssets, blocklistManager, "source-delete"))
		geoipPagePath := "/server/" + cfg.Server.AdminPath + "/network/geoip"
		geoipPage := handler.AdminGeoIPPage(cfg, db, webAssets, geoipManager, "")
		r.Get(geoipPagePath, geoipPage)
		r.Head(geoipPagePath, handler.HeadOnly(geoipPage))
		r.Post(geoipPagePath, handler.AdminGeoIPPage(cfg, db, webAssets, geoipManager, "settings"))
		r.Post(geoipPagePath+"/update", handler.AdminGeoIPPage(cfg, db, webAssets, geoipManager, "update", func(taskCtx context.Context) error {
			return sched.RunTaskNow("geoip_update")
		}))
		schedulerPage := handler.AdminSchedulerPage(cfg, db, webAssets, sched, cfg.Application.Name, cfg.Application.Tagline)
		schedulerPath := "/server/" + cfg.Server.AdminPath + "/scheduler"
		r.Get(schedulerPath, schedulerPage)
		r.Head(schedulerPath, handler.HeadOnly(schedulerPage))
		r.Get(schedulerPath+"/{id}", schedulerPage)
		r.Head(schedulerPath+"/{id}", handler.HeadOnly(schedulerPage))
		r.Post(schedulerPath+"/{id}", schedulerPage)
		for _, action := range []string{"run", "enable", "disable"} {
			r.Post(schedulerPath+"/{id}/"+action, handler.AdminSchedulerWebAction(cfg, sched, action))
		}
		tokensPage := handler.AdminTokensPageWithConfig(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		tokensPath := "/server/" + cfg.Server.AdminPath + "/security/tokens"
		r.Get(tokensPath, tokensPage)
		r.Head(tokensPath, handler.HeadOnly(tokensPage))
		r.Post(tokensPath+"/{id}/revoke", handler.AdminTokenWebAction(cfg, db, "revoke"))
		r.Post(tokensPath+"/{id}/rotate", handler.AdminTokenWebAction(cfg, db, "rotate"))
		securityReportsPath := "/server/" + cfg.Server.AdminPath + "/security/reports"
		securityReportsPage := handler.SecurityReportAdminPage(cfg, db, webAssets)
		r.Get(securityReportsPath, securityReportsPage)
		r.Head(securityReportsPath, handler.HeadOnly(securityReportsPage))
		r.Get(securityReportsPath+"/{tracking_id}", securityReportsPage)
		r.Head(securityReportsPath+"/{tracking_id}", handler.HeadOnly(securityReportsPage))
		r.Post(securityReportsPath+"/{tracking_id}", securityReportsPage)
		securityPolicyPath := "/server/" + cfg.Server.AdminPath + "/security/policy"
		securityPolicyPage := handler.SecurityPolicyAdminPage(cfg, db, webAssets)
		r.Get(securityPolicyPath, securityPolicyPage)
		r.Head(securityPolicyPath, handler.HeadOnly(securityPolicyPage))
		r.Post(securityPolicyPath, securityPolicyPage)
		r.Post(securityPolicyPath+"/reset", securityPolicyPage)
		securityKeypairPath := "/server/" + cfg.Server.AdminPath + "/security/keypair"
		securityKeypairPage := handler.AdminSecurityKeypairPage(cfg, db, webAssets)
		r.Get(securityKeypairPath, securityKeypairPage)
		r.Head(securityKeypairPath, handler.HeadOnly(securityKeypairPage))
		for _, action := range []string{"generate", "publish", "rotate", "export", "import", "delete"} {
			r.Post(securityKeypairPath+"/"+action, securityKeypairPage)
		}
		securityThanksPath := "/server/" + cfg.Server.AdminPath + "/security/thanks"
		securityThanksPage := handler.AdminSecurityThanksPage(cfg, db, webAssets)
		r.Get(securityThanksPath, securityThanksPage)
		r.Head(securityThanksPath, handler.HeadOnly(securityThanksPage))
		r.Post(securityThanksPath, securityThanksPage)
		trackingPath := "/server/" + cfg.Server.AdminPath + "/tracking"
		trackingPage := handler.AdminTrackingPage(cfg, db, webAssets)
		r.Get(trackingPath, trackingPage)
		r.Head(trackingPath, handler.HeadOnly(trackingPage))
		r.Post(trackingPath, trackingPage)
		r.Post(trackingPath+"/test", handler.AdminTrackingTestWebAction(cfg))
		blockedIPsPath := "/server/" + cfg.Server.AdminPath + "/security/blocked-ips"
		blockedIPDetailPath := blockedIPsPath + "/{ip}"
		_ = routeRegistry.Pages().Register(route.Page{Path: blockedIPDetailPath, TitleKey: "admin.ip_security.block_detail_title", DescriptionKey: "admin.ip_security.blocked_description", Title: "Blocked address details", Description: "Review a blocked address and its related security events.", Order: 10003})
		blockedIPsPage := handler.AdminBlockedIPsPage(cfg, db, webAssets, "")
		r.Get(blockedIPsPath, blockedIPsPage)
		r.Head(blockedIPsPath, handler.HeadOnly(blockedIPsPage))
		r.Get(blockedIPsPath+"/export", handler.AdminBlockedIPsAPI(db, "export"))
		r.Post(blockedIPsPath, handler.AdminBlockedIPsPage(cfg, db, webAssets, "create-block"))
		r.Post(blockedIPsPath+"/expired/delete", handler.AdminBlockedIPsPage(cfg, db, webAssets, "purge-expired"))
		r.Post(blockedIPsPath+"/bulk", handler.AdminBlockedIPsPage(cfg, db, webAssets, "bulk-unblock"))
		r.Post(blockedIPsPath+"/{ip}/delete", handler.AdminBlockedIPsPage(cfg, db, webAssets, "delete-block"))
		r.Post(blockedIPsPath+"/{ip}/extend", handler.AdminBlockedIPsPage(cfg, db, webAssets, "extend-block"))
		r.Post(blockedIPsPath+"/{ip}/permanent", handler.AdminBlockedIPsPage(cfg, db, webAssets, "permanent-block"))
		blockedIPDetailPage := handler.AdminBlockedIPDetailPage(cfg, db, webAssets, "")
		r.Get(blockedIPDetailPath, blockedIPDetailPage)
		r.Head(blockedIPDetailPath, handler.HeadOnly(blockedIPDetailPage))
		for _, action := range []string{"delete", "extend", "permanent"} {
			r.Post(blockedIPDetailPath+"/"+action, handler.AdminBlockedIPDetailPage(cfg, db, webAssets, map[string]string{"delete": "delete-block", "extend": "extend-block", "permanent": "permanent-block"}[action]))
		}
		if cfg.Users.Enabled {
			rolesPath := "/server/" + cfg.Server.AdminPath + "/users/roles"
			_ = routeRegistry.Pages().Register(route.Page{Path: rolesPath, TitleKey: "admin.server_roles.title", DescriptionKey: "admin.server_roles.description", Title: "Server roles", Description: "Manage regular-user roles and permissions.", Order: 10004, Enabled: "users.enabled"})
			_ = routeRegistry.Pages().Register(route.Page{Path: rolesPath + "/{id}", TitleKey: "admin.server_roles.title", DescriptionKey: "admin.server_roles.description", Title: "Server role", Description: "Review and edit one regular-user role.", Order: 10005, Enabled: "users.enabled"})
			rolesPage := handler.AdminServerRolesPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
			r.Get(rolesPath, rolesPage)
			r.Head(rolesPath, handler.HeadOnly(rolesPage))
			r.Post(rolesPath, rolesPage)
			rolePage := handler.AdminServerRolePage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
			r.Get(rolesPath+"/{id}", rolePage)
			r.Head(rolesPath+"/{id}", handler.HeadOnly(rolePage))
			r.Post(rolesPath+"/{id}", rolePage)
			r.Post(rolesPath+"/{id}/delete", handler.AdminDeleteServerRolePage(cfg, db))
		}
		allowlistPath := "/server/" + cfg.Server.AdminPath + "/security/allowlist"
		allowlistPage := handler.AdminAllowlistPage(cfg, db, webAssets, "")
		r.Get(allowlistPath, allowlistPage)
		r.Head(allowlistPath, handler.HeadOnly(allowlistPage))
		r.Post(allowlistPath, handler.AdminAllowlistPage(cfg, db, webAssets, "create-allowlist"))
		r.Post(allowlistPath+"/{id}/delete", handler.AdminAllowlistPage(cfg, db, webAssets, "delete-allowlist"))
		lockedAccountsPath := "/server/" + cfg.Server.AdminPath + "/security/locked-accounts"
		lockedAccountsPage := handler.AdminLockedAccountsPage(cfg, db, webAssets, "")
		r.Get(lockedAccountsPath, lockedAccountsPage)
		r.Head(lockedAccountsPath, handler.HeadOnly(lockedAccountsPage))
		r.Post(lockedAccountsPath+"/{kind}/{id}/unlock", handler.AdminLockedAccountUnlockWeb(cfg, db))
		r.Get("/server/"+cfg.Server.AdminPath+"/users", handler.AdminUsersPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline))
		r.Post("/server/"+cfg.Server.AdminPath+"/users", handler.AdminCreateUserPage(cfg, db))
		r.Get("/server/"+cfg.Server.AdminPath+"/moderation/users", handler.AdminModerationUsersPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline))
		r.Get("/server/"+cfg.Server.AdminPath+"/moderation/users/{id}", handler.AdminModerationUsersPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline))
		moderationUsersPath := "/server/" + cfg.Server.AdminPath + "/moderation/users"
		r.Post(moderationUsersPath+"/{id}/delete", handler.AdminModerationAction(cfg, db, "delete"))
		r.Post(moderationUsersPath+"/{id}/disable", handler.AdminModerationAction(cfg, db, "disable"))
		r.Post(moderationUsersPath+"/{id}/enable", handler.AdminModerationAction(cfg, db, "enable"))
		r.Post(moderationUsersPath+"/{id}/sessions/revoke", handler.AdminModerationAction(cfg, db, "sessions/revoke"))
		r.Post(moderationUsersPath+"/{id}/role", handler.AdminModerationAction(cfg, db, "role"))
		r.Post(moderationUsersPath+"/{id}/password-reset", handler.AdminModerationAction(cfg, db, "password-reset"))
		if cfg.Organizations.Enabled {
			moderationPath := "/server/" + cfg.Server.AdminPath + "/moderation/orgs"
			for _, item := range []struct {
				path    string
				section string
			}{{moderationPath, "list"}, {moderationPath + "/{slug}", "detail"}, {moderationPath + "/new", "new"}, {moderationPath + "/invites", "invites"}} {
				page := handler.AdminOrganizationModerationPage(cfg, db, webAssets, item.section)
				r.Get(item.path, page)
				r.Head(item.path, handler.HeadOnly(page))
			}
			r.Post(moderationPath, handler.AdminOrganizationModerationWebAction(cfg, db, "create"))
			r.Post(moderationPath+"/{slug}/disable", handler.AdminOrganizationModerationWebAction(cfg, db, "disable"))
			r.Post(moderationPath+"/{slug}/enable", handler.AdminOrganizationModerationWebAction(cfg, db, "enable"))
			r.Post(moderationPath+"/{slug}/delete", handler.AdminOrganizationModerationWebAction(cfg, db, "delete"))
			r.Post(moderationPath+"/invites", handler.AdminOrganizationModerationWebAction(cfg, db, "issue-code"))
			r.Post(moderationPath+"/invites/{invite_id}/revoke", handler.AdminOrganizationModerationWebAction(cfg, db, "revoke-code"))
		}
		r.Get("/server/"+cfg.Server.AdminPath+"/orgs", handler.AdminOrganizationsPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline))
		r.Get("/server/"+cfg.Server.AdminPath+"/orgs/registries", handler.AdminRegistriesPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline))
		r.Get("/server/"+cfg.Server.AdminPath+"/stats", handler.AdminStatsPage(cfg, db, webAssets, cfg.Database.Type, cfg.Storage.Backend, stats, cfg.Application.Name, cfg.Application.Tagline))
		r.Get("/server/"+cfg.Server.AdminPath+"/metrics", handler.AdminMetricsPage(cfg, db, webAssets, stats, cfg.Application.Name, cfg.Application.Tagline))
		r.Post("/server/"+cfg.Server.AdminPath+"/metrics", handler.AdminMetricsWebAction(cfg))
		urlDetectionPage := handler.AdminURLDetectionPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		r.Get("/server/"+cfg.Server.AdminPath+"/url", urlDetectionPage)
		r.Head("/server/"+cfg.Server.AdminPath+"/url", handler.HeadOnly(urlDetectionPage))
		r.Post("/server/"+cfg.Server.AdminPath+"/url", handler.AdminURLDetectionWebAction(cfg))
		adminSecurity := "/server/" + cfg.Server.AdminPath + "/{username}/profile/security"
		r.Get(adminSecurity, handler.AdminSecurityPage(cfg, db, webAssets, ""))
		r.Head(adminSecurity, handler.HeadOnly(handler.AdminSecurityPage(cfg, db, webAssets, "")))
		for _, path := range []string{adminSecurity + "/totp/setup", adminSecurity + "/passkey/setup"} {
			securitySetupPage := handler.AdminSecurityPage(cfg, db, webAssets, "")
			r.Get(path, securitySetupPage)
			r.Head(path, handler.HeadOnly(securitySetupPage))
		}
		for path, action := range map[string]string{
			"/totp/setup": "start", "/totp/verify": "verify", "/recovery-keys/ack": "ack",
			"/totp/disable": "disable", "/totp/recovery-keys": "regenerate",
			"/passkey/setup": "passkey_start", "/passkey/register": "passkey_register",
			"/passkey/{id}/rename": "passkey_rename", "/passkey/{id}/delete": "passkey_revoke",
		} {
			r.Post("/server/"+cfg.Server.AdminPath+"/{username}/profile/security"+path, handler.AdminSecurityPage(cfg, db, webAssets, action))
		}
		r.Post(adminSecurity+"/sessions/{id}/revoke", handler.AdminSecurityPage(cfg, db, webAssets, "session_revoke"))
		adminPreferences := "/server/" + cfg.Server.AdminPath + "/{username}/preferences"
		adminPreferencesPage := handler.AdminPreferencesPage(cfg, db, webAssets, cfg.Application.Name, cfg.Application.Tagline)
		r.Get(adminPreferences, adminPreferencesPage)
		r.Head(adminPreferences, handler.HeadOnly(adminPreferencesPage))
		r.Post(adminPreferences, adminPreferencesPage)
		r.Handle("/server/"+cfg.Server.AdminPath+"/*", handler.AdminPageNotFound())
	})
	r.Route("/api/"+cfg.Server.APIVersion, func(api chi.Router) {
		api.Get("/server/graphql", graphqlAPI)
		api.Post("/server/graphql", graphqlAPI)
		userInviteAPI := handler.UserInviteAPI(cfg, db)
		api.Get("/server/auth/invite/user/{token}", userInviteAPI)
		api.Post("/server/auth/invite/user/{token}", userInviteAPI)
		serverInviteAPI := handler.ServerInviteAPI(cfg, db)
		api.Get("/server/auth/invite/server/{token}", serverInviteAPI)
		api.Post("/server/auth/invite/server/{token}", serverInviteAPI)
		registerVersionedHealthRoutes(api, health)
		setupAPIBase := "/server/" + cfg.Server.AdminPath + "/setup"
		setupStatus := handler.ServerAdminSetupAPI(cfg, db)
		api.Get(setupAPIBase, setupStatus)
		api.Head(setupAPIBase, handler.HeadOnly(setupStatus))
		api.Post(setupAPIBase+"/verify", handler.ServerAdminSetupVerify(cfg, db))
		for _, action := range []string{"setup", "verify", "recovery-keys/ack"} {
			api.Post(setupAPIBase+"/totp/"+action, handler.ServerAdminSetupTOTP(cfg, db, webAssets, action))
		}
		for _, action := range []string{"account", "token", "config", "security", "services", "complete"} {
			api.Post(setupAPIBase+"/"+action, handler.ServerAdminSetupAPIAction(cfg, db, action))
		}
		for _, page := range []struct {
			path string
			fn   http.HandlerFunc
		}{{"/server/about", pages.About()}, {"/server/privacy", pages.Privacy()}, {"/server/terms", pages.Terms()}, {"/server/help", pages.Help()}} {
			jsonPage := pages.JSONPage(page.fn)
			api.Get(page.path, jsonPage)
			api.Head(page.path, handler.HeadOnly(jsonPage))
		}
		contactAPI := handler.ContactPage(cfg, db, webAssets, true)
		api.Get("/server/contact", contactAPI)
		api.Head("/server/contact", handler.HeadOnly(contactAPI))
		api.Post("/server/contact", contactAPI)
		securityAPI := pages.SecurityAPI()
		api.Get("/server/security", securityAPI)
		api.Head("/server/security", handler.HeadOnly(securityAPI))
		securityPolicyAPI := pages.SecurityPolicyAPI()
		api.Get("/server/security/policy", securityPolicyAPI)
		api.Head("/server/security/policy", handler.HeadOnly(securityPolicyAPI))
		securityThanksAPI := pages.SecurityThanksAPI()
		api.Get("/server/security/thanks", securityThanksAPI)
		api.Head("/server/security/thanks", handler.HeadOnly(securityThanksAPI))
		dpoAPI := handler.DPOPage(cfg, webAssets, true)
		api.Get("/server/dpo", dpoAPI)
		api.Head("/server/dpo", handler.HeadOnly(dpoAPI))
		api.With(appmiddleware.OptionalAuth(cfg, db, exporter)).Get("/support/docs", handler.SupportArticles(cfg, db))
		api.With(appmiddleware.OptionalAuth(cfg, db, exporter)).Get("/support/docs/{id}", handler.SupportArticleByID(db))
		api.Get("/support/chat/status", handler.SupportChatStatus(cfg, db))
		api.Get("/search", pages.SearchAPI)
		api.Post("/support/guest-tickets", handler.CreateGuestSupportTicket(cfg, db))
		api.Get("/support/verify", handler.VerifyGuestSupportTicket(cfg, db))
		api.Head("/support/verify", handler.HeadOnly(handler.VerifyGuestSupportTicket(cfg, db)))
		api.Post("/support/verify", handler.ReplyToGuestSupportTicket(cfg, db))
		registerAPIAuthRoutes(api, cfg, db, exporter)
		api.Get("/cli/binaries/{filename}", handler.CLIBinaryAPI(cfg))
		api.Get("/server/auth/check", handler.TokenCheck(cfg, db))
		clusterJoin := "/server/" + cfg.Server.AdminPath + "/nodes/join"
		api.Post(clusterJoin, handler.AdminNodesAPI(cfg, db, "join"))
		reportsAPI := handler.PublicReportsAPI(cfg)
		for _, name := range []string{"csp", "nel", "deprecation", "intervention", "crash", "error", "default"} {
			api.Post("/server/reports/"+name, reportsAPI)
		}
		api.Post("/server/reports/{name}", reportsAPI)
		api.Get("/server/preferences", handler.GuestPreferencesAPI(cfg))
		api.Head("/server/preferences", handler.HeadOnly(handler.GuestPreferencesAPI(cfg)))
		api.Get("/server/preferences/sync", handler.GuestPreferencesSyncAPI(cfg))
		api.Head("/server/preferences/sync", handler.HeadOnly(handler.GuestPreferencesSyncAPI(cfg)))
		api.Get("/server/preferences/sync/import", handler.GuestPreferencesSyncImportAPI(cfg))
		api.Post("/server/preferences", handler.GuestPreferencesSaveAPI(cfg))
		publicUserProfileAPI := handler.PublicUserProfile(cfg, db, webAssets, true)
		api.With(pageAuth).Get("/users/{username}", publicUserProfileAPI)
		api.With(pageAuth).Head("/users/{username}", handler.HeadOnly(publicUserProfileAPI))
		publicOrganizationProfileAPI := handler.PublicOrganizationProfile(cfg, db, webAssets, true)
		api.With(pageAuth).Get("/orgs/{slug}", publicOrganizationProfileAPI)
		api.With(pageAuth).Head("/orgs/{slug}", handler.HeadOnly(publicOrganizationProfileAPI))
		publicOrganizationMembers := handler.PublicOrganizationMembers(db)
		api.With(pageAuth).Get("/orgs/{slug}/members", publicOrganizationMembers)
		api.With(pageAuth).Head("/orgs/{slug}/members", handler.HeadOnly(publicOrganizationMembers))
		organizationAvatarAPI := handler.OrganizationAvatarAPI(db, store)
		api.With(pageAuth).Get("/orgs/{slug}/avatar", organizationAvatarAPI)
		api.With(pageAuth).Head("/orgs/{slug}/avatar", handler.HeadOnly(organizationAvatarAPI))
		api.(*route.Registrar).WithAuth("operator").Group(func(api chi.Router) {
			api.Use(appmiddleware.AdminAuthenticate(cfg, db))
			api.Use(appmiddleware.RequireServerAdmin)
			api.Get("/server/cluster/identity", handler.ClusterIdentityAPI(cfg, db))
			base := "/server/" + cfg.Server.AdminPath
			replicationRulesAPI := handler.AdminReplicationRulesAPI(db)
			api.Get(base+"/replication-rules", replicationRulesAPI)
			api.Post(base+"/replication-rules", replicationRulesAPI)
			api.Patch(base+"/replication-rules/{id}", replicationRulesAPI)
			api.Delete(base+"/replication-rules/{id}", replicationRulesAPI)
			api.Post(base+"/global-images/{image}/promotions", handler.PromoteGlobalImage(db, store))
			api.Get(base+"/settings", handler.AdminServerSettingsAPI(cfg))
			api.Patch(base+"/settings", handler.AdminServerSettingsAPI(cfg))
			api.Get(base+"/network", handler.AdminNetworkAPI(cfg))
			api.Patch(base+"/network", handler.AdminNetworkAPI(cfg))
			nodesPath := base + "/nodes"
			clusterRemoval := &clusterBootstrapApplier{maintenance: maintenanceState}
			nodesAPI := func(action string) http.HandlerFunc {
				return handler.AdminNodesAPI(cfg, db, action, clusterRemoval)
			}
			api.Get(nodesPath, nodesAPI("list"))
			api.Post(nodesPath+"/tokens", nodesAPI("tokens"))
			api.Post(nodesPath+"/leave", nodesAPI("leave"))
			api.Get(nodesPath+"/settings", nodesAPI("settings"))
			api.Patch(nodesPath+"/settings", nodesAPI("settings"))
			api.Put(nodesPath+"/api-key", handler.ClusterAPIKeyAPI(db, "set"))
			api.Delete(nodesPath+"/api-key", handler.ClusterAPIKeyAPI(db, "remove"))
			api.Get(nodesPath+"/{node}", nodesAPI("detail"))
			rolesAPI := handler.AdminServerRolesAPI(db)
			api.Get(base+"/roles", rolesAPI)
			api.Post(base+"/roles", rolesAPI)
			api.Get(base+"/roles/{id}", rolesAPI)
			api.Patch(base+"/roles/{id}", rolesAPI)
			api.Delete(base+"/roles/{id}", rolesAPI)
			api.Get(base+"/security/blocked-ips", handler.AdminBlockedIPsAPI(db, "list"))
			api.Post(base+"/security/blocked-ips", handler.AdminBlockedIPsAPI(db, "create"))
			api.Post(base+"/security/blocked-ips/bulk", handler.AdminBlockedIPsAPI(db, "bulk"))
			api.Get(base+"/security/blocked-ips/export", handler.AdminBlockedIPsAPI(db, "export"))
			api.Delete(base+"/security/blocked-ips/expired", handler.AdminBlockedIPsAPI(db, "expired"))
			api.Get(base+"/security/blocked-ips/{ip}", handler.AdminBlockedIPsAPI(db, "detail"))
			api.Patch(base+"/security/blocked-ips/{ip}", handler.AdminBlockedIPsAPI(db, "patch"))
			api.Delete(base+"/security/blocked-ips/{ip}", handler.AdminBlockedIPsAPI(db, "delete"))
			api.Get(base+"/security/allowlist", handler.AdminAllowlistAPI(db, "list"))
			api.Post(base+"/security/allowlist", handler.AdminAllowlistAPI(db, "create"))
			api.Get(base+"/security/allowlist/check/{ip}", handler.AdminAllowlistCheckAPI(db))
			api.Delete(base+"/security/allowlist/{id}", handler.AdminAllowlistAPI(db, "delete"))
			lockedAccountsAPI := handler.AdminLockedAccountsAPI(db)
			api.Get(base+"/security/locked-accounts", lockedAccountsAPI)
			api.Delete(base+"/security/locked-accounts/{kind}/{id}", lockedAccountsAPI)
			blocklistsPath := base + "/network/blocklists"
			api.Get(blocklistsPath, handler.AdminBlocklistsAPI(cfg, blocklistManager, "list"))
			api.Patch(blocklistsPath, handler.AdminBlocklistsAPI(cfg, blocklistManager, "settings"))
			api.Post(blocklistsPath+"/sources", handler.AdminBlocklistsAPI(cfg, blocklistManager, "source-create"))
			api.Patch(blocklistsPath+"/sources/{id}", handler.AdminBlocklistsAPI(cfg, blocklistManager, "source-update"))
			api.Delete(blocklistsPath+"/sources/{id}", handler.AdminBlocklistsAPI(cfg, blocklistManager, "source-delete"))
			api.Post(blocklistsPath+"/update", handler.AdminBlocklistsAPI(cfg, blocklistManager, "update"))
			api.Post(blocklistsPath+"/update/{name}", handler.AdminBlocklistsAPI(cfg, blocklistManager, "update-source"))
			api.Get(blocklistsPath+"/stats", handler.AdminBlocklistsAPI(cfg, blocklistManager, "stats"))
			api.Get(blocklistsPath+"/check/{ip}", handler.AdminBlocklistsAPI(cfg, blocklistManager, "check"))
			geoipPath := base + "/network/geoip"
			geoipSettingsAPI := handler.AdminGeoIPAPI(cfg, geoipManager, "settings")
			api.Get(geoipPath, geoipSettingsAPI)
			api.Patch(geoipPath, geoipSettingsAPI)
			api.Post(geoipPath+"/update", handler.AdminGeoIPAPI(cfg, geoipManager, "update", func(taskCtx context.Context) error {
				return sched.RunTaskNow("geoip_update")
			}))
			api.Get(base+"/admins/count", handler.AdminCountAPI(db))
			api.Post(base+"/admins/invite", handler.AdminServerInviteAPI(cfg, db))
			adminInvitesAPI := handler.AdminServerInvitesAPI(db)
			api.Get(base+"/admins/invites", adminInvitesAPI)
			api.Delete(base+"/admins/invites/{id}", adminInvitesAPI)
			api.Delete(base+"/admins/{username}", handler.AdminDeleteAPI(db))
			api.Post(base+"/admins/{username}/disable", handler.AdminLifecycleAPI(db, false))
			api.Post(base+"/admins/{username}/enable", handler.AdminLifecycleAPI(db, true))
			if cfg.Users.Enabled {
				userInvites := base + "/users/invites"
				userInvitesAPI := handler.AdminUserInvitesAPI(cfg, db)
				api.Get(userInvites, userInvitesAPI)
				api.Post(userInvites, userInvitesAPI)
				api.Get(userInvites+"/{id}", userInvitesAPI)
				api.Delete(userInvites+"/{id}", userInvitesAPI)
			}
			api.Get(base+"/logs", handler.AdminLogsListAPI(cfg, db))
			api.Get(base+"/logs/{type}", handler.AdminLogsEntriesAPI(cfg, db))
			api.Get(base+"/logs/{type}/download", handler.AdminLogsDownloadAPI(cfg, db))
			api.Delete(base+"/logs/{type}", handler.AdminLogsDeleteAPI(cfg, db))
			adminNotifications := base + "/{username}/notifications"
			adminNotificationPreferences := adminNotifications + "/preferences"
			api.Get(base+"/{username}/preferences", handler.AdminPreferencesAPI(db))
			api.Patch(base+"/{username}/preferences", handler.AdminPreferencesAPI(db))
			api.Get(adminNotifications+"/ws", handler.AdminNotificationWebSocket(db, true, cfg))
			api.Get(adminNotifications, handler.AdminNotificationsAPI(db, "list"))
			api.Head(adminNotifications, handler.HeadOnly(handler.AdminNotificationsAPI(db, "list")))
			api.Post(adminNotifications+"/{notification_id}/read", handler.AdminNotificationsAPI(db, "read"))
			api.Post(adminNotifications+"/read-all", handler.AdminNotificationsAPI(db, "read-all"))
			api.Delete(adminNotifications, handler.AdminNotificationsAPI(db, "clear"))
			api.Get(adminNotificationPreferences, handler.AdminNotificationPreferencesAPI(db))
			api.Patch(adminNotificationPreferences, handler.AdminNotificationPreferencesAPI(db))
			brandingSettingsAPI := handler.AdminAreaSettingsAPI(cfg, "branding")
			api.Get(base+"/branding", brandingSettingsAPI)
			api.Patch(base+"/branding", brandingSettingsAPI)
			privacySettingsAPI := handler.AdminAreaSettingsAPI(cfg, "privacy")
			api.Get(base+"/privacy", privacySettingsAPI)
			api.Patch(base+"/privacy", privacySettingsAPI)
			notificationPolicyAPI := handler.AdminNotificationPolicyAPI(cfg)
			api.Get(base+"/notifications", notificationPolicyAPI)
			api.Patch(base+"/notifications", notificationPolicyAPI)
			updateSettingsAPI := handler.AdminAreaSettingsAPI(cfg, "updates")
			api.Get(base+"/updates", updateSettingsAPI)
			api.Head(base+"/updates", handler.HeadOnly(updateSettingsAPI))
			api.Patch(base+"/updates", updateSettingsAPI)
			for _, action := range []string{"check", "apply", "dismiss"} {
				api.Post(base+"/updates/"+action, handler.AdminUpdateActionsAPI(cfg, db, action, updateActions.check, updateActions.apply, updateActions.restart))
			}
			api.Post(base+"/restart", handler.AdminUpdateActionsAPI(cfg, db, "restart", updateActions.check, updateActions.apply, updateActions.restart))
			api.Get(base+"/storage", handler.AdminStorageAPI(db))
			api.Head(base+"/storage", handler.HeadOnly(handler.AdminStorageAPI(db)))
			api.Post(base+"/storage/garbage-collections", handler.AdminStorageGarbageCollectionAPI(db))
			api.Get(base+"/email", handler.AdminEmailAPI(cfg, db))
			api.Patch(base+"/email", handler.AdminEmailAPI(cfg, db))
			api.Post(base+"/email/test", handler.AdminEmailTestAPI(cfg, db))
			metricsSettingsAPI := handler.AdminMetricsSettingsAPI(cfg)
			api.Get(base+"/metrics", metricsSettingsAPI)
			api.Head(base+"/metrics", handler.HeadOnly(metricsSettingsAPI))
			api.Patch(base+"/metrics", metricsSettingsAPI)
			urlDetectionSettingsAPI := handler.AdminURLDetectionSettingsAPI(cfg, db)
			api.Get(base+"/url/settings", urlDetectionSettingsAPI)
			api.Head(base+"/url/settings", handler.HeadOnly(urlDetectionSettingsAPI))
			api.Patch(base+"/url/settings", urlDetectionSettingsAPI)
			api.Get(base+"/ssl", handler.AdminSSLAPI(cfg, db, acmeProvider))
			api.Patch(base+"/ssl", handler.AdminSSLAPI(cfg, db, acmeProvider))
			api.Get(base+"/ssl/dns-credentials", handler.AdminDNSCredentialsAPI(cfg, db, acmeProvider))
			api.Patch(base+"/ssl/dns-credentials", handler.AdminDNSCredentialsAPI(cfg, db, acmeProvider))
			api.Post(base+"/ssl/renew", handler.AdminSSLRenewalAPI(db, acmeProvider, cfg))
			schedulerPath := base + "/scheduler"
			api.Get(schedulerPath, handler.ListSchedulerTasks(sched))
			api.Get(base+"/scheduled-tasks", handler.ListSchedulerTasks(sched))
			api.Get(schedulerPath+"/{id}", handler.GetSchedulerTask(db, sched))
			api.Get(schedulerPath+"/{id}/history", handler.SchedulerTaskHistory(db, sched))
			api.Patch(schedulerPath+"/{id}", handler.PatchSchedulerTask(sched))
			api.Post(schedulerPath+"/{id}/run", handler.RunSchedulerTask(sched))
			api.Post(schedulerPath+"/{id}/enable", handler.SetSchedulerTaskEnabled(sched, true))
			api.Post(schedulerPath+"/{id}/disable", handler.SetSchedulerTaskEnabled(sched, false))
			adminSecurity := base + "/{username}/profile/security"
			api.Get(adminSecurity, handler.AdminPasskeyManagement(cfg, db, "status"))
			api.Post(adminSecurity+"/totp/setup", handler.AdminTOTPManagement(db, "start"))
			api.Post(adminSecurity+"/totp/verify", handler.AdminTOTPManagement(db, "verify"))
			api.Post(adminSecurity+"/recovery-keys/ack", handler.AdminTOTPManagement(db, "ack"))
			api.Post(adminSecurity+"/totp/disable", handler.AdminTOTPManagement(db, "disable"))
			api.Post(adminSecurity+"/totp/recovery-keys", handler.AdminTOTPManagement(db, "regenerate"))
			api.Post(adminSecurity+"/passkey/setup", handler.AdminPasskeyManagement(cfg, db, "start"))
			api.Post(adminSecurity+"/passkey/register", handler.AdminPasskeyManagement(cfg, db, "complete"))
			api.Patch(adminSecurity+"/passkey/{id}", handler.AdminPasskeyManagement(cfg, db, "rename"))
			api.Delete(adminSecurity+"/passkey/{id}", handler.AdminPasskeyManagement(cfg, db, "revoke"))
			torAdmin := base + "/network/tor"
			api.Get(torAdmin, handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "status"))
			api.Patch(torAdmin, handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "update"))
			api.Post(torAdmin+"/validate", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "validate"))
			api.Post(torAdmin+"/restart", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "restart"))
			api.Post(torAdmin+"/regenerate", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "regenerate"))
			api.Get(torAdmin+"/vanity", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "vanity-status"))
			api.Post(torAdmin+"/vanity", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "vanity-start"))
			api.Delete(torAdmin+"/vanity", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "vanity-cancel"))
			api.Post(torAdmin+"/vanity/apply", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "vanity-apply"))
			api.Post(torAdmin+"/import", handler.AdminOverlayAPI(cfg, overlayRuntime, "tor", "import"))
			i2pAdmin := base + "/network/i2p"
			api.Get(i2pAdmin, handler.AdminOverlayAPI(cfg, overlayRuntime, "i2p", "status"))
			api.Patch(i2pAdmin, handler.AdminOverlayAPI(cfg, overlayRuntime, "i2p", "update"))
			api.Post(i2pAdmin+"/validate", handler.AdminOverlayAPI(cfg, overlayRuntime, "i2p", "validate"))
			api.Post(i2pAdmin+"/restart", handler.AdminOverlayAPI(cfg, overlayRuntime, "i2p", "restart"))
			api.Post(i2pAdmin+"/regenerate", handler.AdminOverlayAPI(cfg, overlayRuntime, "i2p", "regenerate"))
			api.Get(base+"/users", handler.AdminListUsers(db))
			api.Post(base+"/users", handler.AdminCreateUser(cfg, db))
			api.Get(base+"/moderation/users", handler.AdminListUsers(db))
			api.Post(base+"/moderation/users/{id}/password-reset", handler.AdminModerationPasswordResetAPI(cfg, db))
			api.Put(base+"/moderation/users/{id}/role", handler.AdminAssignUserRoleAPI(db))
			api.Get(base+"/moderation/users/{id}", handler.AdminModerateUser(cfg, db))
			api.Delete(base+"/moderation/users/{id}", handler.AdminModerateUser(cfg, db))
			api.Post(base+"/moderation/users/{id}/disable", handler.AdminUserAccess(cfg, db, false))
			api.Post(base+"/moderation/users/{id}/enable", handler.AdminUserAccess(cfg, db, true))
			api.Post(base+"/moderation/users/{id}/sessions/revoke", handler.AdminRevokeUserSessions(cfg, db))
			if cfg.Organizations.Enabled {
				moderatedOrgs := base + "/moderation/orgs"
				api.Get(moderatedOrgs, handler.AdminModeratedOrganizations(db))
				api.Post(moderatedOrgs, handler.AdminCreateOrganization(cfg, db))
				api.Get(moderatedOrgs+"/{slug}", handler.AdminModeratedOrganization(db))
				api.Delete(moderatedOrgs+"/{slug}", handler.AdminDeleteOrganization(db))
				api.Post(moderatedOrgs+"/{slug}/disable", handler.AdminSetOrganizationStatus(db, false))
				api.Post(moderatedOrgs+"/{slug}/enable", handler.AdminSetOrganizationStatus(db, true))
				api.Get(moderatedOrgs+"/invites", handler.AdminOrganizationCreationCodes(cfg, db))
				api.Post(moderatedOrgs+"/invites", handler.AdminIssueOrganizationCreationCode(cfg, db))
				api.Delete(moderatedOrgs+"/invites/{invite_id}", handler.AdminRevokeOrganizationCreationCode(db))
			}
			var adminHealth handler.HealthRuntimeProvider
			if len(healthProviders) > 0 {
				adminHealth = healthProviders[0]
			}
			api.Get(base+"/status", handler.AdminServerStatus(cfg.Version, startedAt, db, adminHealth))
			api.Get(base+"/stats", handler.AdminServerStats(cfg, db, stats))
			api.Get(base+"/security/auth", handler.AdminAuthSettingsAPI(cfg))
			api.Patch(base+"/security/auth", handler.AdminAuthSettingsAPI(cfg))
			securitySettingsAPI := handler.AdminSecuritySettingsAPI(cfg)
			api.Get(base+"/security/settings", securitySettingsAPI)
			api.Head(base+"/security/settings", handler.HeadOnly(securitySettingsAPI))
			api.Patch(base+"/security/settings", securitySettingsAPI)
			rateLimitAPI := handler.AdminRateLimitAPI(cfg)
			api.Get(base+"/security/ratelimit", rateLimitAPI)
			api.Head(base+"/security/ratelimit", handler.HeadOnly(rateLimitAPI))
			api.Patch(base+"/security/ratelimit", rateLimitAPI)
			for _, family := range []string{"oidc", "ldap", "saml"} {
				providers := base + "/security/auth/" + family + "/providers"
				api.Get(providers, handler.AdminAuthProvidersAPI(cfg, family, "list", db))
				api.Post(providers, handler.AdminAuthProvidersAPI(cfg, family, "create", db))
				api.Get(providers+"/{provider}", handler.AdminAuthProvidersAPI(cfg, family, "get", db))
				api.Patch(providers+"/{provider}", handler.AdminAuthProvidersAPI(cfg, family, "update", db))
				api.Delete(providers+"/{provider}", handler.AdminAuthProvidersAPI(cfg, family, "delete", db))
				api.Post(providers+"/{provider}/test", handler.AdminAuthProvidersAPI(cfg, family, "test", db))
				if family == "saml" {
					api.Get(providers+"/{provider}/metadata", handler.AdminAuthProvidersAPI(cfg, family, "metadata", db))
					api.Post(providers+"/{provider}/certificate", handler.AdminAuthProvidersAPI(cfg, family, "certificate", db))
				}
			}
			adminTokens := base + "/security/tokens"
			api.Get(adminTokens, handler.ListAdminTokens(db))
			api.Delete(adminTokens+"/{id}", handler.DeleteAdminToken(db))
			api.Post(adminTokens+"/{id}/rotate", handler.RotateAdminToken(db))
			securityReports := base + "/security/reports"
			api.Get(securityReports, handler.SecurityReportAdminAPI(cfg, db))
			api.Get(securityReports+"/{tracking_id}", handler.SecurityReportAdminAPI(cfg, db))
			api.Patch(securityReports+"/{tracking_id}", handler.SecurityReportAdminAPI(cfg, db))
			securityPolicy := base + "/security/policy"
			api.Get(securityPolicy, handler.SecurityPolicyAdminAPI(cfg, db))
			api.Head(securityPolicy, handler.HeadOnly(handler.SecurityPolicyAdminAPI(cfg, db)))
			api.Put(securityPolicy, handler.SecurityPolicyAdminAPI(cfg, db))
			api.Delete(securityPolicy, handler.SecurityPolicyAdminAPI(cfg, db))
			backup := base + "/backup"
			api.Get(backup+"/settings", handler.AdminBackupSettingsAPI(cfg, db, sched))
			api.Patch(backup+"/settings", handler.AdminBackupSettingsAPI(cfg, db, sched))
			api.Get(backup, handler.AdminBackupListAPI(db))
			api.Post(backup, handler.AdminBackupCreateAPI(cfg, db))
			api.Get(backup+"/{id}", handler.AdminBackupItemAPI(cfg, db))
			api.Delete(backup+"/{id}", handler.AdminBackupItemAPI(cfg, db))
			api.Get(backup+"/{id}/download", handler.AdminBackupDownloadAPI(cfg, db))
			api.Post(backup+"/test", handler.AdminBackupTestAPI(cfg))
			api.Post(backup+"/restore", handler.AdminBackupRestoreAPI(cfg, db))
			compliance := base + "/compliance"
			api.Get(compliance, handler.AdminComplianceStatusAPI(cfg, db))
			api.Get(compliance+"/standards", handler.AdminComplianceStandardsAPI(cfg, db))
			api.Patch(compliance+"/standards", handler.AdminComplianceStandardsAPI(cfg, db))
			api.Post(compliance+"/report", handler.AdminComplianceReportAPI(cfg, db))
			api.Get(compliance+"/report/{report_id}", handler.AdminComplianceReportByIDAPI(db))
			api.Get(compliance+"/audit", handler.AdminComplianceAuditAPI(db))
			api.Get(compliance+"/breaches", handler.AdminComplianceBreachesAPI(cfg, db))
			api.Post(compliance+"/breaches", handler.AdminComplianceBreachesAPI(cfg, db))
			api.Get(compliance+"/breaches/{breach_id}", handler.AdminComplianceBreachAPI(db))
			api.Patch(compliance+"/breaches/{breach_id}", handler.AdminComplianceBreachAPI(db))
			for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
				api.Post(compliance+"/breaches/{breach_id}/"+action, handler.AdminComplianceBreachActionAPI(db))
			}
			api.Get(compliance+"/breaches/{breach_id}/affected", handler.AdminComplianceBreachAffectedAPI(db))
			api.Get(compliance+"/breaches/{breach_id}/timeline", handler.AdminComplianceBreachTimelineAPI(db))
			api.Get(compliance+"/breaches/{breach_id}/report", handler.AdminComplianceBreachReportAPI(cfg, db))
			webhooks := base + "/webhooks"
			api.Get(webhooks, handler.AdminWebhooksAPI(db, "list"))
			api.Post(webhooks, handler.AdminWebhooksAPI(db, "create"))
			api.Patch(webhooks+"/{id}", handler.AdminWebhooksAPI(db, "update"))
			api.Delete(webhooks+"/{id}", handler.AdminWebhooksAPI(db, "delete"))
			emailTemplates := base + "/email/templates"
			api.Get(emailTemplates, handler.AdminEmailTemplatesAPI(cfg, db, "list"))
			api.Get(emailTemplates+"/{name}", handler.AdminEmailTemplatesAPI(cfg, db, "get"))
			api.Put(emailTemplates+"/{name}", handler.AdminEmailTemplatesAPI(cfg, db, "update"))
			for _, action := range []string{"reset", "preview", "test"} {
				api.Post(emailTemplates+"/{name}/"+action, handler.AdminEmailTemplatesAPI(cfg, db, action))
			}
			api.Get(base+"/announcements", handler.AdminAnnouncementsAPI(cfg, db))
			api.Patch(base+"/announcements", handler.AdminAnnouncementsAPI(cfg, db))
			api.Get(base+"/footer", handler.AdminFooterAPI(cfg, db))
			api.Patch(base+"/footer", handler.AdminFooterAPI(cfg, db))
			for path, section := range map[string]string{
				"/web": "web", "/web/robots": "robots", "/web/security": "security", "/web/well-known": "well-known",
			} {
				webSettings := handler.AdminWebSettingsAPI(cfg, db, section)
				api.Get(base+path, webSettings)
				api.Patch(base+path, webSettings)
			}
			api.Get(base+"/web/robots/preview", handler.AdminRobotsPreviewAPI(cfg, db))
			api.Get(base+"/web/security/preview", handler.AdminSecurityTxtPreviewAPI(cfg, db))
			api.Get(base+"/web/well-known/preview/{name}", handler.AdminWellKnownPreviewAPI(cfg, db))
			pagesAPI := handler.AdminPagesAPI(cfg, db)
			api.Get(base+"/pages", pagesAPI)
			for _, page := range []string{"about", "privacy", "contact", "help", "terms"} {
				api.Get(base+"/pages/"+page, pagesAPI)
				api.Patch(base+"/pages/"+page, pagesAPI)
			}
			api.Delete(base+"/pages/{page}", pagesAPI)
			api.Post(base+"/pages/{page}/preview", handler.AdminPagePreviewAPI(cfg, db))
			profileToken := base + "/{username}/profile/token"
			adminProfile := base + "/{username}/profile"
			api.Get(adminProfile, handler.AdminProfileAPI(cfg, db))
			api.Patch(adminProfile, handler.AdminProfileAPI(cfg, db))
			api.Post(adminProfile+"/password", handler.AdminProfileAPI(cfg, db))
			api.Get(profileToken, handler.AdminProfileToken(db))
			api.Post(profileToken, handler.AdminProfileToken(db))
			adminSessions := base + "/{admin_username}/profile/security/sessions"
			api.Get(adminSessions, handler.AdminUserSessionsAPI(db, false))
			api.Delete(adminSessions+"/{id}", handler.AdminUserSessionsAPI(db, true))
		})
		api.(*route.Registrar).WithAuth("bearer").Group(func(api chi.Router) {
			api.Use(appmiddleware.Authenticate(cfg, db, exporter))
			api.Use(appmiddleware.RequireUserPermission(db))
			api.Post("/server/auth/logout", handler.AuthLogoutAPI(db))
			api.Get("/notifications", handler.UserNotificationsAPI(db, "list"))
			api.Patch("/notifications/{id}", handler.UserNotificationsAPI(db, "read"))
			api.Patch("/users/me/notification-preferences", handler.UserNotificationPreferencesAPI(db))
			api.Post("/users/data/export", handler.UserPrivacyDataAPI(cfg, db, "request-export"))
			api.Get("/users/data/export/{export_id}", handler.UserPrivacyDataAPI(cfg, db, "download-export"))
			api.Get("/users/data/requests/{request_id}", handler.UserPrivacyDataAPI(cfg, db, "request-status"))
			api.Post("/users/data/delete", handler.UserPrivacyDataAPI(cfg, db, "request-delete"))
			api.Post("/users/data/delete/{request_id}/cancel", handler.UserPrivacyDataAPI(cfg, db, "cancel-delete"))
			api.Get("/users/consents", handler.UserConsentsAPI(cfg, db, "get"))
			api.Patch("/users/consents", handler.UserConsentsAPI(cfg, db, "patch"))
			api.Post("/users/consents/import", handler.UserConsentsAPI(cfg, db, "import"))
			api.Get("/users/notifications/ws", handler.UserNotificationWebSocket(db, true, cfg))
			api.Get("/users/notifications", handler.UserNotificationsAPI(db, "list"))
			api.Head("/users/notifications", handler.HeadOnly(handler.UserNotificationsAPI(db, "list")))
			api.Post("/users/notifications/{notification_id}/read", handler.UserNotificationsAPI(db, "read"))
			api.Post("/users/notifications/read-all", handler.UserNotificationsAPI(db, "read-all"))
			api.Delete("/users/notifications", handler.UserNotificationsAPI(db, "clear"))
			api.Get("/users/avatar", handler.UserAvatarAPI(db, store))
			api.Head("/users/avatar", handler.HeadOnly(handler.UserAvatarAPI(db, store)))
			api.Post("/users/avatar", handler.UserAvatarAPI(db, store))
			api.Patch("/users/avatar", handler.UserAvatarAPI(db, store))
			api.Delete("/users/avatar", handler.UserAvatarAPI(db, store))
			if cfg.Organizations.Enabled {
				api.Get("/orgs/{slug}/security/audit", handler.ListOrganizationAudit(db))
				api.Head("/orgs/{slug}/security/audit", handler.HeadOnly(handler.ListOrganizationAudit(db)))
				api.Get("/orgs/{slug}/security/audit/retention", handler.GetOrganizationAuditRetention(db))
				api.Head("/orgs/{slug}/security/audit/retention", handler.HeadOnly(handler.GetOrganizationAuditRetention(db)))
				api.Patch("/orgs/{slug}/security/audit/retention", handler.UpdateOrganizationAuditRetention(db))
				api.Post("/orgs/{slug}/security/audit/export", handler.RequestOrganizationAuditExport(cfg, db))
				api.Get("/orgs/{slug}/security/audit/export/{export_id}", handler.DownloadOrganizationAuditExport(cfg, db))
				api.Head("/orgs/{slug}/security/audit/export/{export_id}", handler.HeadOnly(handler.DownloadOrganizationAuditExport(cfg, db)))
				api.Post("/orgs/{slug}/avatar", organizationAvatarAPI)
				api.Patch("/orgs/{slug}/avatar", organizationAvatarAPI)
				api.Delete("/orgs/{slug}/avatar", organizationAvatarAPI)
				api.Post("/orgs/{slug}/transfer", handler.TransferOrganizationOwnership(db))
				api.Get("/orgs", handler.ListOrganizations(db))
				api.Post("/orgs", handler.CreateOrganization(db, cfg))
				api.Patch("/orgs/{slug}", handler.UpdateOrganization(db))
				api.Delete("/orgs/{slug}", handler.DeleteOrganization(db))
				api.Get("/orgs/{slug}/settings", handler.GetOrganizationSettings(db))
				api.Patch("/orgs/{slug}/settings", handler.UpdateOrganizationSettings(db))
				api.Post("/orgs/{slug}/members", handler.AddOrgMember(db))
				api.Get("/orgs/{slug}/members/{member_id}", handler.GetOrganizationMember(db))
				api.Patch("/orgs/{slug}/members/{member_id}", handler.UpdateOrganizationMember(db))
				api.Delete("/orgs/{slug}/members/{member_id}", handler.RemoveOrganizationMember(db))
				api.Delete("/orgs/{slug}/members/me", handler.LeaveOrganization(db))
				api.Get("/orgs/{slug}/email", handler.GetOrganizationEmail(db))
				api.Put("/orgs/{slug}/email", handler.UpdateOrganizationEmail(cfg, db))
				api.Get("/orgs/{slug}/email/preferences", handler.GetOrganizationEmailPreferences(db))
				api.Put("/orgs/{slug}/email/preferences", handler.UpdateOrganizationEmailPreferences(db))
				api.Get("/orgs/{slug}/invites", handler.ListOrganizationInvites(db))
				api.Post("/orgs/{slug}/invites", handler.CreateOrganizationInvite(cfg, db))
				api.Delete("/orgs/{slug}/invites/{invite_id}", handler.RevokeOrganizationInvite(db))
				api.Post("/orgs/invite/accept/{token}", handler.AcceptOrganizationInvite(db))
				api.Get("/orgs/{slug}/tokens", handler.ListOrganizationTokens(db))
				api.Post("/orgs/{slug}/tokens", handler.CreateOrganizationToken(cfg, db))
				api.Get("/orgs/{slug}/tokens/{token_id}", handler.GetOrganizationToken(db))
				api.Delete("/orgs/{slug}/tokens/{token_id}", handler.RevokeOrganizationToken(db))
				api.Post("/orgs/{slug}/tokens/{token_id}/rotate", handler.RotateOrganizationToken(db))
				api.Get("/orgs/{slug}/security/sessions", handler.ListOrganizationSessions(db))
				api.Delete("/orgs/{slug}/security/sessions/{session_id}", handler.RevokeOrganizationSession(db))
			}
			userProfileAPI := handler.CurrentUserProfile(db)
			api.Get("/users", userProfileAPI)
			api.Head("/users", handler.HeadOnly(userProfileAPI))
			api.Patch("/users", handler.PatchCurrentUserProfile(cfg, db))
			userSettingsAPI := handler.UserSettingsAPI(cfg, db)
			api.Get("/users/settings", userSettingsAPI)
			api.Head("/users/settings", handler.HeadOnly(userSettingsAPI))
			api.Patch("/users/settings", userSettingsAPI)
			for _, resource := range []string{"privacy", "appearance"} {
				settingsResourceAPI := handler.UserSettingsResourceAPI(db, resource)
				api.Get("/users/settings/"+resource, settingsResourceAPI)
				api.Patch("/users/settings/"+resource, settingsResourceAPI)
			}
			api.Get("/users/notifications/preferences", handler.UserNotificationPreferencesAPI(db))
			api.Patch("/users/notifications/preferences", handler.UserNotificationPreferencesAPI(db))
			api.Get("/users/security/2fa", handler.UserTOTPManagement(db, "status"))
			api.Post("/users/security/2fa/start", handler.UserTOTPManagement(db, "start"))
			api.Post("/users/security/2fa/verify", handler.UserTOTPManagement(db, "verify"))
			api.Post("/users/security/recovery-keys/ack", handler.UserTOTPManagement(db, "ack"))
			api.Post("/users/security/2fa/disable", handler.UserTOTPManagement(db, "disable"))
			api.Get("/users/security/recovery", handler.UserTOTPManagement(db, "status"))
			api.Post("/users/security/recovery/regenerate", handler.UserTOTPManagement(db, "regenerate"))
			api.Post("/users/security/password", handler.ChangePassword(cfg, db))
			api.Get("/users/security", handler.UserSecuritySettingsAPI(cfg, db))
			api.Get("/users/security/sessions", handler.UserSessionsAPI(db, false))
			api.Delete("/users/security/sessions/{session_id}", handler.UserSessionsAPI(db, true))
			api.Get("/users/security/passkeys", handler.UserPasskeyManagement(cfg, db, "list"))
			api.Post("/users/security/passkeys/registration/start", handler.UserPasskeyManagement(cfg, db, "start"))
			api.Post("/users/security/passkeys/registration/complete", handler.UserPasskeyManagement(cfg, db, "complete"))
			api.Delete("/users/security/passkeys/{passkey_id}", handler.UserPasskeyManagement(cfg, db, "revoke"))
			api.Post("/users/reauthenticate/passkey/challenge", handler.UserPasskeyReauthChallenge(cfg, db))
			api.Post("/users/reauthenticate", handler.UserReauthenticate(cfg, db))
			api.Get("/images/{resource_type}/{image_id}/pull-stats", handler.ImagePullStatsAPI(db))
			api.Post("/images/{image}/stars", handler.ImageStarsAPI(db, false))
			api.Delete("/images/{image}/stars", handler.ImageStarsAPI(db, true))
			api.Get("/users/tokens", handler.ListTokens(db))
			api.Post("/users/tokens", handler.CreateToken(cfg, db))
			api.Get("/users/tokens/{token_id}", handler.GetToken(db))
			api.Delete("/users/tokens/{token_id}", handler.DeleteToken(db))
			api.Post("/users/tokens/{token_id}/rotate", handler.RotateToken(cfg, db))
			api.Post("/images/copies", handler.CopyIncusImage(db))
			api.Post("/images/manifest-indexes", handler.CreateManifestIndex(db, store))
			api.Get("/registries", handler.ListRegistries(db))
			api.Post("/registries", handler.CreateRegistry(db, store))
			api.Patch("/registries/{registry}", handler.UpdateRegistry(db))
			api.Delete("/registries/{registry}", handler.DeleteRegistry(db, store))
			api.Post("/registries/{registry}/repositories", handler.CreateRepository(db))
			api.Patch("/registries/{registry}/repositories/{repository}", handler.UpdateRepository(db))
			api.Delete("/registries/{registry}/repositories/{repository}", handler.DeleteRepository(db, store))
			api.Delete("/registries/{registry}/repositories/{repository}/tags/{tag}", handler.DeleteTag(db, store))
			api.Post("/registries/{registry}/repositories/{repository}/tags/{tag}/scans", handler.ScanTag(cfg, db, store))
			api.Get("/support/tickets", handler.ListTickets(db))
			api.Post("/support/tickets", handler.CreateTicket(cfg, db))
			api.Post("/support/tickets/drafts", handler.SaveTicketDraft(cfg, db, true))
			api.Put("/support/tickets/drafts/{id}", handler.SaveTicketDraft(cfg, db, false))
			api.Post("/support/tickets/{id}/submit", handler.SubmitTicketDraft(cfg, db))
			api.Get("/support/tickets/{id}", handler.GetTicket(db))
			api.Put("/support/tickets/{id}", handler.UpdateTicket(cfg, db))
			api.Delete("/support/tickets/{id}", handler.DeleteTicket(db))
			api.Post("/support/tickets/{id}/comments", handler.AddTicketComment(cfg, db))
			api.Put("/support/tickets/{id}/comments/{comment_id}", handler.EditTicketComment(db))
			api.Delete("/support/tickets/{id}/comments/{comment_id}", handler.DeleteTicketComment(db))
			api.Post("/support/tickets/{id}/assign", handler.AssignTicket(cfg, db))
			api.Post("/support/tickets/{id}/resolve", handler.ResolveTicket(cfg, db))
			api.Post("/support/tickets/{id}/close", handler.CloseTicket(cfg, db))
			api.Post("/support/tickets/{id}/reopen", handler.ReopenTicket(cfg, db))
			api.Post("/support/tickets/{id}/attachments", handler.UploadTicketAttachment(cfg, db, store))
			api.Get("/support/tickets/{id}/attachments/{attachment_id}", handler.DownloadTicketAttachment(db, store))
			api.Post("/support/bot/prescreen", handler.BotPrescreen(cfg))
			api.Post("/support/docs", handler.SaveSupportArticle(db, false))
			api.Put("/support/docs/{id}", handler.SaveSupportArticle(db, true))
			api.Delete("/support/docs/{id}", handler.ArchiveSupportArticle(db))
			api.Post("/support/chat/sessions", handler.StartSupportChat(cfg, db))
			api.Get("/support/chat/sessions/{id}", handler.SupportChatSessionHandler(cfg, db))
			api.Post("/support/chat/sessions/{id}/end", handler.EndSupportChat(cfg, db))
			api.Post("/support/chat/sessions/{id}/transfer", handler.TransferSupportChat(db))
			api.Get("/support/canned", handler.CannedResponseAPI(db, "list"))
			api.Post("/support/canned", handler.CannedResponseAPI(db, "create"))
			api.Put("/support/canned/{id}", handler.CannedResponseAPI(db, "update"))
			api.Delete("/support/canned/{id}", handler.CannedResponseAPI(db, "delete"))
			api.Get("/support/agents", handler.SupportAgentAPI(cfg, db, "list"))
			api.Put("/support/agents/me/status", handler.SupportAgentAPI(cfg, db, "status"))
			api.Put("/support/agents/me/mode", handler.SupportAgentAPI(cfg, db, "mode"))
			api.Get("/support/metrics", handler.SupportAgentAPI(cfg, db, "metrics"))
		})
		publicAPI := api.With(appmiddleware.OptionalAuth(cfg, db, exporter))
		publicAPI.Get("/registries/{registry}", handler.GetRegistry(db))
		publicAPI.Get("/registries/{registry}/repositories", handler.ListRepositories(db))
		publicAPI.With(contentRestriction).Get("/registries/{registry}/repositories/{repository}", handler.GetRepository(db))
		publicAPI.Get("/registries/{registry}/repositories/{repository}/tags", handler.ListTags(db))
		publicAPI.Get("/registries/{registry}/repositories/{repository}/tags/{tag}/scans", handler.GetScanResults(db))
		publicAPI.Get("/discovery/spotlight", pages.DiscoveryAPI("spotlight"))
		publicAPI.Get("/discovery/newest", pages.DiscoveryAPI("newest"))
		publicAPI.Get("/discovery/most-pulled", pages.DiscoveryAPI("most-pulled"))
	})
	routeRegistry.Add(r, route.Route{Method: http.MethodGet, Path: apiRoot, Kind: route.KindAPI, OperationID: "getApiRoot", Summary: "Public API discovery metadata", Response: handler.AutodiscoverData{}, Handler: autodiscover})
	r.Head(apiRoot, handler.HeadOnly(autodiscover))
	routeRegistry.Add(r, route.Route{Method: http.MethodGet, Path: apiRoot + "/", Kind: route.KindAPI, OperationID: "getApiRootSlash", Summary: "Redirect to the canonical API root", Handler: redirectAPIBase})
	r.Head(apiRoot+"/", handler.HeadOnly(redirectAPIBase))
	r.Get("/api/graphql", graphqlAPI)
	r.Post("/api/graphql", graphqlAPI)
	r.Get("/robots.txt", pages.Robots())
	r.Head("/robots.txt", handler.HeadOnly(pages.Robots()))
	r.Get("/sitemap.xml", pages.Sitemap())
	r.Head("/sitemap.xml", handler.HeadOnly(pages.Sitemap()))
	r.Get("/feed.xml", pages.FeedAtom())
	r.Head("/feed.xml", handler.HeadOnly(pages.FeedAtom()))
	r.Get("/rss.xml", pages.FeedRSS())
	r.Head("/rss.xml", handler.HeadOnly(pages.FeedRSS()))
	r.Get("/.well-known/security.txt", pages.SecurityTxt())
	r.Head("/.well-known/security.txt", handler.HeadOnly(pages.SecurityTxt()))
	r.Get("/.well-known/gpc.json", handler.GlobalPrivacyControlWellKnown(buildDate(cfg)))
	r.Head("/.well-known/gpc.json", handler.HeadOnly(handler.GlobalPrivacyControlWellKnown(buildDate(cfg))))
	llmsDiscovery := handler.LLMSDiscovery(pages, apiOperations)
	r.Head("/.well-known/llms.txt", handler.HeadOnly(llmsDiscovery))
	r.Get("/.well-known/llms.txt", llmsDiscovery)
	r.Get("/llms.txt", llmsDiscovery)
	r.Head("/llms.txt", handler.HeadOnly(llmsDiscovery))
	r.Route("/v2", func(v2 chi.Router) {
		v2.Use(appmiddleware.OptionalAuth(cfg, db, exporter))
		v2.Get("/", handler.RegistryVersion(cfg.Version))
		v2.Get("/{registry}/{repository}/manifests/{reference}", handler.GetManifest(db, store))
		v2.Put("/{registry}/{repository}/manifests/{reference}", handler.PutManifest(db, store))
		v2.Delete("/{registry}/{repository}/manifests/{reference}", handler.DeleteManifest(db, store))
		v2.Get("/{registry}/{repository}/blobs/{digest}", handler.GetBlob(db, store))
		v2.Delete("/{registry}/{repository}/blobs/{digest}", handler.DeleteBlob(db, store))
		v2.Post("/{registry}/{repository}/blobs/uploads/", handler.StartBlobUpload(db, store))
		v2.Get("/{registry}/{repository}/blobs/uploads/{uuid}", handler.GetBlobUploadStatus(db, store))
		v2.Patch("/{registry}/{repository}/blobs/uploads/{uuid}", handler.UploadBlobChunk(db, store))
		v2.Put("/{registry}/{repository}/blobs/uploads/{uuid}", handler.CompleteBlobUpload(db, store))
		v2.Delete("/{registry}/{repository}/blobs/uploads/{uuid}", handler.CancelBlobUpload(db, store))
		v2.Get("/{registry}/{repository}/tags/list", handler.ListTagsV2(db))
	})
	incusImages := handler.IncusImages(db, store)
	incusOperations := handler.IncusOperations(db)
	r.With(pageAuth).Get("/1.0", handler.IncusServerInfo(cfg.Version))
	r.With(pageAuth).Head("/1.0", handler.HeadOnly(handler.IncusServerInfo(cfg.Version)))
	r.With(pageAuth).Get("/1.0/images", incusImages)
	r.With(pageAuth).Head("/1.0/images", handler.HeadOnly(incusImages))
	r.With(pageAuth).Post("/1.0/images", incusImages)
	r.With(pageAuth).Get("/1.0/images/{fingerprint}", incusImages)
	r.With(pageAuth).Head("/1.0/images/{fingerprint}", handler.HeadOnly(incusImages))
	r.With(pageAuth).Delete("/1.0/images/{fingerprint}", incusImages)
	r.With(pageAuth).Get("/1.0/images/{fingerprint}/export", incusImages)
	r.With(pageAuth).Head("/1.0/images/{fingerprint}/export", handler.HeadOnly(incusImages))
	r.With(pageAuth).Get("/1.0/images/{fingerprint}/aliases", incusImages)
	r.With(pageAuth).Head("/1.0/images/{fingerprint}/aliases", handler.HeadOnly(incusImages))
	r.With(pageAuth).Post("/1.0/images/{fingerprint}/aliases", incusImages)
	r.With(pageAuth).Delete("/1.0/images/{fingerprint}/aliases/{name}", incusImages)
	r.With(pageAuth).Get("/1.0/operations/{uuid}", incusOperations)
	r.With(pageAuth).Head("/1.0/operations/{uuid}", handler.HeadOnly(incusOperations))
	r.With(pageAuth).Get("/1.0/operations/{uuid}/wait", incusOperations)
	r.With(pageAuth).Head("/1.0/operations/{uuid}/wait", handler.HeadOnly(incusOperations))
	r.Get("/streams/v1/index.json", handler.SimplestreamsIndex(db))
	r.Head("/streams/v1/index.json", handler.HeadOnly(handler.SimplestreamsIndex(db)))
	r.Get("/streams/v1/images.json", handler.SimplestreamsImages(db))
	r.Head("/streams/v1/images.json", handler.HeadOnly(handler.SimplestreamsImages(db)))
	r.Get("/streams/v1/images/{fingerprint}/{file}", handler.SimplestreamsImageFile(db, store))
	r.Head("/streams/v1/images/{fingerprint}/{file}", handler.HeadOnly(handler.SimplestreamsImageFile(db, store)))
	vanityProfilePage := handler.PublicVanityProfile(cfg, db, webAssets)
	r.With(pageAuth).Get("/{username}", vanityProfilePage)
	r.With(pageAuth).Head("/{username}", handler.HeadOnly(vanityProfilePage))
	openAPI := handler.OpenAPISpec(apiOperations, cfg.Application.Name+" API", cfg.Version, func(request *http.Request) string {
		return pages.BuildURL(request, "")
	})
	mcp := handler.MCPHandler(cfg, db, r, apiOperations)
	r.Get("/api/"+cfg.Server.APIVersion+"/server/swagger", openAPI)
	r.Head("/api/"+cfg.Server.APIVersion+"/server/swagger", handler.HeadOnly(openAPI))
	r.Get("/api/swagger", openAPI)
	r.Head("/api/swagger", handler.HeadOnly(openAPI))
	r.Post("/api/"+cfg.Server.APIVersion+"/server/mcp", mcp)
	r.Post("/api/mcp", mcp)
	r.Post("/mcp", mcp)
	mcpHelpPage := handler.MCPHelpPage(pages, cfg, apiOperations)
	r.With(pageAuth).Get("/server/help/mcp", mcpHelpPage)
	r.With(pageAuth).Head("/server/help/mcp", handler.HeadOnly(mcpHelpPage))
	r.Get("/api/"+cfg.Server.APIVersion+"/server/help/mcp", handler.MCPHelpAPI(pages, cfg, apiOperations))
	if err := routeRegistry.ValidatePageRoutes(); err != nil {
		return nil, fmt.Errorf("validate page registry: %w", err)
	}
	apiPrefix := "/api/" + cfg.Server.APIVersion
	contracts := []struct {
		path     string
		response any
		query    []route.Parameter
		enabled  bool
		public   bool
		auth     string
	}{
		{path: apiPrefix, response: handler.AutodiscoverData{}},
		{path: apiPrefix + "/server/healthz", response: handler.HealthDataContract{}, public: true},
		{path: apiPrefix + "/server/" + cfg.Server.AdminPath + "/url/settings", response: map[string]any{}},
		{path: apiPrefix + "/support/docs", response: []model.SupportArticle{}, public: true, query: []route.Parameter{{Name: "category", Type: "string", Description: "Filter articles by category."}, {Name: "q", Type: "string", Description: "Search article titles, tags, categories, and body text."}, {Name: "state", Type: "string", Description: "Filter article state for authorized support staff."}}},
		{path: apiPrefix + "/support/docs/{id}", response: handler.SupportArticleDetailResponse{}, public: true},
		{path: apiPrefix + "/support/chat/status", response: handler.SupportChatStatusResponse{}, public: true},
		{path: apiPrefix + "/support/verify", response: handler.GuestSupportVerificationResponse{}, auth: "bearer", query: []route.Parameter{{Name: "token", Type: "string", Description: "One-time guest ticket capability token; may be sent as a bearer token instead."}}},
		{path: apiPrefix + "/search", response: []handler.PublicImageContract{}, public: true, query: []route.Parameter{{Name: "q", Type: "string", Description: "Search public image names and descriptions."}, {Name: "type", Type: "string", Description: "Limit results to OCI or Incus images."}, {Name: "os", Type: "string", Description: "Filter by operating system."}, {Name: "architecture", Type: "string", Description: "Filter by architecture."}, {Name: "page", Type: "integer", Description: "One-based result page."}, {Name: "per_page", Type: "integer", Description: "Maximum results per page."}}},
		{path: apiPrefix + "/discovery/spotlight", response: []handler.PublicImageContract{}, public: true, query: []route.Parameter{{Name: "page", Type: "integer", Description: "One-based result page."}, {Name: "per_page", Type: "integer", Description: "Maximum results per page."}}},
		{path: apiPrefix + "/discovery/newest", response: []handler.PublicImageContract{}, public: true, query: []route.Parameter{{Name: "page", Type: "integer", Description: "One-based result page."}, {Name: "per_page", Type: "integer", Description: "Maximum results per page."}}},
		{path: apiPrefix + "/discovery/most-pulled", response: []handler.PublicImageContract{}, public: true, query: []route.Parameter{{Name: "page", Type: "integer", Description: "One-based result page."}, {Name: "per_page", Type: "integer", Description: "Maximum results per page."}}},
		{path: apiPrefix + "/images/{resource_type}/{image_id}/pull-stats", response: []handler.PullStatsBucket{}, query: []route.Parameter{{Name: "range", Type: "string", Description: "Time window: weekly or monthly."}}},
		{path: apiPrefix + "/users/data/export/{export_id}", response: map[string]any{}, enabled: cfg.Users.Enabled},
		{path: apiPrefix + "/users/data/requests/{request_id}", response: map[string]any{}, enabled: cfg.Users.Enabled},
		{path: apiPrefix + "/users/consents", response: map[string]any{}, enabled: cfg.Users.Enabled},
		{path: apiPrefix + "/users/{username}", response: handler.PublicUserProfileContract{}, enabled: cfg.Users.Enabled, public: true},
		{path: apiPrefix + "/orgs/{slug}", response: handler.PublicOrganizationProfileContract{}, enabled: cfg.Users.Enabled && cfg.Organizations.Enabled, public: true},
		{path: apiPrefix + "/orgs/{slug}/members", response: []handler.PublicOrganizationMemberResponse{}, enabled: cfg.Users.Enabled && cfg.Organizations.Enabled, public: true},
		{path: apiPrefix + "/registries", response: []model.Registry{}},
		{path: apiPrefix + "/registries/{registry}", response: model.Registry{}, public: true},
		{path: apiPrefix + "/registries/{registry}/repositories", response: []model.Repository{}, public: true},
		{path: apiPrefix + "/registries/{registry}/repositories/{repository}", response: model.Repository{}, public: true},
		{path: apiPrefix + "/registries/{registry}/repositories/{repository}/tags", response: []model.Tag{}, public: true},
		{path: apiPrefix + "/registries/{registry}/repositories/{repository}/tags/{tag}/scans", response: handler.ScanResultsResponse{}, public: true},
	}
	for _, contract := range contracts {
		if !contract.enabled && (strings.HasPrefix(contract.path, apiPrefix+"/users/") || strings.HasPrefix(contract.path, apiPrefix+"/orgs/")) {
			continue
		}
		if !routeRegistry.SetAPIContract(http.MethodGet, contract.path, contract.response, contract.query...) {
			return nil, fmt.Errorf("API contract has no mounted GET route: %s", contract.path)
		}
		auth := contract.auth
		if contract.public {
			auth = "none"
		}
		if auth != "" && !routeRegistry.SetAPIAuth(http.MethodGet, contract.path, auth) {
			return nil, fmt.Errorf("API auth contract has no mounted GET route: %s", contract.path)
		}
	}
	guestSupportTokenQuery := []route.Parameter{{Name: "token", Type: "string", Description: "One-time guest ticket capability token; may be sent as a bearer token instead."}}
	if !routeRegistry.SetAPIRequestContract(http.MethodPost, apiPrefix+"/support/verify", handler.GuestSupportTicketActionRequest{}, handler.GuestSupportTicketActionResponse{}, guestSupportTokenQuery...) {
		return nil, fmt.Errorf("guest support action contract has no mounted POST route")
	}
	if !routeRegistry.SetAPIAuth(http.MethodPost, apiPrefix+"/support/verify", "bearer") {
		return nil, fmt.Errorf("guest support action auth contract has no mounted POST route")
	}
	if !routeRegistry.SetAPIRequestContract(http.MethodPatch, apiPrefix+"/server/"+cfg.Server.AdminPath+"/url/settings", map[string]any{}, map[string]any{}) {
		return nil, fmt.Errorf("URL settings PATCH contract has no mounted route")
	}
	if err := apiOperations.RefreshRegistry(routeRegistry); err != nil {
		return nil, fmt.Errorf("build API operation registry: %w", err)
	}
	if operationsOut != nil {
		*operationsOut = apiOperations
	}
	wrapped := withBaseURLPrefix(cfg.Server.BaseURL, r)
	metadata := MaintenanceMetadata{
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
	maintenanceHandler := MaintenanceHandler(wrapped, maintenanceState, mode.GetAppModeString(), cfg.Server.APIVersion, cfg.Server.Maintenance.SelfHealing.RetryInterval, metadata)
	return &inspectableHandlerRouter{Router: r, handler: maintenanceHandler}, nil
}

func withBaseURLPrefix(prefix string, next http.Handler) http.Handler {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix == "/" || !strings.HasPrefix(prefix, "/") || strings.HasPrefix(prefix, "//") || strings.ContainsAny(prefix, "\\?#%\r\n\t ") {
		return next
	}
	prefix = strings.TrimSuffix(prefix, "/")
	for _, segment := range strings.Split(prefix, "/") {
		if segment == ".." {
			return next
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath := r.URL.Path
		if requestPath != prefix && !strings.HasPrefix(requestPath, prefix+"/") {
			next.ServeHTTP(w, r)
			return
		}
		cloned := r.Clone(r.Context())
		urlCopy := *r.URL
		urlCopy.Path = strings.TrimPrefix(requestPath, prefix)
		if urlCopy.Path == "" {
			urlCopy.Path = "/"
		}
		urlCopy.RawPath = ""
		cloned.URL = &urlCopy
		cloned.RequestURI = cloned.URL.RequestURI()
		next.ServeHTTP(w, cloned)
	})
}

func graphQLAPIResolver(target http.HandlerFunc, path string, argumentNames map[string]string) publicgraphql.Resolver {
	return graphQLAPIResolverWithQuery(target, path, argumentNames, nil)
}

func graphQLAPIResolverWithQuery(target http.HandlerFunc, path string, argumentNames, queryNames map[string]string) publicgraphql.Resolver {
	return func(ctx context.Context, arguments map[string]any) (any, error) {
		parsedURL, err := url.Parse(path)
		if err != nil {
			return nil, fmt.Errorf("invalid public GraphQL route")
		}
		query := parsedURL.Query()
		for argument, parameter := range queryNames {
			value, ok := arguments[argument]
			if !ok || value == nil {
				continue
			}
			query.Set(parameter, fmt.Sprint(value))
		}
		parsedURL.RawQuery = query.Encode()
		request := httptest.NewRequest(http.MethodGet, parsedURL.String(), nil)
		routeContext := chi.NewRouteContext()
		for argument, parameter := range argumentNames {
			value, ok := arguments[argument].(string)
			if !ok {
				return nil, fmt.Errorf("invalid public GraphQL argument")
			}
			routeContext.URLParams.Add(parameter, value)
		}
		request = request.WithContext(context.WithValue(ctx, chi.RouteCtxKey, routeContext))
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		target.ServeHTTP(response, request)
		if response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices {
			var failure struct {
				Error json.RawMessage `json:"error"`
				Code  string          `json:"code"`
			}
			_ = json.Unmarshal(response.Body.Bytes(), &failure)
			code := failure.Code
			if code == "" {
				var nested struct {
					Code string `json:"code"`
				}
				if err := json.Unmarshal(failure.Error, &nested); err == nil {
					code = nested.Code
				}
				if code == "" {
					_ = json.Unmarshal(failure.Error, &code)
				}
			}
			if code == "" {
				code = "REQUEST_FAILED"
			}
			return nil, publicgraphql.APIError{Message: "The public read request failed.", Code: code, Status: response.Code}
		}
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			return nil, fmt.Errorf("public data returned an invalid response")
		}
		if data, ok := body["data"]; ok {
			return data, nil
		}
		return body, nil
	}
}

func registerHealthRoutes(r chi.Router, root bool, health http.HandlerFunc) {
	for _, path := range []string{"/server/healthz", "/api/healthz"} {
		r.Get(path, health)
		r.Head(path, handler.HeadOnly(health))
	}
	r.Get("/healthz", health)
	r.Head("/healthz", handler.HeadOnly(health))
}
func registerVersionedHealthRoutes(r chi.Router, health http.HandlerFunc) {
	for _, path := range []string{"/server/healthz", "/server/healthz.txt"} {
		r.Get(path, health)
		r.Head(path, handler.HeadOnly(health))
	}
}
func registerMetricsRoutes(r chi.Router, cfg *config.Config, exporter *metrics.Exporter) {
	register := func(base string) {
		r.Get(base, metricsHandler(cfg, exporter, "prometheus"))
		r.Get(base+"/{service}", metricsHandler(cfg, exporter, ""))
		for _, service := range []string{"prometheus", "grafana", "loki"} {
			r.Get(base+"/"+service, metricsHandler(cfg, exporter, service))
		}
	}
	register("/server/metrics")
	register("/api/metrics")
	register("/api/" + cfg.Server.APIVersion + "/server/metrics")
	if cfg.Server.Metrics.RootEnabled {
		register("/metrics")
	}
}
func metricsHandler(cfg *config.Config, exporter *metrics.Exporter, service string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == "" {
			service = chi.URLParam(r, "service")
		}
		handler.MetricsHandler(cfg, exporter, service).ServeHTTP(w, r)
	}
}
func initializeSetupToken(cfg *config.Config, db *gorm.DB) (string, error) {
	return model.EnsureSetupToken(db, cfg.ConfigDir)
}

func printServerStartupBanner(cfg *config.Config, db *gorm.DB, runtime *healthRuntime, firstRun bool, listeners []net.Listener) {
	appName := cfg.Application.Name
	if appName == "" {
		appName = filepath.Base(os.Args[0])
	}
	location, err := time.LoadLocation(cfg.Server.Timezone)
	if err != nil {
		location = time.Local
	}
	pages := handler.NewPublicPages(cfg, db, server.Assets)
	urls := startupListenerURLs(cfg, pages, listeners)
	stdoutTTY := isatty.IsTerminal(os.Stdout.Fd())
	colorEnabled := terminaloutput.ColorEnabled(stdoutTTY, os.Getenv("TERM"), os.Getenv("NO_COLOR"), cfg.Color, cfg.CLIColorExplicit, cfg.Server.Output.Color, cfg.Server.Output.ColorSet)
	setupURL := ""
	if firstRun && len(urls) > 0 {
		if resolved, ok := pages.BuildStartupURL("/server/" + cfg.Server.AdminPath + "/setup"); ok {
			setupURL = startupURLWithOrigin(urls[0], resolved)
		}
	}
	info := serverbanner.ServerBannerInfo{
		AppName: appName, Version: cfg.Version, AppMode: mode.GetAppModeString(),
		StartupDatetime: time.Now().In(location).Format("January 02, 2006 at 15:04:05 MST"),
		URLs:            urls, AdminToken: func() string {
			if cfg.OperatorTokenGenerated {
				return cfg.Security.OperatorToken
			}
			return ""
		}(), SetupURL: setupURL, Lang: cfg.Language, Color: colorEnabled,
		Emoji: cfg.Server.Output.Emoji, EmojiSet: cfg.Server.Output.EmojiSet,
	}
	if runtime != nil {
		if address := runtime.TorOnionAddress(); address != "" {
			info.OnionURL = "http://" + address
		}
		if address := runtime.I2PEepsiteAddress(); address != "" {
			info.I2PURL = "http://" + address
		}
	}
	serverbanner.PrintServerStartupBanner(info)
}

func logServerStartup(cfg *config.Config, listeners []net.Listener) {
	if cfg == nil {
		return
	}
	for _, listener := range listeners {
		if listener != nil {
			logrus.Infof("Listening on %s", listener.Addr().String())
		}
	}
	logrus.Infof("Mode: %s", mode.GetAppModeString())
}

func logUnresolvedPublicOrigin(pages *handler.PublicPages) {
	if _, ok := pages.BuildStartupURL(""); !ok {
		logrus.Warn("Public URL origin could not be resolved; absolute links are unavailable")
	}
}

func startupListenerURLs(cfg *config.Config, pages *handler.PublicPages, listeners []net.Listener) []string {
	if cfg == nil || pages == nil {
		return nil
	}
	if len(listeners) == 0 {
		if resolved, ok := pages.BuildStartupURL("/"); ok {
			return []string{resolved}
		}
		return nil
	}
	urls := make([]string, 0, len(listeners))
	dualPort := cfg.Server.HTTPSPort > 0
	httpsOnly := !dualPort && (cfg.Server.SSLEnabled || cfg.Server.Port == 443)
	for index, listener := range listeners {
		if listener == nil {
			continue
		}
		_, port, err := net.SplitHostPort(listener.Addr().String())
		if err != nil || port == "" {
			continue
		}
		resolved, ok := pages.BuildStartupURL("/")
		if !ok {
			continue
		}
		parsed, err := url.Parse(resolved)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		scheme := "http"
		if httpsOnly || dualPort && index > 0 {
			scheme = "https"
		}
		parsed.Scheme = scheme
		defaultPort := "80"
		if scheme == "https" {
			defaultPort = "443"
		}
		if port == defaultPort {
			if strings.Contains(parsed.Hostname(), ":") {
				parsed.Host = "[" + parsed.Hostname() + "]"
			} else {
				parsed.Host = parsed.Hostname()
			}
		} else {
			parsed.Host = net.JoinHostPort(parsed.Hostname(), port)
		}
		urls = append(urls, parsed.String())
	}
	return urls
}

func startupURLWithOrigin(originURL, targetURL string) string {
	origin, originErr := url.Parse(originURL)
	target, targetErr := url.Parse(targetURL)
	if originErr != nil || targetErr != nil || origin.Host == "" || target.Host == "" {
		return ""
	}
	target.Scheme = origin.Scheme
	target.Host = origin.Host
	return target.String()
}

func runSetupTokenCommand(cfg *config.Config, out io.Writer, root, interactive bool) error {
	if !root {
		return commandExitError{code: 77, err: errors.New("--maintenance setup-token requires root")}
	}
	if !interactive {
		return commandExitError{code: 77, err: errors.New("--maintenance setup-token requires an interactive TTY")}
	}
	if err := ensureSetupTokenDirectoryPrivate(cfg.ConfigDir); err != nil {
		return fmt.Errorf("secure setup token directory: %w", err)
	}
	db, err := model.InitDatabase(cfg)
	if err != nil {
		return fmt.Errorf("open setup database: %w", err)
	}
	defer closeDatabase(db)
	token, err := model.RotateSetupToken(db, cfg.ConfigDir)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(out, "Setup Token: %s\n", token); err != nil {
		return fmt.Errorf("write setup token to operator terminal: %w", err)
	}
	return nil
}

func setupLogging(cfg *config.Config) (*applogging.Hook, func(), error) {
	configuredLevel := cfg.LogLevel
	if configuredLevel == "" {
		configuredLevel = cfg.Logs.Level
	}
	if configuredLevel == "" {
		configuredLevel = cfg.Logs.EffectiveLevel(cfg.Server.Mode)
	}
	level, err := logrus.ParseLevel(configuredLevel)
	if err != nil {
		level = logrus.InfoLevel
	}
	logrus.SetLevel(level)
	logrus.SetFormatter(&logrus.JSONFormatter{})
	hook, err := applogging.NewHook(cfg)
	if err != nil {
		return nil, func() {}, fmt.Errorf("initialize local log files: %w", err)
	}
	logger := logrus.StandardLogger()
	previousOutput := logger.Out
	logger.SetOutput(applogging.LockConsoleWriter(previousOutput))
	previousHooks := logger.ReplaceHooks(make(logrus.LevelHooks))
	logger.AddHook(hook)
	if audit, ok := cfg.Logs.Effective("audit"); ok && audit.Enabled {
		model.SetAuditFileWriter(hook.AppendAudit)
	} else {
		model.SetAuditFileWriter(nil)
	}
	hook.SetAuditIssueHandler(func(reason string, line int) {
		logrus.WithFields(logrus.Fields{"event": "security.audit_chain_broken", "reason": reason, "file": filepath.Base(cfg.Logs.Audit.Filename), "line": line, "severity": "critical"}).Error("Audit log hash chain verification failed")
	})
	return hook, func() {
		model.SetAuditFileWriter(nil)
		logger.ReplaceHooks(previousHooks)
		logger.SetOutput(previousOutput)
		if err := hook.Close(); err != nil {
			logrus.WithError(err).Error("Unable to close local log files")
		}
	}, nil
}
func initStorage(cfg *config.Config) (storage.Storage, error) {
	switch cfg.Storage.Backend {
	case "s3":
		return storage.NewS3Storage(cfg)
	case "nfs":
		return storage.NewNFSStorage(cfg)
	case "local":
		return storage.NewLocalStorage(cfg)
	default:
		return nil, fmt.Errorf("unsupported storage backend %q", cfg.Storage.Backend)
	}
}
func runStatus(cfg *config.Config, out interface{ Write([]byte) (int, error) }) error {
	var queryService func() windowsServiceStatus
	if runtime.GOOS == "windows" {
		queryService = queryWindowsServiceStatus
	}
	return runStatusWithChecks(cfg, out, usesPIDFile(cfg), queryService)
}

func runStatusWithPIDCheck(cfg *config.Config, out interface{ Write([]byte) (int, error) }, checkPID bool) error {
	return runStatusWithChecks(cfg, out, checkPID, nil)
}

type windowsServiceStatus struct {
	state   string
	failure string
}

func runStatusWithChecks(cfg *config.Config, out interface{ Write([]byte) (int, error) }, checkPID bool, queryService func() windowsServiceStatus) error {
	host := strings.Trim(cfg.Server.Host, "[]")
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	endpoint := "http://" + net.JoinHostPort(host, fmt.Sprint(cfg.Server.Port)) + "/api/" + cfg.Server.APIVersion + "/server/healthz"
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned HTTP %d", resp.StatusCode)
	}
	var status struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&status); err != nil {
		return fmt.Errorf("decode health response: %w", err)
	}
	if status.Status != "healthy" {
		return fmt.Errorf("server health is %q", status.Status)
	}
	name := filepath.Base(os.Args[0])
	stdoutTTY := out == os.Stdout && isatty.IsTerminal(os.Stdout.Fd())
	colorEnabled := terminaloutput.ColorEnabled(stdoutTTY, os.Getenv("TERM"), os.Getenv("NO_COLOR"), cfg.Color, cfg.CLIColorExplicit, cfg.Server.Output.Color, cfg.Server.Output.ColorSet)
	emojiEnabled := terminaloutput.EmojiEnabled(stdoutTTY, os.Getenv("TERM"), os.Getenv("NO_COLOR"), cfg.Server.Output.Emoji, cfg.Server.Output.EmojiSet)
	statusPrefix := ""
	if emojiEnabled {
		statusPrefix = "✅ "
	} else if stdoutTTY {
		statusPrefix = "[OK] "
	}
	if colorEnabled {
		statusPrefix = "\x1b[32m" + statusPrefix
	}
	statusSuffix := ""
	if colorEnabled {
		statusSuffix = "\x1b[0m"
	}
	if checkPID {
		running, pid, err := CheckPIDFile(cfg.PIDFile)
		if err != nil {
			_, err = fmt.Fprintf(out, "%s%s process status is unknown%s\nHealth: healthy\nUpdate: %s\n", statusPrefix, name, statusSuffix, persistedUpdateStatus(cfg, time.Now()))
			return err
		}
		if running {
			_, err = fmt.Fprintf(out, "%s%s is running (PID %d)%s\nUpdate: %s\n", statusPrefix, name, pid, statusSuffix, persistedUpdateStatus(cfg, time.Now()))
			return err
		}
		_, err = fmt.Fprintf(out, "%s%s is not running%s\nHealth: healthy\nUpdate: %s\n", statusPrefix, name, statusSuffix, persistedUpdateStatus(cfg, time.Now()))
		return err
	}
	if queryService != nil {
		service := queryService()
		if service.failure != "" {
			_, err = fmt.Fprintf(out, "%s%s is running and healthy%s\nService: unknown (%s)\nUpdate: %s\n", statusPrefix, name, statusSuffix, service.failure, persistedUpdateStatus(cfg, time.Now()))
			return err
		}
		_, err = fmt.Fprintf(out, "%s%s is running and healthy%s\nService: %s\nUpdate: %s\n", statusPrefix, name, statusSuffix, service.state, persistedUpdateStatus(cfg, time.Now()))
		return err
	}
	_, err = fmt.Fprintf(out, "%s%s is running and healthy%s\nUpdate: %s\n", statusPrefix, name, statusSuffix, persistedUpdateStatus(cfg, time.Now()))
	return err
}
func closeDatabase(db *gorm.DB) {
	if db == nil {
		return
	}
	sqlDB, err := db.DB()
	if err == nil {
		_ = sqlDB.Close()
	}
}

func registerAPIAuthRoutes(router chi.Router, cfg *config.Config, db *gorm.DB, exporters ...*metrics.Exporter) {
	router.Post("/server/auth/login", handler.Login(cfg, db, exporters...))
	router.Post("/server/auth/password/change-required", handler.PasswordChangeRequired(cfg, db, server.Assets))
	router.Post("/server/auth/password/forgot", handler.PasswordResetRequestAPI(cfg, db))
	router.Post("/server/auth/password/reset", handler.PasswordResetAPI(db, cfg))
	router.Post("/server/auth/username/forgot", handler.UsernameReminderAPI(cfg, db))
	router.Post("/server/auth/2fa", handler.ServerAuth2FAAPI(cfg, db))
	router.Post("/server/auth/passkey/challenge", handler.ServerPasskeyLogin(cfg, db, "challenge", true))
	router.Post("/server/auth/passkey/verify", handler.ServerPasskeyLogin(cfg, db, "verify", true))
	router.Post("/server/auth/recovery/use", handler.ServerAuthRecovery(cfg, db, true))
	router.Post("/server/auth/register", handler.Register(cfg, db))
	router.Post("/server/auth/verify", handler.VerifyEmailAPI(db))
	router.Post("/server/auth/refresh", handler.RefreshToken(cfg, db))
	activation := handler.UserActivationAPI(db, cfg)
	router.Get("/server/auth/activate/{token}", activation)
	router.Post("/server/auth/activate/{token}", activation)
	router.Get("/server/auth/oidc/{provider}", handler.OIDCAPIStart(cfg, db))
	router.Post("/server/auth/oidc/{provider}/callback", handler.OIDCAPIExchange(cfg, db))
	router.Get("/server/auth/ldap", handler.LDAPAuthProviders(cfg))
	router.Post("/server/auth/ldap/{provider}", handler.LDAPAPIAuthenticate(cfg, db))
	router.Post("/server/auth/ldap/{provider}/exchange", handler.LDAPAPIExchange(cfg, db))
	router.Get("/server/auth/saml", handler.SAMLAuthProviders(cfg))
	router.Get("/server/auth/saml/{provider}", handler.SAMLAPIStart(cfg, db))
	router.Get("/server/auth/saml/{provider}/metadata", handler.SAMLMetadata(cfg, db))
	router.Post("/server/auth/saml/{provider}/exchange", handler.SAMLAPIExchange(cfg, db))
	router.With(appmiddleware.OptionalAuth(cfg, db, exporters...)).Post("/server/auth/saml/{provider}/slo", handler.SAMLAPILogout(cfg, db))
}

func hasEnabledOIDCProvider(cfg *config.Config) bool {
	if cfg == nil || !cfg.Auth.OIDC.Enabled {
		return false
	}
	for _, provider := range cfg.Auth.OIDC.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func hasEnabledLDAPProvider(cfg *config.Config) bool {
	if cfg == nil || !cfg.Auth.LDAP.Enabled {
		return false
	}
	for _, provider := range cfg.Auth.LDAP.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func hasEnabledSAMLProvider(cfg *config.Config) bool {
	if cfg == nil || !cfg.Auth.SAML.Enabled {
		return false
	}
	for _, provider := range cfg.Auth.SAML.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func registerBrowserExternalAuthRoutes(router chi.Router, cfg *config.Config, db *gorm.DB, pageAuth func(http.Handler) http.Handler) {
	externalEnabled := false
	if hasEnabledOIDCProvider(cfg) {
		router.Get("/server/auth/oidc/{provider}", handler.OIDCBrowserStart(cfg, db))
		router.Get("/server/auth/oidc/{provider}/callback", handler.OIDCBrowserCallback(cfg, db))
		externalEnabled = true
	}
	if hasEnabledLDAPProvider(cfg) {
		router.Get("/server/auth/ldap", handler.LDAPAuthProviders(cfg))
		router.Get("/server/auth/ldap/{provider}", handler.LDAPBrowserLogin(cfg, db))
		router.Post("/server/auth/ldap/{provider}", handler.LDAPBrowserLogin(cfg, db))
		externalEnabled = true
	}
	if hasEnabledSAMLProvider(cfg) {
		router.Get("/server/auth/saml", handler.SAMLAuthProviders(cfg))
		router.Get("/server/auth/saml/{provider}", handler.SAMLBrowseStart(cfg, db))
		router.Post("/server/auth/saml/{provider}/acs", handler.SAMLACS(cfg, db))
		router.Get("/server/auth/saml/{provider}/metadata", handler.SAMLMetadata(cfg, db))
		router.With(pageAuth).Get("/server/auth/saml/{provider}/slo", handler.SAMLSPInitiatedLogout(cfg, db))
		router.Get("/server/auth/saml/{provider}/slo/callback", handler.SAMLLogoutCallback(cfg, db))
		router.Post("/server/auth/saml/{provider}/slo/callback", handler.SAMLLogoutCallback(cfg, db))
		externalEnabled = true
	}
	if externalEnabled {
		username := handler.ExternalUsername(cfg, db)
		router.Get("/server/auth/external/username", username)
		router.Post("/server/auth/external/username", username)
	}
}

func writeHelp(cfg *config.Config, out interface{ Write([]byte) (int, error) }) error {
	name := filepath.Base(os.Args[0])
	version, description := "devel", "Self-hosted, public-first image registry for OCI and Incus images."
	if cfg != nil {
		if cfg.Version != "" {
			version = cfg.Version
		}
		if cfg.Application.Description != "" {
			description = cfg.Application.Description
		}
	}
	_, err := fmt.Fprintf(out, `%s %s - %s

Usage:
  %s [flags]

Information:
  -h, --help                              Show help; command flags also accept --help
  -v, --version                           Show version
  --status                                Show server status and health (exit 0=healthy, 1=unhealthy)

Shell Integration:
  --shell completions [SHELL]              Print shell completions (SHELL auto-detected when omitted)
  --shell init [SHELL]                     Print shell init command (SHELL auto-detected when omitted)
  --shell --help                           Show shell integration help

Server Configuration:
  --mode {production|development|debug}    Application mode (default: production)
  --config DIR                             Config directory
  --data DIR                               Data directory
  --cache DIR                              Cache directory
  --log DIR                                Log directory
  --backup DIR                             Backup directory
  --pid FILE                               PID file path
  --address ADDR                           Listen address (default: [::], dual-stack; 0.0.0.0 without IPv6)
  --port PORT                              Listen port (default: random 64xxx; 80 in a container)
  --baseurl PATH                           URL path prefix (default: /)
  --daemon                                 Run as daemon (detach from terminal)
  --debug                                  Enable debug mode
  --i2p                                    Enable the I2P eepsite (container default: enabled)
  --color {auto|on|off}                    Color output (default: auto; accepts truthy/falsey values)
  --lang CODE                              Language for output (default: auto from LANG)

Service Management:
  --service CMD                            Service control (run --service --help for details)
  --maintenance CMD                        Maintenance operation (run --maintenance --help for details)
  --update [CMD]                           Check or perform an update; branch changes the server channel (clients follow the connected server)

Exit statuses:
  0 success, 1 runtime failure, 2 usage error, 77 permission denied or authentication failed

Run '%s <flag> --help' for command help (for example, --service --help).
`, name, version, description, name, name)
	return err
}

func writeCommandHelp(command string, out io.Writer) error {
	binary := filepath.Base(os.Args[0])
	switch command {
	case "shell":
		return codeError(cli.WriteShellHelp(out, binary))
	case "service":
		return writeServiceHelp(out)
	case "maintenance":
		_, err := fmt.Fprintf(out, `Maintenance commands for %s

Usage:
  %s --maintenance {backup|restore|update|mode|setup|setup-token|pgp|security|secret|token|data|compliance|scheduler|email|tor}

Use --maintenance with exactly one action. Additional arguments depend on the action.
Exit status 77: permission denied or authentication failed.
Run '%s --help' for server flags.
`, binary, binary, binary)
		return err
	case "update":
		_, err := fmt.Fprintf(out, `Update commands for %s

Usage:
  %s --update check
  %s --update yes
  %s --update branch {stable|beta|devel}

Use '%s --help' for server flags.
`, binary, binary, binary, binary, binary)
		return err
	default:
		return fmt.Errorf("unknown command help %q", command)
	}
}

func writeVersion(cfg *config.Config, out interface{ Write([]byte) (int, error) }) error {
	commit := shortCommit(cfg.CommitID)
	built := "N/A"
	if epoch, err := strconv.ParseInt(cfg.BuildEpoch, 10, 64); err == nil && epoch > 0 {
		built = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
	_, err := fmt.Fprintf(out, "%s %s (%s)\nBuilt: %s\nGo: %s\nOS/Arch: %s/%s\n", filepath.Base(os.Args[0]), cfg.Version, commit, built, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return err
}
func shortCommit(commit string) string {
	if len(commit) > 7 {
		return commit[:7]
	}
	return commit
}

func codeError(code int) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("command exited with status %d", code)
}

type commandExitError struct {
	code int
	err  error
}

func (err commandExitError) Error() string { return err.err.Error() }

func (err commandExitError) Unwrap() error { return err.err }

// ExitStatus returns a command's specific exit status or the runtime fallback.
func ExitStatus(err error) int {
	var commandError commandExitError
	if errors.As(err, &commandError) {
		return commandError.code
	}
	return 1
}

func buildDate(cfg *config.Config) string {
	epoch, err := strconv.ParseInt(cfg.BuildEpoch, 10, 64)
	if err != nil || epoch <= 0 {
		return "N/A"
	}
	return time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}
