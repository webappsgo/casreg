package config

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"math/big"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/sirupsen/logrus"
	"github.com/webappsgo/casreg/src/common/i18n"
	"gopkg.in/yaml.v3"
)

// InternalName is injected from IDEA.md by the project build.
var InternalName = "casreg"

// InternalOrg is injected from IDEA.md by the project build.
var InternalOrg = "webappsgo"

type Config struct {
	Version                string
	CommitID               string
	BuildEpoch             string
	OfficialSite           string
	Action                 string
	CommandHelp            string
	Help                   bool
	Color                  string
	CLIColorExplicit       bool
	DebugExplicit          bool `json:"-" yaml:"-"`
	Language               string
	Shell                  string
	ShowVersion            bool
	StartedElevated        bool `json:"-" yaml:"-"`
	Daemon                 bool
	I2P                    bool
	Service                string
	Maintenance            string
	Update                 string
	Arguments              []string
	ConfigDir              string
	SecretsUnreadable      bool   `json:"-"`
	OperatorTokenInvalid   bool   `json:"-"`
	OperatorTokenGenerated bool   `json:"-"`
	ClusterAPIKey          string `json:"-"`
	ClusterAPIServer       string `json:"-"`
	FirstRun               bool   `json:"-"`
	DataDir                string
	CacheDir               string
	DatabaseDir            string
	LogDir                 string
	BackupDir              string
	PIDFile                string
	Application            ApplicationConfig
	Server                 ServerConfig
	Web                    WebConfig
	Scheduler              SchedulerConfig
	Database               DatabaseConfig
	Storage                StorageConfig
	Security               SecurityConfig
	SMTP                   SMTPConfig
	Redis                  RedisConfig
	Features               FeaturesConfig
	RateLimit              RateLimitConfig
	Quota                  QuotaConfig
	Users                  UsersConfig
	Organizations          OrganizationsConfig
	Auth                   AuthConfig
	Compliance             ComplianceConfig
	GeoIP                  GeoIPConfig
	Contact                ContactConfig
	Support                SupportConfig
	Pages                  PagesConfig
	Backup                 BackupConfig
	Data                   DataConfig
	Privacy                PrivacyConfig
	I18n                   I18nConfig
	CLI                    CLIConfig
	LogLevel               string
	Logs                   LogsConfig
	legacyAppSecrets       map[string]string
	legacyAppSecretSources []legacyAppSecretSource
}

type legacyAppSecretSource struct {
	path  string
	key   []string
	value any
}

type ApplicationConfig struct {
	Name        string
	Tagline     string
	Description string
	Theme       string
	AccentColor string
}

type PrivacyConfig struct {
	DataSold bool
	Consent  PrivacyConsentConfig
	Cookies  PrivacyCookiesConfig
}

type GeoIPConfig struct {
	DenyCountries       []string
	AllowCountries      []string
	UnknownBehavior     string
	TorBehavior         string
	ContentRestrictions map[string][]string
	Presets             map[string][]string
}

type BlocklistsConfig struct {
	Enabled       bool
	AutoUpdate    bool
	Action        string
	RejectMessage string
	LogBlocked    bool
	ExtraSources  []BlocklistSourceConfig
}

type BlocklistSourceConfig struct {
	ID      string
	Type    string
	URL     string
	Format  string
	Enabled bool
}

type PrivacyConsentConfig struct {
	ShowUntilAcknowledged bool
	Message               string
	MessageIfSold         string
	PolicyText            string
	PolicyURL             string
	PolicyVersion         string
	DeclineText           string
	AcceptText            string
	ShowPreferences       bool
	PreferencesText       string
}

type PrivacyCookiesConfig struct {
	PreferencesEnabled bool
	AnalyticsEnabled   bool
}

func (cfg PrivacyConfig) GetConsentMessage() string {
	if cfg.DataSold {
		return cfg.Consent.MessageIfSold
	}
	return cfg.Consent.Message
}

type I18nConfig struct {
	DefaultLanguage    string
	AvailableLanguages []string
}

type SchedulerConfig struct {
	Timezone          string
	CatchUpWindow     time.Duration
	ClusterPruneAfter time.Duration
	ClusterMode       bool
	NodeID            string
	Tasks             map[string]SchedulerTaskConfig
}

type SchedulerTaskConfig struct {
	Enabled     bool
	Schedule    string
	RetryOnFail bool
	RetryDelay  string
	Timeout     string
}

const defaultSchedulerTimezone = "America/New_York"

func defaultServerTimezone() string {
	timezone := strings.TrimSpace(os.Getenv("TZ"))
	if timezone == "" {
		return defaultSchedulerTimezone
	}
	if _, err := time.LoadLocation(timezone); err != nil {
		return defaultSchedulerTimezone
	}
	return timezone
}

func defaultSchedulerConfig() SchedulerConfig {
	config := SchedulerConfig{
		Timezone:          defaultSchedulerTimezone,
		CatchUpWindow:     time.Hour,
		ClusterPruneAfter: time.Hour,
		NodeID:            schedulerNodeID(),
		Tasks: map[string]SchedulerTaskConfig{
			"ssl_renewal":             {Enabled: true, Schedule: "0 3 * * *"},
			"geoip_update":            {Enabled: true, Schedule: "0 3 * * 0"},
			"blocklist_update":        {Enabled: true, Schedule: "0 4 * * *", RetryOnFail: true, RetryDelay: "1h"},
			"security_cleanup":        {Enabled: true, Schedule: "30 3 * * *"},
			"keyserver_retry":         {Enabled: true, Schedule: "@every 15m"},
			"cve_update":              {Enabled: true, Schedule: "0 5 * * *", RetryOnFail: true, RetryDelay: "5m"},
			"update_check":            {Enabled: true, Schedule: "0 6 * * *"},
			"session_cleanup":         {Enabled: true, Schedule: "@every 15m"},
			"privacy_request_worker":  {Enabled: true, Schedule: "@every 1m"},
			"privacy_request_cleanup": {Enabled: true, Schedule: "45 3 * * *"},
			"public_ip_refresh":       {Enabled: true, Schedule: "@every 12h"},
			"ip_block_cleanup":        {Enabled: true, Schedule: "@every 1m"},
			"token_cleanup":           {Enabled: true, Schedule: "@every 15m"},
			"log_rotation":            {Enabled: true, Schedule: "0 0 * * *"},
			"backup_daily":            {Enabled: true, Schedule: "0 2 * * *"},
			"backup_hourly":           {Enabled: false, Schedule: "@hourly"},
			"healthcheck_self":        {Enabled: true, Schedule: "@every 5m"},
			"health_probe":            {Enabled: true, Schedule: "@every 30s"},
			"tor_health":              {Enabled: true, Schedule: "@every 10m"},
			"i2p_health":              {Enabled: true, Schedule: "@every 10m"},
			"cluster_heartbeat":       {Enabled: true, Schedule: "@every 30s"},
			"cluster_prune":           {Enabled: true, Schedule: "@every 1m"},
		},
	}
	for id, task := range config.Tasks {
		if task.RetryDelay == "" {
			task.RetryDelay = "5m"
		}
		task.Timeout = "1h"
		config.Tasks[id] = task
	}
	return config
}

func schedulerNodeID() string {
	if hostname, err := os.Hostname(); err == nil {
		hostname = strings.ToLower(strings.TrimSpace(hostname))
		if len(hostname) <= 255 && regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`).MatchString(hostname) {
			return hostname
		}
	}
	var randomID [4]byte
	if _, err := rand.Read(randomID[:]); err == nil {
		return "node-" + hex.EncodeToString(randomID[:])
	}
	return "node-unknown"
}

func detectedHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if validEmailDomain(hostname) {
		return hostname
	}
	return ""
}

func validSchedulerNodeID(value string) bool {
	return len(value) <= 255 && regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`).MatchString(value)
}

type ServerConfig struct {
	APIVersion         string
	AdminPath          string
	WebCORS            string
	PublicOrigin       string
	FQDN               string
	Mode               string
	Daemonize          bool
	PIDFileEnabled     bool
	Timezone           string
	HealthzRootEnabled bool
	Host               string
	TrustedProxies     TrustedProxiesConfig
	Port               int
	HTTPSPort          int
	SSLEnabled         bool
	TLSCertPath        string
	TLSKeyPath         string
	TLSMinVersion      string
	LetsEncrypt        LetsEncryptConfig
	BaseURL            string
	Debug              bool
	MaxRequestSize     int64
	RequestTimeout     time.Duration
	Limits             ServerLimitsConfig
	Output             OutputConfig
	Maintenance        MaintenanceConfig
	Tor                TorConfig
	I2P                I2PConfig
	Metrics            MetricsConfig
	URLDetection       URLDetectionConfig `yaml:"url_detection"`
	Tracking           TrackingConfig
	Notifications      NotificationsConfig
	Update             UpdateConfig
}

type URLDetectionConfig struct {
	Learning     bool          `yaml:"learning"`
	MinSamples   int           `yaml:"min_samples"`
	SampleWindow time.Duration `yaml:"sample_window"`
	LogChanges   bool          `yaml:"log_changes"`
	LiveReload   bool          `yaml:"live_reload"`
}

type ServerLimitsConfig struct {
	MaxBodySize       int64
	MaxActiveRequests int
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
}

type OutputConfig struct {
	Color    bool
	ColorSet bool
	Emoji    bool
	EmojiSet bool
}

type WebConfig struct {
	HSTS     WebHSTSConfig
	Security WebSecurityConfig
	Headers  WebHeadersConfig
}

type WebHeadersConfig struct {
	HonorDNT bool
}

type WebSecurityConfig struct {
	Keyservers []string
	Policy     string
}

type WebHSTSConfig struct {
	Enabled           bool
	MaxAgeSeconds     int64
	IncludeSubdomains bool
	Preload           bool
}

type MaintenanceConfig struct {
	SelfHealing MaintenanceSelfHealingConfig
}

type MaintenanceSelfHealingConfig struct {
	RetryInterval time.Duration
	MaxAttempts   int
}

type TrustedProxiesConfig struct {
	Additional     []string
	ClientIPHeader string
}

type NotificationsConfig struct {
	WebUI            WebUINotificationsConfig
	BackupSuccess    bool
	BackupFailure    bool
	SSLExpiring      bool
	SSLExpiringDays  int
	SSLRenewalFailed bool
	SecurityAlerts   bool
	UpdateAvailable  bool
}

type WebUINotificationsConfig struct {
	Position        string
	Duration        int
	WarningDuration int
}

type LogsConfig struct {
	Level    string
	Defaults LogDefaultsConfig
	Access   LogKindConfig
	Server   LogKindConfig
	Error    LogKindConfig
	Audit    LogKindConfig
	Security LogKindConfig
	Debug    LogKindConfig
	Remote   RemoteLogsConfig
}

type RemoteLogsConfig struct {
	Loki RemoteLokiConfig
}

type RemoteLokiConfig struct {
	Auth RemoteLokiAuthConfig
}

type RemoteLokiAuthConfig struct {
	BearerToken string
	Username    string
	Password    string
}

type BackupConfig struct {
	EncryptionPassword string
}

type DataConfig struct {
	CVE CVEConfig
}

type CVEConfig struct {
	APIKey string
}

type LogDefaultsConfig struct {
	Custom string
	Rotate string
	Keep   string
}

type LogKindConfig struct {
	Enabled          bool
	Filename         string
	Format           string
	Custom           string
	Rotate           string
	Keep             string
	Compress         bool
	Group            string
	Events           map[string]bool
	MaskUsernames    bool
	IncludeUserAgent bool
}

type UpdateConfig struct {
	Branch          string
	AutoInstall     bool
	DeferDays       int
	CLIMinVersion   string
	AgentMinVersion string
}

type CLIConfig struct {
	BinaryDownload CLIBinaryDownloadConfig
}

type CLIBinaryDownloadConfig struct {
	Dir         string
	RequireAuth bool
}

type LetsEncryptConfig struct {
	Enabled             bool
	Email               string
	Challenge           string
	Staging             bool
	DNSProvider         string
	DNSCredentials      map[string]string
	DNSCredentialsError string
	Domains             []string
}

type I2PConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Expose           bool   `yaml:"expose"`
	Binary           string `yaml:"binary"`
	SAMAddress       string `yaml:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout"`
}

type I2PConfigValidation struct {
	Field   string
	Rule    string
	Message string
}

const i2pDefaultSAMAddress = "127.0.0.1:7656"

type TorConfig struct {
	Binary                    string `yaml:"binary"`
	Expose                    bool   `yaml:"expose"`
	ContactEmail              string `yaml:"contact_email"`
	UseNetwork                bool   `yaml:"use_network"`
	AllowUserPreference       bool   `yaml:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port"`
}

type TorConfigValidation struct {
	Field   string
	Rule    string
	Message string
}

var (
	torBandwidthPattern         = regexp.MustCompile(`^\d+\s*(KB|MB)$`)
	torMonthlyPattern           = regexp.MustCompile(`^(\d+\s*(GB|TB)|unlimited)$`)
	accentColorPattern          = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	environmentReferencePattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)
	publicOriginLabelPattern    = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
	normalizedDomains           sync.Map
)

type MetricsConfig struct {
	Enabled              bool
	RootEnabled          bool
	AllowUnauthenticated bool
	IncludeSystem        bool
	IncludeRuntime       bool
	PrometheusToken      string
	GrafanaToken         string
	LokiToken            string
}

type TrackingConfig struct {
	Type string
	ID   string
	URL  string
}

type DatabaseConfig struct {
	Type       string // sqlite, postgres, mysql, sqlserver, libsql
	URL        string
	URLInvalid bool `json:"-"`
	Host       string
	Port       int
	Name       string
	User       string
	Password   string
	Token      string
	SSLMode    string
	SSLCA      string
	SSLCert    string
	SSLKey     string
	PoolSize   int
	Migrations bool
}

type StorageConfig struct {
	Backend     string // local, s3, nfs
	Path        string
	S3Endpoint  string
	S3Bucket    string
	S3Region    string
	S3AccessKey string
	S3SecretKey string
	S3UseSSL    bool
	NFSServer   string
	NFSPath     string
}

type SecurityConfig struct {
	JWTSecret            string
	OperatorToken        string
	EncryptionKey        string
	EncryptionKeyVersion int
	CSRFSecret           string
	JWTExpiration        time.Duration
	TrustedIPs           []string
	Blocklists           BlocklistsConfig
	PasskeysEnabled      bool
	Password             PasswordPolicyConfig
	AccountLockout       AccountLockoutConfig
	IPBlock              IPBlockConfig
	Reports              SecurityReportsConfig
	CSPEnabled           bool
	HSTSEnabled          bool
	HSTSMaxAge           time.Duration
}

type AccountLockoutConfig struct {
	SoftLockAttempts      int
	SoftLockWindow        time.Duration
	SoftLockDuration      time.Duration
	HardLockAttempts      int
	HardLockWindow        time.Duration
	HardLockDuration      time.Duration
	PermanentLockAttempts int
	PermanentLockWindow   time.Duration
}

type IPBlockConfig struct {
	Enabled              bool
	Escalation           bool
	FirstDuration        time.Duration
	MaxDuration          time.Duration
	HistoryRetentionDays int
}

type SecurityReportsConfig struct {
	RetentionDays int
}

type PasswordPolicyConfig struct {
	MinLength        int
	RequireUppercase bool
	RequireLowercase bool
	RequireNumber    bool
	RequireSpecial   bool
	MaxAgeDays       int
	HistoryCount     int
}

type ComplianceConfig struct {
	GDPR     bool
	CCPA     bool
	HIPAA    bool
	SOC2     bool
	PCIDSS   bool
	ISO27001 bool
	FedRAMP  bool
	LGPD     bool
	PIPEDA   bool
	APPI     bool
	PDPA     bool
}

type SMTPConfig struct {
	Enabled       bool
	Host          string
	Port          int
	Username      string
	Password      string
	From          string
	FromName      string
	TLS           string
	UseTLS        bool
	UseSTARTTLS   bool
	SubjectPrefix string
}

type RedisConfig struct {
	Type          string
	Network       string
	SocketPath    string
	URL           string
	Enabled       bool
	Host          string
	Port          int
	Username      string
	Password      string
	Database      int
	SSL           bool
	TLSSkipVerify bool
	TLSCA         string
	TLSCert       string
	TLSKey        string
	PoolSize      int
	MinIdle       int
	Timeout       time.Duration
	Prefix        string
	TTL           time.Duration
	Cluster       bool
	ClusterNodes  []string
}

type FeaturesConfig struct {
	SearchEnabled         bool
	QuotasEnabled         bool
	NotificationsEnabled  bool
	ScanningEnabled       bool
	SignatureVerification bool
	AllowPublicRegistries bool
	AllowGuestAccess      bool
}

type UsersConfig struct {
	Enabled                  bool
	RegistrationMode         string
	RequireEmailVerification bool
	AllowedEmailDomains      []string
	BlockedEmailDomains      []string
}

type OrganizationsConfig struct {
	Enabled      bool
	CreationMode string
	Invites      OrganizationInvitesConfig `yaml:"invites"`
	Tokens       OrganizationTokensConfig  `yaml:"tokens"`
}

type OrganizationInvitesConfig struct {
	ExpirationDays int `yaml:"expiration_days"`
}

type OrganizationTokensConfig struct {
	ExpirationDays int `yaml:"expiration_days"`
	MaxExpiryDays  int `yaml:"max_expiry_days"`
}

type AuthConfig struct {
	EmailVerifyTTL   time.Duration
	PasswordResetTTL time.Duration
	OIDC             OIDCProviderFamilyConfig `yaml:"oidc"`
	LDAP             LDAPProviderFamilyConfig `yaml:"ldap"`
	SAML             SAMLProviderFamilyConfig `yaml:"saml"`
}

type OIDCProviderFamilyConfig struct {
	Enabled   bool                 `yaml:"enabled"`
	Providers []OIDCProviderConfig `yaml:"providers"`
}

type OIDCProviderConfig struct {
	Name                   string                   `yaml:"name"`
	DisplayName            string                   `yaml:"display_name"`
	Enabled                bool                     `yaml:"enabled"`
	Issuer                 string                   `yaml:"issuer"`
	ClientID               string                   `yaml:"client_id"`
	ClientSecret           string                   `yaml:"client_secret"`
	Scopes                 []string                 `yaml:"scopes"`
	AutoRegister           bool                     `yaml:"auto_register"`
	ClaimsMapping          map[string]string        `yaml:"claims_mapping"`
	UsernameResolution     UsernameResolutionConfig `yaml:"username_resolution"`
	AdminGroups            []string                 `yaml:"admin_groups"`
	RoleMapping            map[string][]string      `yaml:"role_mapping"`
	PKCE                   bool                     `yaml:"pkce"`
	UseState               bool                     `yaml:"use_state"`
	UseNonce               bool                     `yaml:"use_nonce"`
	DiscoveryCacheTTL      string                   `yaml:"discovery_cache_ttl"`
	ClockSkew              string                   `yaml:"clock_skew"`
	TokenRefreshInterval   string                   `yaml:"token_refresh_interval"`
	RPInitiatedLogout      bool                     `yaml:"rp_initiated_logout"`
	BackchannelLogout      bool                     `yaml:"backchannel_logout"`
	RevokeSessionsOnDelete bool                     `yaml:"revoke_sessions_on_delete"`
}

type LDAPProviderFamilyConfig struct {
	Enabled   bool                 `yaml:"enabled"`
	Providers []LDAPProviderConfig `yaml:"providers"`
}

type LDAPProviderConfig struct {
	Name               string                   `yaml:"name"`
	DisplayName        string                   `yaml:"display_name"`
	Enabled            bool                     `yaml:"enabled"`
	Server             string                   `yaml:"server"`
	BindDN             string                   `yaml:"bind_dn"`
	BindPassword       string                   `yaml:"bind_password"`
	BaseDN             string                   `yaml:"base_dn"`
	UserFilter         string                   `yaml:"user_filter"`
	AutoRegister       bool                     `yaml:"auto_register"`
	Attributes         map[string]string        `yaml:"attributes"`
	UsernameResolution UsernameResolutionConfig `yaml:"username_resolution"`
	AdminGroups        []string                 `yaml:"admin_groups"`
	RoleMapping        map[string][]string      `yaml:"role_mapping"`
	TLSMode            string                   `yaml:"tls_mode"`
	TLSVerify          bool                     `yaml:"tls_verify"`
	ConnectTimeout     string                   `yaml:"connect_timeout"`
	RequestTimeout     string                   `yaml:"request_timeout"`
	Pool               LDAPPoolConfig           `yaml:"pool"`
	FailoverServers    []string                 `yaml:"failover_servers"`
	FollowReferrals    bool                     `yaml:"follow_referrals"`
	PageSize           int                      `yaml:"page_size"`
	NestedGroups       bool                     `yaml:"nested_groups"`
	BindFailureBackoff string                   `yaml:"bind_failure_backoff"`
}

type LDAPPoolConfig struct {
	MaxConns  int  `yaml:"max_conns"`
	MaxIdle   int  `yaml:"max_idle"`
	Reconnect bool `yaml:"reconnect"`
}

type SAMLProviderFamilyConfig struct {
	Enabled   bool                 `yaml:"enabled"`
	Providers []SAMLProviderConfig `yaml:"providers"`
}

type SAMLProviderConfig struct {
	Name                   string                   `yaml:"name"`
	DisplayName            string                   `yaml:"display_name"`
	Enabled                bool                     `yaml:"enabled"`
	IDPMetadataURL         string                   `yaml:"idp_metadata_url"`
	IDPMetadataXML         string                   `yaml:"idp_metadata_xml"`
	SPEntityID             string                   `yaml:"sp_entity_id"`
	ACSURL                 string                   `yaml:"acs_url"`
	SignRequests           bool                     `yaml:"sign_requests"`
	ClockSkew              string                   `yaml:"clock_skew"`
	AutoRegister           bool                     `yaml:"auto_register"`
	AttributeMapping       map[string]string        `yaml:"attribute_mapping"`
	UsernameResolution     UsernameResolutionConfig `yaml:"username_resolution"`
	AdminGroups            []string                 `yaml:"admin_groups"`
	RoleMapping            map[string][]string      `yaml:"role_mapping"`
	NameIDFormat           string                   `yaml:"nameid_format"`
	AutoGenerateCert       bool                     `yaml:"auto_generate_cert"`
	SPCertPath             string                   `yaml:"sp_cert_path"`
	SPCertPEM              string                   `yaml:"sp_cert_pem"`
	SPKeyPath              string                   `yaml:"sp_key_path"`
	SPPrivateKeyPEM        string                   `yaml:"sp_private_key_pem"`
	CertExpiryDays         int                      `yaml:"cert_expiry_days"`
	SLOEnabled             bool                     `yaml:"slo_enabled"`
	RevokeSessionsOnDelete bool                     `yaml:"revoke_sessions_on_delete"`
	IDPSLOURL              string                   `yaml:"idp_slo_url"`
	AllowIDPInitiated      bool                     `yaml:"allow_idp_initiated"`
}

type UsernameResolutionConfig struct {
	Mode                    string `yaml:"mode"`
	AllowCustomOnFirstLogin bool   `yaml:"allow_custom_on_first_login"`
}

type ContactConfig struct {
	Admin    ContactPointConfig
	Security ContactPointConfig
	Abuse    ContactPointConfig
	General  ContactPointConfig
	DPO      ContactPointConfig
}

type SupportConfig struct {
	Enabled                bool
	BotEnabled             bool
	ChatEnabled            bool
	GuestTickets           bool
	FileAttachments        bool
	SatisfactionSurveys    bool
	MaxTicketChars         int
	MaxAttachmentMB        int
	MaxConcurrentChats     int
	AgentInactivityMin     int
	BotMaxAttempts         int
	AllowedAttachmentTypes []string
	TicketRateLimit        int
	ChatTimeoutMin         int
	SLAAutoCloseDays       int
	BusinessHours          SupportBusinessHoursConfig
	RateLimit              SupportRateLimitConfig
}

type SupportBusinessHoursConfig struct {
	Timezone     string
	WeekdayStart string
	WeekdayEnd   string
	Weekend      bool
}

type SupportRateLimitConfig struct {
	GuestTicketCreate int
	GuestKBSearch     int
	GuestFileUploadMB int
	UserTicketCreate  int
	UserChatMessages  int
	UserFileUploadMB  int
}

type ContactPointConfig struct {
	Name     string
	Email    string
	Webhooks map[string]string
}

type PagesConfig struct {
	Contact ContactPageConfig
}

type ContactPageConfig struct {
	Enabled          bool
	Captcha          string
	CaptchaSiteKey   string
	CaptchaSecretKey string
	SuccessMessage   string
	Antispam         ContactAntispamConfig
}

type ContactAntispamConfig struct {
	Honeypot             bool
	MinFillSeconds       int
	MaxAgeSeconds        int
	PerIP                int
	PerEmail             int
	Global               int
	Window               time.Duration
	MaxLinks             int
	RejectMarkup         bool
	BlockedWords         []string
	BlockedEmailDomains  []string
	Strikes              int
	BanHours             int
	ReviewMinSeconds     int
	ReviewMaxSeconds     int
	DuplicateWindowHours int
}

type RateLimitConfig struct {
	Enabled        bool
	Requests       int
	Window         time.Duration
	AnonymousLimit int
	Read           RateLimitClassConfig
	Write          RateLimitClassConfig
	Health         RateLimitClassConfig
	Strict         RateLimitClassConfig
	AuthFailures   AuthFailureRateLimitConfig
	FileUpload     RateLimitClassConfig
	GlobalBurst    int
	Auth           AuthRateLimitConfig
}

type RateLimitClassConfig struct {
	Requests int
	Window   time.Duration
}

type AuthFailureRateLimitConfig struct {
	Requests       int
	Window         time.Duration
	PrefixRequests int
	GlobalRequests int
}

type AuthRateLimitConfig struct {
	Login         RateLimitClassConfig
	PasswordReset RateLimitClassConfig
	Registration  RateLimitClassConfig
}

type QuotaConfig struct {
	DefaultUserQuota int64
	DefaultOrgQuota  int64
	DefaultRepoQuota int64
	GracePeriod      time.Duration
	CleanupInterval  time.Duration
}

type configSource struct {
	path     string
	values   map[string]any
	degraded bool
	readOnly bool
}

var readOnlySymlinkWarnings sync.Map

type legacyDNSCredential struct {
	sourceIndex int
	path        []string
	value       string
}

// Load loads configuration from environment variables
func Load(args []string) (*Config, error) {
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") && args[0] != "serve" {
		return &Config{Action: "cli"}, nil
	}
	if command, ok := commandHelp(args, "shell", "service", "maintenance", "update"); ok {
		return &Config{Action: "command-help", CommandHelp: command}, nil
	}
	args = normalizeOptionalUpdate(args)
	flags := flag.NewFlagSet(filepath.Base(os.Args[0]), flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Usage = func() {}
	configDir := flags.String("config", "", "Configuration directory")
	dataDir := flags.String("data", "", "Data directory")
	cacheDir := flags.String("cache", "", "Cache directory")
	logDir := flags.String("log", "", "Log directory")
	backupDir := flags.String("backup", "", "Backup directory")
	pidFile := flags.String("pid", "", "PID file")
	port := flags.String("port", "", "Listen port or HTTP,HTTPS port pair")
	address := flags.String("address", "", "Listen address")
	baseURL := flags.String("baseurl", "", "URL path prefix (default /)")
	mode := flags.String("mode", "", "Application mode")
	var debug, status, help, showVersion bool
	registerBoolFlag(flags, "debug", &debug, "Enable debug logging", true)
	registerBoolFlag(flags, "status", &status, "Show server status and health", false)
	registerBoolFlag(flags, "help", &help, "Show help", false)
	registerBoolFlag(flags, "h", &help, "Show help", false)
	registerBoolFlag(flags, "version", &showVersion, "Show version", false)
	registerBoolFlag(flags, "v", &showVersion, "Show version", false)
	color := flags.String("color", "auto", "Color output: auto, on, off")
	language := flags.String("lang", "", "Language for output")
	shell := flags.String("shell", "", "Shell integration: completions or init")
	var daemon, i2p bool
	registerBoolFlag(flags, "daemon", &daemon, "Run as a background daemon", true)
	registerBoolFlag(flags, "i2p", &i2p, "Enable the I2P eepsite", true)
	service := flags.String("service", "", "Service command")
	maintenance := flags.String("maintenance", "", "Maintenance command")
	update := flags.String("update", "", "Update command")
	if err := flags.Parse(args); err != nil {
		return nil, usageError(err)
	}
	colorMode, _, colorErr := ParseOutputColor(*color)
	if colorErr != nil {
		return nil, usageError(fmt.Errorf("invalid --color value %q", *color))
	}
	*color = colorMode
	if showVersion {
		return &Config{Action: "version", ShowVersion: true, Color: *color, Language: *language}, nil
	}
	if help {
		command := ""
		switch {
		case *service != "":
			command = "service"
		case *maintenance != "":
			command = "maintenance"
		case *update != "":
			command = "update"
		case *shell != "":
			command = "shell"
		}
		if command != "" {
			return &Config{Action: "command-help", CommandHelp: command, Color: *color, Language: *language}, nil
		}
		return &Config{Action: "help", Help: true, Color: *color, Language: *language}, nil
	}
	if flags.NArg() != 0 && *shell == "" && *service == "" && *maintenance == "" && *update == "" {
		return nil, usageError(fmt.Errorf("unexpected argument %q", flags.Arg(0)))
	}
	if *service != "" {
		if *service == "--help" {
			return &Config{Service: *service, Color: *color, Language: *language}, nil
		}
		if !validServiceAction(*service) {
			return nil, usageError(fmt.Errorf("unknown --service action %q", *service))
		}
		cfg, err := LoadFromDir(*configDir)
		if err != nil {
			return nil, err
		}
		if err := ApplyDirectoryOverrides(cfg, *dataDir, *cacheDir, *logDir, *backupDir, *pidFile); err != nil {
			return nil, err
		}
		cfg.Service = *service
		cfg.Arguments = append([]string(nil), flags.Args()...)
		return cfg, nil
	}
	if *maintenance != "" {
		if !validMaintenanceAction(*maintenance) {
			return nil, usageError(fmt.Errorf("unknown --maintenance action %q", *maintenance))
		}
		cfg, err := LoadFromDir(*configDir)
		if err != nil {
			return nil, err
		}
		if err := ApplyDirectoryOverrides(cfg, *dataDir, *cacheDir, *logDir, *backupDir, *pidFile); err != nil {
			return nil, err
		}
		cfg.Maintenance = *maintenance
		cfg.Arguments = append([]string(nil), flags.Args()...)
		cfg.Color, cfg.Language = *color, *language
		return cfg, nil
	}
	if *update != "" {
		if err := validateUpdateArguments(*update, flags.Args()); err != nil {
			return nil, usageError(err)
		}
		cfg, err := LoadFromDir(*configDir)
		if err != nil {
			return nil, err
		}
		cfg.Update = *update
		cfg.Arguments = append([]string(nil), flags.Args()...)
		cfg.Color, cfg.Language = *color, *language
		return cfg, nil
	}
	if help || showVersion || *shell != "" {
		action := "serve"
		if help {
			action = "help"
		}
		if showVersion {
			action = "version"
		}
		return &Config{Action: action, Help: help, ShowVersion: showVersion, Shell: *shell, Color: *color, Language: *language, Arguments: append([]string(nil), flags.Args()...)}, nil
	}
	cfg, err := LoadFromDir(*configDir)
	if err != nil {
		return nil, err
	}
	if err := ApplyDirectoryOverrides(cfg, *dataDir, *cacheDir, *logDir, *backupDir, *pidFile); err != nil {
		return nil, err
	}
	if *port != "" {
		httpPort, httpsPort, err := ParsePortSpec(*port)
		if err != nil {
			return nil, usageError(fmt.Errorf("invalid --port value: %w", err))
		}
		cfg.Server.Port, cfg.Server.HTTPSPort = httpPort, httpsPort
	}
	if *address != "" {
		cfg.Server.Host = *address
	}
	if *baseURL != "" {
		cfg.Server.BaseURL = *baseURL
	}
	if debug {
		cfg.Server.Debug = true
		cfg.LogLevel = "debug"
	}
	if *mode != "" {
		if *mode != "production" && *mode != "development" && *mode != "debug" {
			return nil, usageError(fmt.Errorf("invalid --mode value %q", *mode))
		}
		cfg.Server.Mode = *mode
		if *mode == "debug" && !cfg.DebugExplicit {
			cfg.Server.Debug = true
			cfg.LogLevel = "debug"
		}
	}
	cfg.Action, cfg.Help, cfg.ShowVersion, cfg.Color, cfg.Language, cfg.Shell, cfg.I2P = "serve", help, showVersion, *color, *language, *shell, i2p
	cfg.Color = colorMode
	cfg.Daemon = cfg.Server.Daemonize || daemon
	cfg.Service, cfg.Maintenance, cfg.Update = *service, *maintenance, *update
	cfg.Arguments = append([]string(nil), flags.Args()...)
	if help {
		cfg.Action = "help"
	}
	if showVersion {
		cfg.Action = "version"
	}
	if status {
		cfg.Action = "status"
	}
	debugFlagExplicit := false
	flags.Visit(func(current *flag.Flag) {
		if current.Name == "color" {
			cfg.CLIColorExplicit = true
		}
		if current.Name == "debug" {
			debugFlagExplicit = true
		}
		if current.Name == "i2p" {
			cfg.Server.I2P.Enabled = i2p
		}
	})
	if debugFlagExplicit {
		cfg.DebugExplicit = true
		cfg.Server.Debug = debug
	}
	if !cfg.DebugExplicit {
		cfg.Server.Debug = cfg.Server.Mode == "debug"
	}
	if cfg.Server.Debug {
		cfg.LogLevel = "debug"
	}
	if cfg.Server.Debug {
		cfg.LogLevel = "debug"
	}
	return cfg, nil
}

func usageError(err error) error {
	return fmt.Errorf("%w; use --help for usage", err)
}

// normalizeOptionalUpdate supplies the documented install action when --update
// appears without a value. Explicit actions and command-help forms are retained.
func normalizeOptionalUpdate(args []string) []string {
	result := append([]string(nil), args...)
	for index, argument := range result {
		if argument != "--update" {
			continue
		}
		if index+1 == len(result) {
			result[index] = "--update=yes"
			continue
		}
		next := result[index+1]
		if next == "--help" || next == "-h" || next == "help" || strings.HasPrefix(next, "-") {
			result[index] = "--update=yes"
		}
	}
	return result
}

func validServiceAction(action string) bool {
	switch action {
	case "start", "restart", "stop", "reload", "--install", "--uninstall", "--disable":
		return true
	default:
		return false
	}
}

func validMaintenanceAction(action string) bool {
	switch action {
	case "backup", "restore", "update", "mode", "setup", "setup-token", "pgp", "security", "secret", "token", "data", "compliance", "scheduler", "email", "tor":
		return true
	default:
		return false
	}
}

func validateUpdateArguments(action string, arguments []string) error {
	switch action {
	case "check", "yes":
		if len(arguments) != 0 {
			return fmt.Errorf("--update %s does not accept additional arguments", action)
		}
	case "branch":
		if len(arguments) != 1 || !validUpdateBranch(arguments[0]) {
			return errors.New("--update branch requires stable, beta, devel, daily, rolling, dev, or development")
		}
	default:
		return fmt.Errorf("unknown --update action %q", action)
	}
	return nil
}

func validUpdateBranch(branch string) bool {
	switch branch {
	case "stable", "beta", "devel", "daily", "rolling", "dev", "development":
		return true
	default:
		return false
	}
}

func commandHelp(args []string, commands ...string) (string, bool) {
	for index := 0; index+1 < len(args); index++ {
		next := args[index+1]
		if next != "--help" && next != "-h" && next != "help" {
			continue
		}
		for _, command := range commands {
			if args[index] == "--"+command {
				return command, true
			}
		}
	}
	return "", false
}

// LoadFromDir loads configuration from an explicit directory before applying
// environment overrides.
func LoadFromDir(directory string) (*Config, error) {
	configDir := resolveConfigDir()
	if directory != "" {
		safe, err := safeConfigDirectory(directory)
		if err != nil {
			return nil, fmt.Errorf("invalid config directory: %w", err)
		}
		configDir = safe
	}
	directories, err := resolveDirectories()
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		ConfigDir:   configDir,
		DataDir:     directories.DataDir,
		CacheDir:    directories.CacheDir,
		DatabaseDir: directories.DatabaseDir,
		LogDir:      directories.LogDir,
		BackupDir:   directories.BackupDir,
		PIDFile:     directories.PIDFile,
		Application: ApplicationConfig{Name: InternalName, Theme: "dark"},
		Server: ServerConfig{
			APIVersion:         "v1",
			AdminPath:          "administration",
			WebCORS:            "*",
			PublicOrigin:       "",
			FQDN:               detectedHostname(),
			Mode:               "production",
			Daemonize:          false,
			PIDFileEnabled:     true,
			HealthzRootEnabled: false,
			Host:               "[::]",
			TrustedProxies:     TrustedProxiesConfig{Additional: []string{}, ClientIPHeader: "auto"},
			Port:               defaultPort(),
			LetsEncrypt: LetsEncryptConfig{
				Enabled:        false,
				Email:          "",
				Challenge:      "http-01",
				Staging:        false,
				DNSProvider:    "",
				DNSCredentials: map[string]string{},
				Domains:        nil,
			},
			TLSMinVersion:  "TLS1.2",
			BaseURL:        "/",
			Timezone:       defaultServerTimezone(),
			Update:         UpdateConfig{Branch: "stable"},
			Debug:          false,
			MaxRequestSize: 100 * 1024 * 1024, // 100MB
			RequestTimeout: 30 * time.Second,
			Limits:         ServerLimitsConfig{MaxBodySize: 10 * 1024 * 1024, MaxActiveRequests: max(32, min(4096, runtime.NumCPU()*64)), ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second},
			Maintenance:    MaintenanceConfig{SelfHealing: MaintenanceSelfHealingConfig{RetryInterval: 30 * time.Second}},
			URLDetection:   URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true},
			Tor: TorConfig{
				Binary:                    "",
				Expose:                    false,
				ContactEmail:              "",
				UseNetwork:                false,
				AllowUserPreference:       true,
				MaxCircuits:               32,
				StartupTimeout:            60,
				CircuitTimeout:            60,
				BootstrapTimeout:          180,
				SafeLogging:               true,
				MaxStreamsPerCircuit:      100,
				CloseCircuitOnStreamLimit: true,
				BandwidthRate:             "1 MB",
				BandwidthBurst:            "2 MB",
				MaxMonthlyBandwidth:       "100 GB",
				NumIntroPoints:            3,
				VirtualPort:               80,
			},
			I2P: I2PConfig{
				Enabled:          IsApplicationContainer(),
				Expose:           false,
				SAMAddress:       i2pDefaultSAMAddress,
				VirtualPort:      80,
				InboundLength:    3,
				OutboundLength:   3,
				InboundQuantity:  5,
				OutboundQuantity: 5,
				SignatureType:    7,
				BootstrapTimeout: 300,
			},
			Metrics: MetricsConfig{
				Enabled:              true,
				RootEnabled:          true,
				AllowUnauthenticated: false,
				IncludeSystem:        true,
				IncludeRuntime:       true,
			},
			Notifications: NotificationsConfig{
				WebUI:         WebUINotificationsConfig{Position: "top-right", Duration: 3, WarningDuration: 5},
				BackupSuccess: false, BackupFailure: true, SSLExpiring: true,
				SSLExpiringDays: 7, SSLRenewalFailed: true, SecurityAlerts: true,
				UpdateAvailable: false,
			},
		},
		Scheduler: defaultSchedulerConfig(),
		Database: DatabaseConfig{
			Type:       "sqlite",
			URL:        "",
			Host:       "",
			Port:       5432,
			Name:       "casreg",
			User:       "",
			Password:   "",
			SSLMode:    "disable",
			PoolSize:   25,
			Migrations: true,
		},
		Storage: StorageConfig{
			Backend:     "local",
			Path:        filepath.Join(directories.DataDir, "storage"),
			S3Endpoint:  "",
			S3Bucket:    "",
			S3Region:    "us-east-1",
			S3AccessKey: "",
			S3SecretKey: "",
			S3UseSSL:    true,
			NFSServer:   "",
			NFSPath:     "",
		},
		Security: SecurityConfig{
			JWTSecret:     "",
			CSRFSecret:    "",
			JWTExpiration: 24 * time.Hour,
			TrustedIPs:    []string{},
			Blocklists: BlocklistsConfig{
				Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true,
				ExtraSources: []BlocklistSourceConfig{},
			},
			AccountLockout: AccountLockoutConfig{
				SoftLockAttempts: 5, SoftLockWindow: 15 * time.Minute, SoftLockDuration: 15 * time.Minute,
				HardLockAttempts: 10, HardLockWindow: time.Hour, HardLockDuration: time.Hour,
				PermanentLockAttempts: 15, PermanentLockWindow: 24 * time.Hour,
			},
			IPBlock:    IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: time.Hour, MaxDuration: 7 * 24 * time.Hour, HistoryRetentionDays: 90},
			Reports:    SecurityReportsConfig{RetentionDays: 365},
			CSPEnabled: true, HSTSEnabled: true, HSTSMaxAge: 2 * 365 * 24 * time.Hour,
			PasskeysEnabled: true,
			Password: PasswordPolicyConfig{
				MinLength:        8,
				RequireUppercase: false,
				RequireLowercase: false,
				RequireNumber:    false,
				RequireSpecial:   false,
				MaxAgeDays:       0,
				HistoryCount:     0,
			},
		},
		GeoIP: GeoIPConfig{
			DenyCountries: []string{}, AllowCountries: []string{}, UnknownBehavior: "allow", TorBehavior: "allow",
			ContentRestrictions: map[string][]string{}, Presets: map[string][]string{},
		},
		SMTP: SMTPConfig{
			Enabled:       false,
			Host:          "",
			Port:          587,
			Username:      "",
			Password:      "",
			From:          "",
			FromName:      "",
			TLS:           "auto",
			SubjectPrefix: "",
		},
		Pages: PagesConfig{Contact: ContactPageConfig{
			Enabled:        true,
			Captcha:        "simple",
			SuccessMessage: "Thank you. We received your report.",
			Antispam: ContactAntispamConfig{
				Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200,
				PerIP: 5, PerEmail: 3, Global: 60, Window: time.Hour,
				MaxLinks: 10, RejectMarkup: true, Strikes: 3, BanHours: 24,
				ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24,
			},
		}},
		Support: SupportConfig{
			Enabled:                true,
			BotEnabled:             true,
			ChatEnabled:            true,
			GuestTickets:           false,
			FileAttachments:        true,
			SatisfactionSurveys:    true,
			MaxTicketChars:         10000,
			MaxAttachmentMB:        25,
			MaxConcurrentChats:     20,
			AgentInactivityMin:     15,
			BotMaxAttempts:         3,
			AllowedAttachmentTypes: []string{"image/jpeg", "image/png", "image/webp", "application/pdf", "text/plain"},
			TicketRateLimit:        10,
			ChatTimeoutMin:         15,
			SLAAutoCloseDays:       7,
			BusinessHours: SupportBusinessHoursConfig{
				Timezone:     "UTC",
				WeekdayStart: "09:00",
				WeekdayEnd:   "17:00",
				Weekend:      false,
			},
			RateLimit: SupportRateLimitConfig{
				GuestTicketCreate: 3,
				GuestKBSearch:     30,
				GuestFileUploadMB: 10,
				UserTicketCreate:  10,
				UserChatMessages:  60,
				UserFileUploadMB:  25,
			},
		},
		Redis: RedisConfig{
			Type:          "memory",
			Enabled:       false,
			Host:          "localhost",
			Port:          6379,
			Password:      "",
			Database:      0,
			SSL:           false,
			TLSSkipVerify: true,
			PoolSize:      10,
			MinIdle:       2, Timeout: 5 * time.Second, Prefix: "casreg:", TTL: time.Hour,
			ClusterNodes: []string{},
		},
		Web: WebConfig{HSTS: WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true}},
		Features: FeaturesConfig{
			SearchEnabled:         true,
			QuotasEnabled:         true,
			NotificationsEnabled:  true,
			ScanningEnabled:       true,
			SignatureVerification: true,
			AllowPublicRegistries: true,
			AllowGuestAccess:      true,
		},
		Users:         UsersConfig{Enabled: true, RegistrationMode: "open", RequireEmailVerification: true, AllowedEmailDomains: []string{}, BlockedEmailDomains: []string{}},
		Organizations: OrganizationsConfig{Enabled: true, CreationMode: "open", Invites: OrganizationInvitesConfig{ExpirationDays: 7}, Tokens: OrganizationTokensConfig{ExpirationDays: 90, MaxExpiryDays: 365}},
		Auth:          AuthConfig{EmailVerifyTTL: 48 * time.Hour, PasswordResetTTL: time.Hour},
		Privacy: PrivacyConfig{
			DataSold: false,
			Consent: PrivacyConsentConfig{
				ShowUntilAcknowledged: true,
				PolicyURL:             "/server/privacy",
				PolicyVersion:         "1",
				ShowPreferences:       true,
			},
			Cookies: PrivacyCookiesConfig{PreferencesEnabled: true, AnalyticsEnabled: true},
		},
		I18n: I18nConfig{DefaultLanguage: "en", AvailableLanguages: i18n.Codes()},
		CLI:  CLIConfig{BinaryDownload: CLIBinaryDownloadConfig{Dir: filepath.Join(directories.DataDir, "cli")}},
		RateLimit: RateLimitConfig{
			Enabled:        true,
			Requests:       1000,
			Window:         1 * time.Hour,
			AnonymousLimit: 100,
			Read:           RateLimitClassConfig{Requests: 120, Window: time.Minute},
			Write:          RateLimitClassConfig{Requests: 10, Window: time.Minute},
			Health:         RateLimitClassConfig{Requests: 120, Window: time.Minute},
			Strict:         RateLimitClassConfig{Requests: 10, Window: 15 * time.Minute},
			AuthFailures:   AuthFailureRateLimitConfig{Requests: 5, Window: 15 * time.Minute, PrefixRequests: 20, GlobalRequests: 1000},
			FileUpload:     RateLimitClassConfig{Requests: 10, Window: time.Hour},
			GlobalBurst:    240,
			Auth: AuthRateLimitConfig{
				Login:         RateLimitClassConfig{Requests: 5, Window: 15 * time.Minute},
				PasswordReset: RateLimitClassConfig{Requests: 3, Window: time.Hour},
				Registration:  RateLimitClassConfig{Requests: 5, Window: time.Hour},
			},
		},
		Quota: QuotaConfig{
			DefaultUserQuota: 0, // 0 = unlimited
			DefaultOrgQuota:  0,
			DefaultRepoQuota: 0,
			GracePeriod:      24 * time.Hour,
			CleanupInterval:  1 * time.Hour,
		},
		LogLevel: "",
		Logs:     DefaultLogsConfig(),
	}
	if host := configuredFQDN(cfg); host != "" {
		cfg.Contact.Security.Email = "security@" + host
	}
	defaults, err := cloneConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("copy built-in configuration defaults: %w", err)
	}

	writePort, err := loadConfigurationFiles(cfg)
	if err != nil {
		return nil, err
	}
	applyEnvironment(cfg)
	if err := applyDatabaseURL(cfg); err != nil {
		cfg.Database.URLInvalid = true
		log.Printf("server.database.url is invalid; starting in database maintenance mode")
	}
	if err := applyCacheURL(cfg); err != nil {
		warnInvalidConfigValue(cfg.ConfigDir, "server.cache.url")
		resetCacheConfiguration(cfg)
	}
	sanitizeConfiguration(cfg)
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		log.Printf("invalid server.port, using a random port in the default range")
		cfg.Server.Port = randomAvailablePort()
		writePort = true
	}
	if writePort {
		if err := writeServerPort(filepath.Join(cfg.ConfigDir, "server.yml"), cfg.Server.Port); err != nil {
			log.Printf("cannot persist server.port in server.yml: %v", err)
		}
	}

	if err := validateWithDefaults(cfg, defaults); err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}
	if err := ensureMetricsTokens(cfg); err != nil {
		return nil, fmt.Errorf("initialize metrics service tokens: %w", err)
	}
	if err := ensureOperatorToken(cfg); err != nil {
		return nil, fmt.Errorf("initialize operator token: %w", err)
	}
	if err := ensureEncryptionKey(cfg); err != nil {
		return nil, fmt.Errorf("initialize encryption key: %w", err)
	}
	return cfg, nil
}

func cloneConfig(cfg *Config) (*Config, error) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var clone Config
	if err := json.Unmarshal(data, &clone); err != nil {
		return nil, err
	}
	return &clone, nil
}

func validateWithDefaults(cfg, defaults *Config) error {
	for attempt := 0; attempt < 64; attempt++ {
		err := Validate(cfg)
		if err == nil {
			return nil
		}
		key, reset := resetInvalidConfigValue(cfg, defaults, err.Error())
		if !reset {
			return err
		}
		warnInvalidConfigValue(cfg.ConfigDir, key)
	}
	return errors.New("too many invalid configuration values")
}

func resetInvalidConfigValue(cfg, defaults *Config, message string) (string, bool) {
	reset := func(key string, apply func()) (string, bool) {
		apply()
		return key, true
	}
	switch {
	case strings.Contains(message, "unsupported i18n language") || strings.Contains(message, "duplicate i18n language") || strings.Contains(message, "available_languages must include"):
		return reset("server.i18n.available_languages", func() { cfg.I18n.AvailableLanguages = append([]string(nil), defaults.I18n.AvailableLanguages...) })
	case strings.Contains(message, "invalid server.logs") || strings.Contains(message, "server.logs."):
		return reset("server.logs", func() { cfg.Logs, cfg.LogLevel = defaults.Logs, defaults.LogLevel })
	case strings.Contains(message, "server.notifications.webui.position"):
		return reset("server.notifications.webui.position", func() { cfg.Server.Notifications.WebUI.Position = defaults.Server.Notifications.WebUI.Position })
	case strings.Contains(message, "server.notifications.webui.duration"):
		return reset("server.notifications.webui.duration", func() { cfg.Server.Notifications.WebUI.Duration = defaults.Server.Notifications.WebUI.Duration })
	case strings.Contains(message, "server.notifications.webui.warning_duration"):
		return reset("server.notifications.webui.warning_duration", func() {
			cfg.Server.Notifications.WebUI.WarningDuration = defaults.Server.Notifications.WebUI.WarningDuration
		})
	case strings.Contains(message, "invalid server port"):
		return reset("server.port", func() { cfg.Server.Port, cfg.Server.HTTPSPort = randomAvailablePort(), 0 })
	case strings.Contains(message, "invalid server.ssl.letsencrypt.challenge"):
		return reset("server.ssl.letsencrypt.challenge", func() { cfg.Server.LetsEncrypt.Challenge = defaults.Server.LetsEncrypt.Challenge })
	case strings.Contains(message, "server.ssl.letsencrypt.email") || strings.Contains(message, "dns_provider is required") || strings.Contains(message, "requires an HTTPS listener"):
		return reset("server.ssl.letsencrypt.enabled", func() { cfg.Server.LetsEncrypt.Enabled = false })
	case strings.Contains(message, "server.ssl.cert and server.ssl.key"):
		return reset("server.ssl.cert", func() {
			cfg.Server.TLSCertPath, cfg.Server.TLSKeyPath = defaults.Server.TLSCertPath, defaults.Server.TLSKeyPath
		})
	case strings.Contains(message, "invalid server.ssl.min_version"):
		return reset("server.ssl.min_version", func() { cfg.Server.TLSMinVersion = defaults.Server.TLSMinVersion })
	case strings.Contains(message, "invalid HTTPS port"):
		return reset("server.https_port", func() { cfg.Server.HTTPSPort = defaults.Server.HTTPSPort })
	case strings.Contains(message, "invalid server mode"):
		return reset("server.mode", func() { cfg.Server.Mode = defaults.Server.Mode })
	case strings.Contains(message, "invalid base URL") || strings.Contains(message, "baseurl"):
		return reset("server.baseurl", func() { cfg.Server.BaseURL = defaults.Server.BaseURL })
	case strings.Contains(message, "API version and admin path"):
		if cfg.Server.APIVersion == "" || strings.Contains(cfg.Server.APIVersion, "/") {
			return reset("server.api_version", func() { cfg.Server.APIVersion = defaults.Server.APIVersion })
		}
		return reset("server.admin_path", func() { cfg.Server.AdminPath = defaults.Server.AdminPath })
	case strings.Contains(message, "invalid server.public_origin"):
		return reset("server.public_origin", func() { cfg.Server.PublicOrigin = defaults.Server.PublicOrigin })
	case strings.Contains(message, "invalid server.url_detection"):
		return reset("server.url_detection", func() { cfg.Server.URLDetection = defaults.Server.URLDetection })
	case strings.Contains(message, "invalid server.tor."):
		return reset("server.tor", func() { cfg.Server.Tor = defaults.Server.Tor })
	case strings.Contains(message, "invalid server.i2p."):
		return reset("server.i2p", func() { cfg.Server.I2P = defaults.Server.I2P })
	case strings.Contains(message, "invalid server.users.registration.mode"):
		return reset("server.users.registration.mode", func() { cfg.Users.RegistrationMode = defaults.Users.RegistrationMode })
	case strings.Contains(message, "invalid server.orgs.creation.mode"):
		return reset("server.orgs.creation.mode", func() { cfg.Organizations.CreationMode = defaults.Organizations.CreationMode })
	case strings.Contains(message, "invalid email registration domain"):
		return reset("server.users.registration.allowed_domains", func() {
			cfg.Users.AllowedEmailDomains = append([]string(nil), defaults.Users.AllowedEmailDomains...)
			cfg.Users.BlockedEmailDomains = append([]string(nil), defaults.Users.BlockedEmailDomains...)
		})
	case strings.Contains(message, "server.auth.email_verify_ttl"):
		return reset("server.auth.email_verify_ttl", func() { cfg.Auth.EmailVerifyTTL = defaults.Auth.EmailVerifyTTL })
	case strings.Contains(message, "server.auth.password_reset_ttl"):
		return reset("server.auth.password_reset_ttl", func() { cfg.Auth.PasswordResetTTL = defaults.Auth.PasswordResetTTL })
	case strings.Contains(message, "invalid web.cors origin"):
		return reset("web.cors", func() { cfg.Server.WebCORS = defaults.Server.WebCORS })
	case strings.Contains(message, "SMTP enabled"):
		return reset("server.notifications.email.smtp.enabled", func() { cfg.SMTP = defaults.SMTP })
	case strings.Contains(message, "unsupported database type"):
		return reset("server.database.driver", func() { cfg.Database.Type = defaults.Database.Type })
	case strings.Contains(message, "unsupported storage backend") || strings.Contains(message, "S3 endpoint") || strings.Contains(message, "invalid S3 endpoint") || strings.Contains(message, "NFS server"):
		return reset("server.storage.backend", func() {
			cfg.Storage = defaults.Storage
			cfg.Storage.Backend = "local"
		})
	case strings.Contains(message, "support limits") || strings.Contains(message, "support.bot_max_attempts") || strings.Contains(message, "support rate limits") || strings.Contains(message, "support.business_hours") || strings.Contains(message, "support.allowed_attachment_types"):
		return reset("server.support", func() { cfg.Support = defaults.Support })
	default:
		return "", false
	}
}

func warnInvalidConfigValue(configDir, key string) {
	filename, line := configValueSource(configDir, key)
	if filename != "" {
		log.Printf("invalid configuration value %s:%d %s; using default", filename, line, key)
		return
	}
	log.Printf("invalid configuration value %s; using default", key)
}

func configValueSource(configDir, key string) (string, int) {
	keys := [][]string{strings.Split(key, ".")}
	if strings.HasPrefix(key, "server.storage.") {
		keys = append(keys, strings.Split(strings.TrimPrefix(key, "server."), "."))
	}
	files := []string{filepath.Join(configDir, "server.yml")}
	if entries, err := os.ReadDir(filepath.Join(configDir, "server.d")); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") || (filepath.Ext(name) != ".yml" && filepath.Ext(name) != ".yaml") || !entry.Type().IsRegular() {
				continue
			}
			files = append(files, filepath.Join(configDir, "server.d", name))
		}
	}
	files = append(files, filepath.Join(configDir, "secrets.yml"))
	var found string
	var foundLine int
	for _, filename := range files {
		data, err := os.ReadFile(filename)
		if err != nil {
			continue
		}
		var document yaml.Node
		if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
			continue
		}
		for _, candidate := range keys {
			if line, ok := yamlPathLine(document.Content[0], candidate); ok {
				found, foundLine = filepath.Base(filename), line
			}
		}
	}
	return found, foundLine
}

func yamlPathLine(node *yaml.Node, path []string) (int, bool) {
	if len(path) == 0 {
		return 0, false
	}
	if node.Kind != yaml.MappingNode {
		return 0, false
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Value != path[0] {
			continue
		}
		if len(path) == 1 {
			return value.Line, true
		}
		return yamlPathLine(value, path[1:])
	}
	return 0, false
}

func applyDatabaseURL(cfg *Config) error {
	if cfg == nil || strings.TrimSpace(cfg.Database.URL) == "" {
		return nil
	}
	value := strings.TrimSpace(cfg.Database.URL)
	parsed, err := url.Parse(value)
	if err != nil {
		return errors.New("connection URL is invalid")
	}
	driver := ""
	switch strings.ToLower(parsed.Scheme) {
	case "", "file", "sqlite", "sqlite2", "sqlite3":
		driver = "sqlite"
	case "postgres", "postgresql":
		driver = "postgres"
	case "mysql", "mariadb":
		driver = "mysql"
	case "sqlserver", "mssql":
		driver = "sqlserver"
	case "libsql", "https", "http":
		driver = "libsql"
	case "mongodb", "mongodb+srv", "jdbc":
		return errors.New("this URL scheme is not accepted for the primary database")
	default:
		return errors.New("unsupported database URL scheme")
	}
	postgresSocket := false
	if driver == "postgres" && parsed.Hostname() == "" {
		hosts := parsed.Query()["host"]
		postgresSocket = len(hosts) == 1 && strings.HasPrefix(hosts[0], "/") && !strings.ContainsRune(hosts[0], '\x00')
	}
	if parsed.Scheme != "" && parsed.Scheme != "file" && parsed.Scheme != "sqlite" && parsed.Scheme != "sqlite2" && parsed.Scheme != "sqlite3" && parsed.Hostname() == "" && !postgresSocket {
		return errors.New("connection URL must include a host")
	}
	if driver == "libsql" {
		if err := normalizeLibSQLDatabaseURL(cfg, parsed); err != nil {
			return err
		}
	}
	driverHint := normalizeDatabaseDriver(os.Getenv("DATABASE_DRIVER"))
	if driverHint != "" && driverHint != driver {
		logrus.WithField("variable", "DATABASE_DRIVER").Warn("Database URL scheme selects a different driver")
	}
	cfg.Database.Type = driver
	return nil
}

func normalizeLibSQLDatabaseURL(cfg *Config, parsed *url.URL) error {
	if parsed.User != nil || parsed.Fragment != "" {
		return errors.New("libSQL URL must not contain credentials or a fragment")
	}
	query := parsed.Query()
	queryToken := ""
	unsupportedQuery := false
	for key, values := range query {
		switch strings.ToLower(key) {
		case "authtoken", "auth_token", "jwt":
			if len(values) != 1 || values[0] == "" || queryToken != "" && queryToken != values[0] {
				unsupportedQuery = true
				if queryToken == "" && len(values) > 0 {
					queryToken = values[0]
				}
			} else {
				queryToken = values[0]
			}
			query.Del(key)
		default:
			unsupportedQuery = true
		}
	}
	if cfg.Database.Token == "" {
		cfg.Database.Token = queryToken
	} else if queryToken != "" && cfg.Database.Token != queryToken {
		log.Printf("server.database.token is already set; ignoring the token query parameter")
	}
	parsed.RawQuery = query.Encode()
	cfg.Database.URL = parsed.String()
	if cfg.ConfigDir != "" {
		if err := persistNormalizedLibSQLConfig(cfg); err != nil {
			return errors.New("cannot persist normalized libSQL credentials")
		}
	}
	if unsupportedQuery {
		return errors.New("libSQL URL must not contain query parameters")
	}
	if parsed.Scheme == "http" {
		if err := validatePrivateDatabaseHTTPHost(parsed.Hostname()); err != nil {
			return err
		}
	}
	return nil
}

func validatePrivateDatabaseHTTPHost(host string) error {
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		if address.IsPrivate() || address.IsLoopback() {
			return nil
		}
		return errors.New("unencrypted libSQL HTTP requires a private or loopback host")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
	if err != nil || len(addresses) == 0 {
		return errors.New("unencrypted libSQL HTTP host must resolve only to private or loopback addresses")
	}
	for _, item := range addresses {
		address, parseErr := netip.ParseAddr(item.IP.String())
		if parseErr != nil || !address.IsPrivate() && !address.IsLoopback() {
			return errors.New("unencrypted libSQL HTTP host must resolve only to private or loopback addresses")
		}
	}
	return nil
}

func persistNormalizedLibSQLConfig(cfg *Config) error {
	secretPath := filepath.Join(cfg.ConfigDir, "secrets.yml")
	files := []string{filepath.Join(cfg.ConfigDir, "server.yml"), secretPath}
	if entries, err := os.ReadDir(filepath.Join(cfg.ConfigDir, "server.d")); err == nil {
		for _, entry := range entries {
			if entry.Type().IsRegular() && (filepath.Ext(entry.Name()) == ".yml" || filepath.Ext(entry.Name()) == ".yaml") {
				files = append(files, filepath.Join(cfg.ConfigDir, "server.d", entry.Name()))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	urlPersisted := false
	for _, filename := range files {
		values, valid := readConfigMap(filename)
		if !valid {
			continue
		}
		if getPath(values, "server", "database", "url") == nil {
			continue
		}
		setPath(values, []string{"server", "database", "url"}, cfg.Database.URL)
		if err := writeConfigMapAtomic(filename, values); err != nil {
			return err
		}
		urlPersisted = true
	}
	if !urlPersisted {
		if err := mergeAndWriteConfigMap(filepath.Join(cfg.ConfigDir, "server.yml"), map[string]any{"server": map[string]any{"database": map[string]any{"url": cfg.Database.URL}}}); err != nil {
			return err
		}
	}
	secrets, valid := readConfigMap(secretPath)
	if !valid {
		if _, err := os.Lstat(secretPath); err == nil {
			return errors.New("secrets configuration is invalid")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		secrets = map[string]any{}
	}
	if cfg.Database.Token != "" {
		setPath(secrets, []string{"server", "database", "token"}, cfg.Database.Token)
		if err := writeConfigMapAtomic(secretPath, secrets); err != nil {
			return err
		}
	}
	return nil
}

func normalizeDatabaseDriver(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "postgres", "pgsql", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "mssql", "sqlserver":
		return "sqlserver"
	case "libsql", "turso":
		return "libsql"
	default:
		return ""
	}
}

// LegacyAppSecrets returns the effective app_secrets values for startup migration.
func (cfg *Config) LegacyAppSecrets() map[string]string {
	values := make(map[string]string, len(cfg.legacyAppSecrets))
	for name, value := range cfg.legacyAppSecrets {
		values[name] = value
	}
	return values
}

// CompleteLegacyAppSecretMigration removes source values after the database import succeeds.
func (cfg *Config) CompleteLegacyAppSecretMigration() error {
	if len(cfg.legacyAppSecretSources) == 0 {
		return nil
	}
	serverPath := filepath.Join(cfg.ConfigDir, "server.yml")
	if sourceContainsPath(cfg.legacyAppSecretSources, serverPath) {
		backupPath := filepath.Join(cfg.ConfigDir, "server.yml.bak")
		if _, err := os.Lstat(backupPath); errors.Is(err, os.ErrNotExist) {
			original, readErr := os.ReadFile(serverPath)
			if readErr != nil {
				return fmt.Errorf("read original server configuration: %w", readErr)
			}
			if err := writeBytesAtomic(backupPath, original); err != nil {
				return fmt.Errorf("back up original server configuration: %w", err)
			}
		} else if err != nil {
			return fmt.Errorf("inspect server configuration backup: %w", err)
		}
	}
	updated := make(map[string]map[string]any)
	for _, entry := range cfg.legacyAppSecretSources {
		values, ok := updated[entry.path]
		if !ok {
			var valid bool
			values, valid = readConfigMap(entry.path)
			if !valid {
				return fmt.Errorf("cannot verify legacy secret source %s", filepath.Base(entry.path))
			}
			updated[entry.path] = values
		}
		if !yamlValuesEqual(getPath(values, entry.key...), entry.value) {
			return fmt.Errorf("legacy secret source changed during migration: %s", filepath.Base(entry.path))
		}
		removePath(values, entry.key...)
	}
	for filename, values := range updated {
		if err := writeConfigMapAtomic(filename, values); err != nil {
			return fmt.Errorf("remove imported legacy secrets from %s: %w", filepath.Base(filename), err)
		}
		verified, ok := readConfigMap(filename)
		if !ok {
			return fmt.Errorf("verify migrated configuration %s", filepath.Base(filename))
		}
		for _, entry := range cfg.legacyAppSecretSources {
			if entry.path == filename && pathExists(verified, entry.key...) {
				return fmt.Errorf("legacy secret remains after migration in %s", filepath.Base(filename))
			}
		}
	}
	cfg.legacyAppSecretSources = nil
	return nil
}

func sourceContainsPath(sources []legacyAppSecretSource, path string) bool {
	for _, source := range sources {
		if source.path == path {
			return true
		}
	}
	return false
}

func readLegacyAppSecrets(sources []configSource) (map[string]string, []legacyAppSecretSource) {
	legacyPaths := []struct {
		path []string
		name string
	}{
		{[]string{"server", "security", "installation_secret"}, "installation_secret"},
		{[]string{"server", "security", "installation_secret_previous"}, "installation_secret_previous"},
		{[]string{"server", "security", "installation_secret_previous_expires"}, "installation_secret_previous_until"},
		{[]string{"server", "security", "encryption_key_previous"}, "encryption_key_previous"},
		{[]string{"server", "security", "encryption_key_previous_expires"}, "encryption_key_previous_until"},
	}
	effective := make(map[string]string)
	entries := make([]legacyAppSecretSource, 0)
	for _, source := range sources {
		for _, legacy := range legacyPaths {
			if !pathExists(source.values, legacy.path...) {
				continue
			}
			value := getPath(source.values, legacy.path...)
			text, ok := value.(string)
			if !ok {
				if timestamp, ok := value.(time.Time); ok {
					text = timestamp.UTC().Format(time.RFC3339)
				} else {
					text = fmt.Sprint(value)
				}
			}
			effective[legacy.name] = text
			entries = append(entries, legacyAppSecretSource{path: source.path, key: legacy.path, value: value})
		}
	}
	return effective, entries
}

func sanitizeConfiguration(cfg *Config) {
	sanitizeContactConfiguration(cfg)
	if cfg.Security.Password.MinLength < 8 || cfg.Security.Password.MinLength > 1024 {
		log.Printf("invalid server.security.password.min_length, using default")
		cfg.Security.Password.MinLength = 8
	}
	if cfg.Security.Password.MaxAgeDays < 0 {
		log.Printf("invalid server.security.password.max_age_days, using default")
		cfg.Security.Password.MaxAgeDays = 0
	}
	if cfg.Security.Password.HistoryCount < 0 || cfg.Security.Password.HistoryCount > 1000 {
		log.Printf("invalid server.security.password.history_count, using default")
		cfg.Security.Password.HistoryCount = 0
	}
	if cfg.Security.Reports.RetentionDays < 1 || cfg.Security.Reports.RetentionDays > 3650 {
		log.Printf("invalid server.security.reports.retention_days, using default")
		cfg.Security.Reports.RetentionDays = 365
	}
	if cfg.Security.IPBlock.HistoryRetentionDays < 1 || cfg.Security.IPBlock.HistoryRetentionDays > 3650 {
		log.Printf("invalid server.security.ip_blocks.history_retention_days, using default")
		cfg.Security.IPBlock.HistoryRetentionDays = 90
	}
	if cfg.Compliance.HIPAA || cfg.Compliance.SOC2 || cfg.Compliance.PCIDSS {
		if cfg.Security.Password.MinLength < 12 {
			cfg.Security.Password.MinLength = 12
		}
		cfg.Security.Password.RequireUppercase = true
		cfg.Security.Password.RequireLowercase = true
		cfg.Security.Password.RequireNumber = true
		cfg.Security.Password.RequireSpecial = true
		if cfg.Security.Password.MaxAgeDays < 90 {
			cfg.Security.Password.MaxAgeDays = 90
		}
		if cfg.Security.Password.HistoryCount < 12 {
			cfg.Security.Password.HistoryCount = 12
		}
	}
	if strings.TrimSpace(cfg.Application.Name) == "" {
		cfg.Application.Name = InternalName
	}
	if strings.TrimSpace(cfg.SMTP.FromName) == "" {
		cfg.SMTP.FromName = cfg.Application.Name
	}
	if strings.TrimSpace(cfg.SMTP.From) == "" {
		if host := configuredFQDN(cfg); host != "" {
			cfg.SMTP.From = "no-reply@" + host
		}
	}
	if cfg.Server.Timezone == "" {
		cfg.Server.Timezone = defaultServerTimezone()
	}
	if _, err := time.LoadLocation(cfg.Server.Timezone); err != nil {
		log.Printf("invalid server.timezone, using default %q", defaultServerTimezone())
		cfg.Server.Timezone = defaultServerTimezone()
	}
	if cfg.Scheduler.Timezone == "" {
		cfg.Scheduler.Timezone = defaultSchedulerTimezone
	}
	if _, err := time.LoadLocation(cfg.Scheduler.Timezone); err != nil {
		if _, defaultErr := time.LoadLocation(defaultSchedulerTimezone); defaultErr == nil {
			log.Printf("invalid server.scheduler.timezone %q, using default %q", cfg.Scheduler.Timezone, defaultSchedulerTimezone)
			cfg.Scheduler.Timezone = defaultSchedulerTimezone
		} else {
			log.Printf("invalid server.scheduler.timezone %q and default %q unavailable, using UTC", cfg.Scheduler.Timezone, defaultSchedulerTimezone)
			cfg.Scheduler.Timezone = "UTC"
		}
	}
	if cfg.Scheduler.CatchUpWindow <= 0 {
		cfg.Scheduler.CatchUpWindow = time.Hour
	}
	if cfg.Scheduler.NodeID == "" {
		cfg.Scheduler.NodeID = schedulerNodeID()
	} else if !validSchedulerNodeID(cfg.Scheduler.NodeID) {
		log.Printf("invalid server.cluster.node_id, using the normalized hostname")
		cfg.Scheduler.NodeID = schedulerNodeID()
	}
	if cfg.Server.APIVersion == "" || strings.Contains(cfg.Server.APIVersion, "/") {
		log.Printf("invalid server.api_version, using default")
		cfg.Server.APIVersion = "v1"
	}
	if err := validateAdminPath(cfg.Server.AdminPath); err != nil {
		log.Printf("invalid server.admin_path, using default")
		cfg.Server.AdminPath = "administration"
	}
	if cfg.SMTP.Host != "" {
		cfg.SMTP.Enabled = true
	}
	switch cfg.SMTP.TLS {
	case "auto":
		cfg.SMTP.UseTLS = cfg.SMTP.Port == 465
		cfg.SMTP.UseSTARTTLS = cfg.SMTP.Port != 465
	case "starttls":
		cfg.SMTP.UseTLS = false
		cfg.SMTP.UseSTARTTLS = true
	case "tls":
		cfg.SMTP.UseTLS = true
		cfg.SMTP.UseSTARTTLS = false
	case "none":
		cfg.SMTP.UseTLS = false
		cfg.SMTP.UseSTARTTLS = false
	default:
		log.Printf("invalid server.notifications.email.smtp.tls, using auto")
		cfg.SMTP.TLS = "auto"
		cfg.SMTP.UseTLS = cfg.SMTP.Port == 465
		cfg.SMTP.UseSTARTTLS = cfg.SMTP.Port != 465
	}
	switch cfg.Database.Type {
	case "sqlite", "postgres", "mysql", "sqlserver", "libsql":
	default:
		log.Printf("invalid server.database.driver, using default")
		cfg.Database.Type = "sqlite"
	}
	switch cfg.Storage.Backend {
	case "local", "s3", "nfs":
	default:
		log.Printf("invalid storage.backend, using default")
		cfg.Storage.Backend = "local"
	}
}

func sanitizeContactConfiguration(cfg *Config) {
	contact := &cfg.Pages.Contact
	switch contact.Captcha {
	case "simple":
		contact.CaptchaSiteKey = ""
		contact.CaptchaSecretKey = ""
	case "recaptcha", "hcaptcha":
		if contact.CaptchaSiteKey == "" || contact.CaptchaSecretKey == "" {
			missing := "server.pages.contact.captcha_site_key"
			if contact.CaptchaSecretKey == "" {
				missing = "server.pages.contact.captcha_secret_key"
			}
			log.Printf("invalid %s for %s, using simple CAPTCHA", missing, contact.Captcha)
			contact.Captcha = "simple"
			contact.CaptchaSiteKey = ""
			contact.CaptchaSecretKey = ""
		}
	default:
		log.Printf("invalid server.pages.contact.captcha, using simple CAPTCHA")
		contact.Captcha = "simple"
		contact.CaptchaSiteKey = ""
		contact.CaptchaSecretKey = ""
	}
	antispam := &contact.Antispam
	if antispam.MinFillSeconds < 0 {
		antispam.MinFillSeconds = 3
	}
	if antispam.MaxAgeSeconds <= 0 {
		antispam.MaxAgeSeconds = 43200
	}
	if antispam.PerIP < 0 || antispam.PerEmail < 0 || antispam.Global < 0 {
		antispam.PerIP, antispam.PerEmail, antispam.Global = 5, 3, 60
	}
	if antispam.Window <= 0 {
		antispam.Window = time.Hour
	}
	if antispam.MaxLinks < 0 {
		antispam.MaxLinks = 10
	}
	if antispam.Strikes < 0 {
		antispam.Strikes = 3
	}
	if antispam.BanHours < 0 {
		antispam.BanHours = 24
	}
	if antispam.ReviewMinSeconds < 0 {
		antispam.ReviewMinSeconds = 2
	}
	if antispam.ReviewMaxSeconds <= 0 {
		antispam.ReviewMaxSeconds = 900
	}
	if antispam.DuplicateWindowHours < 0 {
		antispam.DuplicateWindowHours = 24
	}
}

func configuredFQDN(cfg *Config) string {
	devMode := cfg != nil && IsDevelopmentMode(cfg.Server.Mode)
	for _, domain := range ValidDomainEntries(os.Getenv("DOMAIN"), devMode) {
		if validEmailDomain(domain) {
			return domain
		}
	}
	if cfg != nil {
		if parsed, err := url.Parse(cfg.Server.PublicOrigin); err == nil && parsed.Hostname() != "" && validEmailDomain(parsed.Hostname()) {
			return parsed.Hostname()
		}
	}
	hostname, err := os.Hostname()
	if err == nil && validEmailDomain(hostname) {
		return hostname
	}
	return ""
}

func validateAdminPath(value string) error {
	if len(value) < 2 || len(value) > 32 || strings.HasPrefix(value, "-") || strings.HasSuffix(value, "-") {
		return fmt.Errorf("invalid admin path length or hyphen placement")
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return fmt.Errorf("invalid admin path character")
		}
	}
	reserved := map[string]struct{}{"api": {}, "health": {}, "healthz": {}, "metrics": {}, "version": {}, ".well-known": {}, "about": {}, "privacy": {}, "contact": {}, "help": {}, "terms": {}, "preferences": {}, "docs": {}, "auth": {}, "security": {}, "static": {}, "assets": {}}
	if _, blocked := reserved[value]; blocked {
		return fmt.Errorf("reserved admin path")
	}
	return nil
}

func resolveConfigDir() string {
	if configured := os.Getenv("CONFIG_DIR"); configured != "" {
		safe, err := safeConfigDirectory(configured)
		if err == nil {
			return safe
		}
		log.Printf("invalid CONFIG_DIR, using the platform default")
	}
	return defaultDirectories(runtime.GOOS, os.Geteuid() == 0, homeDirectory(), os.Getenv("PROGRAMDATA")).ConfigDir
}

type directories struct {
	ConfigDir   string
	DataDir     string
	CacheDir    string
	DatabaseDir string
	LogDir      string
	BackupDir   string
	PIDFile     string
}

// CommandDirectories contains application paths before loading configuration.
type CommandDirectories struct {
	ConfigDir   string
	DataDir     string
	CacheDir    string
	DatabaseDir string
	LogDir      string
	BackupDir   string
	PIDFile     string
}

func resolveDirectories() (directories, error) {
	defaults := defaultDirectories(runtime.GOOS, os.Geteuid() == 0, homeDirectory(), os.Getenv("PROGRAMDATA"))
	databaseDirSet := os.Getenv("DATABASE_DIR") != ""
	values := []struct {
		name   string
		target *string
	}{
		{"DATA_DIR", &defaults.DataDir},
		{"CACHE_DIR", &defaults.CacheDir},
		{"DATABASE_DIR", &defaults.DatabaseDir},
		{"LOG_DIR", &defaults.LogDir},
		{"BACKUP_DIR", &defaults.BackupDir},
		{"PID_FILE", &defaults.PIDFile},
	}
	for _, value := range values {
		if configured := os.Getenv(value.name); configured != "" {
			safe, err := safeConfigDirectory(configured)
			if err != nil {
				return directories{}, fmt.Errorf("invalid %s: %w", value.name, err)
			}
			*value.target = safe
		}
	}
	if !databaseDirSet {
		defaults.DatabaseDir = filepath.Join(defaults.DataDir, "db")
	}
	return defaults, nil
}

func ResolveCommandDirectories(args []string) (CommandDirectories, error) {
	paths := defaultDirectories(runtime.GOOS, true, homeDirectory(), os.Getenv("PROGRAMDATA"))
	if configured := os.Getenv("CONFIG_DIR"); configured != "" {
		safe, err := safeConfigDirectory(configured)
		if err != nil {
			return CommandDirectories{}, fmt.Errorf("invalid CONFIG_DIR: %w", err)
		}
		paths.ConfigDir = safe
	}
	databaseDirSet := os.Getenv("DATABASE_DIR") != ""
	for _, value := range []struct {
		name   string
		target *string
	}{{"DATA_DIR", &paths.DataDir}, {"CACHE_DIR", &paths.CacheDir}, {"DATABASE_DIR", &paths.DatabaseDir}, {"LOG_DIR", &paths.LogDir}, {"BACKUP_DIR", &paths.BackupDir}, {"PID_FILE", &paths.PIDFile}} {
		if configured := os.Getenv(value.name); configured != "" {
			safe, err := safeConfigDirectory(configured)
			if err != nil {
				return CommandDirectories{}, fmt.Errorf("invalid %s: %w", value.name, err)
			}
			*value.target = safe
		}
	}
	if !databaseDirSet {
		paths.DatabaseDir = filepath.Join(paths.DataDir, "db")
	}
	if configured, ok, err := commandPathFlag(args, "config"); err != nil {
		return CommandDirectories{}, err
	} else if ok {
		paths.ConfigDir = configured
	}
	dataOverridden := false
	for _, value := range []struct {
		name   string
		target *string
	}{{"data", &paths.DataDir}, {"cache", &paths.CacheDir}, {"log", &paths.LogDir}, {"backup", &paths.BackupDir}, {"pid", &paths.PIDFile}} {
		configured, ok, err := commandPathFlag(args, value.name)
		if err != nil {
			return CommandDirectories{}, err
		}
		if ok {
			*value.target = configured
			dataOverridden = dataOverridden || value.name == "data"
		}
	}
	if dataOverridden && !databaseDirSet {
		paths.DatabaseDir = filepath.Join(paths.DataDir, "db")
	}
	return CommandDirectories(paths), nil
}

func commandPathFlag(args []string, name string) (string, bool, error) {
	flag := "--" + name
	for index, argument := range args {
		value := ""
		found := false
		if strings.HasPrefix(argument, flag+"=") {
			value, found = strings.TrimPrefix(argument, flag+"="), true
		} else if argument == flag {
			if index+1 >= len(args) || strings.HasPrefix(args[index+1], "-") {
				return "", false, fmt.Errorf("%s requires a directory path", flag)
			}
			value, found = args[index+1], true
		}
		if !found {
			continue
		}
		safe, err := safeConfigDirectory(value)
		if err != nil {
			return "", false, fmt.Errorf("invalid %s path: %w", flag, err)
		}
		return safe, true, nil
	}
	return "", false, nil
}

func defaultDirectories(goos string, privileged bool, home, programData string) directories {
	var paths directories
	switch goos {
	case "windows":
		if privileged {
			base := filepath.Join(programData, InternalOrg, InternalName)
			paths = directories{ConfigDir: base, DataDir: filepath.Join(base, "data"), CacheDir: filepath.Join(base, "cache"), LogDir: filepath.Join(base, "logs"), BackupDir: filepath.Join(programData, "Backups", InternalOrg, InternalName), PIDFile: filepath.Join(base, InternalName+".pid")}
		} else {
			config := filepath.Join(home, "AppData", "Roaming", InternalOrg, InternalName)
			data := filepath.Join(home, "AppData", "Local", InternalOrg, InternalName)
			paths = directories{ConfigDir: config, DataDir: data, CacheDir: filepath.Join(data, "cache"), LogDir: filepath.Join(data, "logs"), BackupDir: filepath.Join(home, "AppData", "Local", "Backups", InternalOrg, InternalName), PIDFile: filepath.Join(data, InternalName+".pid")}
		}
	case "darwin":
		if privileged {
			base := filepath.Join(string(filepath.Separator), "Library", "Application Support", InternalOrg, InternalName)
			paths = directories{ConfigDir: base, DataDir: filepath.Join(base, "data"), CacheDir: filepath.Join(string(filepath.Separator), "Library", "Caches", InternalOrg, InternalName), LogDir: filepath.Join(string(filepath.Separator), "Library", "Logs", InternalOrg, InternalName), BackupDir: filepath.Join(string(filepath.Separator), "Library", "Backups", InternalOrg, InternalName), PIDFile: filepath.Join(string(filepath.Separator), "var", "run", InternalOrg, InternalName, InternalName+".pid")}
		} else {
			base := filepath.Join(home, "Library", "Application Support", InternalOrg, InternalName)
			paths = directories{ConfigDir: base, DataDir: base, CacheDir: filepath.Join(home, "Library", "Caches", InternalOrg, InternalName), LogDir: filepath.Join(home, "Library", "Logs", InternalOrg, InternalName), BackupDir: filepath.Join(home, "Library", "Backups", InternalOrg, InternalName), PIDFile: filepath.Join(base, InternalName+".pid")}
		}
	default:
		if privileged {
			dataRoot, configRoot, cacheRoot, logRoot, backupRoot := "/var/lib", "/etc", "/var/cache", "/var/log", "/mnt/Backups"
			if goos == "freebsd" || goos == "openbsd" || goos == "netbsd" {
				dataRoot, configRoot, cacheRoot, logRoot, backupRoot = "/var/db", "/usr/local/etc", "/var/cache", "/var/log", "/var/backups"
			}
			base := filepath.Join(dataRoot, InternalOrg, InternalName)
			paths = directories{ConfigDir: filepath.Join(configRoot, InternalOrg, InternalName), DataDir: base, CacheDir: filepath.Join(cacheRoot, InternalOrg, InternalName), LogDir: filepath.Join(logRoot, InternalOrg, InternalName), BackupDir: filepath.Join(backupRoot, InternalOrg, InternalName), PIDFile: filepath.Join("/var/run", InternalOrg, InternalName, InternalName+".pid")}
		} else {
			data := filepath.Join(home, ".local", "share", InternalOrg, InternalName)
			paths = directories{ConfigDir: filepath.Join(home, ".config", InternalOrg, InternalName), DataDir: data, CacheDir: filepath.Join(home, ".cache", InternalOrg, InternalName), LogDir: filepath.Join(home, ".local", "log", InternalOrg, InternalName), BackupDir: filepath.Join(home, ".local", "share", "Backups", InternalOrg, InternalName), PIDFile: filepath.Join(data, InternalName+".pid")}
		}
	}
	if paths.BackupDir == "" {
		paths.BackupDir = filepath.Join(paths.DataDir, "backup")
	}
	paths.DatabaseDir = filepath.Join(paths.DataDir, "db")
	if privileged && !backupDirectoryAvailable(paths.BackupDir) {
		paths.BackupDir = filepath.Join(paths.DataDir, "backup")
	}
	return paths
}

func backupDirectoryAvailable(path string) bool {
	info, err := os.Stat(filepath.Dir(path))
	return err == nil && info.IsDir() && info.Mode().Perm()&0o222 != 0
}

func homeDirectory() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "."
	}
	return home
}

// ApplyDirectoryOverrides applies filesystem CLI overrides after environment paths resolve.
func ApplyDirectoryOverrides(cfg *Config, dataDir, cacheDir, logDir, backupDir, pidFile string) error {
	oldDataDir := cfg.DataDir
	for _, value := range []struct {
		name   string
		input  string
		target *string
	}{{"--data", dataDir, &cfg.DataDir}, {"--cache", cacheDir, &cfg.CacheDir}, {"--log", logDir, &cfg.LogDir}, {"--backup", backupDir, &cfg.BackupDir}, {"--pid", pidFile, &cfg.PIDFile}} {
		if value.input == "" {
			continue
		}
		safe, err := safeConfigDirectory(value.input)
		if err != nil {
			return fmt.Errorf("invalid %s path: %w", value.name, err)
		}
		*value.target = safe
	}
	if cfg.DatabaseDir == filepath.Join(oldDataDir, "db") && os.Getenv("DATABASE_DIR") == "" {
		cfg.DatabaseDir = filepath.Join(cfg.DataDir, "db")
	}
	if cfg.Storage.Path == filepath.Join(oldDataDir, "storage") {
		cfg.Storage.Path = filepath.Join(cfg.DataDir, "storage")
	}
	return nil
}

func safeConfigDirectory(input string) (string, error) {
	if input == "" {
		return "", fmt.Errorf("empty directory path")
	}
	for _, character := range input {
		if character < 32 || character == 127 {
			return "", fmt.Errorf("directory path contains control characters")
		}
	}
	for _, segment := range strings.Split(filepath.ToSlash(input), "/") {
		if segment == ".." {
			return "", fmt.Errorf("directory path contains traversal")
		}
	}
	return filepath.Clean(input), nil
}

func defaultPort() int {
	if IsApplicationContainer() {
		return 80
	}
	return randomAvailablePort()
}

func randomAvailablePort() int {
	randomPort, err := rand.Int(rand.Reader, big.NewInt(1000))
	if err != nil {
		return 64000
	}
	start := randomPort.Int64()
	for offset := int64(0); offset < 1000; offset++ {
		port := 64000 + int((start+offset)%1000)
		listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
		if err == nil {
			_ = listener.Close()
			return port
		}
	}
	return 64000 + int(start)
}

// IsApplicationContainer reports whether this process is in an application container.
func IsApplicationContainer() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" {
		return false
	}
	if data, err := os.ReadFile("/proc/1/comm"); err == nil {
		initName := strings.TrimSpace(string(data))
		if initName == "systemd" || initName == "openrc-init" {
			return false
		}
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	if os.Getenv("container") != "" {
		return true
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		contents := strings.ToLower(string(data))
		for _, marker := range []string{"/docker/", "/kubepods/", "/libpod/", "/containerd/", "/lxc/"} {
			if strings.Contains(contents, marker) {
				return true
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(os.Getppid()), "comm")); err == nil {
		parent := strings.TrimSpace(string(data))
		for _, marker := range []string{"tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", InternalName} {
			if parent == marker {
				return true
			}
		}
	}
	return false
}

func loadConfigurationFiles(cfg *Config) (bool, error) {
	defaults, err := cloneConfig(cfg)
	if err != nil {
		return false, fmt.Errorf("copy built-in configuration defaults: %w", err)
	}
	if err := os.MkdirAll(cfg.ConfigDir, 0o700); err != nil {
		return false, fmt.Errorf("create configuration directory: %w", err)
	}
	if err := secureConfigurationDirectory(cfg.ConfigDir); err != nil {
		return false, err
	}
	legacyPath := filepath.Join(cfg.ConfigDir, "server.yaml")
	serverPath := filepath.Join(cfg.ConfigDir, "server.yml")
	if _, err := os.Lstat(serverPath); errors.Is(err, os.ErrNotExist) {
		if _, legacyErr := os.Lstat(legacyPath); legacyErr == nil {
			if err := os.Rename(legacyPath, serverPath); err != nil {
				log.Printf("cannot migrate server.yaml to server.yml: %v", err)
			}
		}
	}
	firstRun := false
	if _, err := os.Lstat(serverPath); errors.Is(err, os.ErrNotExist) {
		firstRun = true
	}
	cfg.FirstRun = firstRun
	if err := secureConfigurationFile(serverPath); err != nil {
		return false, err
	}

	sources := make([]configSource, 0)
	serverValues, serverValid := readConfigMap(serverPath)
	if serverValid {
		sources = append(sources, configSource{path: serverPath, values: serverValues})
	}
	loadedPort := false
	dropDir := filepath.Join(cfg.ConfigDir, "server.d")
	legacyDropDir := filepath.Join(cfg.ConfigDir, "yaml.d")
	if _, dropErr := os.Lstat(dropDir); errors.Is(dropErr, os.ErrNotExist) {
		if _, legacyErr := os.Lstat(legacyDropDir); legacyErr == nil {
			if renameErr := os.Rename(legacyDropDir, dropDir); renameErr != nil {
				log.Printf("cannot rename legacy yaml.d configuration directory; reading it as server.d: %v", renameErr)
				dropDir = legacyDropDir
			} else {
				log.Printf("renamed legacy yaml.d configuration directory to server.d")
			}
		}
	} else if dropErr == nil {
		if _, legacyErr := os.Lstat(legacyDropDir); legacyErr == nil {
			log.Printf("legacy yaml.d configuration directory is ignored because server.d exists")
		}
	}
	if info, err := os.Stat(dropDir); err == nil && info.IsDir() {
		permissionPath := dropDir
		if linkInfo, linkErr := os.Lstat(dropDir); linkErr == nil && linkInfo.Mode()&os.ModeSymlink != 0 {
			resolved, resolveErr := filepath.EvalSymlinks(dropDir)
			if resolveErr != nil {
				log.Printf("ignoring unresolved configuration drop-in directory %s", filepath.Base(dropDir))
			} else {
				log.Printf("resolved configuration path %s -> %s", dropDir, resolved)
				permissionPath = resolved
			}
		}
		if err := secureConfigurationDirectory(permissionPath); err != nil {
			log.Printf("ignoring configuration drop-in directory %s: %v", filepath.Base(dropDir), err)
		} else {
			entries, err := os.ReadDir(dropDir)
			if err != nil {
				log.Printf("cannot read configuration drop-in directory %s: %v", dropDir, err)
			} else {
				ordinaryFiles := make([]string, 0, len(entries))
				clusterFiles := make([]string, 0, 1)
				for _, entry := range entries {
					name := entry.Name()
					if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") {
						continue
					}
					if filepath.Ext(name) != ".yml" && filepath.Ext(name) != ".yaml" {
						continue
					}
					filePath := filepath.Join(dropDir, name)
					readOnly := entry.Type()&os.ModeSymlink != 0
					if readOnly {
						if _, resolveErr := filepath.EvalSymlinks(filePath); resolveErr != nil {
							log.Printf("ignoring unresolved configuration drop-in %s", name)
							continue
						}
					}
					if isRegularFileFollowSymlink(filePath) {
						if !readOnly {
							if err := secureConfigurationFile(filePath); err != nil {
								log.Printf("ignoring insecure configuration drop-in %s: %v", filepath.Base(filePath), err)
								continue
							}
						}
						if name == "cluster.yml" {
							clusterFiles = append(clusterFiles, filePath)
						} else {
							ordinaryFiles = append(ordinaryFiles, filePath)
						}
					}
				}
				files := append(ordinaryFiles, clusterFiles...)
				for _, filePath := range files {
					values, ok := readConfigMap(filePath)
					if !ok {
						continue
					}
					readOnly := isSymlinkPath(filePath)
					sources = append(sources, configSource{path: filePath, values: values, readOnly: readOnly})
				}
			}
		}
	}

	for _, source := range sources {
		if value := getPath(source.values, "server", "port"); value != nil && validPortValue(value) {
			loadedPort = true
		}
	}
	if err := migrateLegacyKeys(sources); err != nil {
		return false, fmt.Errorf("migrate legacy configuration keys: %w", err)
	}
	cfg.legacyAppSecrets, cfg.legacyAppSecretSources = readLegacyAppSecrets(sources)
	secretsPath := filepath.Join(cfg.ConfigDir, "secrets.yml")
	if err := secureConfigurationFile(secretsPath); err != nil {
		if _, statErr := os.Lstat(secretsPath); statErr == nil {
			cfg.SecretsUnreadable = true
		} else {
			return false, err
		}
	}
	secretValues, secretsValid := readConfigMap(secretsPath)
	if !secretsValid {
		if _, statErr := os.Lstat(secretsPath); statErr == nil {
			cfg.SecretsUnreadable = true
		}
		secretValues = map[string]any{}
	}
	if cfg.SecretsUnreadable {
		log.Printf("ERROR secrets.yml line %d is unreadable; secrets are unavailable", configParseLine(secretsPath))
	} else {
		if firstRun {
			if err := seedInitOnlyEnvironment(&sources, secretValues, cfg.ConfigDir); err != nil {
				return false, fmt.Errorf("seed first-run configuration: %w", err)
			}
		}
		if err := seedInitialDatabaseConfig(&sources, secretValues, cfg.ConfigDir, firstRun); err != nil {
			return false, fmt.Errorf("seed initial database configuration: %w", err)
		}
		if err := ensureEncryptionKeySecretValues(sources, secretValues, secretsPath); err != nil {
			return false, fmt.Errorf("initialize encryption key: %w", err)
		}
		if err := migrateLegacyDNSCredentials(sources, secretValues, secretsPath); err != nil {
			return false, fmt.Errorf("migrate legacy DNS credentials: %w", err)
		}
		if secretsValid {
			letsencrypt := childMap(childMap(childMap(secretValues, "server"), "ssl"), "letsencrypt")
			encryptionKey, _ := getPath(secretValues, "server", "security", "encryption_key").(string)
			credentials, changed, err := encryptDNSCredentialMap(encryptionKey, letsencrypt["dns_credentials"])
			if err != nil {
				return false, fmt.Errorf("secure server.ssl.letsencrypt.dns_credentials: %w", err)
			}
			if changed {
				setPath(secretValues, []string{"server", "ssl", "letsencrypt", "dns_credentials"}, credentials)
				if err := writeConfigMapAtomic(secretsPath, secretValues); err != nil {
					return false, fmt.Errorf("secure server.ssl.letsencrypt.dns_credentials: %w", err)
				}
			}
		}
		if err := migrateConfigSecrets(sources, secretValues, secretsPath); err != nil {
			return false, fmt.Errorf("migrate configuration credentials: %w", err)
		}
	}
	logConfigurationSourceOrder(sources, secretsPath, secretValues)
	for _, source := range sources {
		values := cloneConfigMap(source.values)
		stripConfigSecrets(values)
		expandEnvironmentReferences(values)
		removeEmptyConfigValues(values, nil)
		if value := getPath(values, "server", "port"); value != nil {
			if _, _, parseErr := ParsePortSpec(value); parseErr != nil {
				line := configValueLines(source.path)["server.port"]
				log.Printf("invalid configuration value %s:%d server.port; using the next lower value", filepath.Base(source.path), line)
				removePath(values, "server", "port")
			}
		}
		warnWrongConfigTypes(source.path, values, cfg, defaults)
		applyConfigMap(cfg, values)
	}
	for _, source := range sources {
		if source.degraded {
			cfg.Server.LetsEncrypt.DNSCredentialsError = "legacy DNS provider aliases conflict"
			break
		}
	}
	decryptedSecrets := cloneConfigMap(secretValues)
	letsencryptSecrets := childMap(childMap(childMap(decryptedSecrets, "server"), "ssl"), "letsencrypt")
	encryptionKey, _ := getPath(secretValues, "server", "security", "encryption_key").(string)
	credentials, err := decryptDNSCredentialMap(encryptionKey, letsencryptSecrets["dns_credentials"])
	if err != nil {
		return false, fmt.Errorf("decrypt server.ssl.letsencrypt.dns_credentials: %w", err)
	}
	if letsencryptSecrets["dns_credentials"] != nil {
		letsencryptSecrets["dns_credentials"] = credentials
	}
	if err := decryptSAMLProviderSecrets(decryptedSecrets, encryptionKey); err != nil {
		return false, err
	}
	expandEnvironmentReferences(decryptedSecrets)
	removeEmptyConfigValues(decryptedSecrets, nil)
	warnWrongConfigTypes(secretsPath, decryptedSecrets, cfg, defaults)
	applyConfigMap(cfg, decryptedSecrets)

	return !loadedPort, nil
}

func seedInitOnlyEnvironment(sources *[]configSource, secrets map[string]any, configDir string) error {
	serverValues := map[string]any{}
	secretValues := map[string]any{}
	if hostname := detectedHostname(); hostname != "" {
		configured := false
		for _, source := range *sources {
			server, _ := source.values["server"].(map[string]any)
			if value, ok := server["fqdn"]; ok && strings.TrimSpace(fmt.Sprint(value)) != "" {
				configured = true
				break
			}
		}
		if !configured {
			setPath(serverValues, []string{"server", "fqdn"}, hostname)
		}
	}
	for variable, key := range map[string][]string{
		"APPLICATION_NAME":    {"server", "branding", "title"},
		"APPLICATION_TAGLINE": {"server", "branding", "tagline"},
		"SMTP_HOST":           {"server", "notifications", "email", "smtp", "host"},
		"SMTP_USERNAME":       {"server", "notifications", "email", "smtp", "username"},
		"SMTP_TLS":            {"server", "notifications", "email", "smtp", "tls"},
		"SMTP_FROM_NAME":      {"server", "notifications", "email", "from", "name"},
		"SMTP_FROM_EMAIL":     {"server", "notifications", "email", "from", "email"},
	} {
		if value := strings.TrimSpace(os.Getenv(variable)); value != "" {
			setPath(serverValues, key, value)
		}
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_PORT")); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port >= 1 && port <= 65535 {
			setPath(serverValues, []string{"server", "notifications", "email", "smtp", "port"}, port)
		} else {
			log.Printf("invalid SMTP_PORT; ignoring first-run value")
		}
	}
	if password := os.Getenv("SMTP_PASSWORD"); password != "" {
		setPath(secretValues, []string{"server", "notifications", "email", "smtp", "password"}, password)
	}
	if value := strings.TrimSpace(os.Getenv("I2P_ENABLED")); value != "" {
		setPath(serverValues, []string{"server", "i2p", "enabled"}, ParseBoolOrDefault("I2P_ENABLED", value, IsTruthy(value)))
	}
	if len(serverValues) > 0 {
		serverPath := filepath.Join(configDir, "server.yml")
		var source *configSource
		for index := range *sources {
			if (*sources)[index].path == serverPath {
				source = &(*sources)[index]
				break
			}
		}
		if source == nil {
			*sources = append(*sources, configSource{path: serverPath, values: map[string]any{}})
			source = &(*sources)[len(*sources)-1]
		}
		mergeConfigMap(source.values, serverValues)
		if err := writeConfigMapAtomic(serverPath, source.values); err != nil {
			return fmt.Errorf("write first-run values to server.yml: %w", err)
		}
		verified, valid := readConfigMap(serverPath)
		if !valid || !yamlValuesEqual(source.values, verified) {
			return errors.New("verify first-run server.yml values")
		}
		source.values = verified
	}
	if len(secretValues) > 0 {
		mergeConfigMap(secrets, secretValues)
		if err := writeConfigFileSettings(filepath.Join(configDir, "secrets.yml"), secretValues); err != nil {
			return fmt.Errorf("write first-run credentials to secrets.yml: %w", err)
		}
	}
	return nil
}

func seedInitialDatabaseConfig(sources *[]configSource, secrets map[string]any, configDir string, firstRun bool) error {
	if !firstRun {
		return nil
	}
	serverPath := filepath.Join(configDir, "server.yml")
	if err := seedSeparateDatabaseEnvironment(sources, secrets, configDir); err != nil {
		return err
	}
	for _, connection := range []struct {
		variable string
		key      []string
	}{
		{"DATABASE_URL", []string{"server", "database", "url"}},
		{"CACHE_URL", []string{"server", "cache", "url"}},
	} {
		urlValue := strings.TrimSpace(os.Getenv(connection.variable))
		if urlValue == "" {
			continue
		}
		saved := savedConfigValue(*sources, secrets, connection.key)
		if saved == "" {
			if connectionHasCredential(urlValue) {
				setPath(secrets, connection.key, urlValue)
				if err := writeConfigMapAtomic(filepath.Join(configDir, "secrets.yml"), secrets); err != nil {
					return fmt.Errorf("save %s in secrets.yml: %w", connection.variable, err)
				}
			} else if err := saveServerConfigValue(sources, serverPath, connection.key, urlValue); err != nil {
				return fmt.Errorf("save %s in server.yml: %w", connection.variable, err)
			}
		} else if saved != urlValue {
			logrus.WithField("variable", connection.variable).Warn("Ignoring connection environment variable after first-run initialization")
		}
	}
	return nil
}

func seedSeparateDatabaseEnvironment(sources *[]configSource, secrets map[string]any, configDir string) error {
	databaseNames := []string{"DB_TYPE", "DATABASE_DRIVER", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"}
	cacheNames := []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"}
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	cacheURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	if databaseURL != "" {
		warnIgnoredEnvironment(databaseNames)
	} else if hasEnvironmentValue(databaseNames) {
		if savedConnectionExists(*sources, secrets, "database", []string{"url", "driver", "host", "port", "name", "username", "sslmode"}) {
			warnIgnoredEnvironment(databaseNames)
		} else if err := seedDatabaseFields(sources, secrets, configDir); err != nil {
			return err
		}
	}
	if cacheURL != "" {
		warnIgnoredEnvironment(cacheNames)
	} else if hasEnvironmentValue(cacheNames) {
		if savedConnectionExists(*sources, secrets, "cache", []string{"url", "type", "host", "port", "db", "username"}) {
			warnIgnoredEnvironment(cacheNames)
		} else if err := seedCacheFields(sources, secrets, configDir); err != nil {
			return err
		}
	}
	return nil
}

func seedDatabaseFields(sources *[]configSource, secrets map[string]any, configDir string) error {
	values := map[string]any{}
	typeValue := strings.TrimSpace(os.Getenv("DB_TYPE"))
	legacyType := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	if typeValue != "" && legacyType != "" && normalizeDatabaseDriver(typeValue) != normalizeDatabaseDriver(legacyType) {
		logrus.Warn("DB_TYPE overrides DATABASE_DRIVER during first-run database setup")
	}
	if typeValue == "" {
		typeValue = legacyType
	}
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	driver := normalizeDatabaseDriver(typeValue)
	if driver == "" && host != "" && (filepath.IsAbs(host) || strings.HasPrefix(strings.ToLower(host), "file:")) {
		driver = "sqlite"
	}
	if driver == "" && host != "" {
		logrus.Error("DB_TYPE is required when DB_HOST is a network host or Unix socket")
		if err := saveServerConfigValue(sources, filepath.Join(configDir, "server.yml"), []string{"server", "database", "url"}, "jdbc:unsupported"); err != nil {
			return fmt.Errorf("record invalid first-run database configuration: %w", err)
		}
		return nil
	}
	if typeValue != "" && driver == "" {
		logrus.Warn("invalid DB_TYPE; ignoring first-run database type")
	} else if driver != "" {
		values["driver"] = driver
	}
	if host != "" {
		if driver == "sqlite" {
			if err := saveServerConfigValue(sources, filepath.Join(configDir, "server.yml"), []string{"server", "database", "url"}, host); err != nil {
				return fmt.Errorf("save DB_HOST in server.yml: %w", err)
			}
			return nil
		}
		values["host"] = host
	}
	if value := strings.TrimSpace(os.Getenv("DB_PORT")); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			logrus.Warn("invalid DB_PORT; ignoring first-run value")
		} else {
			values["port"] = port
		}
	}
	for variable, field := range map[string]string{"DB_NAME": "name", "DB_USER": "username"} {
		if value := strings.TrimSpace(os.Getenv(variable)); value != "" {
			values[field] = value
		}
	}
	if password := os.Getenv("DB_PASSWORD"); password != "" {
		if saved := savedConfigValue(*sources, secrets, []string{"server", "database", "password"}); saved == "" {
			setPath(secrets, []string{"server", "database", "password"}, password)
			if err := writeConfigMapAtomic(filepath.Join(configDir, "secrets.yml"), secrets); err != nil {
				return fmt.Errorf("save DB_PASSWORD in secrets.yml: %w", err)
			}
		} else if saved != password {
			logrus.WithField("variable", "DB_PASSWORD").Warn("Ignoring first-run connection environment variable because its secret is already saved")
		}
	}
	return saveFirstRunSection(sources, filepath.Join(configDir, "server.yml"), "database", values)
}

func seedCacheFields(sources *[]configSource, secrets map[string]any, configDir string) error {
	values := map[string]any{}
	typeValue := strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE")))
	host := strings.TrimSpace(os.Getenv("CACHE_HOST"))
	if typeValue == "" && host != "" {
		typeValue = "valkey"
	}
	switch typeValue {
	case "":
	case "redis", "valkey", "memory", "none":
		values["type"] = typeValue
	default:
		logrus.Warn("invalid CACHE_TYPE; ignoring first-run cache type")
	}
	unixSocket := strings.HasPrefix(strings.ToLower(host), "unix://")
	if host != "" {
		values["host"] = host
	}
	for variable, field := range map[string]string{"CACHE_PORT": "port", "CACHE_DB": "db"} {
		if raw := strings.TrimSpace(os.Getenv(variable)); raw != "" {
			if unixSocket && variable == "CACHE_PORT" {
				continue
			}
			value, err := strconv.Atoi(raw)
			if err != nil || value < 0 || variable == "CACHE_PORT" && value > 65535 || variable == "CACHE_PORT" && value == 0 {
				logrus.WithField("variable", variable).Warn("Invalid first-run cache environment value")
			} else {
				values[field] = value
			}
		}
	}
	if user := strings.TrimSpace(os.Getenv("CACHE_USER")); user != "" {
		values["username"] = user
	}
	if password := os.Getenv("CACHE_PASSWORD"); password != "" {
		if saved := savedConfigValue(*sources, secrets, []string{"server", "cache", "password"}); saved == "" {
			setPath(secrets, []string{"server", "cache", "password"}, password)
			if err := writeConfigMapAtomic(filepath.Join(configDir, "secrets.yml"), secrets); err != nil {
				return fmt.Errorf("save CACHE_PASSWORD in secrets.yml: %w", err)
			}
		} else if saved != password {
			logrus.WithField("variable", "CACHE_PASSWORD").Warn("Ignoring first-run connection environment variable because its secret is already saved")
		}
	}
	return saveFirstRunSection(sources, filepath.Join(configDir, "server.yml"), "cache", values)
}

func saveFirstRunSection(sources *[]configSource, serverPath, section string, values map[string]any) error {
	if len(values) == 0 {
		return nil
	}
	settings := map[string]any{"server": map[string]any{section: values}}
	var source *configSource
	for index := range *sources {
		if (*sources)[index].path == serverPath {
			source = &(*sources)[index]
			break
		}
	}
	if source == nil {
		*sources = append(*sources, configSource{path: serverPath, values: map[string]any{}})
		source = &(*sources)[len(*sources)-1]
	}
	mergeConfigMap(source.values, settings)
	if err := writeConfigMapAtomic(serverPath, source.values); err != nil {
		return err
	}
	verified, valid := readConfigMap(serverPath)
	if !valid || !yamlValuesEqual(source.values, verified) {
		return errors.New("verify first-run connection settings")
	}
	source.values = verified
	return nil
}

func savedConnectionExists(sources []configSource, secrets map[string]any, section string, fields []string) bool {
	for _, field := range fields {
		path := []string{"server", section, field}
		if value := getPath(secrets, path...); value != nil && strings.TrimSpace(fmt.Sprint(value)) != "" {
			return true
		}
		for _, source := range sources {
			if value := getPath(source.values, path...); value != nil && strings.TrimSpace(fmt.Sprint(value)) != "" {
				return true
			}
		}
	}
	return false
}

func hasEnvironmentValue(names []string) bool {
	for _, name := range names {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return true
		}
	}
	return false
}

func warnIgnoredEnvironment(names []string) {
	set := make([]string, 0, len(names))
	for _, name := range names {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			set = append(set, name)
		}
	}
	if len(set) > 0 {
		logrus.WithField("variables", strings.Join(set, ",")).Warn("Ignoring first-run connection environment variables because a URL or saved connection is configured")
	}
}

func savedConfigValue(sources []configSource, secrets map[string]any, key []string) string {
	if value, ok := getPath(secrets, key...).(string); ok && value != "" {
		return value
	}
	for _, source := range sources {
		if value, ok := getPath(source.values, key...).(string); ok && value != "" {
			return value
		}
	}
	return ""
}

func saveServerConfigValue(sources *[]configSource, serverPath string, key []string, value string) error {
	var source *configSource
	for index := range *sources {
		if (*sources)[index].path == serverPath {
			source = &(*sources)[index]
			break
		}
	}
	if source == nil {
		*sources = append(*sources, configSource{path: serverPath, values: make(map[string]any)})
		source = &(*sources)[len(*sources)-1]
	}
	setPath(source.values, key, value)
	if err := writeConfigMapAtomic(serverPath, source.values); err != nil {
		return err
	}
	verified, valid := readConfigMap(serverPath)
	if !valid || !yamlValuesEqual(source.values, verified) {
		return errors.New("verify seeded server.yml")
	}
	source.values = verified
	return nil
}

func expandEnvironmentReferences(values map[string]any) {
	for key, value := range values {
		values[key] = expandEnvironmentValue(value)
	}
}

func expandEnvironmentValue(value any) any {
	switch typed := value.(type) {
	case string:
		return expandEnvironmentReference(typed)
	case map[string]any:
		expandEnvironmentReferences(typed)
		return typed
	case []any:
		for index, item := range typed {
			typed[index] = expandEnvironmentValue(item)
		}
		return typed
	default:
		return value
	}
}

func expandEnvironmentReference(value string) string {
	return environmentReferencePattern.ReplaceAllStringFunc(value, func(reference string) string {
		matches := environmentReferencePattern.FindStringSubmatch(reference)
		if len(matches) < 3 {
			return reference
		}
		if current, exists := os.LookupEnv(matches[1]); exists && current != "" {
			return current
		}
		if strings.Contains(reference, ":-") {
			return matches[2]
		}
		return ""
	})
}

func removeEmptyConfigValues(values map[string]any, prefix []string) {
	for key, value := range values {
		path := append(append([]string(nil), prefix...), key)
		if value == nil {
			delete(values, key)
			continue
		}
		if nested, ok := value.(map[string]any); ok {
			removeEmptyConfigValues(nested, path)
			if len(nested) == 0 {
				delete(values, key)
			}
			continue
		}
		if isMeaningfulEmptyConfigValue(path, value) {
			continue
		}
		switch typed := value.(type) {
		case string:
			if typed == "" {
				delete(values, key)
			}
		case []any:
			if len(typed) == 0 {
				delete(values, key)
			}
		case map[string]any:
			if len(typed) == 0 {
				delete(values, key)
			}
		}
	}
}

func isMeaningfulEmptyConfigValue(path []string, value any) bool {
	key := strings.Join(path, ".")
	switch typed := value.(type) {
	case string:
		return typed == "" && (key == "web.cors" || key == "server.update.cli_min_version" || key == "server.update.agent_min_version")
	case []any:
		return len(typed) == 0 && (key == "web.security.keyservers" || key == "server.ssl.letsencrypt.domains")
	default:
		return false
	}
}

// CORSOrigins resolves explicit origins, deployment domains, and the wildcard default.
func CORSOrigins(cfg *Config) (origins []string, allowAll, explicit, disabled bool) {
	if cfg == nil || cfg.Server.WebCORS == "" {
		return nil, false, false, true
	}
	if cfg.Server.WebCORS != "*" {
		for _, origin := range strings.Split(cfg.Server.WebCORS, ",") {
			if origin = strings.TrimSpace(origin); origin != "" {
				origins = append(origins, origin)
			}
		}
		explicit = len(origins) > 0
	}
	for _, domain := range ValidDomainEntries(os.Getenv("DOMAIN"), IsDevelopmentMode(cfg.Server.Mode)) {
		if validEmailDomain(domain) {
			origins = append(origins, "https://"+domain)
		}
	}
	if len(origins) == 0 && cfg.Server.WebCORS == "*" {
		return nil, true, false, false
	}
	return origins, false, explicit, false
}

func logConfigurationSourceOrder(sources []configSource, secretsPath string, secrets map[string]any) {
	owners := make(map[string]string)
	counts := make(map[string]int)
	for _, source := range sources {
		if filepath.Base(source.path) != "server.yml" {
			logrus.WithField("file", filepath.Base(source.path)).Info("Loaded configuration drop-in")
		}
		paths := make([][]string, 0)
		flattenConfigLeaves(source.values, nil, &paths)
		for _, path := range paths {
			key := strings.Join(path, ".")
			owners[key] = filepath.Base(source.path)
			counts[key]++
		}
	}
	paths := make([][]string, 0)
	flattenConfigLeaves(secrets, nil, &paths)
	for _, path := range paths {
		key := strings.Join(path, ".")
		owners[key] = filepath.Base(secretsPath)
		counts[key]++
	}
	keys := make([]string, 0)
	for key, count := range counts {
		if count > 1 {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		logrus.WithFields(logrus.Fields{"key": key, "file": owners[key]}).Debug("Configuration value override")
	}
}

func flattenConfigLeaves(values map[string]any, prefix []string, output *[][]string) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		path := append(append([]string(nil), prefix...), key)
		if nested, ok := values[key].(map[string]any); ok {
			flattenConfigLeaves(nested, path, output)
			continue
		}
		*output = append(*output, path)
	}
}

func configAreaForPath(path []string) string {
	if len(path) == 0 {
		return ""
	}
	if isLegacyAppSecretPath(path) {
		return ""
	}
	if path[0] == "server" {
		if len(path) == 1 {
			return "app"
		}
		switch path[1] {
		case "port", "address", "fqdn", "mode", "api_version", "baseurl", "base_url", "pidfile", "daemonize", "debug", "database", "cache", "ssl", "trusted_proxies", "cluster":
			return ""
		case "branding", "seo":
			return "branding"
		case "csrf", "url_detection", "compression", "healthz", "i18n":
			return "web"
		case "pages":
			return "pages"
		case "contact":
			return "contact"
		case "privacy", "compliance", "tracking":
			return "privacy"
		case "security", "rate_limit", "geoip", "limits", "tokens":
			return "security"
		case "logs":
			return "logs"
		case "metrics":
			return "metrics"
		case "notifications":
			return "notifications"
		case "tor":
			return "tor"
		case "i2p":
			return "i2p"
		case "maintenance", "scheduler", "update", "auto_update", "backup", "restore", "import":
			return "maintenance"
		case "auth", "users", "orgs", "session", "admin", "admin_path":
			return "accounts"
		default:
			return "app"
		}
	}
	if path[0] == "web" {
		if len(path) > 1 && path[1] == "ui" {
			return "branding"
		}
		return "web"
	}
	if path[0] == "data" {
		return "security"
	}
	if path[0] == "cli" {
		return "maintenance"
	}
	return "app"
}

// ClusterAreaForConfigPath returns the owning shared area-file name for a canonical key.
func ClusterAreaForConfigPath(key string) string {
	return configAreaForPath(strings.Split(key, "."))
}

func isLegacyAppSecretPath(path []string) bool {
	if len(path) != 3 || path[0] != "server" || path[1] != "security" {
		return false
	}
	switch path[2] {
	case "installation_secret", "installation_secret_previous", "installation_secret_previous_expires", "encryption_key_previous", "encryption_key_previous_expires":
		return true
	default:
		return false
	}
}

// migrateLegacyKeys rewrites aliases in each source while preserving values
// and keeping canonical values when both names are present.
func migrateLegacyKeys(sources []configSource) error {
	unresolvedLegacySchedules := make(map[string]bool)
	conflictingDNSProviderAliases := false
	canonicalDNSProviderExists := false
	firstDNSProvider, secondDNSProvider := any(nil), any(nil)
	firstDNSProviderExists, secondDNSProviderExists := false, false
	for _, source := range sources {
		canonicalDNSProviderExists = canonicalDNSProviderExists || pathExists(source.values, "server", "ssl", "letsencrypt", "dns_provider")
		if pathExists(source.values, "server", "ssl", "dns01", "provider") {
			firstDNSProvider, firstDNSProviderExists = getPath(source.values, "server", "ssl", "dns01", "provider"), true
		}
		if pathExists(source.values, "server", "ssl", "letsencrypt", "provider") {
			secondDNSProvider, secondDNSProviderExists = getPath(source.values, "server", "ssl", "letsencrypt", "provider"), true
		}
	}
	conflictingDNSProviderAliases = firstDNSProviderExists && secondDNSProviderExists && !yamlValuesEqual(firstDNSProvider, secondDNSProvider) && !canonicalDNSProviderExists
	for index := range sources {
		source := sources[index]
		values := cloneConfigMap(source.values)
		changed := false
		moves := []struct {
			from []string
			to   []string
		}{
			{[]string{"server", "security", "csrf"}, []string{"server", "csrf"}},
			{[]string{"web", "csrf"}, []string{"server", "csrf"}},
			{[]string{"server", "security", "hsts"}, []string{"web", "hsts"}},
			{[]string{"server", "security", "nel"}, []string{"web", "headers", "nel"}},
			{[]string{"server", "security", "headers", "clear_site_data"}, []string{"web", "headers", "clear_site_data"}},
			{[]string{"server", "title"}, []string{"server", "branding", "title"}},
			{[]string{"server", "description"}, []string{"server", "branding", "description"}},
			{[]string{"server", "branding", "logo_url"}, []string{"server", "branding", "logo"}},
			{[]string{"server", "branding", "favicon_url"}, []string{"server", "branding", "favicon"}},
			{[]string{"server", "branding", "primary_color"}, []string{"web", "ui", "accent"}},
			{[]string{"server", "admin", "email"}, []string{"server", "contact", "admin", "email"}},
			{[]string{"server", "admin", "path"}, []string{"server", "admin_path"}},
			{[]string{"server", "web", "cookie_consent", "message"}, []string{"server", "privacy", "consent", "message"}},
			{[]string{"server", "web", "cookie_consent", "policy_url"}, []string{"server", "privacy", "consent", "policy", "url"}},
			{[]string{"server", "security_headers", "hsts"}, []string{"web", "hsts", "enabled"}},
			{[]string{"server", "security_headers", "hsts_max_age"}, []string{"web", "hsts", "max_age_seconds"}},
			{[]string{"web", "favicon_url"}, []string{"server", "branding", "favicon"}},
			{[]string{"web", "ui", "favicon"}, []string{"server", "branding", "favicon"}},
			{[]string{"web", "ui", "logo"}, []string{"server", "branding", "logo"}},
		}
		for _, move := range moves {
			if migrateConfigPath(values, move.from, move.to, false) {
				changed = true
			}
		}
		if migrateConfigPath(values, []string{"server", "logging", "level"}, []string{"server", "logs", "level"}, false) {
			changed = true
		}
		if migrateConfigPath(values, []string{"server", "logging", "access_format"}, []string{"server", "logs", "access", "format"}, false) {
			changed = true
		}
		if moveConfigTree(values, []string{"server", "logging"}, []string{"server", "logs"}) {
			changed = true
		}
		if migrateTopLevelDatabase(values) {
			changed = true
		}
		if migrateLegacyBrandingContent(values) {
			changed = true
		}
		if migrateConfigPath(values, []string{"server", "seo", "default_title"}, []string{"server", "branding", "title"}, true) {
			changed = true
		}
		if migrateConfigPath(values, []string{"server", "seo", "default_description"}, []string{"server", "branding", "description"}, true) {
			changed = true
		}
		if migrateConfigPath(values, []string{"server", "seo", "opengraph", "image"}, []string{"server", "seo", "og_image"}, true) {
			changed = true
		}
		if migrateConfigPath(values, []string{"server", "seo", "twitter", "site"}, []string{"server", "seo", "twitter_handle"}, true) {
			changed = true
		}
		if migrateLegacyHTTPSPort(values) {
			changed = true
		}
		if canonicalDNSProviderExists {
			removedFirst := removePath(values, "server", "ssl", "dns01", "provider")
			removedSecond := removePath(values, "server", "ssl", "letsencrypt", "provider")
			if removedFirst || removedSecond {
				changed = true
			}
		} else if conflictingDNSProviderAliases {
			if pathExists(values, "server", "ssl", "dns01", "provider") || pathExists(values, "server", "ssl", "letsencrypt", "provider") {
				sources[index].degraded = true
			}
		} else if migrated, conflict := migrateLegacyDNSProviderAliases(values); migrated {
			changed = true
		} else if conflict {
			sources[index].degraded = true
			conflictingDNSProviderAliases = true
		}
		scheduleChanged, unresolved := migrateLegacySchedules(values)
		changed = scheduleChanged || changed
		for _, id := range unresolved {
			unresolvedLegacySchedules[id] = true
		}
		if normalizeSchedulerTasks(values) {
			changed = true
		}
		if moveConfigTree(values, []string{"server", "web"}, []string{"web"}) {
			changed = true
		}
		for _, key := range [][]string{
			{"server", "admin", "password"}, {"server", "admin", "token"},
			{"server", "admin", "username"}, {"server", "admin", "two_factor"},
			{"server", "branding", "theme_color"}, {"server", "branding", "source_code_url"},
			{"web", "footer", "custom_html"},
			{"server", "web", "cookie_consent", "enabled"}, {"server", "security_headers"},
			{"web", "cookie_consent", "enabled"}, {"server", "security", "headers"},
			{"server", "seo", "enabled"}, {"server", "seo", "sitemap", "enabled"},
			{"server", "seo", "feed", "enabled"}, {"server", "seo", "opengraph", "description"},
			{"server", "privacy", "content"}, {"server", "mcp"},
			{"server", "rate_limit", "enabled"}, {"server", "rate_limit", "requests"},
			{"server", "rate_limit", "window"}, {"server", "scheduler", "enabled"},
			{"server", "maintenance_mode"}, {"server", "i18n", "auto_detect"},
			{"server", "i18n", "rtl_languages"}, {"server", "i18n", "show_selector"},
			{"server", "i18n", "translations_dir"}, {"server", "geoip", "enabled"},
			{"server", "geoip", "dir"}, {"server", "geoip", "databases"},
			{"server", "geoip", "country_mode"}, {"server", "database", "sqlite"},
			{"server", "metrics", "endpoint"}, {"server", "notifications", "email_enabled"},
			{"server", "notifications", "webhook_enabled"}, {"server", "secret_key"},
			{"web", "permissions_policy"}, {"web", "honor_dnt"}, {"web", "robots", "ai_bots"},
			{"web", "llms", "enabled"},
		} {
			if removePath(values, key...) {
				changed = true
			}
		}
		if changed || (len(unresolved) > 0 && filepath.Base(source.path) == "server.yml") || (sources[index].degraded && filepath.Base(source.path) == "server.yml") {
			if source.readOnly {
				sources[index].values = values
				sources[index].degraded = true
				log.Printf("configuration drop-in %s is read-only; legacy settings were normalized in memory only", filepath.Base(source.path))
				continue
			}
			if filepath.Base(source.path) == "server.yml" {
				original, err := os.ReadFile(source.path)
				if err != nil {
					return err
				}
				if err := writeBytesAtomic(filepath.Join(filepath.Dir(source.path), "server.yml.bak"), original); err != nil {
					return err
				}
			}
			if changed {
				if err := writeConfigMapAtomic(source.path, values); err != nil {
					return fmt.Errorf("rewrite %s: %w", filepath.Base(source.path), err)
				}
				verified, ok := readConfigMap(source.path)
				if !ok || !yamlValuesEqual(values, verified) {
					return fmt.Errorf("cannot verify migrated configuration file %s", filepath.Base(source.path))
				}
				sources[index].values = values
			}
		}
	}
	if len(unresolvedLegacySchedules) > 0 {
		ids := make([]string, 0, len(unresolvedLegacySchedules))
		for id := range unresolvedLegacySchedules {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		log.Printf("unknown or malformed legacy scheduler task(s) in server.schedule (%s); preserving them for operator review", strings.Join(ids, ", "))
	}
	if conflictingDNSProviderAliases {
		log.Printf("conflicting legacy DNS provider aliases were preserved; configuration health is degraded")
	}
	return nil
}

func migrateLegacyDNSProviderAliases(values map[string]any) (bool, bool) {
	canonical := []string{"server", "ssl", "letsencrypt", "dns_provider"}
	first := []string{"server", "ssl", "dns01", "provider"}
	second := []string{"server", "ssl", "letsencrypt", "provider"}
	firstExists, secondExists := pathExists(values, first...), pathExists(values, second...)
	if !firstExists && !secondExists {
		return false, false
	}
	if pathExists(values, canonical...) {
		removePath(values, first...)
		removePath(values, second...)
		return true, false
	}
	firstValue, secondValue := getPath(values, first...), getPath(values, second...)
	if firstExists && secondExists && !yamlValuesEqual(firstValue, secondValue) {
		return false, true
	}
	if firstExists {
		setPath(values, canonical, firstValue)
	} else {
		setPath(values, canonical, secondValue)
	}
	removePath(values, first...)
	removePath(values, second...)
	return true, false
}

func migrateLegacyDNSCredentials(sources []configSource, secrets map[string]any, secretsPath string) error {
	legacyPaths := [][]string{
		{"server", "ssl", "dns01", "credentials_encrypted"},
		{"server", "ssl", "letsencrypt", "credentials_encrypted"},
	}
	legacy := make([]legacyDNSCredential, 0)
	for index, source := range sources {
		for _, path := range legacyPaths {
			if !pathExists(source.values, path...) {
				continue
			}
			value, ok := getPath(source.values, path...).(string)
			if !ok {
				sources[index].degraded = true
				if err := backupLegacyServerConfig(sources, []legacyDNSCredential{{sourceIndex: index, path: path}}); err != nil {
					return err
				}
				log.Printf("cannot migrate legacy DNS credentials in %s: encrypted value is invalid; configuration health is degraded", filepath.Base(source.path))
				return nil
			}
			legacy = append(legacy, legacyDNSCredential{sourceIndex: index, path: path, value: value})
		}
	}
	if len(legacy) == 0 {
		return nil
	}
	for _, item := range legacy {
		if sources[item.sourceIndex].readOnly {
			sources[item.sourceIndex].degraded = true
			log.Printf("cannot migrate legacy DNS credentials from read-only configuration drop-in %s; configuration health is degraded", filepath.Base(sources[item.sourceIndex].path))
			return nil
		}
	}
	if err := backupLegacyServerConfig(sources, legacy); err != nil {
		return err
	}
	for _, source := range sources {
		if source.degraded {
			for _, item := range legacy {
				sources[item.sourceIndex].degraded = true
			}
			log.Printf("cannot migrate legacy DNS credentials while a provider alias conflict exists; configuration health is degraded")
			return nil
		}
	}
	provider := ""
	for _, source := range sources {
		if value, ok := getPath(source.values, "server", "ssl", "letsencrypt", "dns_provider").(string); ok && strings.TrimSpace(value) != "" {
			provider = value
		}
	}
	if provider == "" {
		for _, source := range sources {
			if value, ok := getPath(source.values, "server", "ssl", "letsencrypt", "provider").(string); ok && strings.TrimSpace(value) != "" {
				provider = value
			}
		}
	}
	if provider == "" {
		for _, item := range legacy {
			sources[item.sourceIndex].degraded = true
		}
		log.Printf("cannot migrate legacy DNS credentials: no DNS provider is configured; configuration health is degraded")
		return nil
	}
	key, _ := getPath(secrets, "server", "security", "encryption_key").(string)
	if key == "" {
		return errors.New("server.security.encryption_key is unavailable")
	}
	legacyValues := make(map[string]string)
	for _, item := range legacy {
		if !strings.HasPrefix(item.value, "enc:v1:") {
			for _, affected := range legacy {
				sources[affected.sourceIndex].degraded = true
			}
			log.Printf("cannot migrate legacy DNS credentials in %s: encrypted value has an unsupported format; configuration health is degraded", filepath.Base(sources[item.sourceIndex].path))
			return nil
		}
		plaintext, err := decryptConfigSecret(key, item.value)
		if err != nil {
			for _, affected := range legacy {
				sources[affected.sourceIndex].degraded = true
			}
			log.Printf("cannot migrate legacy DNS credentials in %s: decryption failed; configuration health is degraded", filepath.Base(sources[item.sourceIndex].path))
			return nil
		}
		var decoded map[string]string
		if err := json.Unmarshal([]byte(plaintext), &decoded); err != nil || decoded == nil {
			for _, affected := range legacy {
				sources[affected.sourceIndex].degraded = true
			}
			log.Printf("cannot migrate legacy DNS credentials in %s: credential JSON is invalid; configuration health is degraded", filepath.Base(sources[item.sourceIndex].path))
			return nil
		}
		for name, value := range decoded {
			if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "=\x00") || strings.ContainsRune(value, '\x00') {
				for _, affected := range legacy {
					sources[affected.sourceIndex].degraded = true
				}
				log.Printf("cannot migrate legacy DNS credentials in %s: credential fields are invalid; configuration health is degraded", filepath.Base(sources[item.sourceIndex].path))
				return nil
			}
			if existing, ok := legacyValues[name]; ok && existing != value {
				for _, affected := range legacy {
					sources[affected.sourceIndex].degraded = true
				}
				log.Printf("cannot migrate legacy DNS credentials: credential names collide; configuration health is degraded")
				return nil
			}
			legacyValues[name] = value
		}
	}
	for _, source := range sources {
		current, ok := getPath(source.values, "server", "ssl", "letsencrypt", "dns_credentials").(map[string]any)
		if !ok {
			continue
		}
		for name := range current {
			if _, collision := legacyValues[name]; collision {
				for _, affected := range legacy {
					sources[affected.sourceIndex].degraded = true
				}
				log.Printf("cannot migrate legacy DNS credentials: credential names collide; configuration health is degraded")
				return nil
			}
		}
	}
	secretCredentials := map[string]string{}
	if raw := getPath(secrets, "server", "ssl", "letsencrypt", "dns_credentials"); raw != nil {
		decoded, err := decryptDNSCredentialMap(key, raw)
		if err != nil {
			for _, affected := range legacy {
				sources[affected.sourceIndex].degraded = true
			}
			log.Printf("cannot migrate legacy DNS credentials: current encrypted credentials are invalid; configuration health is degraded")
			return nil
		}
		for name, rawValue := range decoded {
			value, _ := rawValue.(string)
			secretCredentials[name] = value
		}
	}
	for name, value := range legacyValues {
		if existing, found := secretCredentials[name]; found && existing != value {
			for _, affected := range legacy {
				sources[affected.sourceIndex].degraded = true
			}
			log.Printf("cannot migrate legacy DNS credentials: credential names collide; configuration health is degraded")
			return nil
		}
		secretCredentials[name] = value
	}
	if len(legacyValues) != 0 {
		converted := make(map[string]any, len(secretCredentials))
		for name, value := range secretCredentials {
			converted[name] = value
		}
		sealed, _, err := encryptDNSCredentialMap(key, converted)
		if err != nil {
			for _, affected := range legacy {
				sources[affected.sourceIndex].degraded = true
			}
			log.Printf("cannot migrate legacy DNS credentials: encryption failed; configuration health is degraded")
			return nil
		}
		setPath(secrets, []string{"server", "ssl", "letsencrypt", "dns_credentials"}, sealed)
		if err := writeConfigMapAtomic(secretsPath, secrets); err != nil {
			return err
		}
		verified, ok := readConfigMap(secretsPath)
		if !ok || !yamlValuesEqual(sealed, getPath(verified, "server", "ssl", "letsencrypt", "dns_credentials")) {
			return errors.New("cannot verify migrated DNS credentials")
		}
	}
	changedSources := make(map[int]map[string]any)
	for _, item := range legacy {
		updated, exists := changedSources[item.sourceIndex]
		if !exists {
			updated = cloneConfigMap(sources[item.sourceIndex].values)
			changedSources[item.sourceIndex] = updated
		}
		removePath(updated, item.path...)
	}
	for index, updated := range changedSources {
		source := sources[index]
		if err := writeConfigMapAtomic(source.path, updated); err != nil {
			sources[index].degraded = true
			log.Printf("cannot remove migrated DNS credential aliases from %s; configuration health is degraded", filepath.Base(source.path))
			continue
		}
		verified, ok := readConfigMap(source.path)
		if !ok || !yamlValuesEqual(updated, verified) {
			sources[index].degraded = true
			log.Printf("cannot verify DNS credential migration in %s; configuration health is degraded", filepath.Base(source.path))
			continue
		}
		sources[index].values = updated
	}
	return nil
}

func backupLegacyServerConfig(sources []configSource, legacy []legacyDNSCredential) error {
	for _, item := range legacy {
		source := sources[item.sourceIndex]
		if filepath.Base(source.path) != "server.yml" {
			continue
		}
		backup := filepath.Join(filepath.Dir(source.path), "server.yml.bak")
		if _, err := os.Lstat(backup); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		contents, err := os.ReadFile(source.path)
		if err != nil {
			return err
		}
		return writeBytesAtomic(backup, contents)
	}
	return nil
}

var knownLegacyScheduleIDs = map[string]bool{
	"ssl_renewal": true, "geoip_update": true, "blocklist_update": true,
	"security_cleanup": true, "keyserver_retry": true, "cve_update": true,
	"update_check": true, "session_cleanup": true, "privacy_request_worker": true,
	"privacy_request_cleanup": true, "public_ip_refresh": true, "ip_block_cleanup": true,
	"token_cleanup": true, "log_rotation": true, "backup_daily": true,
	"backup_hourly": true, "healthcheck_self": true, "health_probe": true,
	"tor_health": true, "i2p_health": true, "cluster_heartbeat": true,
}

func migrateLegacySchedules(values map[string]any) (bool, []string) {
	raw := getPath(values, "server", "schedule")
	if raw == nil {
		return false, nil
	}
	legacy, ok := raw.(map[string]any)
	if !ok {
		return false, []string{"<invalid>"}
	}
	changed := false
	unresolvedIDs := make([]string, 0)
	for id, value := range legacy {
		if !knownLegacyScheduleIDs[id] {
			unresolvedIDs = append(unresolvedIDs, id)
			continue
		}
		if _, ok := value.(string); !ok {
			unresolvedIDs = append(unresolvedIDs, id)
			continue
		}
		destination := []string{"server", "scheduler", "tasks", id, "schedule"}
		if getPath(values, destination...) == nil {
			setPath(values, destination, value)
		}
		removePath(values, "server", "schedule", id)
		changed = true
	}
	if len(childMap(childMap(values, "server"), "schedule")) == 0 && removePath(values, "server", "schedule") {
		changed = true
	}
	return changed, unresolvedIDs
}

func normalizeSchedulerTasks(values map[string]any) bool {
	tasks, ok := getPath(values, "server", "scheduler", "tasks").(map[string]any)
	if !ok {
		return false
	}
	allowed := map[string]bool{"enabled": true, "schedule": true, "retry_on_fail": true, "retry_delay": true, "timeout": true}
	changed := false
	for _, value := range tasks {
		task, ok := value.(map[string]any)
		if !ok {
			continue
		}
		for key := range task {
			if !allowed[key] {
				delete(task, key)
				changed = true
			}
		}
	}
	return changed
}

func migrateConfigPath(values map[string]any, from, to []string, replaceEmpty bool) bool {
	value := getPath(values, from...)
	if value == nil {
		return false
	}
	current := getPath(values, to...)
	if current == nil || (replaceEmpty && current == "") {
		setPath(values, to, value)
	}
	return removePath(values, from...)
}

func migrateTopLevelDatabase(values map[string]any) bool {
	legacy, ok := getPath(values, "database").(map[string]any)
	if !ok {
		return false
	}
	serverDatabaseValue := getPath(values, "server", "database")
	serverDatabase, _ := serverDatabaseValue.(map[string]any)
	if serverDatabaseValue != nil && serverDatabase == nil {
		return removePath(values, "database")
	}
	if serverDatabase == nil {
		serverDatabase = make(map[string]any)
	}
	remaining := make(map[string]any)
	for key, value := range legacy {
		if key == "primary" {
			primary, ok := value.(map[string]any)
			if !ok {
				remaining[key] = value
				continue
			}
			for primaryKey, primaryValue := range primary {
				if _, exists := serverDatabase[primaryKey]; !exists {
					serverDatabase[primaryKey] = primaryValue
				}
			}
			continue
		}
		destination := key
		if key == "type" {
			destination = "driver"
		}
		if _, exists := serverDatabase[destination]; !exists {
			serverDatabase[destination] = value
		}
	}
	setPath(values, []string{"server", "database"}, serverDatabase)
	if len(remaining) > 0 {
		setPath(values, []string{"database"}, remaining)
	} else {
		removePath(values, "database")
	}
	return true
}

func migrateLegacyHTTPSPort(values map[string]any) bool {
	legacy := getPath(values, "server", "https_port")
	if legacy == nil {
		return false
	}
	port := getPath(values, "server", "port")
	httpsPort := configPortNumber(legacy)
	plainPort := configPortNumber(port)
	if httpsPort > 0 && plainPort > 0 {
		setPath(values, []string{"server", "port"}, fmt.Sprintf("%d,%d", plainPort, httpsPort))
	}
	return removePath(values, "server", "https_port")
}

func configPortNumber(value any) int {
	switch typed := value.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case uint64:
		port := int(typed)
		if uint64(port) == typed {
			return port
		}
		return 0
	case float64:
		port := int(typed)
		if float64(port) == typed {
			return port
		}
		return 0
	case string:
		if strings.Contains(typed, ",") {
			return 0
		}
		port, _ := strconv.Atoi(typed)
		return port
	default:
		return 0
	}
}

func migrateLegacyBrandingContent(values map[string]any) bool {
	changed := false
	legacyFooter := getPath(values, "server", "branding", "footer_text")
	if footer, ok := legacyFooter.(string); ok {
		target := []string{"server", "branding", "content", "footer"}
		if getPath(values, target...) == nil {
			setPath(values, target, map[string]any{"format": "html", "body": "<p>" + html.EscapeString(footer) + "</p>"})
		}
		changed = removePath(values, "server", "branding", "footer_text") || changed
	}
	customHTML := getPath(values, "web", "footer", "custom_html")
	if customHTML != nil {
		target := []string{"server", "branding", "content", "footer"}
		if getPath(values, target...) == nil {
			setPath(values, target, map[string]any{"format": "html", "body": customHTML})
		}
		changed = removePath(values, "web", "footer", "custom_html") || changed
	}
	for _, page := range []string{"about", "privacy", "terms"} {
		legacy := getPath(values, "server", "pages", page, "content")
		if legacy == nil {
			continue
		}
		target := []string{"server", "branding", "content", page}
		if getPath(values, target...) == nil {
			setPath(values, target, map[string]any{"format": "md", "body": legacy})
		}
		changed = removePath(values, "server", "pages", page, "content") || changed
	}
	return changed
}

func moveConfigTree(values map[string]any, from, to []string) bool {
	legacy, ok := getPath(values, from...).(map[string]any)
	if !ok {
		return false
	}
	canonicalValue := getPath(values, to...)
	canonical, _ := canonicalValue.(map[string]any)
	if canonicalValue != nil && canonical == nil {
		return removePath(values, from...)
	}
	if canonical == nil {
		canonical = map[string]any{}
	}
	mergeMissingConfigValues(canonical, legacy)
	setPath(values, to, canonical)
	removePath(values, from...)
	return true
}

func mergeMissingConfigValues(destination, source map[string]any) {
	for key, value := range source {
		if existing, ok := destination[key].(map[string]any); ok {
			if nested, ok := value.(map[string]any); ok {
				mergeMissingConfigValues(existing, nested)
				continue
			}
		}
		if _, exists := destination[key]; !exists {
			destination[key] = value
		}
	}
}

// migrateConfigSecrets commits secret values to their owner before removing
// source copies. A failed source rewrite therefore never loses the value.
var supportedSecretPaths = [][]string{
	{"server", "database", "password"},
	{"server", "database", "token"},
	{"server", "database", "url"},
	{"server", "security", "jwt_secret"},
	{"server", "security", "csrf_secret"},
	{"server", "security", "encryption_key"},
	{"server", "security", "encryption_key_version"},
	{"server", "metrics", "auth", "tokens", "prometheus"},
	{"server", "metrics", "auth", "tokens", "grafana"},
	{"server", "metrics", "auth", "tokens", "loki"},
	{"server", "logs", "remote", "loki", "auth", "bearer_token"},
	{"server", "logs", "remote", "loki", "auth", "username"},
	{"server", "logs", "remote", "loki", "auth", "password"},
	{"server", "storage", "s3_access_key"},
	{"server", "storage", "s3_secret_key"},
	{"storage", "s3_access_key"},
	{"storage", "s3_secret_key"},
	{"server", "notifications", "email", "smtp", "password"},
	{"server", "pages", "contact", "captcha_secret_key"},
	{"server", "email", "smtp", "password"},
	{"server", "smtp", "password"},
	{"server", "cache", "password"},
	{"server", "cache", "url"},
	{"server", "ssl", "letsencrypt", "dns_credentials"},
	{"server", "backup", "encryption_password"},
	{"data", "cve", "api_key"},
}

func ensureEncryptionKeySecretValues(sources []configSource, secrets map[string]any, secretsPath string) error {
	key := ""
	if rawKey := getPath(secrets, "server", "security", "encryption_key"); rawKey != nil {
		var ok bool
		key, ok = rawKey.(string)
		if !ok {
			return fmt.Errorf("server.security.encryption_key must be a string")
		}
	}
	version, versionExists := int64(0), false
	if rawVersion := getPath(secrets, "server", "security", "encryption_key_version"); rawVersion != nil {
		var ok bool
		version, ok = integerValue(rawVersion)
		if !ok {
			return fmt.Errorf("server.security.encryption_key_version must be 1")
		}
		versionExists = true
	}
	if key == "" {
		for _, source := range sources {
			if rawKey := getPath(source.values, "server", "security", "encryption_key"); rawKey != nil {
				configured, ok := rawKey.(string)
				if !ok {
					return fmt.Errorf("server.security.encryption_key must be a string")
				}
				if configured != "" {
					key = configured
				}
			}
		}
	}
	if !versionExists {
		for _, source := range sources {
			if rawVersion := getPath(source.values, "server", "security", "encryption_key_version"); rawVersion != nil {
				configured, ok := integerValue(rawVersion)
				if !ok {
					return fmt.Errorf("server.security.encryption_key_version must be 1")
				}
				version, versionExists = configured, true
			}
		}
	}
	if key == "" {
		randomKey := make([]byte, 32)
		if _, err := rand.Read(randomKey); err != nil {
			return err
		}
		key = base64.StdEncoding.EncodeToString(randomKey)
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("server.security.encryption_key must be base64-encoded 32-byte key material")
	}
	if !versionExists {
		version = 1
	}
	if version != 1 {
		return fmt.Errorf("server.security.encryption_key_version must be 1")
	}
	if getPath(secrets, "server", "security", "encryption_key") != key || !versionExists || getPath(secrets, "server", "security", "encryption_key_version") == nil {
		setPath(secrets, []string{"server", "security", "encryption_key"}, key)
		setPath(secrets, []string{"server", "security", "encryption_key_version"}, 1)
		if err := writeConfigMapAtomic(secretsPath, secrets); err != nil {
			return err
		}
	}
	return nil
}

func migrateConfigSecrets(sources []configSource, secrets map[string]any, secretsPath string) error {
	changedSecrets := false
	for _, path := range supportedSecretPaths {
		secretAlreadySet := pathExists(secrets, path...)
		if secretAlreadySet {
			continue
		}
		var effective any
		found := false
		for _, source := range sources {
			if pathExists(source.values, path...) {
				effective = getPath(source.values, path...)
				found = true
				if source.readOnly {
					found = false
					log.Printf("not migrating %s from read-only configuration drop-in %s", strings.Join(path, "."), filepath.Base(source.path))
				}
			}
		}
		if found && effective != nil && (path[len(path)-1] != "url" || connectionHasCredential(effective)) {
			if strings.Join(path, ".") == "server.ssl.letsencrypt.dns_credentials" {
				credentials, _, err := encryptDNSCredentialMap(getPath(secrets, "server", "security", "encryption_key").(string), effective)
				if err != nil {
					return fmt.Errorf("encrypt server.ssl.letsencrypt.dns_credentials: %w", err)
				}
				effective = credentials
			}
			setPath(secrets, path, effective)
			changedSecrets = true
		}
	}
	providerSecretsChanged, err := migrateProviderSecrets(sources, secrets, secretsPath)
	if err != nil {
		return err
	}
	changedSecrets = changedSecrets || providerSecretsChanged
	if changedSecrets {
		if err := writeConfigMapAtomic(secretsPath, secrets); err != nil {
			return err
		}
		verified, ok := readConfigMap(secretsPath)
		if !ok {
			return fmt.Errorf("cannot verify secrets.yml after writing")
		}
		for _, path := range supportedSecretPaths {
			if expected := getPath(secrets, path...); expected != nil && !yamlValuesEqual(expected, getPath(verified, path...)) {
				return fmt.Errorf("secrets.yml verification failed for %s", strings.Join(path, "."))
			}
		}
		if err := verifyProviderSecrets(verified); err != nil {
			return err
		}
	}
	for _, source := range sources {
		updated := cloneConfigMap(source.values)
		if !stripConfigSecrets(updated) {
			continue
		}
		if source.readOnly {
			log.Printf("credentials in read-only configuration drop-in %s were not moved", filepath.Base(source.path))
			continue
		}
		if filepath.Base(source.path) == "server.yml" {
			original, err := os.ReadFile(source.path)
			if err != nil {
				return err
			}
			if err := writeBytesAtomic(filepath.Join(filepath.Dir(source.path), "server.yml.bak"), original); err != nil {
				return err
			}
		}
		if err := writeConfigMapAtomic(source.path, updated); err != nil {
			return fmt.Errorf("cannot remove migrated credentials from %s: %w", filepath.Base(source.path), err)
		}
		verified, ok := readConfigMap(source.path)
		if !ok {
			return fmt.Errorf("cannot verify migrated configuration file %s", filepath.Base(source.path))
		}
		for _, path := range supportedSecretPaths {
			if value := getPath(verified, path...); value != nil && (path[len(path)-1] != "url" || connectionHasCredential(value)) {
				return fmt.Errorf("credential remains in %s at %s", filepath.Base(source.path), strings.Join(path, "."))
			}
		}
		if providerSecretRemains(verified) {
			return fmt.Errorf("credential remains in %s for an external identity provider", filepath.Base(source.path))
		}
	}
	return nil
}

type providerSecretPath struct {
	family string
	field  string
	seal   bool
}

var externalProviderSecrets = []providerSecretPath{
	{family: "ldap", field: "bind_password"},
	{family: "oidc", field: "client_secret"},
	{family: "saml", field: "sp_private_key_pem", seal: true},
}

func migrateProviderSecrets(sources []configSource, secrets map[string]any, secretsPath string) (bool, error) {
	changed := false
	encryptionKey, _ := getPath(secrets, "server", "security", "encryption_key").(string)
	for _, spec := range externalProviderSecrets {
		secretPath := []string{"server", "auth", spec.family, "providers"}
		existing := map[string]any{}
		if raw := getPath(secrets, secretPath...); raw != nil {
			if providers, ok := raw.([]any); ok {
				existing["providers"] = providers
			}
		}
		if providers, ok := existing["providers"].([]any); ok {
			cleaned := make([]any, 0, len(providers))
			for _, rawProvider := range providers {
				provider, ok := rawProvider.(map[string]any)
				if !ok {
					cleaned = append(cleaned, rawProvider)
					continue
				}
				entry := map[string]any{}
				if name, exists := provider["name"]; exists {
					entry["name"] = name
				}
				name, _ := provider["name"].(string)
				_, secretExists := provider[spec.field]
				if spec.family == "saml" && secretExists && !samlProviderAutoGeneratesCert(name, sources) {
					changed = true
				}
				if secret, exists := provider[spec.field]; exists && (spec.family != "saml" || samlProviderAutoGeneratesCert(name, sources)) {
					entry[spec.field] = secret
				}
				if len(entry) != len(provider) {
					changed = true
				}
				if len(entry) > 1 {
					cleaned = append(cleaned, entry)
				}
			}
			existing["providers"] = cleaned
		}
		if spec.seal {
			existingProviders, _ := existing["providers"].([]any)
			for _, rawProvider := range existingProviders {
				provider, _ := rawProvider.(map[string]any)
				secret, _ := provider[spec.field].(string)
				if secret == "" {
					continue
				}
				if strings.HasPrefix(secret, "enc:v1:") {
					if _, err := decryptConfigSecret(encryptionKey, secret); err != nil {
						delete(provider, spec.field)
						changed = true
						line := configValueLines(secretsPath)[strings.Join(append(secretPath, fmt.Sprint(provider["name"]), spec.field), ".")]
						log.Printf("invalid configuration value %s:%d server.auth.saml.providers.%s.%s: invalid encrypted value; using default", filepath.Base(secretsPath), line, provider["name"], spec.field)
						continue
					}
					continue
				}
				sealed, err := encryptConfigSecret(encryptionKey, secret)
				if err != nil {
					return false, fmt.Errorf("cannot encrypt SAML provider key")
				}
				provider[spec.field] = sealed
				changed = true
			}
		}
		pending := map[string]any{"providers": []any{}}
		for _, source := range sources {
			if source.readOnly {
				continue
			}
			providers, ok := getPath(source.values, secretPath...).([]any)
			if !ok {
				continue
			}
			updates := make([]any, 0)
			for _, rawProvider := range providers {
				provider, ok := rawProvider.(map[string]any)
				if !ok {
					continue
				}
				value, exists := provider[spec.field]
				if !exists {
					continue
				}
				name, _ := provider["name"].(string)
				if spec.family == "saml" && !samlProviderAutoGeneratesCert(name, sources) {
					continue
				}
				if value == nil {
					removeNamedProviderField(pending, name, spec.field)
					continue
				}
				if _, ok := value.(string); !ok {
					removeNamedProviderField(pending, name, spec.field)
					continue
				}
				if strings.TrimSpace(name) == "" {
					line := configValueLines(source.path)[strings.Join(secretPath, ".")]
					log.Printf("invalid configuration value %s:%d %s.%s: provider name is required; using default", filepath.Base(source.path), line, strings.Join(secretPath, "."), spec.field)
					continue
				}
				secret, ok := value.(string)
				if !ok {
					continue
				}
				if spec.seal && secret != "" {
					if strings.HasPrefix(secret, "enc:v1:") {
						if _, err := decryptConfigSecret(encryptionKey, secret); err != nil {
							line := configValueLines(source.path)[strings.Join(secretPath, ".")]
							log.Printf("invalid configuration value %s:%d server.auth.saml.providers.%s.%s: invalid encrypted value; using default", filepath.Base(source.path), line, name, spec.field)
							removeNamedProviderField(pending, name, spec.field)
							continue
						}
					} else {
						sealed, err := encryptConfigSecret(encryptionKey, secret)
						if err != nil {
							return false, fmt.Errorf("cannot encrypt SAML provider key %s", name)
						}
						secret = sealed
					}
				}
				updates = append(updates, map[string]any{"name": name, spec.field: secret})
			}
			if len(updates) > 0 {
				mergeNamedProviders(pending, map[string]any{"providers": updates})
				changed = true
			}
		}
		if !providerListHasSecret(pending, spec.field) && existing["providers"] == nil {
			continue
		}
		mergeNamedProviders(pending, existing)
		setPath(secrets, secretPath, pending["providers"])
	}
	return changed, nil
}

func samlProviderAutoGeneratesCert(name string, sources []configSource) bool {
	enabled := true
	for _, source := range sources {
		providers, _ := getPath(source.values, "server", "auth", "saml", "providers").([]any)
		for _, raw := range providers {
			provider, _ := raw.(map[string]any)
			providerName, _ := provider["name"].(string)
			if providerName != name {
				continue
			}
			if value, exists := provider["auto_generate_cert"]; exists {
				if parsed, ok := value.(bool); ok {
					enabled = parsed
				}
			}
		}
	}
	return enabled
}

func providerListHasSecret(values map[string]any, field string) bool {
	providers, _ := values["providers"].([]any)
	for _, raw := range providers {
		provider, _ := raw.(map[string]any)
		if _, exists := provider[field]; exists {
			return true
		}
	}
	return false
}

func removeNamedProviderField(values map[string]any, name, field string) {
	providers, _ := values["providers"].([]any)
	for _, raw := range providers {
		provider, _ := raw.(map[string]any)
		if provider["name"] == name {
			delete(provider, field)
		}
	}
}

func providerSecretRemains(values map[string]any) bool {
	for _, spec := range externalProviderSecrets {
		providers, _ := getPath(values, "server", "auth", spec.family, "providers").([]any)
		for _, raw := range providers {
			provider, _ := raw.(map[string]any)
			if _, ok := provider[spec.field].(string); ok {
				return true
			}
		}
	}
	return false
}

func verifyProviderSecrets(values map[string]any) error {
	for _, spec := range externalProviderSecrets {
		providers, _ := getPath(values, "server", "auth", spec.family, "providers").([]any)
		seen := map[string]struct{}{}
		for _, raw := range providers {
			provider, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := provider["name"].(string)
			if name == "" || strings.TrimSpace(name) != name {
				continue
			}
			if _, duplicate := seen[name]; duplicate {
				continue
			}
			seen[name] = struct{}{}
			secret, exists := provider[spec.field]
			if !exists {
				continue
			}
			value, ok := secret.(string)
			if !ok {
				continue
			}
			if spec.seal {
				if value != "" && !strings.HasPrefix(value, "enc:v1:") {
					return fmt.Errorf("external provider secret %q is not encrypted", spec.field)
				}
			}
		}
	}
	return nil
}

func decryptSAMLProviderSecrets(values map[string]any, encryptionKey string) error {
	path := []string{"server", "auth", "saml", "providers"}
	providers, _ := getPath(values, path...).([]any)
	for _, raw := range providers {
		provider, _ := raw.(map[string]any)
		encoded, _ := provider["sp_private_key_pem"].(string)
		if encoded == "" {
			continue
		}
		if !strings.HasPrefix(encoded, "enc:v1:") {
			return fmt.Errorf("SAML provider private key is not encrypted at rest")
		}
		plaintext, err := decryptConfigSecret(encryptionKey, encoded)
		if err != nil {
			return fmt.Errorf("cannot decrypt SAML provider private key")
		}
		provider["sp_private_key_pem"] = plaintext
	}
	return nil
}

func encryptDNSCredentialMap(encodedKey string, raw any) (map[string]any, bool, error) {
	if raw == nil {
		return map[string]any{}, false, nil
	}
	credentials, ok := raw.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("credentials must be a flat string map")
	}
	result := make(map[string]any, len(credentials))
	changed := false
	for name, rawValue := range credentials {
		value, ok := rawValue.(string)
		if !ok || strings.TrimSpace(name) == "" {
			return nil, false, fmt.Errorf("credentials must be a flat string map")
		}
		if strings.HasPrefix(value, "enc:v1:") {
			if _, err := decryptConfigSecret(encodedKey, value); err != nil {
				return nil, false, fmt.Errorf("cannot decrypt credential %s", name)
			}
			result[name] = value
			continue
		}
		sealed, err := encryptConfigSecret(encodedKey, value)
		if err != nil {
			return nil, false, fmt.Errorf("cannot encrypt credential %s", name)
		}
		result[name] = sealed
		changed = true
	}
	return result, changed, nil
}

func decryptDNSCredentialMap(encodedKey string, raw any) (map[string]any, error) {
	if raw == nil {
		return map[string]any{}, nil
	}
	credentials, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("credentials must be a flat string map")
	}
	result := make(map[string]any, len(credentials))
	for name, rawValue := range credentials {
		value, ok := rawValue.(string)
		if !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("credentials must be a flat string map")
		}
		if strings.HasPrefix(value, "enc:v1:") {
			decrypted, err := decryptConfigSecret(encodedKey, value)
			if err != nil {
				return nil, fmt.Errorf("cannot decrypt credential %s", name)
			}
			value = decrypted
		}
		result[name] = value
	}
	return result, nil
}

func encryptConfigSecret(encodedKey, plaintext string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("invalid encryption key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptConfigSecret(encodedKey, encoded string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("invalid encryption key")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < aead.NonceSize() {
		return "", fmt.Errorf("invalid encrypted credential")
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func ensureMetricsTokens(cfg *Config) error {
	if cfg.SecretsUnreadable {
		return nil
	}
	path := filepath.Join(cfg.ConfigDir, "secrets.yml")
	values, valid := readConfigMap(path)
	if !valid {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("secrets.yml exists but is invalid")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		values = map[string]any{}
	}
	tokens := map[string]*string{
		"prometheus": &cfg.Server.Metrics.PrometheusToken,
		"grafana":    &cfg.Server.Metrics.GrafanaToken,
		"loki":       &cfg.Server.Metrics.LokiToken,
	}
	changed := false
	for name, target := range tokens {
		stored, _ := getPath(values, "server", "metrics", "auth", "tokens", name).(string)
		if stored == "" {
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return err
			}
			stored = fmt.Sprintf("%x", secret)
			setPath(values, []string{"server", "metrics", "auth", "tokens", name}, stored)
			changed = true
		}
		*target = stored
	}
	if changed {
		if err := writeConfigMapAtomic(path, values); err != nil {
			return err
		}
		verified, ok := readConfigMap(path)
		if !ok {
			return fmt.Errorf("secrets.yml could not be verified after writing")
		}
		for name, target := range tokens {
			stored, _ := getPath(verified, "server", "metrics", "auth", "tokens", name).(string)
			if stored == "" || stored != *target {
				return fmt.Errorf("metrics token persistence verification failed")
			}
		}
	}
	return nil
}

func connectionHasCredential(value any) bool {
	text, ok := value.(string)
	if !ok {
		return false
	}
	parsed, err := url.Parse(text)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		return true
	}
	query := parsed.Query()
	for _, key := range []string{"password", "pwd", "token", "authToken"} {
		if query.Get(key) != "" {
			return true
		}
	}
	return false
}

func stripConfigSecrets(values map[string]any) bool {
	changed := false
	for _, path := range supportedSecretPaths {
		if path[len(path)-1] == "url" && !connectionHasCredential(getPath(values, path...)) {
			continue
		}
		if removePath(values, path...) {
			changed = true
		}
	}
	for _, spec := range externalProviderSecrets {
		providers, ok := getPath(values, "server", "auth", spec.family, "providers").([]any)
		if !ok {
			continue
		}
		for _, raw := range providers {
			provider, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if _, valid := provider[spec.field].(string); valid {
				delete(provider, spec.field)
				changed = true
			}
		}
	}
	return changed
}

func setPath(values map[string]any, path []string, value any) {
	current := values
	for _, key := range path[:len(path)-1] {
		child, ok := current[key].(map[string]any)
		if !ok {
			child = map[string]any{}
			current[key] = child
		}
		current = child
	}
	current[path[len(path)-1]] = value
}

func removePath(values map[string]any, path ...string) bool {
	if len(path) == 0 {
		return false
	}
	current := values
	for _, key := range path[:len(path)-1] {
		child, ok := current[key].(map[string]any)
		if !ok {
			return false
		}
		current = child
	}
	if _, ok := current[path[len(path)-1]]; !ok {
		return false
	}
	delete(current, path[len(path)-1])
	return true
}

func pathExists(values map[string]any, path ...string) bool {
	if len(path) == 0 {
		return false
	}
	current := values
	for _, key := range path[:len(path)-1] {
		child, ok := current[key].(map[string]any)
		if !ok {
			return false
		}
		current = child
	}
	_, exists := current[path[len(path)-1]]
	return exists
}

func cloneConfigMap(values map[string]any) map[string]any {
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return map[string]any{}
	}
	var cloned map[string]any
	if err := yaml.Unmarshal(encoded, &cloned); err != nil || cloned == nil {
		return map[string]any{}
	}
	return cloned
}

func yamlValuesEqual(left, right any) bool {
	leftYAML, leftErr := yaml.Marshal(left)
	rightYAML, rightErr := yaml.Marshal(right)
	return leftErr == nil && rightErr == nil && string(leftYAML) == string(rightYAML)
}

func writeConfigMapAtomic(filename string, values map[string]any) error {
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	contents := string(encoded)
	if filepath.Base(filename) == "server.yml" && !strings.HasPrefix(contents, "# Base configuration.") {
		contents = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n" + contents
	}
	return writeBytesAtomic(filename, []byte(contents))
}

// WriteSetupConfig persists server settings and branding in their owning files.
func WriteSetupConfig(configDir string, serverSettings, brandingSettings map[string]any) error {
	if configDir == "" {
		return errors.New("configuration directory is required")
	}
	if len(serverSettings) > 0 {
		if err := writeConfigToOwningFiles(configDir, serverSettings); err != nil {
			return fmt.Errorf("write server settings: %w", err)
		}
	}
	if len(brandingSettings) > 0 {
		if err := writeConfigToOwningFiles(configDir, brandingSettings); err != nil {
			return fmt.Errorf("write branding settings: %w", err)
		}
	}
	return nil
}

// WritePrivacySettings atomically persists privacy behavior in its canonical area file.
func WritePrivacySettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("configuration directory and privacy settings are required")
	}
	return writeConfigToOwningFiles(configDir, map[string]any{
		"server": map[string]any{"privacy": settings},
	})
}

// WriteTrackingSettings persists validated analytics settings in privacy.yml.
func WriteTrackingSettings(configDir string, settings TrackingConfig) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	if err := ValidateTracking(settings); err != nil {
		return err
	}
	return writeConfigToOwningFiles(configDir, map[string]any{
		"server": map[string]any{"tracking": map[string]any{
			"type": settings.Type,
			"id":   settings.ID,
			"url":  settings.URL,
		}},
	})
}

// WriteComplianceStandard persists one validated standard in privacy.yml.
func WriteComplianceStandard(configDir, standard string, enabled bool) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	allowed := map[string]bool{
		"gdpr": true, "ccpa": true, "hipaa": true, "soc2": true, "pci_dss": true,
		"iso27001": true, "fedramp": true, "lgpd": true, "pipeda": true, "appi": true, "pdpa": true,
	}
	if !allowed[standard] {
		return fmt.Errorf("unsupported compliance standard %q", standard)
	}
	return writeConfigToOwningFiles(configDir, map[string]any{
		"server": map[string]any{"compliance": map[string]any{standard: enabled}},
	})
}

// WriteWebSettings persists operator-managed public web settings in web.yml.
func WriteWebSettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("configuration directory and web settings are required")
	}
	return writeConfigToOwningFiles(configDir, map[string]any{"web": settings})
}

// WriteSecurityDisclosurePolicy persists the shared operator policy through
// the normal configuration source precedence and updates its owning file.
func WriteSecurityDisclosurePolicy(configDir, policy string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	return writeConfigToOwningFiles(configDir, map[string]any{"web": map[string]any{"security": map[string]any{"policy": policy}}})
}

// WritePageSettings persists contact and other public page settings in pages.yml.
func WritePageSettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("configuration directory and page settings are required")
	}
	return writeConfigToOwningFiles(configDir, map[string]any{"server": map[string]any{"pages": map[string]any{"contact": settings}}})
}

// WriteBrandingContent persists one editable public page or footer in branding.yml.
func WriteBrandingContent(configDir, name string, content map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(content) == 0 {
		return errors.New("configuration directory and branding content are required")
	}
	allowed := map[string]bool{"about": true, "privacy": true, "contact": true, "help": true, "terms": true, "footer": true}
	if !allowed[name] {
		return fmt.Errorf("unsupported branding content %q", name)
	}
	return writeConfigToOwningFiles(configDir, map[string]any{"server": map[string]any{"branding": map[string]any{"content": map[string]any{name: content}}}})
}

// WriteSSLConfig persists node-local TLS settings atomically in server.yml.
func WriteSSLConfig(configDir string, sslSettings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(sslSettings) == 0 {
		return errors.New("configuration directory and TLS settings are required")
	}
	return mergeAndWriteConfigMap(filepath.Join(configDir, "server.yml"), map[string]any{
		"server": map[string]any{"ssl": sslSettings},
	})
}

// StoreDNSCredentials encrypts lego DNS provider fields into secrets.yml.
func StoreDNSCredentials(configDir, encodedKey string, credentials map[string]string) error {
	if strings.TrimSpace(configDir) == "" || strings.TrimSpace(encodedKey) == "" {
		return errors.New("configuration directory and encryption key are required")
	}
	path := filepath.Join(configDir, "secrets.yml")
	secrets := map[string]any{}
	if _, err := os.Lstat(path); err == nil {
		var valid bool
		secrets, valid = readConfigMap(path)
		if !valid {
			return errors.New("secrets.yml is invalid")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect secrets.yml: %w", err)
	}
	values := make(map[string]any, len(credentials))
	for name, value := range credentials {
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "=\x00") || strings.ContainsRune(value, '\x00') {
			return errors.New("DNS credential names and values are invalid")
		}
		values[name] = value
	}
	sealed, _, err := encryptDNSCredentialMap(encodedKey, values)
	if err != nil {
		return err
	}
	setPath(secrets, []string{"server", "ssl", "letsencrypt", "dns_credentials"}, sealed)
	if err := writeConfigMapAtomic(path, secrets); err != nil {
		return err
	}
	verified, valid := readConfigMap(path)
	if !valid || !yamlValuesEqual(sealed, getPath(verified, "server", "ssl", "letsencrypt", "dns_credentials")) {
		return errors.New("cannot verify encrypted DNS credentials")
	}
	return nil
}

// WriteEmailSettings persists SMTP settings at their current source and the
// optional write-only password in secrets.yml.
func WriteEmailSettings(configDir string, settings map[string]any, password *string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	patch := map[string]any{"server": map[string]any{"notifications": map[string]any{"email": settings}}}
	if password != nil {
		setPath(patch, []string{"server", "notifications", "email", "smtp", "password"}, *password)
	}
	return writeConfigToOwningFiles(configDir, patch)
}

// WriteSSLSettings persists the SSL configuration and its encrypted provider
// credentials together, restoring the previous files if either write fails.
func WriteSSLSettings(configDir, encodedKey string, settings map[string]any, credentials map[string]string, writeCredentials bool) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	serverPath := filepath.Join(configDir, "server.yml")
	secretsPath := filepath.Join(configDir, "secrets.yml")
	oldServer, hadServer, err := readOptionalConfigFile(serverPath)
	if err != nil {
		return err
	}
	oldSecrets, hadSecrets, err := readOptionalConfigFile(secretsPath)
	if err != nil {
		return err
	}
	rollback := func() error {
		var rollbackErrors []error
		for _, file := range []struct {
			path string
			body []byte
			had  bool
		}{{serverPath, oldServer, hadServer}, {secretsPath, oldSecrets, hadSecrets}} {
			if file.had {
				if restoreErr := writeBytesAtomic(file.path, file.body); restoreErr != nil {
					rollbackErrors = append(rollbackErrors, restoreErr)
				}
			} else if removeErr := os.Remove(file.path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				rollbackErrors = append(rollbackErrors, removeErr)
			}
		}
		return errors.Join(rollbackErrors...)
	}
	if writeCredentials {
		if err := StoreDNSCredentials(configDir, encodedKey, credentials); err != nil {
			return err
		}
	}
	if err := WriteSSLConfig(configDir, settings); err != nil {
		if rollbackErr := rollback(); rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("restore SSL configuration after failure: %w", rollbackErr))
		}
		return err
	}
	return nil
}

func readOptionalConfigFile(filename string) ([]byte, bool, error) {
	body, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return body, true, nil
}

// WriteOverlayConfig persists overlay settings in their dedicated drop-in.
func WriteOverlayConfig(configDir, overlay string, settings any) error {
	if configDir == "" {
		return errors.New("configuration directory is required")
	}
	if overlay != "tor" && overlay != "i2p" {
		return fmt.Errorf("unsupported overlay configuration %q", overlay)
	}
	encoded, err := yaml.Marshal(settings)
	if err != nil {
		return fmt.Errorf("encode %s configuration: %w", overlay, err)
	}
	settingsMap := map[string]any{}
	if err := yaml.Unmarshal(encoded, &settingsMap); err != nil {
		return fmt.Errorf("decode %s configuration: %w", overlay, err)
	}
	updates := map[string]any{
		"server": map[string]any{overlay: settingsMap},
	}
	if configurationPathExists(configDir, "server", overlay) {
		return writeConfigToOwningFiles(configDir, updates)
	}
	return writeAreaDropIn(configDir, overlay, updates)
}

// WriteSecurityConfig atomically persists the supplied security-area keys.
func WriteSecurityConfig(configDir string, blocklists, geoip map[string]any) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	settings := map[string]any{}
	if len(blocklists) > 0 {
		settings["blocklists"] = blocklists
	}
	if len(geoip) > 0 {
		return mergeAndWriteConfigMap(filepath.Join(configDir, "server.d", "security.yml"), map[string]any{
			"server": map[string]any{"security": settings, "geoip": geoip},
		})
	}
	if len(settings) == 0 {
		return errors.New("security settings are required")
	}
	return mergeAndWriteConfigMap(filepath.Join(configDir, "server.d", "security.yml"), map[string]any{
		"server": map[string]any{"security": settings},
	})
}

// WriteAdminSecuritySettings persists security and rate-limit controls in the
// security drop-in while preserving other configured values.
func WriteAdminSecuritySettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("security settings and configuration directory are required")
	}
	updates := map[string]any{}
	serverSettings := cloneConfigMap(settings)
	webSettings := map[string]any{}
	if raw, exists := serverSettings["cors"]; exists {
		delete(serverSettings, "cors")
		cors, ok := raw.(map[string]any)
		if !ok {
			return errors.New("CORS settings must be an object")
		}
		value := "*"
		if enabled, ok := cors["enabled"].(bool); ok && !enabled {
			value = ""
		} else if origins := configStringList(cors["origins"]); len(origins) > 0 {
			value = strings.Join(origins, ",")
		}
		webSettings["cors"] = value
	}
	if raw, exists := serverSettings["hsts"]; exists {
		delete(serverSettings, "hsts")
		hsts, ok := raw.(map[string]any)
		if !ok {
			return errors.New("HSTS settings must be an object")
		}
		canonical := map[string]any{}
		for source, destination := range map[string]string{"enabled": "enabled", "include_subdomains": "include_subdomains", "preload": "preload"} {
			if value, present := hsts[source]; present {
				canonical[destination] = value
			}
		}
		if value, present := hsts["max_age"]; present {
			duration, err := time.ParseDuration(fmt.Sprint(value))
			if err != nil || duration < 0 || duration%time.Second != 0 {
				return errors.New("HSTS max_age must be a non-negative whole number of seconds")
			}
			canonical["max_age_seconds"] = int64(duration / time.Second)
		}
		webSettings["hsts"] = canonical
	}
	if len(webSettings) > 0 {
		updates["web"] = webSettings
	}
	if len(serverSettings) > 0 {
		updates["server"] = serverSettings
	}
	return writeConfigToOwningFiles(configDir, updates)
}

// ApplyAdminSecuritySettings persists a validated partial update and applies
// its runtime-reloadable values to the active configuration.
func ApplyAdminSecuritySettings(cfg *Config, settings map[string]any) error {
	if cfg == nil {
		return errors.New("configuration is required")
	}
	if err := WriteAdminSecuritySettings(cfg.ConfigDir, settings); err != nil {
		return err
	}
	serverSettings := cloneConfigMap(settings)
	runtimeValues := map[string]any{}
	webSettings := map[string]any{}
	if raw, exists := serverSettings["cors"]; exists {
		delete(serverSettings, "cors")
		cors, _ := raw.(map[string]any)
		value := "*"
		if enabled, ok := cors["enabled"].(bool); ok && !enabled {
			value = ""
		} else if origins := configStringList(cors["origins"]); len(origins) > 0 {
			value = strings.Join(origins, ",")
		}
		webSettings["cors"] = value
	}
	if raw, exists := serverSettings["hsts"]; exists {
		delete(serverSettings, "hsts")
		hsts, _ := raw.(map[string]any)
		canonical := map[string]any{}
		for _, key := range []string{"enabled", "include_subdomains", "preload"} {
			if value, present := hsts[key]; present {
				canonical[key] = value
			}
		}
		if value, present := hsts["max_age"]; present {
			if duration, err := time.ParseDuration(fmt.Sprint(value)); err == nil {
				canonical["max_age_seconds"] = int64(duration / time.Second)
			}
		}
		webSettings["hsts"] = canonical
	}
	if len(webSettings) > 0 {
		runtimeValues["web"] = webSettings
	}
	if len(serverSettings) > 0 {
		runtimeValues["server"] = serverSettings
	}
	applyConfigMap(cfg, runtimeValues)
	return nil
}

func configStringList(value any) []string {
	items := []string{}
	switch values := value.(type) {
	case []string:
		items = append(items, values...)
	case []any:
		for _, value := range values {
			if item, ok := value.(string); ok {
				items = append(items, strings.TrimSpace(item))
			}
		}
	}
	return items
}

// WriteNetworkSettings persists node-local listener settings and proxy policy.
func WriteNetworkSettings(configDir string, address string, port int, trustedProxies map[string]any) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	settings := map[string]any{"trusted_proxies": trustedProxies}
	if address != "" {
		settings["address"] = address
	}
	if port > 0 {
		settings["port"] = port
	}
	return mergeAndWriteConfigMap(filepath.Join(configDir, "server.yml"), map[string]any{"server": settings})
}

// WriteUpdateBranch persists the canonical release channel in maintenance.yml.
func WriteUpdateBranch(configDir, branch string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configuration directory is required")
	}
	if branch != "stable" && branch != "beta" && branch != "devel" {
		return errors.New("update branch must be stable, beta, or devel")
	}
	updates := map[string]any{
		"server": map[string]any{"update": map[string]any{"branch": branch}},
	}
	if configurationPathExists(configDir, "server", "update") {
		return writeConfigToOwningFiles(configDir, updates)
	}
	return writeAreaDropIn(configDir, "maintenance", updates)
}

// WriteMetricsSettings persists runtime metrics controls in the observability drop-in.
func WriteMetricsSettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("configuration directory and metrics settings are required")
	}
	updates := map[string]any{"server": map[string]any{"metrics": settings}}
	if configurationPathExists(configDir, "server", "metrics") {
		return writeConfigToOwningFiles(configDir, updates)
	}
	return writeAreaDropIn(configDir, "observability", updates)
}

// WriteURLDetectionSettings persists URL resolver settings in the effective config source.
func WriteURLDetectionSettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("configuration directory and URL detection settings are required")
	}
	updates := map[string]any{"server": settings}
	if configurationPathExists(configDir, "server", "url_detection") || configurationPathExists(configDir, "server", "public_origin") {
		return writeConfigToOwningFiles(configDir, updates)
	}
	return writeAreaDropIn(configDir, "web", updates)
}

// WriteUpdateSettings persists validated update policy in maintenance.yml.
func WriteUpdateSettings(configDir string, settings map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(settings) == 0 {
		return errors.New("configuration directory and update settings are required")
	}
	updates := map[string]any{
		"server": map[string]any{"update": settings},
	}
	if configurationPathExists(configDir, "server", "update") {
		return writeConfigToOwningFiles(configDir, updates)
	}
	return writeAreaDropIn(configDir, "maintenance", updates)
}

func configurationPathExists(configDir string, path ...string) bool {
	files, err := configurationLayerFiles(configDir)
	if err != nil {
		return false
	}
	for _, filename := range files {
		values, valid := readConfigMap(filename)
		if valid && pathExists(values, path...) {
			return true
		}
	}
	return false
}

func writeAreaDropIn(configDir, name string, updates map[string]any) error {
	dropDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropDir, 0o700); err != nil {
		return err
	}
	filename := filepath.Join(dropDir, name+".yml")
	if info, err := os.Lstat(filename); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("configuration drop-in %s is read-only through its symlink", name)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var original []byte
	if _, err := os.Lstat(filename); err == nil {
		_, valid := readConfigMap(filename)
		if !valid {
			return fmt.Errorf("configuration drop-in %s is invalid", name)
		}
		original, err = os.ReadFile(filename)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	contents, err := updateConfigYAML(original, updates)
	if err != nil {
		return err
	}
	if err := writeBytesAtomic(filename, contents); err != nil {
		return err
	}
	verified, valid := readConfigMap(filename)
	if !valid {
		return fmt.Errorf("verify configuration drop-in %s", name)
	}
	for path, expected := range flattenSettings(updates) {
		if !yamlValuesEqual(expected, getPath(verified, strings.Split(path, ".")...)) {
			return fmt.Errorf("configuration verification failed for %s in %s", path, name)
		}
	}
	return nil
}

func mergeAndWriteConfigMap(filename string, updates map[string]any) error {
	if filepath.Base(filename) == "secrets.yml" {
		return writeConfigFileSettings(filename, updates)
	}
	if filepath.Base(filename) == "server.yml" {
		return writeConfigToOwningFiles(filepath.Dir(filename), updates)
	}
	if filepath.Base(filepath.Dir(filename)) == "server.d" {
		return writeConfigToOwningFiles(filepath.Dir(filepath.Dir(filename)), updates)
	}
	values := map[string]any{}
	if _, err := os.Lstat(filename); err == nil {
		loaded, valid := readConfigMap(filename)
		if !valid {
			return fmt.Errorf("%s exists but is not valid YAML configuration", filepath.Base(filename))
		}
		values = loaded
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	mergeConfigMap(values, updates)
	if err := writeConfigMapAtomic(filename, values); err != nil {
		return err
	}
	verified, valid := readConfigMap(filename)
	if !valid {
		return fmt.Errorf("verify %s after writing", filepath.Base(filename))
	}
	for path, expected := range flattenConfigMap(updates) {
		if !yamlValuesEqual(expected, getPath(verified, strings.Split(path, ".")...)) {
			return fmt.Errorf("configuration verification failed for %s", path)
		}
	}
	return nil
}

func writeConfigFileSettings(filename string, updates map[string]any) error {
	contents, err := os.ReadFile(filename)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if existing, valid := readConfigMap(filename); valid {
		updates = cloneConfigMap(updates)
		for _, spec := range externalProviderSecrets {
			path := []string{"server", "auth", spec.family, "providers"}
			incoming, _ := getPath(updates, path...).([]any)
			if len(incoming) == 0 {
				continue
			}
			merged := map[string]any{"providers": cloneConfigValue(getPath(existing, path...))}
			if current, ok := merged["providers"].([]any); !ok || current == nil {
				merged["providers"] = []any{}
			}
			mergeNamedProviders(merged, map[string]any{"providers": incoming})
			setPath(updates, path, merged["providers"])
		}
	}
	encoded, err := updateConfigYAML(contents, updates)
	if err != nil {
		return err
	}
	if err := writeBytesAtomic(filename, encoded); err != nil {
		return err
	}
	verified, valid := readConfigMap(filename)
	if !valid {
		return fmt.Errorf("verify %s after writing", filepath.Base(filename))
	}
	for key, expected := range flattenSettings(updates) {
		if !yamlValuesEqual(expected, getPath(verified, strings.Split(key, ".")...)) {
			return fmt.Errorf("configuration verification failed for %s", key)
		}
	}
	return nil
}

func writeConfigToOwningFiles(configDir string, updates map[string]any) error {
	if strings.TrimSpace(configDir) == "" || len(updates) == 0 {
		return errors.New("configuration directory and settings are required")
	}
	files, err := configurationLayerFiles(configDir)
	if err != nil {
		return err
	}
	values := make(map[string]map[string]any, len(files)+1)
	for _, filename := range files {
		loaded, valid := readConfigMap(filename)
		if !valid {
			if _, statErr := os.Lstat(filename); statErr == nil {
				return fmt.Errorf("cannot update invalid configuration file %s", filepath.Base(filename))
			}
			loaded = map[string]any{}
		}
		values[filename] = loaded
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if _, ok := values[secretsPath]; !ok {
		loaded, valid := readConfigMap(secretsPath)
		if !valid {
			if _, statErr := os.Lstat(secretsPath); statErr == nil {
				return errors.New("cannot update invalid secrets.yml")
			}
			loaded = map[string]any{}
		}
		values[secretsPath] = loaded
	}
	updates = cloneConfigMap(updates)
	secretUpdates, err := extractExternalProviderSecrets(updates, values[secretsPath])
	if err != nil {
		return err
	}
	paths := flattenSettings(updates)
	owners := make(map[string]map[string]any)
	for key, value := range paths {
		parts := strings.Split(key, ".")
		if variable := environmentConfigSource(key); variable != "" && strings.TrimSpace(os.Getenv(variable)) != "" {
			return fmt.Errorf("%s is supplied by environment variable %s and is read-only", key, variable)
		}
		filename := files[0]
		if isSupportedSecretSetting(parts, value) {
			filename = secretsPath
		} else {
			for index := len(files) - 1; index >= 0; index-- {
				if pathExists(values[files[index]], parts...) {
					filename = files[index]
					break
				}
			}
		}
		if filepath.Base(filename) == "cluster.yml" {
			return errors.New("shared cluster settings must be changed through the cluster configuration database")
		}
		if isReadOnlyDropInPath(filename) {
			return fmt.Errorf("configuration drop-in %s is read-only through its symlink", filepath.Base(filename))
		}
		if owners[filename] == nil {
			owners[filename] = map[string]any{}
		}
		if len(parts) == 4 && parts[0] == "server" && parts[1] == "auth" && parts[3] == "providers" {
			merged := map[string]any{"providers": cloneConfigValue(getPath(values[filename], parts...))}
			if existing, ok := merged["providers"].([]any); !ok || existing == nil {
				merged["providers"] = []any{}
			}
			mergeNamedProviders(merged, map[string]any{"providers": value})
			value = merged["providers"]
		}
		setPath(owners[filename], parts, value)
	}
	if len(secretUpdates) > 0 {
		if owners[secretsPath] == nil {
			owners[secretsPath] = map[string]any{}
		}
		mergeConfigMap(owners[secretsPath], secretUpdates)
	}
	originals := make(map[string][]byte, len(owners))
	originalPresent := make(map[string]bool, len(owners))
	written := make([]string, 0, len(owners))
	for filename, patch := range owners {
		original, readErr := os.ReadFile(filename)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return fmt.Errorf("read configuration source %s: %w", filepath.Base(filename), readErr)
		}
		originals[filename] = original
		originalPresent[filename] = readErr == nil
		encoded, encodeErr := updateConfigYAML(original, patch)
		if encodeErr != nil {
			return fmt.Errorf("update configuration source %s: %w", filepath.Base(filename), encodeErr)
		}
		if filepath.Base(filename) == "server.yml" && !originalPresent[filename] {
			header := []byte("# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n")
			encoded = append(header, encoded...)
		}
		written = append(written, filename)
		if writeErr := writeBytesAtomic(filename, encoded); writeErr != nil {
			rollbackConfigurationWrites(written, originals, originalPresent)
			return fmt.Errorf("write configuration source %s: %w", filepath.Base(filename), writeErr)
		}
	}
	for filename, patch := range owners {
		verified, valid := readConfigMap(filename)
		if !valid {
			rollbackConfigurationWrites(written, originals, originalPresent)
			return fmt.Errorf("verify configuration source %s", filepath.Base(filename))
		}
		for key, expected := range flattenSettings(patch) {
			if !yamlValuesEqual(expected, getPath(verified, strings.Split(key, ".")...)) {
				rollbackConfigurationWrites(written, originals, originalPresent)
				return fmt.Errorf("configuration verification failed for %s in %s", key, filepath.Base(filename))
			}
		}
	}
	return nil
}

func environmentConfigSource(key string) string {
	switch key {
	case "server.port":
		return "PORT"
	case "server.address", "server.host":
		return "LISTEN"
	case "server.mode":
		return "MODE"
	case "server.debug":
		return "DEBUG"
	case "server.timezone":
		return "TZ"
	default:
		return ""
	}
}

func rollbackConfigurationWrites(written []string, originals map[string][]byte, originalPresent map[string]bool) {
	for index := len(written) - 1; index >= 0; index-- {
		if originalPresent[written[index]] {
			_ = writeBytesAtomic(written[index], originals[written[index]])
		} else {
			_ = os.Remove(written[index])
		}
	}
}

// ReadBrandingSettings returns the effective public branding values without exposing secrets.
func ReadBrandingSettings(configDir string) (map[string]any, error) {
	files, err := configurationLayerFiles(configDir)
	if err != nil {
		return nil, err
	}
	result := map[string]any{}
	for _, filename := range files {
		values, valid := readConfigMap(filename)
		if !valid {
			if _, statErr := os.Lstat(filename); statErr == nil {
				return nil, fmt.Errorf("cannot read configuration source %s", filepath.Base(filename))
			}
			continue
		}
		for _, path := range [][]string{{"server", "branding"}, {"server", "seo"}, {"web", "ui"}} {
			if selected := getPath(values, path...); selected != nil {
				layer := map[string]any{}
				setPath(layer, path, cloneConfigValue(selected))
				mergeConfigMap(result, layer)
			}
		}
	}
	return result, nil
}

func cloneConfigValue(value any) any {
	encoded, err := yaml.Marshal(value)
	if err != nil {
		return value
	}
	var cloned any
	if err := yaml.Unmarshal(encoded, &cloned); err != nil {
		return value
	}
	return cloned
}

func configurationLayerFiles(configDir string) ([]string, error) {
	serverPath := filepath.Join(configDir, "server.yml")
	files := []string{serverPath}
	dropDir, err := configurationDropInDirectory(configDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dropDir)
	if errors.Is(err, os.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	ordinary, cluster := make([]string, 0, len(entries)), make([]string, 0, 1)
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") || (filepath.Ext(name) != ".yml" && filepath.Ext(name) != ".yaml") {
			continue
		}
		path := filepath.Join(dropDir, name)
		if entry.Type()&os.ModeSymlink != 0 {
			if _, resolveErr := filepath.EvalSymlinks(path); resolveErr != nil {
				continue
			}
		}
		if !isRegularFileFollowSymlink(path) {
			continue
		}
		if name == "cluster.yml" {
			cluster = append(cluster, path)
		} else {
			ordinary = append(ordinary, path)
		}
	}
	files = append(files, ordinary...)
	files = append(files, cluster...)
	return files, nil
}

func configurationDropInDirectory(configDir string) (string, error) {
	dropDir := filepath.Join(configDir, "server.d")
	if _, err := os.Lstat(dropDir); err == nil {
		return dropDir, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	legacyDir := filepath.Join(configDir, "yaml.d")
	if _, err := os.Lstat(legacyDir); err == nil {
		return legacyDir, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return dropDir, nil
}

func flattenSettings(values map[string]any) map[string]any {
	flat := make(map[string]any)
	var walk func(map[string]any, []string)
	walk = func(mapping map[string]any, prefix []string) {
		keys := make([]string, 0, len(mapping))
		for key := range mapping {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path := append(append([]string(nil), prefix...), key)
			if nested, ok := mapping[key].(map[string]any); ok && len(nested) > 0 {
				walk(nested, path)
				continue
			}
			flat[strings.Join(path, ".")] = mapping[key]
		}
	}
	walk(values, nil)
	return flat
}

func isSupportedSecretSetting(path []string, value any) bool {
	for _, secretPath := range supportedSecretPaths {
		if strings.Join(secretPath, ".") == strings.Join(path, ".") {
			if path[len(path)-1] == "url" && !connectionHasCredential(value) {
				return false
			}
			return true
		}
	}
	return false
}

func extractExternalProviderSecrets(updates, existingSecrets map[string]any) (map[string]any, error) {
	secrets := map[string]any{}
	encryptionKey, _ := getPath(existingSecrets, "server", "security", "encryption_key").(string)
	for _, spec := range externalProviderSecrets {
		path := []string{"server", "auth", spec.family, "providers"}
		providers, _ := getPath(updates, path...).([]any)
		secretProviders := make([]any, 0)
		for _, raw := range providers {
			provider, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if spec.family == "saml" && !providerAutoGeneratesCert(provider) {
				delete(provider, spec.field)
				continue
			}
			value, exists := provider[spec.field]
			if !exists {
				continue
			}
			name, _ := provider["name"].(string)
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("%s provider name is required to store its credential", spec.family)
			}
			secret, ok := value.(string)
			if !ok {
				return nil, fmt.Errorf("%s provider credential must be a string", spec.family)
			}
			if spec.seal && secret != "" && !strings.HasPrefix(secret, "enc:v1:") {
				sealed, err := encryptConfigSecret(encryptionKey, secret)
				if err != nil {
					return nil, fmt.Errorf("encrypt %s provider credential", spec.family)
				}
				secret = sealed
			}
			secretProviders = append(secretProviders, map[string]any{"name": name, spec.field: secret})
			delete(provider, spec.field)
		}
		if len(secretProviders) > 0 {
			setPath(secrets, path, secretProviders)
		}
	}
	return secrets, nil
}

func providerAutoGeneratesCert(provider map[string]any) bool {
	value, exists := provider["auto_generate_cert"]
	if !exists {
		return true
	}
	enabled, ok := value.(bool)
	return !ok || enabled
}

func updateConfigYAML(contents []byte, updates map[string]any) ([]byte, error) {
	document := &yaml.Node{Kind: yaml.DocumentNode}
	if len(bytes.TrimSpace(contents)) == 0 {
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	} else if err := yaml.Unmarshal(contents, document); err != nil {
		return nil, err
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("configuration root must be a mapping")
	}
	for key, value := range flattenSettings(updates) {
		valueBytes, err := yaml.Marshal(value)
		if err != nil {
			return nil, err
		}
		valueDocument := &yaml.Node{}
		if err := yaml.Unmarshal(valueBytes, valueDocument); err != nil || len(valueDocument.Content) != 1 {
			return nil, errors.New("cannot encode configuration value")
		}
		parts := strings.Split(key, ".")
		if err := setYAMLNodePath(document.Content[0], parts, valueDocument.Content[0]); err != nil {
			return nil, err
		}
	}
	return yaml.Marshal(document)
}

func setYAMLNodePath(mapping *yaml.Node, path []string, value *yaml.Node) error {
	if mapping.Kind != yaml.MappingNode || len(path) == 0 {
		return errors.New("invalid YAML configuration path")
	}
	for index := 0; index < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value != path[0] {
			continue
		}
		if len(path) == 1 {
			previous := mapping.Content[index+1]
			value.HeadComment = previous.HeadComment
			value.LineComment = previous.LineComment
			value.FootComment = previous.FootComment
			mapping.Content[index+1] = value
			return nil
		}
		child := mapping.Content[index+1]
		if child.Kind != yaml.MappingNode {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			mapping.Content[index+1] = child
		}
		return setYAMLNodePath(child, path[1:], value)
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[0]}
	if len(path) == 1 {
		mapping.Content = append(mapping.Content, keyNode, value)
		return nil
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if err := setYAMLNodePath(child, path[1:], value); err != nil {
		return err
	}
	mapping.Content = append(mapping.Content, keyNode, child)
	return nil
}

func mergeConfigMap(destination, updates map[string]any) {
	for key, value := range updates {
		updatedMap, ok := value.(map[string]any)
		if !ok {
			destination[key] = value
			continue
		}
		destinationMap, ok := destination[key].(map[string]any)
		if !ok {
			destinationMap = map[string]any{}
			destination[key] = destinationMap
		}
		mergeConfigMap(destinationMap, updatedMap)
	}
}

func flattenConfigMap(values map[string]any) map[string]any {
	flat := make(map[string]any)
	var walk func(map[string]any, []string)
	walk = func(mapping map[string]any, prefix []string) {
		for key, value := range mapping {
			path := append(append([]string(nil), prefix...), key)
			if nested, ok := value.(map[string]any); ok {
				walk(nested, path)
				continue
			}
			flat[strings.Join(path, ".")] = value
		}
	}
	walk(values, nil)
	return flat
}

func writeBytesAtomic(filename string, contents []byte) error {
	if isReadOnlyDropInPath(filename) {
		return fmt.Errorf("configuration drop-in %s is read-only through its symlink", filepath.Base(filename))
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(filename), ".config-*.yml")
	if err != nil {
		return err
	}
	defer func() { _ = temporary.Close(); _ = os.Remove(temporary.Name()) }()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), filename); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(filename))
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func warnWrongConfigTypes(filename string, values map[string]any, cfg, defaults *Config) {
	lines := map[string]int{}
	data, err := os.ReadFile(filename)
	if err != nil {
		return
	}
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
		return
	}
	collectConfigLines(document.Content[0], nil, lines)
	rootConfig, rootDefaults := reflect.ValueOf(cfg).Elem(), reflect.ValueOf(defaults).Elem()
	walkConfigTypes(rootConfig, rootDefaults, values, nil, lines, filepath.Base(filename), rootConfig, rootDefaults)
}

func collectConfigLines(node *yaml.Node, path []string, lines map[string]int) {
	if len(path) > 0 {
		lines[strings.Join(path, ".")] = node.Line
	}
	if node.Kind == yaml.SequenceNode {
		for _, item := range node.Content {
			itemPath := path
			if item.Kind == yaml.MappingNode {
				for index := 0; index+1 < len(item.Content); index += 2 {
					if item.Content[index].Value == "name" {
						itemPath = append(append([]string(nil), path...), item.Content[index+1].Value)
						break
					}
				}
			}
			collectConfigLines(item, itemPath, lines)
		}
		return
	}
	if node.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			collectConfigLines(value, append(append([]string(nil), path...), key.Value), lines)
		}
		return
	}
}

func configValueLines(filename string) map[string]int {
	lines := map[string]int{}
	data, err := os.ReadFile(filename)
	if err != nil {
		return lines
	}
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 {
		return lines
	}
	collectConfigLines(document.Content[0], nil, lines)
	return lines
}

func walkConfigTypes(config, defaults reflect.Value, values map[string]any, path []string, lines map[string]int, filename string, rootConfig, rootDefaults reflect.Value) {
	for key, value := range values {
		fullPath := append(path, key)
		field, defaultField, _ := configFieldForPath(config, defaults, fullPath)
		if (!field.IsValid() || !defaultField.IsValid()) && config.Type() != reflect.TypeOf(Config{}) {
			field, defaultField, _ = configFieldForPath(rootConfig, rootDefaults, fullPath)
		}
		currentPath := append(append([]string(nil), path...), key)
		if !field.IsValid() || !field.CanSet() || !defaultField.IsValid() {
			logUnknownConfigKey(filename, currentPath, lines)
			continue
		}
		fieldType := field.Type()
		if value == nil {
			if !resetVirtualConfigPath(cfgValueFromRoot(rootConfig), defaultsValueFromRoot(rootDefaults), currentPath) {
				field.Set(defaultField)
			}
			continue
		}
		if strings.Join(currentPath, ".") == "server.port" {
			if _, _, err := ParsePortSpec(value); err == nil {
				continue
			}
		}
		if strings.Join(currentPath, ".") == "server.limits.max_body_size" {
			if _, err := parseConfigSize(value); err != nil {
				field.Set(defaultField)
				values[key] = nil
				logInvalidConfigType(filename, currentPath, lines)
			}
			continue
		}
		if strings.Join(currentPath, ".") == "server.output.color" {
			if _, _, err := parseOutputColor(value); err != nil {
				field.Set(defaultField)
				values[key] = nil
				logInvalidConfigType(filename, currentPath, lines)
			}
			continue
		}
		if fieldType.Kind() == reflect.Map {
			mapping, valid := value.(map[string]any)
			if !valid && value != nil {
				field.Set(defaultField)
				values[key] = nil
				logInvalidConfigType(filename, currentPath, lines)
				continue
			}
			if valid {
				walkConfigMapEntries(field, defaultField, mapping, currentPath, lines, filename, rootConfig, rootDefaults)
			}
			continue
		}
		if fieldType.Kind() == reflect.Slice && fieldType.Elem().Kind() == reflect.Struct {
			if entries, valid := value.([]any); valid {
				if walkConfigSliceEntries(fieldType.Elem(), entries, currentPath, lines, filename, rootConfig, rootDefaults) {
					values[key] = entries
				} else {
					field.Set(defaultField)
					values[key] = nil
					logInvalidConfigType(filename, currentPath, lines)
				}
			} else {
				field.Set(defaultField)
				values[key] = nil
				logInvalidConfigType(filename, currentPath, lines)
			}
			continue
		}
		if fieldType == reflect.TypeOf(time.Duration(0)) {
			if _, valid := value.(string); !valid && value != nil {
				field.Set(defaultField)
				values[key] = nil
				logInvalidConfigType(filename, currentPath, lines)
			}
			continue
		}
		if !configValueMatches(fieldType, value) {
			if !resetVirtualConfigPath(cfgValueFromRoot(rootConfig), defaultsValueFromRoot(rootDefaults), currentPath) {
				field.Set(defaultField)
			}
			values[key] = nil
			logInvalidConfigType(filename, currentPath, lines)
			continue
		}
		if fieldType.Kind() == reflect.Struct {
			if nested, ok := value.(map[string]any); ok {
				walkConfigTypes(field, defaultField, nested, currentPath, lines, filename, rootConfig, rootDefaults)
			}
		}
	}
}

func cfgValueFromRoot(value reflect.Value) *Config {
	return value.Addr().Interface().(*Config)
}

func defaultsValueFromRoot(value reflect.Value) *Config {
	return value.Addr().Interface().(*Config)
}

func resetVirtualConfigPath(cfg, defaults *Config, path []string) bool {
	key := strings.Join(path, ".")
	paths := map[string][][]string{
		"server.ssl":                         {{"Server", "SSLEnabled"}, {"Server", "TLSCertPath"}, {"Server", "TLSKeyPath"}, {"Server", "TLSMinVersion"}, {"Server", "LetsEncrypt"}},
		"server.healthz":                     {{"Server", "HealthzRootEnabled"}},
		"server.healthz.root":                {{"Server", "HealthzRootEnabled"}},
		"server.cluster":                     {{"Scheduler", "ClusterMode"}, {"Scheduler", "NodeID"}, {"Scheduler", "ClusterPruneAfter"}},
		"server.orgs.creation":               {{"Organizations", "CreationMode"}},
		"server.privacy.consent.policy":      {{"Privacy", "Consent", "PolicyText"}, {"Privacy", "Consent", "PolicyURL"}, {"Privacy", "Consent", "PolicyVersion"}},
		"server.privacy.consent.buttons":     {{"Privacy", "Consent", "DeclineText"}, {"Privacy", "Consent", "AcceptText"}},
		"server.privacy.cookies.preferences": {{"Privacy", "Cookies", "PreferencesEnabled"}},
		"server.privacy.cookies.analytics":   {{"Privacy", "Cookies", "AnalyticsEnabled"}},
	}
	targets, exists := paths[key]
	if !exists {
		return false
	}
	for _, target := range targets {
		field, fallback := fieldByConfigName(reflect.ValueOf(cfg).Elem(), target), fieldByConfigName(reflect.ValueOf(defaults).Elem(), target)
		if field.IsValid() && fallback.IsValid() && field.CanSet() {
			field.Set(fallback)
		}
	}
	return true
}

func walkConfigMapEntries(field, defaultField reflect.Value, values map[string]any, path []string, lines map[string]int, filename string, rootConfig, rootDefaults reflect.Value) {
	elementType := field.Type().Elem()
	for key, value := range values {
		entryPath := append(append([]string(nil), path...), key)
		defaultEntry := reflect.Zero(elementType)
		if fallback := defaultField.MapIndex(reflect.ValueOf(key)); fallback.IsValid() {
			defaultEntry = fallback
		}
		if value == nil {
			values[key] = configValueToAny(defaultEntry)
			field.SetMapIndex(reflect.ValueOf(key), defaultEntry)
			continue
		}
		if elementType.Kind() == reflect.Struct {
			mapping, ok := value.(map[string]any)
			if !ok {
				if defaultEntry.IsValid() {
					values[key] = configValueToAny(defaultEntry)
				} else {
					delete(values, key)
				}
				logInvalidConfigType(filename, entryPath, lines)
				continue
			}
			entry := reflect.New(elementType).Elem()
			entry.Set(defaultEntry)
			walkConfigTypes(entry, defaultEntry, mapping, entryPath, lines, filename, rootConfig, rootDefaults)
			field.SetMapIndex(reflect.ValueOf(key), entry)
			continue
		}
		if !configValueMatches(elementType, value) {
			if defaultEntry.IsValid() {
				values[key] = configValueToAny(defaultEntry)
			} else {
				values[key] = configValueToAny(reflect.Zero(elementType))
			}
			logInvalidConfigType(filename, entryPath, lines)
		}
	}
}

func walkConfigSliceEntries(elementType reflect.Type, entries []any, path []string, lines map[string]int, filename string, rootConfig, rootDefaults reflect.Value) bool {
	for index, raw := range entries {
		mapping, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		name, _ := mapping["name"].(string)
		entryPath := append(append([]string(nil), path...), name)
		entry := reflect.New(elementType).Elem()
		entry.Set(defaultProviderValue(elementType))
		defaultEntry := reflect.New(elementType).Elem()
		defaultEntry.Set(defaultProviderValue(elementType))
		walkConfigTypes(entry, defaultEntry, mapping, entryPath, lines, filename, rootConfig, rootDefaults)
		for key, value := range mapping {
			if value != nil {
				continue
			}
			field := fieldByConfigName(defaultEntry, []string{key})
			if field.IsValid() {
				mapping[key] = reflectValueToYAMLAny(field)
			}
		}
		entries[index] = mapping
	}
	return true
}

func defaultProviderValue(kind reflect.Type) reflect.Value {
	value := reflect.New(kind).Elem()
	switch value.Interface().(type) {
	case OIDCProviderConfig:
		value.FieldByName("Enabled").SetBool(true)
		value.FieldByName("PKCE").SetBool(true)
		value.FieldByName("UseState").SetBool(true)
		value.FieldByName("UseNonce").SetBool(true)
		value.FieldByName("DiscoveryCacheTTL").SetString("1h")
		value.FieldByName("ClockSkew").SetString("2m")
		value.FieldByName("TokenRefreshInterval").SetString("15m")
		value.FieldByName("RPInitiatedLogout").SetBool(true)
		value.FieldByName("RevokeSessionsOnDelete").SetBool(true)
		resolution := value.FieldByName("UsernameResolution")
		resolution.FieldByName("Mode").SetString("prompt_on_first_login")
		resolution.FieldByName("AllowCustomOnFirstLogin").SetBool(true)
	case LDAPProviderConfig:
		value.FieldByName("Enabled").SetBool(true)
		value.FieldByName("TLSMode").SetString("starttls")
		value.FieldByName("TLSVerify").SetBool(true)
		value.FieldByName("ConnectTimeout").SetString("5s")
		value.FieldByName("RequestTimeout").SetString("10s")
		value.FieldByName("PageSize").SetInt(500)
		value.FieldByName("BindFailureBackoff").SetString("30s")
		pool := value.FieldByName("Pool")
		pool.FieldByName("MaxConns").SetInt(10)
		pool.FieldByName("MaxIdle").SetInt(5)
		pool.FieldByName("Reconnect").SetBool(true)
		resolution := value.FieldByName("UsernameResolution")
		resolution.FieldByName("Mode").SetString("prompt_on_first_login")
		resolution.FieldByName("AllowCustomOnFirstLogin").SetBool(true)
	case SAMLProviderConfig:
		value.FieldByName("Enabled").SetBool(true)
		value.FieldByName("SignRequests").SetBool(true)
		value.FieldByName("ClockSkew").SetString("2m")
		value.FieldByName("AutoGenerateCert").SetBool(true)
		value.FieldByName("CertExpiryDays").SetInt(3650)
		value.FieldByName("SLOEnabled").SetBool(true)
		value.FieldByName("RevokeSessionsOnDelete").SetBool(true)
		value.FieldByName("NameIDFormat").SetString("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
		resolution := value.FieldByName("UsernameResolution")
		resolution.FieldByName("Mode").SetString("prompt_on_first_login")
		resolution.FieldByName("AllowCustomOnFirstLogin").SetBool(true)
	}
	return value
}

func reflectValueToYAMLAny(value reflect.Value) any {
	data, err := yaml.Marshal(value.Interface())
	if err != nil {
		return nil
	}
	var converted any
	if err := yaml.Unmarshal(data, &converted); err != nil {
		return nil
	}
	return converted
}

func configValueToAny(value reflect.Value) any {
	if !value.IsValid() {
		return nil
	}
	switch value.Kind() {
	case reflect.String:
		return value.String()
	case reflect.Bool:
		return value.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int()
	case reflect.Struct:
		result := make(map[string]any)
		for index := 0; index < value.NumField(); index++ {
			field := value.Type().Field(index)
			result[toSnakeCase(field.Name)] = configValueToAny(value.Field(index))
		}
		return result
	default:
		return nil
	}
}

func logInvalidConfigType(filename string, path []string, lines map[string]int) {
	key := strings.Join(path, ".")
	log.Printf("invalid configuration value %s:%d %s: wrong value type; using default", filename, lines[key], key)
}

func logUnknownConfigKey(filename string, path []string, lines map[string]int) {
	key := strings.Join(path, ".")
	log.Printf("unknown configuration key %s:%d %s: ignored", filename, lines[key], key)
}

func configValueMatches(target reflect.Type, value any) bool {
	if value == nil {
		return true
	}
	switch target.Kind() {
	case reflect.Struct:
		_, ok := value.(map[string]any)
		return ok
	case reflect.Map:
		mapping, ok := value.(map[string]any)
		if !ok {
			return false
		}
		if target.Elem().Kind() == reflect.Interface {
			return true
		}
		for _, item := range mapping {
			if !configValueMatches(target.Elem(), item) {
				return false
			}
		}
		return true
	case reflect.Slice, reflect.Array:
		items, ok := value.([]any)
		if !ok {
			return false
		}
		for _, item := range items {
			if !configValueMatches(target.Elem(), item) {
				return false
			}
		}
		return true
	case reflect.String:
		_, ok := value.(string)
		return ok
	case reflect.Bool:
		_, ok := value.(bool)
		if ok {
			return true
		}
		text, ok := value.(string)
		if !ok {
			return false
		}
		_, err := ParseBool(text, false)
		return err == nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		_, ok := integerValue(value)
		return ok
	default:
		return true
	}
}

func configFieldForPath(config, defaults reflect.Value, path []string) (reflect.Value, reflect.Value, bool) {
	if len(path) == 0 {
		return reflect.Value{}, reflect.Value{}, false
	}
	if config.Kind() == reflect.Pointer {
		config, defaults = config.Elem(), defaults.Elem()
	}
	if config.Type() == reflect.TypeOf(Config{}) && len(path) == 2 && path[0] == "web" && path[1] == "cors" {
		return fieldByConfigName(config, []string{"Server", "WebCORS"}), fieldByConfigName(defaults, []string{"Server", "WebCORS"}), true
	}
	if config.Type() != reflect.TypeOf(Config{}) {
		last := path[len(path)-1:]
		return fieldByConfigName(config, last), fieldByConfigName(defaults, last), true
	}
	pathKey := strings.Join(path, ".")
	cacheAliases := map[string][]string{
		"server.cache.db": {"Redis", "Database"}, "server.cache.tls": {"Redis", "SSL"},
		"server.cache.database": {"Redis", "Database"}, "server.cache.ssl": {"Redis", "SSL"},
	}
	if target, ok := cacheAliases[pathKey]; ok {
		return fieldByConfigName(config, target), fieldByConfigName(defaults, target), true
	}
	prefixes := []struct {
		prefix string
		target []string
	}{
		{"server.notifications.email.smtp", []string{"SMTP"}},
		{"server.notifications.email.from.email", []string{"SMTP", "From"}},
		{"server.notifications.email.from.name", []string{"SMTP", "FromName"}},
		{"server.notifications.email.from", []string{"SMTP"}},
		{"server.notifications.email", []string{"SMTP"}},
		{"server.email.smtp", []string{"SMTP"}},
		{"server.smtp", []string{"SMTP"}},
		{"server.notifications.webui", []string{"Server", "Notifications", "WebUI"}},
		{"server.limits", []string{"Server", "Limits"}},
		{"server.output", []string{"Server", "Output"}},
		{"server.cache", []string{"Redis"}},
		{"web.hsts", []string{"Web", "HSTS"}},
		{"web.security", []string{"Web", "Security"}},
		{"server.backup", []string{"Backup"}},
	}
	for _, route := range prefixes {
		if pathKey == route.prefix || strings.HasPrefix(pathKey, route.prefix+".") {
			rest := strings.TrimPrefix(pathKey, route.prefix)
			rest = strings.TrimPrefix(rest, ".")
			parts := append([]string(nil), route.target...)
			if rest != "" {
				parts = append(parts, strings.Split(rest, ".")...)
			}
			return fieldByConfigName(config, parts), fieldByConfigName(defaults, parts), true
		}
	}
	virtual := map[string][]string{
		"server.ssl": {"Server"}, "server.healthz": {"Server"}, "server.healthz.root": {"Server"},
		"server.cluster":   {"Scheduler"},
		"server.scheduler": {"Scheduler"},
		"server.address":   {"Server", "Host"}, "server.host": {"Server", "Host"},
		"server.ssl.enabled": {"Server", "SSLEnabled"}, "server.ssl.cert": {"Server", "TLSCertPath"},
		"server.ssl.key": {"Server", "TLSKeyPath"}, "server.ssl.min_version": {"Server", "TLSMinVersion"},
		"server.healthz.root.enabled": {"Server", "HealthzRootEnabled"},
		"server.baseurl":              {"Server", "BaseURL"}, "server.base_url": {"Server", "BaseURL"},
		"server.cluster.enabled": {"Scheduler", "ClusterMode"}, "server.cluster.node_id": {"Scheduler", "NodeID"}, "server.cluster.prune_after": {"Scheduler", "ClusterPruneAfter"},
		"server.ssl.letsencrypt": {"Server", "LetsEncrypt"},
		"server.database.driver": {"Database", "Type"}, "server.database.username": {"Database", "User"},
		"server.database.user": {"Database", "User"}, "server.database.sslmode": {"Database", "SSLMode"},
		"server.database.ssl_ca": {"Database", "SSLCA"}, "server.database.ssl_cert": {"Database", "SSLCert"}, "server.database.ssl_key": {"Database", "SSLKey"},
		"server.cache.username": {"Redis", "Username"}, "server.cache.tls_skip_verify": {"Redis", "TLSSkipVerify"},
		"server.cache.tls_ca": {"Redis", "TLSCA"}, "server.cache.tls_cert": {"Redis", "TLSCert"}, "server.cache.tls_key": {"Redis", "TLSKey"},
		"server.orgs":         {"Organizations"},
		"server.orgs.enabled": {"Organizations", "Enabled"}, "server.orgs.creation.mode": {"Organizations", "CreationMode"},
		"server.orgs.creation": {"Organizations"}, "server.users.registration": {"Users"},
		"server.users.registration.mode":                       {"Users", "RegistrationMode"},
		"server.users.registration.require_email_verification": {"Users", "RequireEmailVerification"},
		"server.users.registration.allowed_domains":            {"Users", "AllowedEmailDomains"},
		"server.users.registration.blocked_domains":            {"Users", "BlockedEmailDomains"},
		"server.notifications.email.from.email":                {"SMTP", "From"},
		"server.notifications.email.from.name":                 {"SMTP", "FromName"},
		"server.metrics.auth.tokens.prometheus":                {"Server", "Metrics", "PrometheusToken"},
		"server.metrics.auth.tokens.grafana":                   {"Server", "Metrics", "GrafanaToken"},
		"server.metrics.auth.tokens.loki":                      {"Server", "Metrics", "LokiToken"},
		"server.privacy.data.sold":                             {"Privacy", "DataSold"},
		"server.privacy.consent.policy":                        {"Privacy"}, "server.privacy.consent.buttons": {"Privacy"},
		"server.privacy.cookies.preferences": {"Privacy"}, "server.privacy.cookies.analytics": {"Privacy"},
		"server.privacy.consent.policy.text":         {"Privacy", "Consent", "PolicyText"},
		"server.privacy.consent.policy.url":          {"Privacy", "Consent", "PolicyURL"},
		"server.privacy.consent.policy.version":      {"Privacy", "Consent", "PolicyVersion"},
		"server.privacy.consent.buttons.decline":     {"Privacy", "Consent", "DeclineText"},
		"server.privacy.consent.buttons.accept":      {"Privacy", "Consent", "AcceptText"},
		"server.privacy.cookies.preferences.enabled": {"Privacy", "Cookies", "PreferencesEnabled"},
		"server.privacy.cookies.analytics.enabled":   {"Privacy", "Cookies", "AnalyticsEnabled"},
	}
	if target, exists := virtual[pathKey]; exists {
		return fieldByConfigName(config, target), fieldByConfigName(defaults, target), true
	}
	if pathKey == "server.scheduler" {
		field := config.FieldByName("Scheduler")
		defaultField := defaults.FieldByName("Scheduler")
		return field, defaultField, true
	}
	root := path[0]
	if root == "web" {
		if len(path) < 3 || path[1] != "ui" {
			return reflect.Value{}, reflect.Value{}, false
		}
		field := config.FieldByName("Application")
		defaultField := defaults.FieldByName("Application")
		return fieldByConfigName(field, path[2:]), fieldByConfigName(defaultField, path[2:]), true
	}
	if root == "server" && len(path) > 1 {
		if path[1] == "branding" {
			return fieldByConfigName(config.FieldByName("Application"), path[2:]), fieldByConfigName(defaults.FieldByName("Application"), path[2:]), true
		}
		aliases := map[string]string{"database": "Database", "storage": "Storage", "security": "Security", "compliance": "Compliance", "cache": "Redis", "rate_limit": "RateLimit", "quota": "Quota", "users": "Users", "organizations": "Organizations", "orgs": "Organizations", "auth": "Auth", "contact": "Contact", "support": "Support", "pages": "Pages", "privacy": "Privacy", "i18n": "I18n", "logs": "Logs", "backup": "Backup", "email": "SMTP", "smtp": "SMTP", "scheduler": "Scheduler", "metrics": "Metrics", "notifications": "Notifications"}
		if name, exists := aliases[path[1]]; exists {
			return fieldByConfigName(config.FieldByName(name), path[2:]), fieldByConfigName(defaults.FieldByName(name), path[2:]), true
		}
	}
	name := map[string]string{"server": "Server", "features": "Features", "database": "Database", "storage": "Storage", "security": "Security", "compliance": "Compliance", "cache": "Redis", "rate_limit": "RateLimit", "quota": "Quota", "users": "Users", "organizations": "Organizations", "auth": "Auth", "contact": "Contact", "support": "Support", "pages": "Pages", "privacy": "Privacy", "i18n": "I18n", "logs": "Logs", "scheduler": "Scheduler", "backup": "Backup", "data": "Data"}[root]
	if name == "" {
		return reflect.Value{}, reflect.Value{}, false
	}
	return fieldByConfigName(config.FieldByName(name), path[1:]), fieldByConfigName(defaults.FieldByName(name), path[1:]), true
}

func fieldByConfigName(value reflect.Value, path []string) reflect.Value {
	for _, name := range path {
		if !value.IsValid() || value.Kind() != reflect.Struct {
			return reflect.Value{}
		}
		fieldIndex := -1
		for index := 0; index < value.NumField(); index++ {
			field := value.Type().Field(index)
			tag := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if tag == "-" {
				continue
			}
			if (tag != "" && tag == name) || toSnakeCase(field.Name) == name {
				fieldIndex = index
				break
			}
		}
		if fieldIndex < 0 {
			return reflect.Value{}
		}
		value = value.Field(fieldIndex)
	}
	return value
}

func toSnakeCase(value string) string {
	var out strings.Builder
	runes := []rune(value)
	for index, char := range runes {
		upper := char >= 'A' && char <= 'Z'
		previousLower := index > 0 && (runes[index-1] >= 'a' && runes[index-1] <= 'z' || runes[index-1] >= '0' && runes[index-1] <= '9')
		acronymEnd := index > 0 && index+1 < len(runes) && runes[index-1] >= 'A' && runes[index-1] <= 'Z' && upper && runes[index+1] >= 'a' && runes[index+1] <= 'z'
		if upper && (previousLower || acronymEnd) {
			out.WriteByte('_')
		}
		out.WriteRune(char)
	}
	return strings.ToLower(out.String())
}

func secureConfigurationDirectory(dirname string) error {
	info, err := os.Lstat(dirname)
	if err != nil {
		return fmt.Errorf("inspect configuration directory %s: %w", filepath.Base(dirname), err)
	}
	if !info.IsDir() {
		return fmt.Errorf("configuration path %s is not a directory", filepath.Base(dirname))
	}
	if info.Mode().Perm() == 0o700 {
		return nil
	}
	if err := os.Chmod(dirname, 0o700); err != nil {
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("configuration directory %s is group or world writable and cannot be secured: %w", filepath.Base(dirname), err)
		}
		log.Printf("cannot set private permissions on %s; using its safe read-only mode: %v", filepath.Base(dirname), err)
	}
	return nil
}

func secureConfigurationFile(filename string) error {
	info, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect configuration file %s: %w", filepath.Base(filename), err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("configuration path %s is not a regular file", filepath.Base(filename))
	}
	if info.Mode().Perm() == 0o600 {
		return nil
	}
	if err := os.Chmod(filename, 0o600); err == nil {
		return nil
	} else if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("configuration file %s is group or world writable and cannot be secured: %w", filepath.Base(filename), err)
	} else {
		log.Printf("cannot set private permissions on %s; using its safe read-only mode: %v", filepath.Base(filename), err)
	}
	return nil
}

func readConfigMap(filename string) (map[string]any, bool) {
	info, err := os.Lstat(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	isSymlink := err == nil && info.Mode()&os.ModeSymlink != 0
	if isSymlink {
		info, err = os.Stat(filename)
	}
	if err != nil || !info.Mode().IsRegular() {
		if err != nil {
			log.Printf("cannot inspect configuration file %s: %v", filename, err)
		}
		return nil, false
	}
	if isSymlink {
		if info.Mode().Perm()&0o022 != 0 {
			if _, loaded := readOnlySymlinkWarnings.LoadOrStore(filename, struct{}{}); !loaded {
				log.Printf("ignoring writable read-only configuration symlink %s", filename)
			}
			return nil, false
		}
		if _, loaded := readOnlySymlinkWarnings.LoadOrStore(filename, struct{}{}); !loaded {
			log.Printf("configuration symlink %s is read-only and will not be changed", filename)
		}
	} else if err := os.Chmod(filename, 0o600); err != nil && info.Mode().Perm()&0o022 != 0 {
		log.Printf("ignoring writable configuration file %s: cannot secure permissions: %v", filename, err)
		return nil, false
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		log.Printf("cannot read configuration file %s: %v", filename, err)
		return nil, false
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		log.Printf("ignoring invalid configuration file %s: %v", filename, err)
		return nil, false
	}
	if err := validateYAMLKeys(&document); err != nil {
		log.Printf("ignoring invalid configuration file %s: %v", filename, err)
		return nil, false
	}
	var values map[string]any
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		log.Printf("ignoring invalid configuration file %s: expected a mapping", filename)
		return nil, false
	}
	decoded, err := decodeYAMLValue(document.Content[0])
	if err != nil {
		log.Printf("ignoring invalid configuration file %s: %v", filename, err)
		return nil, false
	}
	values, _ = decoded.(map[string]any)
	if values == nil {
		log.Printf("ignoring invalid configuration file %s: expected a mapping", filename)
		return nil, false
	}
	return values, true
}

func configParseLine(filename string) int {
	data, err := os.ReadFile(filename)
	if err != nil {
		return 1
	}
	var document yaml.Node
	err = yaml.Unmarshal(data, &document)
	if err == nil {
		err = validateYAMLKeys(&document)
	}
	if err != nil {
		match := regexp.MustCompile(`line (\d+)`).FindStringSubmatch(err.Error())
		if len(match) == 2 {
			if line, parseErr := strconv.Atoi(match[1]); parseErr == nil && line > 0 {
				return line
			}
		}
	}
	return 1
}

func decodeYAMLValue(node *yaml.Node) (any, error) {
	switch node.Kind {
	case yaml.MappingNode:
		result := make(map[string]any, len(node.Content)/2)
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			decoded, err := decodeYAMLValue(value)
			if err != nil {
				return nil, err
			}
			result[key.Value] = decoded
		}
		return result, nil
	case yaml.SequenceNode:
		result := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			decoded, err := decodeYAMLValue(item)
			if err != nil {
				return nil, err
			}
			result = append(result, decoded)
		}
		return result, nil
	case yaml.ScalarNode:
		var value any
		if err := node.Decode(&value); err != nil {
			return nil, err
		}
		return value, nil
	case yaml.AliasNode:
		if node.Alias == nil {
			return nil, errors.New("invalid YAML alias")
		}
		return decodeYAMLValue(node.Alias)
	default:
		return nil, errors.New("unsupported YAML node")
	}
}

func validateYAMLKeys(node *yaml.Node) error {
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]int, len(node.Content)/2)
		content := make([]*yaml.Node, 0, len(node.Content))
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode {
				return fmt.Errorf("mapping keys must be scalar values")
			}
			value := node.Content[index+1]
			if original, exists := seen[key.Value]; exists {
				// Keep the first key's position but invalidate only that key. The
				// normal null handling emits the required single warning and
				// resets it to its built-in default.
				content[original+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null", Line: key.Line, Column: key.Column}
				continue
			}
			seen[key.Value] = len(content)
			content = append(content, key, value)
			if err := validateYAMLKeys(value); err != nil {
				return err
			}
		}
		node.Content = content
	}
	for _, child := range node.Content {
		if err := validateYAMLKeys(child); err != nil {
			return err
		}
	}
	return nil
}

func isRegularFileFollowSymlink(filename string) bool {
	info, err := os.Stat(filename)
	return err == nil && info.Mode().IsRegular()
}

func isSymlinkPath(filename string) bool {
	info, err := os.Lstat(filename)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func isReadOnlyDropInPath(filename string) bool {
	parent := filepath.Base(filepath.Dir(filename))
	return (parent == "server.d" || parent == "yaml.d") && isSymlinkPath(filename)
}

func getPath(values map[string]any, keys ...string) any {
	current := any(values)
	for _, key := range keys {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current, ok = mapping[key]
		if !ok {
			return nil
		}
	}
	return current
}

func validPortValue(value any) bool {
	_, _, err := ParsePortSpec(value)
	return err == nil
}

// ParsePortSpec accepts one listen port or an HTTP,HTTPS pair.
func ParsePortSpec(value any) (int, int, error) {
	var text string
	switch typed := value.(type) {
	case string:
		text = strings.TrimSpace(typed)
	case int:
		text = strconv.Itoa(typed)
	case int64:
		text = strconv.FormatInt(typed, 10)
	case uint64:
		text = strconv.FormatUint(typed, 10)
	default:
		if number, ok := integerValue(value); ok {
			text = strconv.FormatInt(number, 10)
		} else {
			return 0, 0, fmt.Errorf("expected one port or an HTTP,HTTPS pair")
		}
	}
	parts := strings.Split(text, ",")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, fmt.Errorf("expected one port or an HTTP,HTTPS pair")
	}
	ports := make([]int, len(parts))
	for index, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return 0, 0, fmt.Errorf("port %q must be between 1 and 65535", strings.TrimSpace(part))
		}
		ports[index] = port
	}
	if len(ports) == 2 {
		if ports[0] == ports[1] {
			return 0, 0, fmt.Errorf("HTTP and HTTPS ports must differ")
		}
		return ports[0], ports[1], nil
	}
	return ports[0], 0, nil
}

func applyConfigMap(cfg *Config, values map[string]any) {
	cli := childMap(childMap(values, "cli"), "binary_download")
	assignString(cli, "dir", &cfg.CLI.BinaryDownload.Dir)
	assignBool(cli, "require_auth", &cfg.CLI.BinaryDownload.RequireAuth)
	server := childMap(values, "server")
	assignString(childMap(values, "web"), "cors", &cfg.Server.WebCORS)
	webui := childMap(childMap(server, "notifications"), "webui")
	assignString(webui, "position", &cfg.Server.Notifications.WebUI.Position)
	assignInt(webui, "duration", &cfg.Server.Notifications.WebUI.Duration)
	assignInt(webui, "warning_duration", &cfg.Server.Notifications.WebUI.WarningDuration)
	notifications := childMap(server, "notifications")
	assignBool(notifications, "backup_success", &cfg.Server.Notifications.BackupSuccess)
	assignBool(notifications, "backup_failure", &cfg.Server.Notifications.BackupFailure)
	assignBool(notifications, "ssl_expiring", &cfg.Server.Notifications.SSLExpiring)
	assignInt(notifications, "ssl_expiring_days", &cfg.Server.Notifications.SSLExpiringDays)
	assignBool(notifications, "ssl_renewal_failed", &cfg.Server.Notifications.SSLRenewalFailed)
	assignBool(notifications, "security_alerts", &cfg.Server.Notifications.SecurityAlerts)
	assignBool(notifications, "update_available", &cfg.Server.Notifications.UpdateAvailable)
	update := childMap(server, "update")
	assignString(update, "branch", &cfg.Server.Update.Branch)
	assignBool(update, "auto_install", &cfg.Server.Update.AutoInstall)
	assignInt(update, "defer_days", &cfg.Server.Update.DeferDays)
	assignString(update, "cli_min_version", &cfg.Server.Update.CLIMinVersion)
	assignString(update, "agent_min_version", &cfg.Server.Update.AgentMinVersion)
	schedulerValues := childMap(server, "scheduler")
	assignString(schedulerValues, "timezone", &cfg.Scheduler.Timezone)
	assignDuration(schedulerValues, "catch_up_window", &cfg.Scheduler.CatchUpWindow)
	cluster := childMap(server, "cluster")
	assignBool(cluster, "enabled", &cfg.Scheduler.ClusterMode)
	assignString(cluster, "node_id", &cfg.Scheduler.NodeID)
	if value, ok := cluster["prune_after"]; ok {
		if parsed, err := parseClusterPruneAfter(value); err == nil {
			cfg.Scheduler.ClusterPruneAfter = parsed
		}
	}
	if taskValues, ok := schedulerValues["tasks"].(map[string]any); ok {
		for id, value := range taskValues {
			taskValues, ok := value.(map[string]any)
			if !ok {
				continue
			}
			task, exists := cfg.Scheduler.Tasks[id]
			if !exists {
				continue
			}
			assignBool(taskValues, "enabled", &task.Enabled)
			assignString(taskValues, "schedule", &task.Schedule)
			assignBool(taskValues, "retry_on_fail", &task.RetryOnFail)
			assignString(taskValues, "retry_delay", &task.RetryDelay)
			assignString(taskValues, "timeout", &task.Timeout)
			cfg.Scheduler.Tasks[id] = task
		}
	}
	branding := childMap(childMap(values, "server"), "branding")
	assignString(branding, "title", &cfg.Application.Name)
	assignString(branding, "tagline", &cfg.Application.Tagline)
	assignString(branding, "description", &cfg.Application.Description)
	assignString(childMap(childMap(values, "web"), "ui"), "theme", &cfg.Application.Theme)
	assignString(childMap(childMap(values, "web"), "ui"), "accent", &cfg.Application.AccentColor)
	assignString(server, "api_version", &cfg.Server.APIVersion)
	assignString(server, "admin_path", &cfg.Server.AdminPath)
	assignString(server, "public_origin", &cfg.Server.PublicOrigin)
	assignString(server, "fqdn", &cfg.Server.FQDN)
	assignString(server, "mode", &cfg.Server.Mode)
	assignBool(server, "daemonize", &cfg.Server.Daemonize)
	assignBool(server, "pidfile", &cfg.Server.PIDFileEnabled)
	assignString(server, "timezone", &cfg.Server.Timezone)
	output := childMap(server, "output")
	if value, ok := output["color"]; ok {
		if parsed, explicit, err := parseOutputColor(value); err == nil {
			cfg.Server.Output.Color, cfg.Server.Output.ColorSet = parsed, explicit
		}
	}
	if value, ok := output["emoji"]; ok {
		if parsed, err := ParseBool(fmt.Sprint(value), false); err == nil {
			cfg.Server.Output.Emoji, cfg.Server.Output.EmojiSet = parsed, true
		}
	}
	limits := childMap(server, "limits")
	assignInt(limits, "max_active_requests", &cfg.Server.Limits.MaxActiveRequests)
	assignDuration(limits, "read_timeout", &cfg.Server.Limits.ReadTimeout)
	assignDuration(limits, "write_timeout", &cfg.Server.Limits.WriteTimeout)
	assignDuration(limits, "idle_timeout", &cfg.Server.Limits.IdleTimeout)
	if value, ok := limits["max_body_size"]; ok {
		if parsed, err := parseConfigSize(value); err == nil {
			cfg.Server.Limits.MaxBodySize = parsed
		}
	}
	healthz := childMap(server, "healthz")
	assignBool(childMap(healthz, "root"), "enabled", &cfg.Server.HealthzRootEnabled)
	assignString(server, "address", &cfg.Server.Host)
	assignString(server, "host", &cfg.Server.Host)
	trustedProxies := childMap(server, "trusted_proxies")
	assignStringSlice(trustedProxies, "additional", &cfg.Server.TrustedProxies.Additional)
	assignString(trustedProxies, "client_ip_header", &cfg.Server.TrustedProxies.ClientIPHeader)
	if len(cfg.Server.TrustedProxies.Additional) > 0 {
		cfg.Security.TrustedIPs = append([]string(nil), cfg.Server.TrustedProxies.Additional...)
	}
	if value := server["port"]; value != nil {
		httpPort, httpsPort, err := ParsePortSpec(value)
		if err == nil {
			cfg.Server.Port, cfg.Server.HTTPSPort = httpPort, httpsPort
		} else {
			log.Printf("invalid server.port, using a random port in the default range")
			cfg.Server.Port, cfg.Server.HTTPSPort = randomAvailablePort(), 0
		}
	}
	ssl := childMap(server, "ssl")
	assignBool(ssl, "enabled", &cfg.Server.SSLEnabled)
	assignString(ssl, "cert", &cfg.Server.TLSCertPath)
	assignString(ssl, "key", &cfg.Server.TLSKeyPath)
	assignString(ssl, "min_version", &cfg.Server.TLSMinVersion)
	letsencrypt := childMap(ssl, "letsencrypt")
	assignBool(letsencrypt, "enabled", &cfg.Server.LetsEncrypt.Enabled)
	assignString(letsencrypt, "email", &cfg.Server.LetsEncrypt.Email)
	assignString(letsencrypt, "challenge", &cfg.Server.LetsEncrypt.Challenge)
	assignBool(letsencrypt, "staging", &cfg.Server.LetsEncrypt.Staging)
	assignString(letsencrypt, "dns_provider", &cfg.Server.LetsEncrypt.DNSProvider)
	assignStringSlice(letsencrypt, "domains", &cfg.Server.LetsEncrypt.Domains)
	if credentialValues := childMap(letsencrypt, "dns_credentials"); len(credentialValues) > 0 {
		credentials := make(map[string]string, len(credentialValues))
		for name, raw := range credentialValues {
			value, ok := raw.(string)
			if !ok {
				continue
			}
			if strings.HasPrefix(value, "enc:v1:") {
				var err error
				value, err = decryptConfigSecret(cfg.Security.EncryptionKey, value)
				if err != nil {
					log.Printf("cannot decrypt server.ssl.letsencrypt.dns_credentials.%s", name)
					continue
				}
			}
			credentials[name] = value
		}
		cfg.Server.LetsEncrypt.DNSCredentials = credentials
	} else if letsencrypt["dns_credentials"] != nil {
		cfg.Server.LetsEncrypt.DNSCredentials = map[string]string{}
	}
	assignStringAlias(server, []string{"baseurl", "base_url"}, &cfg.Server.BaseURL)
	assignInt64(server, "max_request_size", &cfg.Server.MaxRequestSize)
	assignDuration(server, "request_timeout", &cfg.Server.RequestTimeout)
	selfHealing := childMap(childMap(server, "maintenance"), "self_healing")
	assignDuration(selfHealing, "retry_interval", &cfg.Server.Maintenance.SelfHealing.RetryInterval)
	assignInt(selfHealing, "max_attempts", &cfg.Server.Maintenance.SelfHealing.MaxAttempts)
	if cfg.Server.Maintenance.SelfHealing.RetryInterval <= 0 {
		cfg.Server.Maintenance.SelfHealing.RetryInterval = 30 * time.Second
	}
	if cfg.Server.Maintenance.SelfHealing.MaxAttempts < 0 {
		cfg.Server.Maintenance.SelfHealing.MaxAttempts = 0
	}
	tor := childMap(server, "tor")
	assignString(tor, "binary", &cfg.Server.Tor.Binary)
	assignBool(tor, "expose", &cfg.Server.Tor.Expose)
	assignString(tor, "contact_email", &cfg.Server.Tor.ContactEmail)
	assignBool(tor, "use_network", &cfg.Server.Tor.UseNetwork)
	assignBool(tor, "allow_user_preference", &cfg.Server.Tor.AllowUserPreference)
	assignInt(tor, "max_circuits", &cfg.Server.Tor.MaxCircuits)
	assignInt(tor, "startup_timeout", &cfg.Server.Tor.StartupTimeout)
	assignInt(tor, "circuit_timeout", &cfg.Server.Tor.CircuitTimeout)
	assignInt(tor, "bootstrap_timeout", &cfg.Server.Tor.BootstrapTimeout)
	assignBool(tor, "safe_logging", &cfg.Server.Tor.SafeLogging)
	assignInt(tor, "max_streams_per_circuit", &cfg.Server.Tor.MaxStreamsPerCircuit)
	assignBool(tor, "close_circuit_on_stream_limit", &cfg.Server.Tor.CloseCircuitOnStreamLimit)
	assignString(tor, "bandwidth_rate", &cfg.Server.Tor.BandwidthRate)
	assignString(tor, "bandwidth_burst", &cfg.Server.Tor.BandwidthBurst)
	assignString(tor, "max_monthly_bandwidth", &cfg.Server.Tor.MaxMonthlyBandwidth)
	assignInt(tor, "num_intro_points", &cfg.Server.Tor.NumIntroPoints)
	assignInt(tor, "virtual_port", &cfg.Server.Tor.VirtualPort)
	i2p := childMap(server, "i2p")
	assignBool(i2p, "enabled", &cfg.Server.I2P.Enabled)
	assignBool(i2p, "expose", &cfg.Server.I2P.Expose)
	assignString(i2p, "binary", &cfg.Server.I2P.Binary)
	assignString(i2p, "sam_address", &cfg.Server.I2P.SAMAddress)
	assignInt(i2p, "virtual_port", &cfg.Server.I2P.VirtualPort)
	assignInt(i2p, "inbound_length", &cfg.Server.I2P.InboundLength)
	assignInt(i2p, "outbound_length", &cfg.Server.I2P.OutboundLength)
	assignInt(i2p, "inbound_quantity", &cfg.Server.I2P.InboundQuantity)
	assignInt(i2p, "outbound_quantity", &cfg.Server.I2P.OutboundQuantity)
	assignInt(i2p, "signature_type", &cfg.Server.I2P.SignatureType)
	assignInt(i2p, "bootstrap_timeout", &cfg.Server.I2P.BootstrapTimeout)
	contact := childMap(server, "contact")
	adminContact := childMap(contact, "admin")
	assignString(adminContact, "name", &cfg.Contact.Admin.Name)
	assignString(adminContact, "email", &cfg.Contact.Admin.Email)
	cfg.Contact.Admin.Webhooks = mergeStringMap(cfg.Contact.Admin.Webhooks, childMap(adminContact, "webhooks"))
	securityContact := childMap(contact, "security")
	assignString(securityContact, "name", &cfg.Contact.Security.Name)
	assignString(securityContact, "email", &cfg.Contact.Security.Email)
	cfg.Contact.Security.Webhooks = mergeStringMap(cfg.Contact.Security.Webhooks, childMap(securityContact, "webhooks"))
	abuseContact := childMap(contact, "abuse")
	assignString(abuseContact, "name", &cfg.Contact.Abuse.Name)
	assignString(abuseContact, "email", &cfg.Contact.Abuse.Email)
	cfg.Contact.Abuse.Webhooks = mergeStringMap(cfg.Contact.Abuse.Webhooks, childMap(abuseContact, "webhooks"))
	generalContact := childMap(contact, "general")
	assignString(generalContact, "name", &cfg.Contact.General.Name)
	assignString(generalContact, "email", &cfg.Contact.General.Email)
	cfg.Contact.General.Webhooks = mergeStringMap(cfg.Contact.General.Webhooks, childMap(generalContact, "webhooks"))
	dpoContact := childMap(contact, "dpo")
	assignString(dpoContact, "name", &cfg.Contact.DPO.Name)
	assignString(dpoContact, "email", &cfg.Contact.DPO.Email)
	contactPage := childMap(childMap(server, "pages"), "contact")
	assignBool(contactPage, "enabled", &cfg.Pages.Contact.Enabled)
	assignString(contactPage, "captcha", &cfg.Pages.Contact.Captcha)
	assignString(contactPage, "captcha_site_key", &cfg.Pages.Contact.CaptchaSiteKey)
	assignString(contactPage, "captcha_secret_key", &cfg.Pages.Contact.CaptchaSecretKey)
	assignString(contactPage, "success_message", &cfg.Pages.Contact.SuccessMessage)
	antispam := childMap(contactPage, "antispam")
	assignBool(antispam, "honeypot", &cfg.Pages.Contact.Antispam.Honeypot)
	assignInt(antispam, "min_fill_seconds", &cfg.Pages.Contact.Antispam.MinFillSeconds)
	assignInt(antispam, "max_age_seconds", &cfg.Pages.Contact.Antispam.MaxAgeSeconds)
	assignInt(antispam, "per_ip", &cfg.Pages.Contact.Antispam.PerIP)
	assignInt(antispam, "per_email", &cfg.Pages.Contact.Antispam.PerEmail)
	assignInt(antispam, "global", &cfg.Pages.Contact.Antispam.Global)
	assignDuration(antispam, "window", &cfg.Pages.Contact.Antispam.Window)
	assignInt(antispam, "max_links", &cfg.Pages.Contact.Antispam.MaxLinks)
	assignBool(antispam, "reject_markup", &cfg.Pages.Contact.Antispam.RejectMarkup)
	assignStringSlice(antispam, "blocked_words", &cfg.Pages.Contact.Antispam.BlockedWords)
	assignStringSlice(antispam, "blocked_email_domains", &cfg.Pages.Contact.Antispam.BlockedEmailDomains)
	assignInt(antispam, "strikes", &cfg.Pages.Contact.Antispam.Strikes)
	assignInt(antispam, "ban_hours", &cfg.Pages.Contact.Antispam.BanHours)
	assignInt(antispam, "review_min_seconds", &cfg.Pages.Contact.Antispam.ReviewMinSeconds)
	assignInt(antispam, "review_max_seconds", &cfg.Pages.Contact.Antispam.ReviewMaxSeconds)
	assignInt(antispam, "duplicate_window_hours", &cfg.Pages.Contact.Antispam.DuplicateWindowHours)
	metrics := childMap(server, "metrics")
	assignBool(metrics, "enabled", &cfg.Server.Metrics.Enabled)
	assignBool(metrics, "include_system", &cfg.Server.Metrics.IncludeSystem)
	assignBool(metrics, "include_runtime", &cfg.Server.Metrics.IncludeRuntime)
	assignBool(childMap(metrics, "root"), "enabled", &cfg.Server.Metrics.RootEnabled)
	metricsAuth := childMap(metrics, "auth")
	assignBool(metricsAuth, "allow_unauthenticated", &cfg.Server.Metrics.AllowUnauthenticated)
	metricTokens := childMap(metricsAuth, "tokens")
	assignString(metricTokens, "prometheus", &cfg.Server.Metrics.PrometheusToken)
	assignString(metricTokens, "grafana", &cfg.Server.Metrics.GrafanaToken)
	assignString(metricTokens, "loki", &cfg.Server.Metrics.LokiToken)
	urlDetection := childMap(server, "url_detection")
	assignBool(urlDetection, "learning", &cfg.Server.URLDetection.Learning)
	assignInt(urlDetection, "min_samples", &cfg.Server.URLDetection.MinSamples)
	assignDuration(urlDetection, "sample_window", &cfg.Server.URLDetection.SampleWindow)
	assignBool(urlDetection, "log_changes", &cfg.Server.URLDetection.LogChanges)
	assignBool(urlDetection, "live_reload", &cfg.Server.URLDetection.LiveReload)
	tracking := childMap(server, "tracking")
	assignString(tracking, "type", &cfg.Server.Tracking.Type)
	assignString(tracking, "id", &cfg.Server.Tracking.ID)
	assignString(tracking, "url", &cfg.Server.Tracking.URL)

	database := childMap(server, "database")
	assignString(database, "driver", &cfg.Database.Type)
	assignString(database, "type", &cfg.Database.Type)
	assignString(database, "url", &cfg.Database.URL)
	assignString(database, "host", &cfg.Database.Host)
	assignInt(database, "port", &cfg.Database.Port)
	assignString(database, "name", &cfg.Database.Name)
	assignStringAlias(database, []string{"username", "user"}, &cfg.Database.User)
	assignString(database, "password", &cfg.Database.Password)
	assignString(database, "token", &cfg.Database.Token)
	assignString(database, "sslmode", &cfg.Database.SSLMode)
	assignString(database, "ssl_ca", &cfg.Database.SSLCA)
	assignString(database, "ssl_cert", &cfg.Database.SSLCert)
	assignString(database, "ssl_key", &cfg.Database.SSLKey)
	assignInt(database, "pool_size", &cfg.Database.PoolSize)
	assignBool(database, "migrations", &cfg.Database.Migrations)

	storage := childMap(server, "storage")
	if len(storage) == 0 {
		storage = childMap(values, "storage")
	}
	assignString(storage, "backend", &cfg.Storage.Backend)
	assignString(storage, "path", &cfg.Storage.Path)
	assignString(storage, "s3_endpoint", &cfg.Storage.S3Endpoint)
	assignString(storage, "s3_bucket", &cfg.Storage.S3Bucket)
	assignString(storage, "s3_region", &cfg.Storage.S3Region)
	assignString(storage, "s3_access_key", &cfg.Storage.S3AccessKey)
	assignString(storage, "s3_secret_key", &cfg.Storage.S3SecretKey)
	assignBool(storage, "s3_use_ssl", &cfg.Storage.S3UseSSL)
	assignString(storage, "nfs_server", &cfg.Storage.NFSServer)
	assignString(storage, "nfs_path", &cfg.Storage.NFSPath)

	security := childMap(server, "security")
	reports := childMap(security, "reports")
	assignInt(reports, "retention_days", &cfg.Security.Reports.RetentionDays)
	assignDuration(security, "jwt_expiration", &cfg.Security.JWTExpiration)
	assignStringSlice(security, "trusted_ips", &cfg.Security.TrustedIPs)
	blocklists := childMap(security, "blocklists")
	assignBool(blocklists, "enabled", &cfg.Security.Blocklists.Enabled)
	assignBool(blocklists, "auto_update", &cfg.Security.Blocklists.AutoUpdate)
	assignString(blocklists, "action", &cfg.Security.Blocklists.Action)
	assignString(blocklists, "reject_message", &cfg.Security.Blocklists.RejectMessage)
	assignBool(blocklists, "log_blocked", &cfg.Security.Blocklists.LogBlocked)
	if sources, ok := blocklists["extra_sources"].([]any); ok {
		parsed := make([]BlocklistSourceConfig, 0, len(sources))
		for _, raw := range sources {
			fields, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			source := BlocklistSourceConfig{Format: "auto", Enabled: true}
			assignString(fields, "id", &source.ID)
			assignString(fields, "type", &source.Type)
			assignString(fields, "url", &source.URL)
			assignString(fields, "format", &source.Format)
			assignBool(fields, "enabled", &source.Enabled)
			parsed = append(parsed, source)
		}
		cfg.Security.Blocklists.ExtraSources = parsed
	}
	geoip := childMap(server, "geoip")
	assignStringSlice(geoip, "deny_countries", &cfg.GeoIP.DenyCountries)
	assignStringSlice(geoip, "allow_countries", &cfg.GeoIP.AllowCountries)
	assignString(geoip, "unknown_behavior", &cfg.GeoIP.UnknownBehavior)
	assignString(geoip, "tor_behavior", &cfg.GeoIP.TorBehavior)
	if restrictions, ok := geoip["content_restrictions"].(map[string]any); ok {
		cfg.GeoIP.ContentRestrictions = stringSliceMap(restrictions)
	}
	if presets, ok := geoip["presets"].(map[string]any); ok {
		cfg.GeoIP.Presets = stringSliceMap(presets)
	}
	assignBool(security, "passkeys_enabled", &cfg.Security.PasskeysEnabled)
	assignString(security, "jwt_secret", &cfg.Security.JWTSecret)
	assignString(security, "csrf_secret", &cfg.Security.CSRFSecret)
	assignString(security, "encryption_key", &cfg.Security.EncryptionKey)
	assignInt(security, "encryption_key_version", &cfg.Security.EncryptionKeyVersion)
	password := childMap(security, "password")
	assignInt(password, "min_length", &cfg.Security.Password.MinLength)
	assignBool(password, "require_uppercase", &cfg.Security.Password.RequireUppercase)
	assignBool(password, "require_lowercase", &cfg.Security.Password.RequireLowercase)
	assignBool(password, "require_number", &cfg.Security.Password.RequireNumber)
	assignBool(password, "require_special", &cfg.Security.Password.RequireSpecial)
	assignInt(password, "max_age_days", &cfg.Security.Password.MaxAgeDays)
	assignInt(password, "history_count", &cfg.Security.Password.HistoryCount)
	lockout := childMap(security, "account_lockout")
	assignInt(lockout, "soft_lock_attempts", &cfg.Security.AccountLockout.SoftLockAttempts)
	assignDuration(lockout, "soft_lock_window", &cfg.Security.AccountLockout.SoftLockWindow)
	assignDuration(lockout, "soft_lock_duration", &cfg.Security.AccountLockout.SoftLockDuration)
	assignInt(lockout, "hard_lock_attempts", &cfg.Security.AccountLockout.HardLockAttempts)
	assignDuration(lockout, "hard_lock_window", &cfg.Security.AccountLockout.HardLockWindow)
	assignDuration(lockout, "hard_lock_duration", &cfg.Security.AccountLockout.HardLockDuration)
	assignInt(lockout, "permanent_lock_attempts", &cfg.Security.AccountLockout.PermanentLockAttempts)
	assignDuration(lockout, "permanent_lock_window", &cfg.Security.AccountLockout.PermanentLockWindow)
	legacyIPBlock := childMap(server, "ip_block")
	assignBool(legacyIPBlock, "enabled", &cfg.Security.IPBlock.Enabled)
	assignBool(legacyIPBlock, "escalation", &cfg.Security.IPBlock.Escalation)
	assignDuration(legacyIPBlock, "first_duration", &cfg.Security.IPBlock.FirstDuration)
	assignDuration(legacyIPBlock, "max_duration", &cfg.Security.IPBlock.MaxDuration)
	ipBlock := childMap(security, "ip_blocks")
	assignBool(ipBlock, "enabled", &cfg.Security.IPBlock.Enabled)
	assignBool(ipBlock, "escalation", &cfg.Security.IPBlock.Escalation)
	assignDuration(ipBlock, "first_duration", &cfg.Security.IPBlock.FirstDuration)
	assignDuration(ipBlock, "max_duration", &cfg.Security.IPBlock.MaxDuration)
	assignInt(ipBlock, "history_retention_days", &cfg.Security.IPBlock.HistoryRetentionDays)
	csp := childMap(server, "csp")
	assignBool(csp, "enabled", &cfg.Security.CSPEnabled)
	hsts := childMap(server, "hsts")
	assignBool(hsts, "enabled", &cfg.Security.HSTSEnabled)
	assignDuration(hsts, "max_age", &cfg.Security.HSTSMaxAge)
	if len(hsts) > 0 {
		cfg.Web.HSTS.Enabled = cfg.Security.HSTSEnabled
		cfg.Web.HSTS.MaxAgeSeconds = int64(cfg.Security.HSTSMaxAge / time.Second)
	}
	web := childMap(values, "web")
	webHeaders := childMap(web, "headers")
	webHSTS := childMap(web, "hsts")
	webSecurity := childMap(web, "security")
	assignBool(webHeaders, "honor_dnt", &cfg.Web.Headers.HonorDNT)
	assignStringSlice(webSecurity, "keyservers", &cfg.Web.Security.Keyservers)
	assignBool(webHSTS, "enabled", &cfg.Web.HSTS.Enabled)
	assignInt64(webHSTS, "max_age_seconds", &cfg.Web.HSTS.MaxAgeSeconds)
	assignBool(webHSTS, "include_subdomains", &cfg.Web.HSTS.IncludeSubdomains)
	assignBool(webHSTS, "preload", &cfg.Web.HSTS.Preload)
	if len(webHSTS) > 0 {
		cfg.Security.HSTSEnabled = cfg.Web.HSTS.Enabled
		cfg.Security.HSTSMaxAge = time.Duration(cfg.Web.HSTS.MaxAgeSeconds) * time.Second
	}
	compliance := childMap(server, "compliance")
	assignBool(compliance, "gdpr", &cfg.Compliance.GDPR)
	assignBool(compliance, "ccpa", &cfg.Compliance.CCPA)
	assignBool(compliance, "hipaa", &cfg.Compliance.HIPAA)
	assignBool(compliance, "soc2", &cfg.Compliance.SOC2)
	assignBool(compliance, "pci_dss", &cfg.Compliance.PCIDSS)
	assignBool(compliance, "iso27001", &cfg.Compliance.ISO27001)
	assignBool(compliance, "fedramp", &cfg.Compliance.FedRAMP)
	assignBool(compliance, "lgpd", &cfg.Compliance.LGPD)
	assignBool(compliance, "pipeda", &cfg.Compliance.PIPEDA)
	assignBool(compliance, "appi", &cfg.Compliance.APPI)
	assignBool(compliance, "pdpa", &cfg.Compliance.PDPA)

	legacySMTP := childMap(childMap(server, "email"), "smtp")
	if len(legacySMTP) == 0 {
		legacySMTP = childMap(server, "smtp")
	}
	assignBool(legacySMTP, "enabled", &cfg.SMTP.Enabled)
	assignString(legacySMTP, "host", &cfg.SMTP.Host)
	assignInt(legacySMTP, "port", &cfg.SMTP.Port)
	assignString(legacySMTP, "username", &cfg.SMTP.Username)
	assignString(legacySMTP, "password", &cfg.SMTP.Password)
	assignString(legacySMTP, "from", &cfg.SMTP.From)
	assignBool(legacySMTP, "tls", &cfg.SMTP.UseTLS)
	assignBool(legacySMTP, "use_tls", &cfg.SMTP.UseTLS)
	assignBool(legacySMTP, "starttls", &cfg.SMTP.UseSTARTTLS)
	assignBool(legacySMTP, "use_starttls", &cfg.SMTP.UseSTARTTLS)
	assignString(legacySMTP, "subject_prefix", &cfg.SMTP.SubjectPrefix)
	email := childMap(childMap(server, "notifications"), "email")
	smtp := childMap(email, "smtp")
	assignString(smtp, "host", &cfg.SMTP.Host)
	assignInt(smtp, "port", &cfg.SMTP.Port)
	assignString(smtp, "username", &cfg.SMTP.Username)
	assignString(smtp, "password", &cfg.SMTP.Password)
	assignString(smtp, "tls", &cfg.SMTP.TLS)
	from := childMap(email, "from")
	assignString(from, "email", &cfg.SMTP.From)
	assignString(from, "name", &cfg.SMTP.FromName)

	cache := childMap(server, "cache")
	assignBool(cache, "enabled", &cfg.Redis.Enabled)
	assignString(cache, "url", &cfg.Redis.URL)
	assignString(cache, "host", &cfg.Redis.Host)
	assignInt(cache, "port", &cfg.Redis.Port)
	assignString(cache, "password", &cfg.Redis.Password)
	assignString(cache, "username", &cfg.Redis.Username)
	assignInt(cache, "database", &cfg.Redis.Database)
	assignBool(cache, "tls", &cfg.Redis.SSL)
	assignBool(cache, "ssl", &cfg.Redis.SSL)
	assignBool(cache, "tls_skip_verify", &cfg.Redis.TLSSkipVerify)
	assignString(cache, "tls_ca", &cfg.Redis.TLSCA)
	assignString(cache, "tls_cert", &cfg.Redis.TLSCert)
	assignString(cache, "tls_key", &cfg.Redis.TLSKey)
	assignInt(cache, "pool_size", &cfg.Redis.PoolSize)
	assignString(cache, "type", &cfg.Redis.Type)
	assignInt(cache, "db", &cfg.Redis.Database)
	assignInt(cache, "min_idle", &cfg.Redis.MinIdle)
	assignDuration(cache, "timeout", &cfg.Redis.Timeout)
	assignString(cache, "prefix", &cfg.Redis.Prefix)
	assignDuration(cache, "ttl", &cfg.Redis.TTL)
	assignBool(cache, "cluster", &cfg.Redis.Cluster)
	assignStringSlice(cache, "cluster_nodes", &cfg.Redis.ClusterNodes)

	rateLimit := childMap(server, "rate_limit")
	assignBool(rateLimit, "enabled", &cfg.RateLimit.Enabled)
	assignInt(rateLimit, "requests", &cfg.RateLimit.Requests)
	assignDuration(rateLimit, "window", &cfg.RateLimit.Window)
	assignInt(rateLimit, "anonymous_limit", &cfg.RateLimit.AnonymousLimit)
	assignInt(rateLimit, "global_burst", &cfg.RateLimit.GlobalBurst)
	assignRateLimitClass(rateLimit, "read", &cfg.RateLimit.Read)
	assignRateLimitClass(rateLimit, "write", &cfg.RateLimit.Write)
	assignRateLimitClass(rateLimit, "health", &cfg.RateLimit.Health)
	assignRateLimitClass(rateLimit, "strict", &cfg.RateLimit.Strict)
	assignRateLimitClass(rateLimit, "file_upload", &cfg.RateLimit.FileUpload)
	authFailures := childMap(rateLimit, "auth_failures")
	assignInt(authFailures, "requests", &cfg.RateLimit.AuthFailures.Requests)
	assignDurationSeconds(authFailures, "window", &cfg.RateLimit.AuthFailures.Window)
	assignInt(authFailures, "prefix_requests", &cfg.RateLimit.AuthFailures.PrefixRequests)
	assignInt(authFailures, "global_requests", &cfg.RateLimit.AuthFailures.GlobalRequests)
	authRateLimit := childMap(rateLimit, "auth")
	assignRateLimitClass(authRateLimit, "login", &cfg.RateLimit.Auth.Login)
	assignRateLimitClass(authRateLimit, "password_reset", &cfg.RateLimit.Auth.PasswordReset)
	assignRateLimitClass(authRateLimit, "registration", &cfg.RateLimit.Auth.Registration)

	features := childMap(values, "features")
	assignBool(features, "search_enabled", &cfg.Features.SearchEnabled)
	assignBool(features, "quotas_enabled", &cfg.Features.QuotasEnabled)
	assignBool(features, "notifications_enabled", &cfg.Features.NotificationsEnabled)
	assignBool(features, "scanning_enabled", &cfg.Features.ScanningEnabled)
	assignBool(features, "signature_verification", &cfg.Features.SignatureVerification)
	assignBool(features, "allow_public_registries", &cfg.Features.AllowPublicRegistries)
	assignBool(features, "allow_guest_access", &cfg.Features.AllowGuestAccess)
	users := childMap(server, "users")
	assignBool(users, "enabled", &cfg.Users.Enabled)
	registration := childMap(users, "registration")
	assignString(registration, "mode", &cfg.Users.RegistrationMode)
	assignBool(registration, "require_email_verification", &cfg.Users.RequireEmailVerification)
	assignStringSlice(registration, "allowed_domains", &cfg.Users.AllowedEmailDomains)
	assignStringSlice(registration, "blocked_domains", &cfg.Users.BlockedEmailDomains)
	orgs := childMap(server, "orgs")
	assignBool(orgs, "enabled", &cfg.Organizations.Enabled)
	assignString(childMap(orgs, "creation"), "mode", &cfg.Organizations.CreationMode)
	assignInt(childMap(orgs, "invites"), "expiration_days", &cfg.Organizations.Invites.ExpirationDays)
	orgTokens := childMap(orgs, "tokens")
	assignInt(orgTokens, "expiration_days", &cfg.Organizations.Tokens.ExpirationDays)
	assignInt(orgTokens, "max_expiry_days", &cfg.Organizations.Tokens.MaxExpiryDays)
	auth := childMap(server, "auth")
	assignDuration(auth, "email_verify_ttl", &cfg.Auth.EmailVerifyTTL)
	assignDuration(auth, "password_reset_ttl", &cfg.Auth.PasswordResetTTL)
	assignYAMLValue(auth, "oidc", &cfg.Auth.OIDC)
	assignYAMLValue(auth, "ldap", &cfg.Auth.LDAP)
	assignYAMLValue(auth, "saml", &cfg.Auth.SAML)
	privacyData := childMap(childMap(server, "privacy"), "data")
	assignBool(privacyData, "sold", &cfg.Privacy.DataSold)
	privacy := childMap(server, "privacy")
	consent := childMap(privacy, "consent")
	assignBool(consent, "show_until_acknowledged", &cfg.Privacy.Consent.ShowUntilAcknowledged)
	assignString(consent, "message", &cfg.Privacy.Consent.Message)
	assignString(consent, "message_if_sold", &cfg.Privacy.Consent.MessageIfSold)
	policy := childMap(consent, "policy")
	assignString(policy, "text", &cfg.Privacy.Consent.PolicyText)
	assignString(policy, "url", &cfg.Privacy.Consent.PolicyURL)
	assignString(policy, "version", &cfg.Privacy.Consent.PolicyVersion)
	buttons := childMap(consent, "buttons")
	assignString(buttons, "decline", &cfg.Privacy.Consent.DeclineText)
	assignString(buttons, "accept", &cfg.Privacy.Consent.AcceptText)
	assignBool(consent, "show_preferences", &cfg.Privacy.Consent.ShowPreferences)
	assignString(consent, "preferences_text", &cfg.Privacy.Consent.PreferencesText)
	cookies := childMap(privacy, "cookies")
	assignBool(childMap(cookies, "preferences"), "enabled", &cfg.Privacy.Cookies.PreferencesEnabled)
	assignBool(childMap(cookies, "analytics"), "enabled", &cfg.Privacy.Cookies.AnalyticsEnabled)
	i18n := childMap(server, "i18n")
	assignString(i18n, "default_language", &cfg.I18n.DefaultLanguage)
	assignStringSlice(i18n, "available_languages", &cfg.I18n.AvailableLanguages)
	backup := childMap(server, "backup")
	assignString(backup, "encryption_password", &cfg.Backup.EncryptionPassword)
	remoteLokiAuth := childMap(childMap(childMap(server, "logs"), "remote"), "loki")
	remoteLokiAuth = childMap(remoteLokiAuth, "auth")
	assignString(remoteLokiAuth, "bearer_token", &cfg.Logs.Remote.Loki.Auth.BearerToken)
	assignString(remoteLokiAuth, "username", &cfg.Logs.Remote.Loki.Auth.Username)
	assignString(remoteLokiAuth, "password", &cfg.Logs.Remote.Loki.Auth.Password)
	dataCVE := childMap(childMap(values, "data"), "cve")
	assignString(dataCVE, "api_key", &cfg.Data.CVE.APIKey)

	quota := childMap(server, "quota")
	assignInt64(quota, "default_user_quota", &cfg.Quota.DefaultUserQuota)
	assignInt64(quota, "default_org_quota", &cfg.Quota.DefaultOrgQuota)
	assignInt64(quota, "default_repo_quota", &cfg.Quota.DefaultRepoQuota)
	assignDuration(quota, "grace_period", &cfg.Quota.GracePeriod)
	assignDuration(quota, "cleanup_interval", &cfg.Quota.CleanupInterval)

	logs := childMap(server, "logs")
	applyLogsConfig(cfg, map[string]any{"logs": logs})
}

func childMap(values map[string]any, key string) map[string]any {
	child, ok := values[key].(map[string]any)
	if !ok {
		return map[string]any{}
	}
	return child
}

func assignString(values map[string]any, key string, target *string) {
	if value, ok := values[key].(string); ok {
		*target = value
	}
}

func assignStringAlias(values map[string]any, keys []string, target *string) {
	for _, key := range keys {
		if value, ok := values[key].(string); ok {
			*target = value
			return
		}
	}
}

func assignInt(values map[string]any, key string, target *int) {
	if value, ok := integerValue(values[key]); ok {
		*target = int(value)
	}
}

func assignInt64(values map[string]any, key string, target *int64) {
	if value, ok := integerValue(values[key]); ok {
		*target = value
	}
}

func integerValue(value any) (int64, bool) {
	switch typed := value.(type) {
	case int:
		return int64(typed), true
	case int64:
		return typed, true
	case uint64:
		return int64(typed), typed <= uint64(^uint64(0)>>1)
	case string:
		parsed, err := strconv.ParseInt(typed, 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func assignBool(values map[string]any, key string, target *bool) {
	value, exists := values[key]
	if !exists {
		return
	}
	if parsed, ok := value.(bool); ok {
		*target = parsed
		return
	}
	*target = ParseBoolOrDefault(key, fmt.Sprint(value), *target)
}

func assignDuration(values map[string]any, key string, target *time.Duration) {
	if text, ok := values[key].(string); ok {
		if parsed, err := parseConfigDuration(text); err == nil {
			*target = parsed
		}
	}
}

func parseConfigDuration(value string) (time.Duration, error) {
	text := strings.TrimSpace(value)
	if strings.HasSuffix(text, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(text, "d"), 10, 64)
		if err != nil || days < 1 || days > int64((365*24*time.Hour)/(24*time.Hour)) {
			return 0, errors.New("invalid duration")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(text)
}

func parseClusterPruneAfter(value any) (time.Duration, error) {
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "0" {
		return 0, nil
	}
	var duration time.Duration
	var err error
	if hours, integer := integerValue(value); integer {
		if hours < 1 || hours > int64((365*24*time.Hour)/time.Hour) {
			return 0, errors.New("invalid cluster prune threshold")
		}
		duration = time.Duration(hours) * time.Hour
	} else {
		duration, err = parseConfigDuration(text)
		if err != nil {
			return 0, err
		}
		if duration == 0 || duration < time.Minute {
			return 0, errors.New("cluster prune threshold must be zero or at least one minute")
		}
	}
	if duration > 365*24*time.Hour {
		return 0, errors.New("cluster prune threshold exceeds one year")
	}
	return duration, nil
}

func assignDurationSeconds(values map[string]any, key string, target *time.Duration) {
	if seconds, ok := integerValue(values[key]); ok {
		*target = time.Duration(seconds) * time.Second
		return
	}
	assignDuration(values, key, target)
}

func assignRateLimitClass(values map[string]any, name string, target *RateLimitClassConfig) {
	class := childMap(values, name)
	assignInt(class, "requests", &target.Requests)
	assignDurationSeconds(class, "window", &target.Window)
}

func assignYAMLValue(values map[string]any, key string, target any) {
	value, exists := values[key]
	if !exists || value == nil {
		return
	}
	data, err := yaml.Marshal(value)
	if err != nil {
		return
	}
	var incoming map[string]any
	if err := yaml.Unmarshal(data, &incoming); err != nil {
		return
	}
	var existing map[string]any
	if current, err := yaml.Marshal(target); err == nil {
		_ = yaml.Unmarshal(current, &existing)
	}
	mergeNamedProviders(existing, incoming)
	applyNamedProviderDefaults(existing, target)
	merged, err := yaml.Marshal(existing)
	if err != nil {
		return
	}
	if err := yaml.Unmarshal(merged, target); err != nil {
		log.Printf("cannot decode configuration value %s", key)
	}
}

func applyNamedProviderDefaults(values map[string]any, target any) {
	providers, ok := values["providers"].([]any)
	if !ok {
		return
	}
	targetType := reflect.TypeOf(target)
	if targetType == nil || targetType.Kind() != reflect.Pointer {
		return
	}
	providerField, ok := targetType.Elem().FieldByName("Providers")
	if !ok || providerField.Type.Kind() != reflect.Slice || providerField.Type.Elem().Kind() != reflect.Struct {
		return
	}
	defaults, err := yaml.Marshal(defaultProviderValue(providerField.Type.Elem()).Interface())
	if err != nil {
		return
	}
	for index, raw := range providers {
		provider, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		var defaultValues map[string]any
		if err := yaml.Unmarshal(defaults, &defaultValues); err != nil {
			return
		}
		mergeConfigMap(defaultValues, provider)
		providers[index] = defaultValues
	}
	values["providers"] = providers
}

func mergeNamedProviders(existing, incoming map[string]any) {
	if existing == nil || incoming == nil {
		return
	}
	oldList, oldOK := existing["providers"].([]any)
	newList, newOK := incoming["providers"].([]any)
	if !newOK {
		if value, exists := incoming["providers"]; exists {
			existing["providers"] = value
		}
		return
	}
	if !oldOK {
		oldList = []any{}
	}
	indices := make(map[string]int, len(oldList))
	for index, entry := range oldList {
		if provider, ok := entry.(map[string]any); ok {
			if name, ok := provider["name"].(string); ok {
				indices[name] = index
			}
		}
	}
	for _, entry := range newList {
		provider, ok := entry.(map[string]any)
		if !ok {
			oldList = append(oldList, entry)
			continue
		}
		name, _ := provider["name"].(string)
		if index, exists := indices[name]; exists && name != "" {
			if previous, ok := oldList[index].(map[string]any); ok {
				mergeConfigMap(previous, provider)
			}
			continue
		}
		indices[name] = len(oldList)
		oldList = append(oldList, provider)
	}
	existing["providers"] = oldList
	for key, value := range incoming {
		if key != "providers" {
			existing[key] = value
		}
	}
}

func assignStringSlice(values map[string]any, key string, target *[]string) {
	items, exists := values[key]
	if !exists {
		return
	}
	sequence, ok := items.([]any)
	if !ok {
		return
	}
	parsed := make([]string, 0, len(sequence))
	for _, item := range sequence {
		value, ok := item.(string)
		if !ok {
			return
		}
		parsed = append(parsed, value)
	}
	*target = parsed
}

func mergeStringMap(current map[string]string, values map[string]any) map[string]string {
	if current == nil {
		current = map[string]string{}
	}
	for key, raw := range values {
		if value, ok := raw.(string); ok {
			current[key] = value
		}
	}
	return current
}

func stringSliceMap(values map[string]any) map[string][]string {
	result := make(map[string][]string, len(values))
	for key, value := range values {
		if entries, ok := value.([]any); ok {
			result[key] = stringSlice(entries)
		}
	}
	return result
}

func stringSlice(values []any) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if entry, ok := value.(string); ok {
			result = append(result, entry)
		}
	}
	return result
}

func applyEnvironment(cfg *Config) {
	_ = ValidDomainEntries(os.Getenv("DOMAIN"), IsDevelopmentMode(cfg.Server.Mode))
	if raw, ok := os.LookupEnv("CASREG_OUTPUT_COLOR"); ok {
		if parsed, explicit, err := parseOutputColor(raw); err == nil {
			cfg.Server.Output.Color, cfg.Server.Output.ColorSet = parsed, explicit
		} else {
			log.Printf("invalid CASREG_OUTPUT_COLOR; keeping configured output preference")
		}
	}
	if raw, ok := os.LookupEnv("CASREG_OUTPUT_EMOJI"); ok {
		if parsed, err := ParseBool(raw, false); err == nil {
			cfg.Server.Output.Emoji, cfg.Server.Output.EmojiSet = parsed, true
		} else {
			log.Printf("invalid CASREG_OUTPUT_EMOJI; keeping configured output preference")
		}
	}
	if value := strings.TrimSpace(os.Getenv("PORT")); value != "" {
		if httpPort, httpsPort, err := ParsePortSpec(value); err == nil {
			cfg.Server.Port, cfg.Server.HTTPSPort = httpPort, httpsPort
		} else {
			log.Printf("invalid PORT; keeping the configured listen port")
		}
	}
	if value := strings.TrimSpace(os.Getenv("LISTEN")); value != "" {
		cfg.Server.Host = value
	}
	if value := strings.TrimSpace(os.Getenv("MODE")); value != "" {
		cfg.Server.Mode = value
	}
	if debugValue, present := os.LookupEnv("DEBUG"); present && strings.TrimSpace(debugValue) != "" {
		if debugEnabled, err := ParseBool(debugValue, false); err == nil {
			cfg.Server.Debug = debugEnabled
			cfg.DebugExplicit = true
			if debugEnabled {
				cfg.LogLevel = "debug"
			}
		} else {
			log.Printf("invalid DEBUG value; ignoring it")
		}
	}
	if value := strings.TrimSpace(os.Getenv("TZ")); value != "" {
		cfg.Server.Timezone = defaultServerTimezone()
	}
	cfg.ClusterAPIKey = ""
	if value := os.Getenv("CLUSTER_API_KEY"); value != "" {
		if validClusterAPIKey(value) {
			cfg.ClusterAPIKey = value
		} else {
			log.Printf("ERROR CLUSTER_API_KEY must contain 64 to 512 printable ASCII characters without spaces; value ignored")
		}
	}
	cfg.ClusterAPIServer = ""
	if value := strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER")); value != "" {
		if normalized, err := validateClusterAPIServer(value); err == nil {
			cfg.ClusterAPIServer = normalized
		} else {
			log.Printf("ERROR CLUSTER_API_SERVER must be a base URL with no path, query or fragment and use HTTPS except for local addresses; value ignored")
		}
	}
}

// NormalizeDomainEntry converts a configured DOMAIN entry into a bare host.
func NormalizeDomainEntry(entry string) string {
	e := strings.TrimSpace(entry)
	if i := strings.Index(e, "://"); i >= 0 {
		scheme := strings.ToLower(e[:i])
		if scheme != "http" && scheme != "https" {
			return ""
		}
		e = e[i+3:]
	}
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	if strings.Contains(e, "@") {
		return ""
	}
	if host, _, err := net.SplitHostPort(e); err == nil {
		e = host
	}
	return strings.TrimSuffix(strings.ToLower(e), ".")
}

// DomainEntries normalizes and deduplicates a comma-separated DOMAIN value.
func DomainEntries(value string) []string {
	if cached, ok := normalizedDomains.Load(value); ok {
		return append([]string(nil), cached.([]string)...)
	}
	entries := make([]string, 0)
	seen := make(map[string]struct{})
	for _, raw := range strings.Split(value, ",") {
		host := NormalizeDomainEntry(raw)
		if host == "" {
			if strings.TrimSpace(raw) != "" {
				logrus.WithField("domain", strings.TrimSpace(raw)).Warn("Ignoring invalid DOMAIN entry")
			}
			continue
		}
		_, duplicate := seen[host]
		if strings.TrimSpace(raw) != host || duplicate {
			logrus.WithFields(logrus.Fields{"configured": strings.TrimSpace(raw), "normalized": host}).Info("Normalized DOMAIN entry")
		}
		if duplicate {
			continue
		}
		seen[host] = struct{}{}
		entries = append(entries, host)
	}
	actual, _ := normalizedDomains.LoadOrStore(value, entries)
	return append([]string(nil), actual.([]string)...)
}

// NormalizePublicOrigin validates and normalizes an absolute public origin.
func NormalizePublicOrigin(value string, development ...bool) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil {
		return "", fmt.Errorf("configure an absolute origin without a path, query, fragment, or userinfo")
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("configure an absolute origin without a path, query, fragment, or userinfo")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || strings.ContainsAny(host, "\\/?#%\r\n\t ") {
		return "", fmt.Errorf("configure a valid origin host")
	}
	devMode := len(development) > 0 && development[0]
	internal := false
	if ip := net.ParseIP(host); ip != nil {
		internal = ip.IsPrivate() || ip.IsLoopback() || isLocalInterfaceIP(ip)
		if !internal {
			return "", fmt.Errorf("configure a valid origin host")
		}
	} else {
		if len(host) > 253 {
			return "", fmt.Errorf("configure a valid origin host")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || !publicOriginLabelPattern.MatchString(label) {
				return "", fmt.Errorf("configure a valid origin host")
			}
		}
		internal = host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localdomain") || strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".home") || strings.HasSuffix(host, ".home.arpa") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".intranet") || strings.HasSuffix(host, ".corp") || strings.HasSuffix(host, ".private") || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit")
		if !internal && !IsValidHost(host, devMode, InternalName) {
			return "", fmt.Errorf("configure a valid origin host")
		}
	}
	if parsed.Scheme != "https" && !internal {
		return "", fmt.Errorf("clearnet origins require HTTPS")
	}
	if parsed.Port() == "80" && parsed.Scheme == "http" || parsed.Port() == "443" && parsed.Scheme == "https" {
		parsed.Host = host
	} else {
		parsed.Host = strings.ToLower(parsed.Host)
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

func isLocalInterfaceIP(ip net.IP) bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var candidate net.IP
			switch value := address.(type) {
			case *net.IPNet:
				candidate = value.IP
			case *net.IPAddr:
				candidate = value.IP
			}
			if candidate != nil && candidate.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func parseConfigSize(value any) (int64, error) {
	raw := strings.TrimSpace(fmt.Sprint(value))
	match := regexp.MustCompile(`(?i)^([0-9]+)\s*(b|kb|kib|mb|mib|gb|gib)$`).FindStringSubmatch(raw)
	if len(match) != 3 {
		return 0, errors.New("size must include a supported unit")
	}
	amount, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil || amount < 1 {
		return 0, errors.New("size must be positive")
	}
	multiplier := int64(1)
	switch strings.ToLower(match[2]) {
	case "", "b":
	case "kb", "kib":
		multiplier = 1024
	case "mb", "mib":
		multiplier = 1024 * 1024
	case "gb", "gib":
		multiplier = 1024 * 1024 * 1024
	}
	if amount > int64(^uint64(0)>>1)/multiplier {
		return 0, errors.New("size overflows int64")
	}
	return amount * multiplier, nil
}

// ParseOutputColor normalizes automatic and truthy/falsey color preferences.
func ParseOutputColor(value any) (string, bool, error) {
	text := strings.ToLower(strings.TrimSpace(fmt.Sprint(value)))
	if text == "auto" {
		return "auto", false, nil
	}
	parsed, err := ParseBool(text, false)
	if err != nil {
		return "", false, errors.New("output.color must be auto or a truthy/falsey value")
	}
	if parsed {
		return "yes", true, nil
	}
	return "no", true, nil
}

func parseOutputColor(value any) (bool, bool, error) {
	mode, explicit, err := ParseOutputColor(value)
	return mode == "yes", explicit, err
}

func validClusterAPIKey(value string) bool {
	if len(value) < 64 || len(value) > 512 {
		return false
	}
	for _, char := range []byte(value) {
		if char < 0x21 || char > 0x7e {
			return false
		}
	}
	return true
}

func validateClusterAPIServer(value string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed == nil || parsed.User != nil || parsed.Hostname() == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return "", errors.New("cluster API server must be a base URL")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", errors.New("cluster API server scheme is invalid")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	local := host == "localhost" || !strings.Contains(host, ".")
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		local = address.IsLoopback() || address.IsPrivate()
	}
	if parsed.Scheme != "https" && !local {
		return "", errors.New("cluster API server requires HTTPS")
	}
	parsed.Path = ""
	parsed.RawPath = ""
	return strings.TrimRight(parsed.String(), "/"), nil
}

func writeServerPort(filename string, port int) error {
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return err
	}
	var root *yaml.Node
	if existing, err := os.ReadFile(filename); err == nil {
		var document yaml.Node
		if err := yaml.Unmarshal(existing, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("cannot add server.port to an invalid server.yml")
		}
		root = document.Content[0]
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	} else {
		root = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	serverNode := mappingValue(root, "server")
	if serverNode == nil {
		serverNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "server"},
			serverNode,
		)
	}
	if serverNode.Kind != yaml.MappingNode {
		return fmt.Errorf("cannot add server.port because server is not a mapping")
	}
	portNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(port)}
	if current := mappingValue(serverNode, "port"); current != nil {
		*current = *portNode
	} else {
		serverNode.Content = append(serverNode.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "port"},
			portNode,
		)
	}
	var encoded strings.Builder
	encoder := yaml.NewEncoder(&encoded)
	encoder.SetIndent(2)
	if err := encoder.Encode(root); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(filename), ".server-*.yml")
	if err != nil {
		return err
	}
	defer func() {
		_ = temporary.Close()
		_ = os.Remove(temporary.Name())
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	contents := encoded.String()
	if !strings.HasPrefix(contents, "# Base configuration.") {
		contents = "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n" + contents
	}
	if _, err := temporary.WriteString(contents); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary.Name(), filename); err != nil {
		return err
	}
	return nil
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

// Helper functions
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intValue, err := strconv.Atoi(value); err == nil {
			return intValue
		}
	}
	return defaultValue
}

func getEnvInt64(key string, defaultValue int64) int64 {
	if value := os.Getenv(key); value != "" {
		if intValue, err := strconv.ParseInt(value, 10, 64); err == nil {
			return intValue
		}
	}
	return defaultValue
}

func getEnvBool(key string, defaultValue bool) bool {
	return ParseBoolOrDefault(key, os.Getenv(key), defaultValue)
}

func getEnvDuration(key string, defaultValue time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if duration, err := time.ParseDuration(value); err == nil {
			return duration
		}
	}
	return defaultValue
}

func getEnvSlice(key string, defaultValue []string) []string {
	if value := os.Getenv(key); value != "" {
		parts := strings.Split(value, ",")
		for index := range parts {
			parts[index] = strings.TrimSpace(parts[index])
		}
		return parts
	}
	return defaultValue
}

// Validate checks that the loaded configuration is consistent and complete.
func validateWebCORS(value string) error {
	if value == "" || value == "*" {
		return nil
	}
	for _, candidate := range strings.Split(value, ",") {
		candidate = strings.TrimSpace(candidate)
		parsed, err := url.Parse(candidate)
		if candidate == "" || err != nil || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" || parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("invalid web.cors origin %q: use * or a comma-separated list of HTTP origins", candidate)
		}
	}
	return nil
}

// ValidateWebCORS validates the canonical web.cors setting.
func ValidateWebCORS(value string) error {
	return validateWebCORS(value)
}

func Validate(cfg *Config) error {
	if err := ValidateTracking(cfg.Server.Tracking); err != nil {
		return err
	}
	if err := validateSecurityDatasets(cfg); err != nil {
		return err
	}
	if err := validateI18nConfig(cfg); err != nil {
		return err
	}
	if err := validateWebCORS(cfg.Server.WebCORS); err != nil {
		return err
	}
	if cfg.Logs.Defaults.Rotate == "" {
		cfg.Logs.Defaults.Rotate = DefaultLogsConfig().Defaults.Rotate
	}
	if cfg.Logs.Defaults.Keep == "" {
		cfg.Logs.Defaults.Keep = DefaultLogsConfig().Defaults.Keep
	}
	if err := validateLogsConfig(cfg.Logs); err != nil {
		return err
	}
	if cfg.Organizations.CreationMode == "" {
		cfg.Organizations.CreationMode = "open"
	}
	if cfg.Organizations.Invites.ExpirationDays == 0 {
		cfg.Organizations.Invites.ExpirationDays = 7
	}
	if cfg.Organizations.Tokens.ExpirationDays == 0 {
		cfg.Organizations.Tokens.ExpirationDays = 90
	}
	if cfg.Organizations.Tokens.MaxExpiryDays == 0 {
		cfg.Organizations.Tokens.MaxExpiryDays = 365
	}
	if cfg.Server.Limits.MaxBodySize <= 0 {
		warnInvalidConfigValue(cfg.ConfigDir, "server.limits.max_body_size")
		cfg.Server.Limits.MaxBodySize = 10 * 1024 * 1024
	}
	if cfg.Server.Limits.MaxActiveRequests < 1 || cfg.Server.Limits.MaxActiveRequests > 65536 {
		warnInvalidConfigValue(cfg.ConfigDir, "server.limits.max_active_requests")
		cfg.Server.Limits.MaxActiveRequests = max(32, min(4096, runtime.NumCPU()*64))
	}
	if cfg.Server.Limits.ReadTimeout <= 0 {
		warnInvalidConfigValue(cfg.ConfigDir, "server.limits.read_timeout")
		cfg.Server.Limits.ReadTimeout = 30 * time.Second
	}
	if cfg.Server.Limits.WriteTimeout <= 0 {
		warnInvalidConfigValue(cfg.ConfigDir, "server.limits.write_timeout")
		cfg.Server.Limits.WriteTimeout = 30 * time.Second
	}
	if cfg.Server.Limits.IdleTimeout <= 0 {
		warnInvalidConfigValue(cfg.ConfigDir, "server.limits.idle_timeout")
		cfg.Server.Limits.IdleTimeout = 120 * time.Second
	}
	if cfg.Server.Host == "0.0.0.0" || cfg.Server.Host == "" {
		cfg.Server.Host = "[::]"
	}
	if cfg.Web.HSTS.MaxAgeSeconds < 0 {
		warnInvalidConfigValue(cfg.ConfigDir, "web.hsts.max_age_seconds")
		cfg.Web.HSTS.MaxAgeSeconds = 63072000
	}
	if cfg.Web.HSTS.MaxAgeSeconds == 0 {
		log.Printf("web.hsts.max_age_seconds is zero; HSTS is disabled")
		cfg.Web.HSTS.Enabled = false
	}
	cfg.Security.HSTSEnabled = cfg.Web.HSTS.Enabled
	cfg.Security.HSTSMaxAge = time.Duration(cfg.Web.HSTS.MaxAgeSeconds) * time.Second
	if cfg.Redis.Type == "" {
		cfg.Redis.Type = "memory"
	}
	switch cfg.Redis.Type {
	case "none", "memory", "valkey", "redis":
	default:
		cfg.Redis.Type = "memory"
	}
	if cfg.Redis.PoolSize < 1 {
		cfg.Redis.PoolSize = 10
	}
	if cfg.Redis.MinIdle < 0 || cfg.Redis.MinIdle > cfg.Redis.PoolSize {
		cfg.Redis.MinIdle = min(2, cfg.Redis.PoolSize)
	}
	if cfg.Redis.Timeout <= 0 {
		cfg.Redis.Timeout = 5 * time.Second
	}
	if cfg.Redis.Prefix == "" {
		cfg.Redis.Prefix = InternalName + ":"
	}
	if cfg.Redis.TTL <= 0 {
		cfg.Redis.TTL = time.Hour
	}
	if cfg.Redis.Type == "memory" || cfg.Redis.Type == "none" {
		cfg.Redis.Enabled = false
	} else {
		cfg.Redis.Enabled = true
	}
	if err := applyCacheURL(cfg); err != nil {
		warnInvalidConfigValue(cfg.ConfigDir, "server.cache.url")
		resetCacheConfiguration(cfg)
	}
	if cfg.Server.Mode == "" {
		cfg.Server.Mode = "production"
	}
	if cfg.Server.Notifications.WebUI.Position == "" {
		cfg.Server.Notifications.WebUI.Position = "top-right"
	}
	switch cfg.Server.Notifications.WebUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		return fmt.Errorf("invalid server.notifications.webui.position %q", cfg.Server.Notifications.WebUI.Position)
	}
	if cfg.Server.Notifications.WebUI.Duration < 0 {
		return fmt.Errorf("server.notifications.webui.duration must not be negative")
	}
	if cfg.Server.Notifications.WebUI.WarningDuration < 0 {
		return fmt.Errorf("server.notifications.webui.warning_duration must not be negative")
	}
	if cfg.Server.LetsEncrypt.Challenge == "" {
		cfg.Server.LetsEncrypt.Challenge = "http-01"
	}
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		return fmt.Errorf("invalid server port: %d", cfg.Server.Port)
	}
	switch cfg.Server.LetsEncrypt.Challenge {
	case "http-01", "tls-alpn-01", "dns-01":
	default:
		return fmt.Errorf("invalid server.ssl.letsencrypt.challenge %q", cfg.Server.LetsEncrypt.Challenge)
	}
	if cfg.Server.LetsEncrypt.Enabled {
		if _, err := mail.ParseAddress(cfg.Server.LetsEncrypt.Email); err != nil {
			return fmt.Errorf("server.ssl.letsencrypt.email must be a valid email address")
		}
		if cfg.Server.LetsEncrypt.Challenge == "dns-01" && cfg.Server.LetsEncrypt.DNSProvider == "" {
			return fmt.Errorf("server.ssl.letsencrypt.dns_provider is required for dns-01")
		}
		if cfg.Server.LetsEncrypt.Challenge == "tls-alpn-01" && cfg.Server.HTTPSPort == 0 && cfg.Server.Port != 443 && !cfg.Server.SSLEnabled {
			return fmt.Errorf("tls-alpn-01 requires an HTTPS listener")
		}
	}
	if (cfg.Server.TLSCertPath == "") != (cfg.Server.TLSKeyPath == "") {
		return fmt.Errorf("server.ssl.cert and server.ssl.key must be configured together")
	}
	switch cfg.Server.TLSMinVersion {
	case "", "TLS1.2", "TLS 1.2", "TLS1.3", "TLS 1.3":
	default:
		return fmt.Errorf("invalid server.ssl.min_version %q", cfg.Server.TLSMinVersion)
	}
	if cfg.Server.HTTPSPort < 0 || cfg.Server.HTTPSPort > 65535 || cfg.Server.HTTPSPort == cfg.Server.Port {
		return fmt.Errorf("invalid HTTPS port: %d", cfg.Server.HTTPSPort)
	}
	if cfg.Server.Mode != "production" && cfg.Server.Mode != "development" && cfg.Server.Mode != "debug" {
		return fmt.Errorf("invalid server mode %q: must be production, development, or debug", cfg.Server.Mode)
	}
	if !cfg.DebugExplicit {
		cfg.Server.Debug = cfg.Server.Mode == "debug"
		if cfg.Server.Debug {
			cfg.LogLevel = "debug"
		}
	}
	if cfg.Application.Theme == "" {
		cfg.Application.Theme = "auto"
	}
	if cfg.Application.Theme != "auto" && cfg.Application.Theme != "dark" && cfg.Application.Theme != "light" {
		log.Printf("invalid web.ui.theme; using auto")
		cfg.Application.Theme = "auto"
	}
	if cfg.Application.AccentColor != "" && !accentColorPattern.MatchString(cfg.Application.AccentColor) {
		log.Printf("invalid web.ui.accent; using the built-in palette")
		cfg.Application.AccentColor = ""
	}
	baseURL, err := normalizeBaseURL(cfg.Server.BaseURL)
	if err != nil {
		return err
	}
	cfg.Server.BaseURL = baseURL
	if cfg.Server.APIVersion == "" || strings.Contains(cfg.Server.APIVersion, "/") || validateAdminPath(cfg.Server.AdminPath) != nil {
		return fmt.Errorf("API version and admin path must be non-empty path segments")
	}
	if cfg.Server.PublicOrigin != "" {
		if _, err := NormalizePublicOrigin(cfg.Server.PublicOrigin, IsDevelopmentMode(cfg.Server.Mode)); err != nil {
			return fmt.Errorf("invalid server.public_origin: %w", err)
		}
	}
	if cfg.Server.URLDetection == (URLDetectionConfig{}) {
		cfg.Server.URLDetection = URLDetectionConfig{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}
	}
	if cfg.Server.URLDetection.MinSamples < 1 {
		return fmt.Errorf("invalid server.url_detection.min_samples: must be at least 1")
	}
	if cfg.Server.URLDetection.SampleWindow <= 0 {
		return fmt.Errorf("invalid server.url_detection.sample_window: must be greater than zero")
	}
	if cfg.Server.Tor != (TorConfig{}) {
		if errorsFound := ValidateTorConfig(&cfg.Server.Tor); len(errorsFound) > 0 {
			return fmt.Errorf("invalid server.tor.%s: %s", errorsFound[0].Field, errorsFound[0].Message)
		}
	}
	if cfg.Server.I2P != (I2PConfig{}) {
		if errorsFound := ValidateI2PConfig(&cfg.Server.I2P); len(errorsFound) > 0 {
			return fmt.Errorf("invalid server.i2p.%s: %s", errorsFound[0].Field, errorsFound[0].Message)
		}
	}
	if cfg.Users.RegistrationMode != "open" && cfg.Users.RegistrationMode != "private" {
		return fmt.Errorf("invalid server.users.registration.mode %q: must be open or private", cfg.Users.RegistrationMode)
	}
	switch cfg.Organizations.CreationMode {
	case "open", "invite", "admin_only", "disabled":
	default:
		return fmt.Errorf("invalid server.orgs.creation.mode %q: must be open, invite, admin_only, or disabled", cfg.Organizations.CreationMode)
	}
	switch cfg.Organizations.Invites.ExpirationDays {
	case 1, 7, 14, 30:
	default:
		return fmt.Errorf("invalid server.orgs.invites.expiration_days %d: must be 1, 7, 14, or 30", cfg.Organizations.Invites.ExpirationDays)
	}
	if cfg.Organizations.Tokens.MaxExpiryDays < 1 || cfg.Organizations.Tokens.MaxExpiryDays > 3650 {
		return fmt.Errorf("invalid server.orgs.tokens.max_expiry_days %d: must be between 1 and 3650", cfg.Organizations.Tokens.MaxExpiryDays)
	}
	if cfg.Organizations.Tokens.ExpirationDays < 1 || cfg.Organizations.Tokens.ExpirationDays > cfg.Organizations.Tokens.MaxExpiryDays {
		return fmt.Errorf("invalid server.orgs.tokens.expiration_days %d: must be between 1 and max_expiry_days", cfg.Organizations.Tokens.ExpirationDays)
	}
	for _, domain := range append(append([]string(nil), cfg.Users.AllowedEmailDomains...), cfg.Users.BlockedEmailDomains...) {
		if !validEmailDomain(domain) {
			return fmt.Errorf("invalid email registration domain %q", domain)
		}
	}
	if cfg.Auth.EmailVerifyTTL <= 0 {
		return fmt.Errorf("invalid server.auth.email_verify_ttl: must be greater than zero")
	}
	if cfg.Auth.PasswordResetTTL <= 0 {
		return fmt.Errorf("invalid server.auth.password_reset_ttl: must be greater than zero")
	}
	if cfg.SMTP.Enabled && cfg.SMTP.Host == "" {
		return fmt.Errorf("SMTP enabled but server.notifications.email.smtp.host is not set")
	}
	if cfg.SMTP.Enabled && cfg.SMTP.From == "" {
		return fmt.Errorf("SMTP enabled but server.notifications.email.from.email is not set")
	}
	validDatabaseTypes := map[string]bool{
		"sqlite": true, "postgres": true, "mysql": true, "sqlserver": true, "libsql": true,
	}
	if !validDatabaseTypes[cfg.Database.Type] {
		return fmt.Errorf("unsupported database type %q; must be one of: sqlite, postgres, mysql, sqlserver, libsql", cfg.Database.Type)
	}
	validStorageBackends := map[string]bool{
		"local": true, "s3": true, "nfs": true,
	}
	if !validStorageBackends[cfg.Storage.Backend] {
		return fmt.Errorf("unsupported storage backend %q; must be one of: local, s3, nfs", cfg.Storage.Backend)
	}
	if cfg.Storage.Backend == "s3" {
		if cfg.Storage.S3Endpoint == "" || cfg.Storage.S3Bucket == "" || cfg.Storage.S3Region == "" || cfg.Storage.S3AccessKey == "" || cfg.Storage.S3SecretKey == "" {
			return fmt.Errorf("S3 endpoint, bucket, region, access key, and secret key are required")
		}
		endpointValue := cfg.Storage.S3Endpoint
		if !strings.Contains(endpointValue, "://") {
			endpointValue = "//" + endpointValue
		}
		endpoint, err := url.Parse(endpointValue)
		if err != nil || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" || endpoint.Scheme != "" && endpoint.Scheme != "http" && endpoint.Scheme != "https" {
			return fmt.Errorf("invalid S3 endpoint")
		}
	}
	if cfg.Storage.Backend == "nfs" {
		if cfg.Storage.NFSServer == "" || !filepath.IsAbs(cfg.Storage.NFSPath) {
			return fmt.Errorf("NFS server and absolute mount path are required")
		}
	}
	if supportConfigConfigured(cfg.Support) {
		if cfg.Support.MaxTicketChars < 1 || cfg.Support.MaxAttachmentMB < 1 || cfg.Support.MaxConcurrentChats < 1 || cfg.Support.AgentInactivityMin < 1 || cfg.Support.TicketRateLimit < 1 || cfg.Support.ChatTimeoutMin < 1 || cfg.Support.SLAAutoCloseDays < 1 {
			return fmt.Errorf("support limits must be greater than zero")
		}
		if cfg.Support.BotMaxAttempts < 1 || cfg.Support.BotMaxAttempts > 5 {
			return fmt.Errorf("support.bot_max_attempts must be between 1 and 5")
		}
		if cfg.Support.RateLimit.GuestTicketCreate < 1 || cfg.Support.RateLimit.GuestKBSearch < 1 || cfg.Support.RateLimit.GuestFileUploadMB < 1 || cfg.Support.RateLimit.UserTicketCreate < 1 || cfg.Support.RateLimit.UserChatMessages < 1 || cfg.Support.RateLimit.UserFileUploadMB < 1 {
			return fmt.Errorf("support rate limits must be greater than zero")
		}
		if _, err := time.LoadLocation(cfg.Support.BusinessHours.Timezone); err != nil {
			return fmt.Errorf("invalid support.business_hours.timezone: %w", err)
		}
		if _, err := time.Parse("15:04", cfg.Support.BusinessHours.WeekdayStart); err != nil {
			return fmt.Errorf("invalid support.business_hours.weekday_start: use HH:MM")
		}
		if _, err := time.Parse("15:04", cfg.Support.BusinessHours.WeekdayEnd); err != nil {
			return fmt.Errorf("invalid support.business_hours.weekday_end: use HH:MM")
		}
		if len(cfg.Support.AllowedAttachmentTypes) == 0 {
			return fmt.Errorf("support.allowed_attachment_types must contain at least one media type")
		}
	}
	return nil
}

// ValidateTracking verifies analytics-provider identifiers and endpoints.
func ValidateTracking(cfg TrackingConfig) error {
	typeName := strings.ToLower(strings.TrimSpace(cfg.Type))
	id := strings.TrimSpace(cfg.ID)
	endpoint := strings.TrimSpace(cfg.URL)
	if typeName == "" || typeName == "none" {
		return nil
	}
	validEndpoint := func(required bool) error {
		if endpoint == "" && !required {
			return nil
		}
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" || parsed.Fragment != "" {
			return errors.New("tracking URL must be an absolute HTTPS URL without credentials or a fragment")
		}
		return nil
	}
	switch typeName {
	case "google":
		if !regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(id) {
			return errors.New("invalid Google Analytics ID format")
		}
	case "matomo", "piwik":
		if _, err := strconv.Atoi(id); err != nil || id == "" {
			return errors.New("matomo site ID must be an integer")
		}
		if err := validEndpoint(true); err != nil {
			return errors.New("matomo and Piwik require a valid HTTPS URL")
		}
	case "owa":
		if id == "" {
			return errors.New("open Web Analytics requires a site ID")
		}
		if err := validEndpoint(true); err != nil {
			return errors.New("open Web Analytics requires a valid HTTPS URL")
		}
	case "fathom", "plausible":
		if id == "" {
			return errors.New("the selected analytics provider requires an ID")
		}
		if typeName == "plausible" && !regexp.MustCompile(`^(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`).MatchString(id) {
			return errors.New("plausible site ID must be a valid domain")
		}
		if err := validEndpoint(false); err != nil {
			return err
		}
	case "umami":
		if !regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(id) {
			return errors.New("umami site ID must be a valid UUID")
		}
		if err := validEndpoint(true); err != nil {
			return errors.New("umami requires a valid HTTPS URL")
		}
	case "simple":
	case "cloudflare":
		if id == "" || len(id) > 256 || strings.ContainsAny(id, "\r\n\"<>") {
			return errors.New("cloudflare requires a valid beacon token")
		}
	default:
		return fmt.Errorf("unknown tracking type %q", cfg.Type)
	}
	if endpoint != "" {
		if err := validEndpoint(false); err != nil {
			return err
		}
	}
	return nil
}

var (
	blocklistIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	geoPresetPattern   = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
	geoCountryPattern  = regexp.MustCompile(`^[A-Z]{2}$`)
)

func validateSecurityDatasets(cfg *Config) error {
	blocklists := &cfg.Security.Blocklists
	if blocklists.Action == "" {
		blocklists.Action = "reject"
	}
	if blocklists.Action != "reject" && blocklists.Action != "drop" {
		return errors.New("server.security.blocklists.action must be reject or drop")
	}
	if len(blocklists.RejectMessage) > 512 {
		return errors.New("server.security.blocklists.reject_message must be at most 512 bytes")
	}
	seen := map[string]bool{"firehol_level1": true}
	for index := range blocklists.ExtraSources {
		source := &blocklists.ExtraSources[index]
		if source.Format == "" {
			source.Format = "auto"
		}
		if !blocklistIDPattern.MatchString(source.ID) || seen[source.ID] {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].id is invalid or duplicated", index)
		}
		seen[source.ID] = true
		if source.Type != "ip" && source.Type != "domain" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].type must be ip or domain", index)
		}
		switch source.Format {
		case "auto", "plain":
		case "cidr", "hosts":
			if source.Type != "ip" {
				return fmt.Errorf("server.security.blocklists.extra_sources[%d].format requires type ip", index)
			}
		default:
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].format is invalid", index)
		}
		parsed, err := url.Parse(source.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return fmt.Errorf("server.security.blocklists.extra_sources[%d].url must be a credential-free HTTPS URL without a fragment", index)
		}
	}
	geoip := &cfg.GeoIP
	if geoip.UnknownBehavior == "" {
		geoip.UnknownBehavior = "allow"
	}
	if geoip.TorBehavior == "" {
		geoip.TorBehavior = "allow"
	}
	if geoip.UnknownBehavior != "allow" && geoip.UnknownBehavior != "block" {
		return errors.New("server.geoip.unknown_behavior must be allow or block")
	}
	if geoip.TorBehavior != "allow" && geoip.TorBehavior != "block" {
		return errors.New("server.geoip.tor_behavior must be allow or block")
	}
	for _, codes := range [][]string{geoip.DenyCountries, geoip.AllowCountries} {
		for _, code := range codes {
			if !geoCountryPattern.MatchString(code) {
				return fmt.Errorf("invalid GeoIP country code %q", code)
			}
		}
	}
	for name, codes := range geoip.Presets {
		if !geoPresetPattern.MatchString(name) || len(codes) > 250 {
			return fmt.Errorf("server.geoip.presets.%s has an invalid name or too many country codes", name)
		}
		for _, code := range codes {
			if !geoCountryPattern.MatchString(code) {
				return fmt.Errorf("server.geoip.presets.%s contains invalid country code %q", name, code)
			}
		}
	}
	for country, identifiers := range geoip.ContentRestrictions {
		if country != "UNKNOWN" && country != "TOR" && !geoCountryPattern.MatchString(country) {
			return fmt.Errorf("server.geoip.content_restrictions has invalid country key %q", country)
		}
		for _, identifier := range identifiers {
			if !strings.Contains(identifier, ":") || len(identifier) > 256 {
				return fmt.Errorf("server.geoip.content_restrictions.%s contains an invalid resource identifier", country)
			}
		}
	}
	return nil
}

// ValidateBlocklists checks blocklist settings without validating unrelated
// application configuration.
func ValidateBlocklists(value BlocklistsConfig) error {
	return validateSecurityDatasets(&Config{
		Security: SecurityConfig{Blocklists: value},
		GeoIP:    GeoIPConfig{UnknownBehavior: "allow", TorBehavior: "allow"},
	})
}

func validateI18nConfig(cfg *Config) error {
	if cfg.I18n.DefaultLanguage == "" || !i18n.IsSupported(cfg.I18n.DefaultLanguage) {
		cfg.I18n.DefaultLanguage = "en"
	}
	if len(cfg.I18n.AvailableLanguages) == 0 {
		cfg.I18n.AvailableLanguages = i18n.Codes()
	}
	available := make(map[string]struct{}, len(cfg.I18n.AvailableLanguages))
	for _, language := range cfg.I18n.AvailableLanguages {
		locale, ok := i18n.LocaleFor(language)
		if !ok {
			return fmt.Errorf("unsupported i18n language %q", language)
		}
		if _, duplicate := available[locale.Code]; duplicate {
			return fmt.Errorf("duplicate i18n language %q", language)
		}
		available[locale.Code] = struct{}{}
	}
	for _, required := range []string{"en", "es", "fr", "ar", "de", "it"} {
		if _, ok := available[required]; !ok {
			return fmt.Errorf("i18n.available_languages must include required locale %q", required)
		}
	}
	return nil
}

func resetCacheConfiguration(cfg *Config) {
	cfg.Redis.URL = ""
	cfg.Redis.Type = "memory"
	cfg.Redis.Network = "tcp"
	cfg.Redis.SocketPath = ""
	cfg.Redis.Enabled = false
	cfg.Redis.Host = "localhost"
	cfg.Redis.Port = 6379
	cfg.Redis.Username = ""
	cfg.Redis.Password = ""
	cfg.Redis.Database = 0
	cfg.Redis.SSL = false
	cfg.Redis.TLSSkipVerify = true
	cfg.Redis.PoolSize = 10
	cfg.Redis.MinIdle = 2
	cfg.Redis.Timeout = 5 * time.Second
	cfg.Redis.Prefix = InternalName + ":"
	cfg.Redis.TTL = time.Hour
	cfg.Redis.Cluster = false
	cfg.Redis.ClusterNodes = []string{}
}

func applyCacheURL(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	connection := strings.TrimSpace(cfg.Redis.URL)
	fromHost := false
	if connection == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Redis.Host)), "unix://") {
		connection = strings.TrimSpace(cfg.Redis.Host)
		fromHost = true
	}
	if connection == "" {
		return nil
	}
	parsed, err := url.Parse(connection)
	if err != nil {
		return errors.New("connection URL is invalid")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "unix" {
		if parsed.Host != "" || !filepath.IsAbs(parsed.Path) || strings.ContainsRune(parsed.Path, '\x00') {
			return errors.New("unix cache URL must contain an absolute socket path")
		}
		if parsed.User != nil && !fromHost {
			username, password := parsed.User.Username(), ""
			password, _ = parsed.User.Password()
			if username != "" {
				return errors.New("unix cache URL does not support a username")
			}
			if password != "" {
				cfg.Redis.Password = password
			}
		}
		if !fromHost {
			query := parsed.Query()
			if rawDatabase := query.Get("db"); rawDatabase != "" {
				parsedDatabase, parseErr := strconv.Atoi(rawDatabase)
				if parseErr != nil || parsedDatabase < 0 {
					return errors.New("cache URL db option must be a non-negative integer")
				}
				cfg.Redis.Database = parsedDatabase
			}
			if rawTLS := query.Get("tls"); rawTLS != "" && !strings.EqualFold(rawTLS, "false") {
				return errors.New("unix cache URLs cannot enable TLS")
			}
		}
		if cfg.Redis.Type != "redis" && cfg.Redis.Type != "valkey" {
			cfg.Redis.Type = "valkey"
		}
		cfg.Redis.Network = "unix"
		cfg.Redis.SocketPath = parsed.Path
		if fromHost {
			cfg.Redis.URL = ""
			cfg.Redis.Port = 0
		} else {
			cfg.Redis.Host = ""
			cfg.Redis.Port = 0
			cfg.Redis.Username = ""
		}
		cfg.Redis.SSL = false
		cfg.Redis.Enabled = true
		return nil
	}
	if parsed.Hostname() == "" {
		return errors.New("connection URL must include a host")
	}
	switch scheme {
	case "redis", "rediss", "valkey", "valkeys":
	default:
		return errors.New("unsupported cache URL scheme")
	}
	if scheme == "redis" || scheme == "rediss" {
		cfg.Redis.Type = "redis"
	} else {
		cfg.Redis.Type = "valkey"
	}
	cfg.Redis.Network = "tcp"
	cfg.Redis.SocketPath = ""
	port := 6379
	if rawPort := parsed.Port(); rawPort != "" {
		parsedPort, parseErr := strconv.Atoi(rawPort)
		if parseErr != nil || parsedPort < 1 || parsedPort > 65535 {
			return errors.New("cache URL port must be between 1 and 65535")
		}
		port = parsedPort
	}
	database := 0
	if path := strings.TrimPrefix(parsed.EscapedPath(), "/"); path != "" {
		parsedDatabase, parseErr := strconv.Atoi(path)
		if parseErr != nil || parsedDatabase < 0 {
			return errors.New("cache URL database path must be a non-negative integer")
		}
		database = parsedDatabase
	}
	username, password := "", ""
	if parsed.User != nil {
		username = parsed.User.Username()
		password, _ = parsed.User.Password()
	}
	query := parsed.Query()
	if rawDatabase := query.Get("db"); rawDatabase != "" {
		parsedDatabase, parseErr := strconv.Atoi(rawDatabase)
		if parseErr != nil || parsedDatabase < 0 {
			return errors.New("cache URL db option must be a non-negative integer")
		}
		database = parsedDatabase
	}
	if password == "" {
		for _, name := range []string{"password", "pwd", "token", "authToken"} {
			if password = query.Get(name); password != "" {
				break
			}
		}
	}
	tlsEnabled := scheme == "rediss" || scheme == "valkeys"
	if value := query.Get("tls"); value != "" {
		parsedTLS, parseErr := ParseBool(value, tlsEnabled)
		if parseErr != nil {
			return errors.New("cache URL tls option must be true or false")
		}
		tlsEnabled = parsedTLS
	}
	cfg.Redis.Enabled = true
	cfg.Redis.Host = parsed.Hostname()
	cfg.Redis.Port = port
	cfg.Redis.Username = username
	cfg.Redis.Password = password
	cfg.Redis.Database = database
	cfg.Redis.SSL = tlsEnabled
	return nil
}

func ValidateTorConfig(cfg *TorConfig) []TorConfigValidation {
	if cfg == nil {
		return []TorConfigValidation{{Field: "", Rule: "required", Message: "Tor configuration is required"}}
	}
	var failures []TorConfigValidation
	add := func(field, rule, message string) {
		failures = append(failures, TorConfigValidation{Field: field, Rule: rule, Message: message})
	}
	if cfg.StartupTimeout < 10 || cfg.StartupTimeout > 300 {
		add("startup_timeout", "min:10,max:300", "Must be between 10 and 300 seconds")
	}
	if cfg.MaxCircuits < 1 || cfg.MaxCircuits > 128 {
		add("max_circuits", "min:1,max:128", "Must be between 1 and 128")
	}
	if cfg.CircuitTimeout < 10 || cfg.CircuitTimeout > 300 {
		add("circuit_timeout", "min:10,max:300", "Must be between 10 and 300 seconds")
	}
	if cfg.BootstrapTimeout < 30 || cfg.BootstrapTimeout > 600 {
		add("bootstrap_timeout", "min:30,max:600", "Must be between 30 and 600 seconds")
	}
	if cfg.MaxStreamsPerCircuit < 10 || cfg.MaxStreamsPerCircuit > 500 {
		add("max_streams_per_circuit", "min:10,max:500", "Must be between 10 and 500")
	}
	rate, rateOK := parseTorBandwidth(cfg.BandwidthRate)
	if !rateOK {
		add("bandwidth_rate", `pattern:^\d+\s*(KB|MB)$`, "Format: number + KB or MB (for example, 1 MB)")
	}
	burst, burstOK := parseTorBandwidth(cfg.BandwidthBurst)
	if !burstOK {
		add("bandwidth_burst", `pattern:^\d+\s*(KB|MB)$`, "Format: number + KB or MB (for example, 2 MB)")
	} else if rateOK && burst < rate {
		add("bandwidth_burst", "gte:bandwidth_rate", "Must be greater than or equal to bandwidth_rate")
	}
	if !torMonthlyPattern.MatchString(strings.TrimSpace(cfg.MaxMonthlyBandwidth)) {
		add("max_monthly_bandwidth", `pattern:^(\d+\s*(GB|TB)|unlimited)$`, "Format: number + GB/TB or unlimited")
	}
	if cfg.NumIntroPoints < 3 || cfg.NumIntroPoints > 10 {
		add("num_intro_points", "min:3,max:10", "Must be between 3 and 10")
	}
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		add("virtual_port", "min:1,max:65535", "Must be a valid port (1-65535)")
	}
	if cfg.ContactEmail != "" {
		address, err := mail.ParseAddress(cfg.ContactEmail)
		if err != nil || address.Address != cfg.ContactEmail {
			add("contact_email", "email", "Must be a valid email address")
		}
	}
	return failures
}

func ValidateI2PConfig(cfg *I2PConfig) []I2PConfigValidation {
	if cfg == nil {
		return []I2PConfigValidation{{Field: "", Rule: "required", Message: "I2P configuration is required"}}
	}
	var failures []I2PConfigValidation
	add := func(field, rule, message string) {
		failures = append(failures, I2PConfigValidation{Field: field, Rule: rule, Message: message})
	}
	if cfg.SAMAddress != "" {
		host, portText, err := net.SplitHostPort(cfg.SAMAddress)
		port, parseErr := strconv.Atoi(portText)
		if err != nil || host == "" || parseErr != nil || port < 1 || port > 65535 {
			add("sam_address", "host:port", "Must be a valid SAM host and port")
		}
	}
	if cfg.VirtualPort < 1 || cfg.VirtualPort > 65535 {
		add("virtual_port", "min:1,max:65535", "Must be a valid port")
	}
	if cfg.InboundLength < 0 || cfg.InboundLength > 7 {
		add("inbound_length", "min:0,max:7", "Must be between 0 and 7")
	}
	if cfg.OutboundLength < 0 || cfg.OutboundLength > 7 {
		add("outbound_length", "min:0,max:7", "Must be between 0 and 7")
	}
	if cfg.InboundQuantity < 1 || cfg.InboundQuantity > 16 {
		add("inbound_quantity", "min:1,max:16", "Must be between 1 and 16")
	}
	if cfg.OutboundQuantity < 1 || cfg.OutboundQuantity > 16 {
		add("outbound_quantity", "min:1,max:16", "Must be between 1 and 16")
	}
	if cfg.SignatureType != 0 && cfg.SignatureType != 7 {
		add("signature_type", "in:0,7", "Must be 0 (DSA-SHA1) or 7 (EdDSA-Ed25519)")
	}
	if cfg.BootstrapTimeout < 30 || cfg.BootstrapTimeout > 600 {
		add("bootstrap_timeout", "min:30,max:600", "Must be between 30 and 600 seconds")
	}
	return failures
}

func parseTorBandwidth(value string) (int64, bool) {
	value = strings.TrimSpace(value)
	if !torBandwidthPattern.MatchString(value) {
		return 0, false
	}
	parts := strings.Fields(value)
	if len(parts) != 2 {
		return 0, false
	}
	amount, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || amount <= 0 {
		return 0, false
	}
	if parts[1] == "MB" {
		amount *= 1024
	}
	return amount, true
}

func supportConfigConfigured(cfg SupportConfig) bool {
	return cfg.Enabled || cfg.BotEnabled || cfg.ChatEnabled || cfg.GuestTickets || cfg.FileAttachments || cfg.SatisfactionSurveys || cfg.MaxTicketChars != 0 || cfg.MaxAttachmentMB != 0 || cfg.MaxConcurrentChats != 0 || cfg.AgentInactivityMin != 0 || cfg.BotMaxAttempts != 0 || cfg.TicketRateLimit != 0 || cfg.ChatTimeoutMin != 0 || cfg.SLAAutoCloseDays != 0 || cfg.BusinessHours.Timezone != "" || cfg.BusinessHours.WeekdayStart != "" || cfg.BusinessHours.WeekdayEnd != "" || cfg.RateLimit.GuestTicketCreate != 0 || cfg.RateLimit.GuestKBSearch != 0 || cfg.RateLimit.GuestFileUploadMB != 0 || cfg.RateLimit.UserTicketCreate != 0 || cfg.RateLimit.UserChatMessages != 0 || cfg.RateLimit.UserFileUploadMB != 0 || len(cfg.AllowedAttachmentTypes) != 0
}

func normalizeBaseURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "/", nil
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\?#%\r\n\t ") {
		return "", fmt.Errorf("invalid server.baseurl: configure a root-relative URL path prefix")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return "", fmt.Errorf("invalid server.baseurl: parent path segments are not allowed")
		}
	}
	normalized := path.Clean(value)
	if normalized == "." || normalized == "/.." || strings.HasPrefix(normalized, "/../") {
		return "", fmt.Errorf("invalid server.baseurl: configure a root-relative URL path prefix")
	}
	return normalized, nil
}

func validEmailDomain(domain string) bool {
	domain = strings.TrimSpace(domain)
	if domain == "" || domain != strings.TrimSuffix(domain, ".") || strings.Contains(domain, "@") || strings.ContainsAny(domain, "/:#?\\ ") {
		return false
	}
	parsed, err := url.Parse("//" + domain)
	return err == nil && parsed.Host == domain && parsed.User == nil && parsed.Port() == "" && strings.Contains(domain, ".")
}

func ensureOperatorToken(cfg *Config) error {
	if cfg.SecretsUnreadable {
		return nil
	}
	path := filepath.Join(cfg.ConfigDir, "secrets.yml")
	values, valid := readConfigMap(path)
	if !valid {
		return fmt.Errorf("secrets.yml is invalid")
	}
	token, _ := getPath(values, "server", "token").(string)
	if token == "" {
		var err error
		token, err = newOperatorToken()
		if err != nil {
			return err
		}
		setPath(values, []string{"server", "token"}, token)
		if err := writeConfigMapAtomic(path, values); err != nil {
			return err
		}
		verified, ok := readConfigMap(path)
		if !ok {
			return fmt.Errorf("secrets.yml could not be verified")
		}
		stored, _ := getPath(verified, "server", "token").(string)
		if stored != token {
			return fmt.Errorf("operator token persistence verification failed")
		}
		cfg.OperatorTokenGenerated = true
	}
	if !operatorTokenPattern.MatchString(token) {
		cfg.OperatorTokenInvalid = true
		log.Printf("ERROR configuration key server.token is invalid; operator authentication is disabled")
		return nil
	}
	cfg.Security.OperatorToken = token
	return nil
}

var operatorTokenPattern = regexp.MustCompile(`^adm_[A-Za-z0-9]{32}$`)

func newOperatorToken() (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	var token strings.Builder
	token.Grow(32)
	for token.Len() < 32 {
		var sample [64]byte
		if _, err := rand.Read(sample[:]); err != nil {
			return "", err
		}
		for _, value := range sample {
			if value >= 248 {
				continue
			}
			token.WriteByte(alphabet[int(value)%len(alphabet)])
			if token.Len() == 32 {
				break
			}
		}
	}
	return "adm_" + token.String(), nil
}

func ensureEncryptionKey(cfg *Config) error {
	if cfg.SecretsUnreadable {
		return nil
	}
	filename := filepath.Join(cfg.ConfigDir, "secrets.yml")
	values, valid := readConfigMap(filename)
	if !valid {
		if _, err := os.Lstat(filename); err == nil {
			return fmt.Errorf("secrets.yml is invalid")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		values = map[string]any{}
	}
	key, _ := getPath(values, "server", "security", "encryption_key").(string)
	if key == "" {
		randomKey := make([]byte, 32)
		if _, err := rand.Read(randomKey); err != nil {
			return err
		}
		key = base64.StdEncoding.EncodeToString(randomKey)
		setPath(values, []string{"server", "security", "encryption_key"}, key)
		setPath(values, []string{"server", "security", "encryption_key_version"}, 1)
		if err := writeConfigMapAtomic(filename, values); err != nil {
			return err
		}
		verified, ok := readConfigMap(filename)
		if !ok || getPath(verified, "server", "security", "encryption_key") != key || getPath(verified, "server", "security", "encryption_key_version") != 1 {
			return fmt.Errorf("encryption key persistence verification failed")
		}
		cfg.Security.EncryptionKeyVersion = 1
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("server.security.encryption_key must be base64-encoded 32-byte key material")
	}
	version, ok := integerValue(getPath(values, "server", "security", "encryption_key_version"))
	if !ok || version != 1 {
		return fmt.Errorf("server.security.encryption_key_version must be 1")
	}
	cfg.Security.EncryptionKey = key
	cfg.Security.EncryptionKeyVersion = int(version)
	return nil
}
