package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Database DatabaseConfig `yaml:"database"`
	Auth     AuthConfig     `yaml:"auth"`
	Audit    AuditConfig    `yaml:"audit"`
}

type ServerConfig struct {
	Listen        string `yaml:"listen"`
	PublicBaseURL string `yaml:"public_base_url"`
}

type DatabaseConfig struct {
	Enabled           bool   `yaml:"enabled"`
	Driver            string `yaml:"driver"`
	SQLitePath        string `yaml:"sqlite_path"`
	Host              string `yaml:"host"`
	Port              int    `yaml:"port"`
	Database          string `yaml:"database"`
	Username          string `yaml:"username"`
	Password          string `yaml:"password,omitempty"`
	PasswordEncrypted string `yaml:"password_encrypted,omitempty"`
	SSLMode           string `yaml:"sslmode"`
}

type AuthConfig struct {
	LDAPEnabled          bool             `yaml:"ldap_enabled"`
	OIDCEnabled          bool             `yaml:"oidc_enabled"`
	DefaultPolicy        string           `yaml:"default_policy"`
	DemoDirectoryEnabled bool             `yaml:"demo_directory_enabled"`
	LocalAdminEnabled    bool             `yaml:"local_admin_enabled"`
	SessionDurationHours int              `yaml:"session_duration_hours"`
	LocalAdmin           LocalAdminConfig `yaml:"local_admin"`
	LDAP                 LDAPConfig       `yaml:"ldap"`
	OIDC                 OIDCConfig       `yaml:"oidc"`
}

type LocalAdminConfig struct {
	Username     string `yaml:"username"`
	Password     string `yaml:"password,omitempty"`
	PasswordHash string `yaml:"password_hash,omitempty"`
	Email        string `yaml:"email"`
	UserName     string `yaml:"user_name"`
}

type LDAPConfig struct {
	Host                  string `yaml:"host"`
	BaseDN                string `yaml:"base_dn"`
	BindDN                string `yaml:"bind_dn"`
	BindPassword          string `yaml:"bind_password,omitempty"`
	BindPasswordEncrypted string `yaml:"bind_password_encrypted,omitempty"`
	LoginField            string `yaml:"login_field"`
	UserFilter            string `yaml:"user_filter"`
	UserNameField         string `yaml:"user_name_field"`
	EmailField            string `yaml:"email_field"`
	GroupField            string `yaml:"group_field"`
	StartTLS              bool   `yaml:"starttls"`
	InsecureSkipVerify    bool   `yaml:"insecure_skip_verify"`
}

type OIDCConfig struct {
	Issuer                string   `yaml:"issuer"`
	ClientID              string   `yaml:"client_id"`
	ClientSecret          string   `yaml:"client_secret,omitempty"`
	ClientSecretEncrypted string   `yaml:"client_secret_encrypted,omitempty"`
	RedirectURI           string   `yaml:"redirect_uri"`
	EmailClaim            string   `yaml:"email_claim"`
	UserNameClaim         string   `yaml:"user_name_claim"`
	GroupsClaim           string   `yaml:"groups_claim"`
	Scopes                []string `yaml:"scopes"`
	InsecureSkipVerify    bool     `yaml:"insecure_skip_verify"`
}

type AuditConfig struct {
	TrafficEnabled             bool `yaml:"traffic_enabled"`
	AccessEnabled              bool `yaml:"access_enabled"`
	LogRetentionDays           int  `yaml:"log_retention_days"`
	TrafficRetentionDays       int  `yaml:"traffic_retention_days"`
	OnlineSessionRetentionDays int  `yaml:"online_session_retention_days"`
	NodeEventRetentionDays     int  `yaml:"node_event_retention_days"`
	AccessRetentionDays        int  `yaml:"access_retention_days"`
}

func Default() Config {
	return Config{
		Server: ServerConfig{
			Listen:        "0.0.0.0:9090",
			PublicBaseURL: "http://127.0.0.1:9090",
		},
		Database: DatabaseConfig{
			Enabled:    true,
			Driver:     "sqlite",
			SQLitePath: "./data/control-plane.db",
			Host:       "127.0.0.1",
			Port:       5432,
			Database:   "enterprise_control_plane",
			Username:   "control_plane",
			Password:   "",
			SSLMode:    "disable",
		},
		Auth: AuthConfig{
			LDAPEnabled:          false,
			OIDCEnabled:          false,
			DefaultPolicy:        "deny",
			DemoDirectoryEnabled: false,
			LocalAdminEnabled:    true,
			SessionDurationHours: 12,
			LocalAdmin: LocalAdminConfig{
				Username: "admin",
				Password: "",
				Email:    "admin@local",
				UserName: "本地管理员",
			},
			LDAP: LDAPConfig{
				LoginField:    "sAMAccountName",
				UserNameField: "displayName",
				EmailField:    "mail",
				GroupField:    "memberOf",
			},
			OIDC: OIDCConfig{
				EmailClaim:    "email",
				UserNameClaim: "preferred_username",
				GroupsClaim:   "groups",
				Scopes:        []string{"openid", "profile", "email"},
			},
		},
		Audit: AuditConfig{
			TrafficEnabled:             true,
			AccessEnabled:              true,
			LogRetentionDays:           180,
			TrafficRetentionDays:       90,
			OnlineSessionRetentionDays: 7,
			NodeEventRetentionDays:     30,
			AccessRetentionDays:        7,
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			applyEnvOverrides(&cfg)
			return cfg, nil
		}
		return Config{}, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	if err := decryptSecrets(&cfg); err != nil {
		return Config{}, err
	}
	applyEnvOverrides(&cfg)
	return cfg, nil
}

func Save(path string, cfg Config) error {
	persisted := cfg
	if err := normalizeSensitiveConfig(&persisted); err != nil {
		return err
	}
	data, err := yaml.Marshal(persisted)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func (c AuthConfig) LDAPConfigured() bool {
	return strings.TrimSpace(c.LDAP.Host) != "" &&
		strings.TrimSpace(c.LDAP.BaseDN) != "" &&
		strings.TrimSpace(c.LDAP.BindDN) != "" &&
		strings.TrimSpace(c.LDAP.BindPassword) != "" &&
		strings.TrimSpace(c.LDAP.LoginField) != ""
}

func (c AuthConfig) LDAPActive() bool {
	return c.LDAPEnabled && c.LDAPConfigured()
}

func (c AuthConfig) OIDCConfigured() bool {
	return strings.TrimSpace(c.OIDC.Issuer) != "" &&
		strings.TrimSpace(c.OIDC.ClientID) != "" &&
		strings.TrimSpace(c.OIDC.ClientSecret) != "" &&
		strings.TrimSpace(c.OIDC.RedirectURI) != "" &&
		strings.TrimSpace(c.OIDC.EmailClaim) != ""
}

func (c AuthConfig) OIDCActive() bool {
	return c.OIDCEnabled && c.OIDCConfigured()
}

func (c AuthConfig) SessionDuration() time.Duration {
	hours := c.SessionDurationHours
	if hours <= 0 {
		hours = 12
	}
	return time.Duration(hours) * time.Hour
}

func applyEnvOverrides(cfg *Config) {
	if value := os.Getenv("V2_PLANE_LOCAL_ADMIN_PASSWORD"); value != "" {
		cfg.Auth.LocalAdmin.Password = value
	}
	if value := os.Getenv("V2_PLANE_LOCAL_ADMIN_PASSWORD_HASH"); value != "" {
		cfg.Auth.LocalAdmin.PasswordHash = value
	}
	if envBoolTrue("V2_PLANE_FORCE_LOCAL_ADMIN") {
		cfg.Auth.LocalAdminEnabled = true
	}
	if value := os.Getenv("V2_PLANE_DB_PASSWORD"); value != "" {
		cfg.Database.Password = value
	}
	if value := os.Getenv("V2_PLANE_LDAP_BIND_PASSWORD"); value != "" {
		cfg.Auth.LDAP.BindPassword = value
	}
	if value := os.Getenv("V2_PLANE_OIDC_CLIENT_SECRET"); value != "" {
		cfg.Auth.OIDC.ClientSecret = value
	}
	if value := os.Getenv("V2_PLANE_SESSION_DURATION_HOURS"); value != "" {
		if hours, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			cfg.Auth.SessionDurationHours = hours
		}
	}
}

func envBoolTrue(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
