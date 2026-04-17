package config

import (
	"os"
	"path/filepath"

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
	Enabled    bool   `yaml:"enabled"`
	Driver     string `yaml:"driver"`
	SQLitePath string `yaml:"sqlite_path"`
	Host       string `yaml:"host"`
	Port       int    `yaml:"port"`
	Database   string `yaml:"database"`
	Username   string `yaml:"username"`
	Password   string `yaml:"password"`
	SSLMode    string `yaml:"sslmode"`
}

type AuthConfig struct {
	LDAPEnabled   bool       `yaml:"ldap_enabled"`
	OIDCEnabled   bool       `yaml:"oidc_enabled"`
	DefaultPolicy string     `yaml:"default_policy"`
	LDAP          LDAPConfig `yaml:"ldap"`
	OIDC          OIDCConfig `yaml:"oidc"`
}

type LDAPConfig struct {
	Host       string `yaml:"host"`
	BaseDN     string `yaml:"base_dn"`
	BindDN     string `yaml:"bind_dn"`
	LoginField string `yaml:"login_field"`
}

type OIDCConfig struct {
	Issuer      string `yaml:"issuer"`
	ClientID    string `yaml:"client_id"`
	RedirectURI string `yaml:"redirect_uri"`
	EmailClaim  string `yaml:"email_claim"`
}

type AuditConfig struct {
	TrafficEnabled bool `yaml:"traffic_enabled"`
	AccessEnabled  bool `yaml:"access_enabled"`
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
			Password:   "ChangeMe",
			SSLMode:    "disable",
		},
		Auth: AuthConfig{
			LDAPEnabled:   true,
			OIDCEnabled:   true,
			DefaultPolicy: "deny",
			LDAP: LDAPConfig{
				Host:       "ad.company.com:636",
				BaseDN:     "OU=Employees,DC=company,DC=com",
				BindDN:     "CN=svc_sspanel,OU=Service Accounts,DC=company,DC=com",
				LoginField: "sAMAccountName",
			},
			OIDC: OIDCConfig{
				Issuer:      "https://sso.company.com",
				ClientID:    "v2-plane",
				RedirectURI: "https://panel.company.com/_auth/callback/enterprise",
				EmailClaim:  "email",
			},
		},
		Audit: AuditConfig{
			TrafficEnabled: true,
			AccessEnabled:  true,
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return Config{}, err
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func Save(path string, cfg Config) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
