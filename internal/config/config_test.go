package config

import (
	"os"
	"strings"
	"testing"
)

func TestLoadAppliesEnvOverridesWhenConfigFileIsMissing(t *testing.T) {
	t.Setenv("V2_PLANE_LOCAL_ADMIN_PASSWORD", "from-env-admin")
	t.Setenv("V2_PLANE_DB_PASSWORD", "from-env-db")
	t.Setenv("V2_PLANE_LDAP_BIND_PASSWORD", "from-env-ldap")
	t.Setenv("V2_PLANE_SESSION_DURATION_HOURS", "24")

	cfg, err := Load(t.TempDir() + "/missing.yaml")
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	if cfg.Auth.LocalAdmin.Password != "from-env-admin" {
		t.Fatalf("expected local admin password override, got %q", cfg.Auth.LocalAdmin.Password)
	}
	if cfg.Database.Password != "from-env-db" {
		t.Fatalf("expected db password override, got %q", cfg.Database.Password)
	}
	if cfg.Auth.LDAP.BindPassword != "from-env-ldap" {
		t.Fatalf("expected ldap bind password override, got %q", cfg.Auth.LDAP.BindPassword)
	}
	if cfg.Auth.SessionDurationHours != 24 {
		t.Fatalf("expected session duration override, got %d", cfg.Auth.SessionDurationHours)
	}
}

func TestSaveHashesLocalAdminPassword(t *testing.T) {
	path := t.TempDir() + "/config.yaml"
	cfg := Default()
	cfg.Auth.LocalAdmin.Password = "AdminPassword-2026"

	if err := Save(path, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	saved, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if strings.TrimSpace(saved.Auth.LocalAdmin.Password) != "" {
		t.Fatalf("expected plaintext local admin password to be cleared, got %q", saved.Auth.LocalAdmin.Password)
	}
	if !strings.HasPrefix(saved.Auth.LocalAdmin.PasswordHash, "$2") {
		t.Fatalf("expected local admin password hash to be stored, got %q", saved.Auth.LocalAdmin.PasswordHash)
	}
}

func TestSaveEncryptsSecretsWhenMasterKeyPresent(t *testing.T) {
	t.Setenv("V2_PLANE_SECRET_KEY", "test-master-key")
	path := t.TempDir() + "/config.yaml"
	cfg := Default()
	cfg.Database.Password = "db-secret"
	cfg.Auth.LDAP.BindPassword = "ldap-secret"
	cfg.Auth.OIDC.ClientSecret = "oidc-secret"

	if err := Save(path, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config file: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "db-secret") || strings.Contains(text, "ldap-secret") || strings.Contains(text, "oidc-secret") {
		t.Fatalf("expected secrets to be encrypted in file, got %s", text)
	}
	if !strings.Contains(text, "password_encrypted:") || !strings.Contains(text, "bind_password_encrypted:") || !strings.Contains(text, "client_secret_encrypted:") {
		t.Fatalf("expected encrypted secret fields in file, got %s", text)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if loaded.Database.Password != "db-secret" || loaded.Auth.LDAP.BindPassword != "ldap-secret" || loaded.Auth.OIDC.ClientSecret != "oidc-secret" {
		t.Fatalf("expected encrypted secrets to decrypt on load, got %+v", loaded)
	}
}

func TestLoadForceEnablesLocalAdminFromEnv(t *testing.T) {
	path := t.TempDir() + "/config.yaml"
	content := []byte("auth:\n  local_admin_enabled: false\n")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("V2_PLANE_FORCE_LOCAL_ADMIN", "true")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if !cfg.Auth.LocalAdminEnabled {
		t.Fatal("expected local admin to be force enabled from env")
	}
}
