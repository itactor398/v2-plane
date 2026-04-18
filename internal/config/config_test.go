package config

import "testing"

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
