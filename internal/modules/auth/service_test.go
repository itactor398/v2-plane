package auth

import (
	"net/http/httptest"
	"strings"
	"testing"

	"v2-plane/internal/config"
	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

func TestIssueSessionUsesServerSideTokenForLocalAdmin(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {})

	result, err := service.LoginLocal("admin", "admin")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "https://control.example.com/user", nil)
	service.IssueSession(recorder, request, result.Session)
	response := recorder.Result()
	cookies := response.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one cookie, got %d", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Value == "" {
		t.Fatal("expected non-empty session cookie")
	}
	if !cookie.Secure {
		t.Fatal("expected https-issued session cookie to be secure")
	}
	if strings.Contains(cookie.Value, "@local") || strings.Contains(cookie.Value, "|") {
		t.Fatalf("expected opaque session token, got %q", cookie.Value)
	}

	request = httptest.NewRequest("GET", "/user", nil)
	request.AddCookie(cookie)
	session, ok := service.Current(request)
	if !ok {
		t.Fatal("expected current session to resolve")
	}
	if session.Email != DefaultLocalAdminEmail || !session.IsAdmin || session.Provider != "local" {
		t.Fatalf("unexpected session %+v", session)
	}
}

func TestLoginPasswordFallsBackToLDAP(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.DemoDirectoryEnabled = true
	})

	result, err := service.LoginPassword("alice", "alice-directory")
	if err != nil {
		t.Fatalf("expected LDAP login to work, got %v", err)
	}
	if result.Session.Provider != "ldap" || result.Session.IsAdmin {
		t.Fatalf("unexpected LDAP session %+v", result.Session)
	}
}

func TestLoginPasswordRejectsWrongLDAPPassword(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.DemoDirectoryEnabled = true
	})

	if _, err := service.LoginPassword("alice", "wrong"); err == nil {
		t.Fatal("expected wrong LDAP password to fail")
	}
}

func TestLoginPasswordPrefersLocalAdminOnExactCredentials(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {})

	result, err := service.LoginPassword("admin", "admin")
	if err != nil {
		t.Fatalf("expected local admin login to work, got %v", err)
	}
	if result.Session.Provider != "local" || !result.Session.IsAdmin || result.Session.Email != DefaultLocalAdminEmail {
		t.Fatalf("unexpected local session %+v", result.Session)
	}
}

func TestLoginPasswordRejectsWrongLocalAdminPassword(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {})

	if _, err := service.LoginPassword("admin", "wrong"); err == nil {
		t.Fatal("expected local admin wrong password to fail")
	}
}

func TestLoginPasswordRejectsLocalAdminWhenDisabled(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.LocalAdminEnabled = false
	})

	if service.HasLocalAccount("admin") {
		t.Fatal("expected local admin account to be absent when disabled")
	}
	if _, err := service.LoginPassword("admin", "admin"); err == nil {
		t.Fatal("expected disabled local admin login to fail")
	}
}

func TestVerifyLocalAdminPassword(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.LocalAdminEnabled = false
	})

	if err := service.VerifyLocalAdminPassword("admin"); err != nil {
		t.Fatalf("expected old password validation to work even when local admin is disabled, got %v", err)
	}
	if err := service.VerifyLocalAdminPassword("wrong"); err == nil {
		t.Fatal("expected wrong old password to fail")
	}
}

func TestLoginOIDCStillWorks(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.DemoDirectoryEnabled = true
	})

	result, err := service.LoginOIDC("alice@example.com")
	if err != nil {
		t.Fatalf("expected OIDC login to work, got %v", err)
	}
	if result.Session.Provider != "oidc" || result.Session.IsAdmin {
		t.Fatalf("unexpected OIDC session %+v", result.Session)
	}
}

func TestCurrentReevaluatesPermissionRulesForLDAP(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.DemoDirectoryEnabled = true
	})

	result, err := service.LoginLDAP("admin", "admin-directory")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/admin/dashboard", nil)
	service.IssueSession(recorder, request, result.Session)
	cookie := recorder.Result().Cookies()[0]

	if err := service.permissions.Create("阻止管理员", "用户", "admin@example.com", "拒绝登录", true); err != nil {
		t.Fatalf("failed to create deny rule: %v", err)
	}
	rules := service.permissions.Rules()
	if len(rules) == 0 {
		t.Fatal("expected rules to exist")
	}
	orderedIDs := []int64{rules[len(rules)-1].ID}
	for i := 0; i < len(rules)-1; i++ {
		orderedIDs = append(orderedIDs, rules[i].ID)
	}
	if err := service.permissions.Reorder(orderedIDs); err != nil {
		t.Fatalf("reorder rules: %v", err)
	}

	request = httptest.NewRequest("GET", "/admin/dashboard", nil)
	request.AddCookie(cookie)
	if _, ok := service.Current(request); ok {
		t.Fatal("expected session to be invalid after deny rule was added")
	}
}

func TestSessionPersistsAcrossServiceRestart(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.DemoDirectoryEnabled = true
	})

	result, err := service.LoginLDAP("admin", "admin-directory")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/admin/dashboard", nil)
	service.IssueSession(recorder, request, result.Session)
	cookie := recorder.Result().Cookies()[0]

	restarted := newTestService(t, store, func(cfg *config.AuthConfig) {
		cfg.DemoDirectoryEnabled = true
	})

	request = httptest.NewRequest("GET", "/admin/dashboard", nil)
	request.AddCookie(cookie)
	session, ok := restarted.Current(request)
	if !ok {
		t.Fatal("expected session to survive service restart")
	}
	if session.Email != "admin@example.com" || session.Provider != "ldap" || !session.IsAdmin {
		t.Fatalf("unexpected restarted session %+v", session)
	}
}

func TestCurrentInvalidatesLocalAdminSessionWhenDisabled(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {})

	result, err := service.LoginLocal("admin", "admin")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/admin/dashboard", nil)
	service.IssueSession(recorder, request, result.Session)
	cookie := recorder.Result().Cookies()[0]

	cfg := config.Default().Auth
	cfg.LocalAdminEnabled = false
	service.UpdateConfig(cfg)

	request = httptest.NewRequest("GET", "/admin/dashboard", nil)
	request.AddCookie(cookie)
	if _, ok := service.Current(request); ok {
		t.Fatal("expected local admin session to be invalid after disabling local admin")
	}
}

func TestLoginLDAPRequiresDemoDirectory(t *testing.T) {
	store := storage.NewMemoryStore()
	service := newTestService(t, store, func(cfg *config.AuthConfig) {})

	if _, err := service.LoginLDAP("alice", "alice-directory"); err == nil {
		t.Fatal("expected login to fail when demo directory is disabled")
	}
}

func newTestService(t *testing.T, store storage.Store, configure func(*config.AuthConfig)) *Service {
	t.Helper()

	cfg := config.Default().Auth
	configure(&cfg)
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	service, err := NewService(cfg, store, userService, permissionService)
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}
	return service
}
