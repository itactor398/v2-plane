package auth

import (
	"net/http/httptest"
	"strings"
	"testing"

	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

func TestIssueSessionUsesServerSideTokenForLocalAdmin(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	service := NewService(userService, permissionService)

	result, err := service.LoginLocal("admin", "admin")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	recorder := httptest.NewRecorder()
	service.IssueSession(recorder, result.Session)
	response := recorder.Result()
	cookies := response.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one cookie, got %d", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Value == "" {
		t.Fatal("expected non-empty session cookie")
	}
	if strings.Contains(cookie.Value, "@local") || strings.Contains(cookie.Value, "|") {
		t.Fatalf("expected opaque session token, got %q", cookie.Value)
	}

	request := httptest.NewRequest("GET", "/user", nil)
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
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	service := NewService(userService, permissionService)

	result, err := service.LoginPassword("alice", "anything")
	if err != nil {
		t.Fatalf("expected LDAP login to work, got %v", err)
	}
	if result.Session.Provider != "ldap" || result.Session.IsAdmin {
		t.Fatalf("unexpected LDAP session %+v", result.Session)
	}
}

func TestLoginPasswordPrefersLocalAdminOnExactCredentials(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	service := NewService(userService, permissionService)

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
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	service := NewService(userService, permissionService)

	if _, err := service.LoginPassword("admin", "wrong"); err == nil {
		t.Fatal("expected local admin wrong password to fail")
	}
}

func TestLoginOIDCStillWorks(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	service := NewService(userService, permissionService)

	result, err := service.LoginOIDC("alice@company.com")
	if err != nil {
		t.Fatalf("expected OIDC login to work, got %v", err)
	}
	if result.Session.Provider != "oidc" || result.Session.IsAdmin {
		t.Fatalf("unexpected OIDC session %+v", result.Session)
	}
}

func TestCurrentReevaluatesPermissionRulesForLDAP(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	service := NewService(userService, permissionService)

	result, err := service.LoginLDAP("admin")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	recorder := httptest.NewRecorder()
	service.IssueSession(recorder, result.Session)
	cookie := recorder.Result().Cookies()[0]

	if err := permissionService.Create("阻止管理员", "用户", "admin@company.com", "拒绝登录", true); err != nil {
		t.Fatalf("failed to create deny rule: %v", err)
	}

	request := httptest.NewRequest("GET", "/admin/dashboard", nil)
	request.AddCookie(cookie)
	if _, ok := service.Current(request); ok {
		t.Fatal("expected session to be invalid after deny rule was added")
	}
}
