package httpserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"v2-plane/internal/config"
	"v2-plane/internal/modules/audit"
	"v2-plane/internal/modules/auth"
	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/subscriptions"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

func TestLoginAndSettingsPagesRender(t *testing.T) {
	store := storage.NewMemoryStore()
	cfgManager := config.NewManager("/tmp/control-plane.yaml", config.Default())
	userService := users.NewService(store)
	permissionService := permissions.NewService(store)
	authService := auth.NewService(userService, permissionService)
	subscriptionService := subscriptions.NewService(store)
	auditService := audit.NewService(store)
	handler := New(cfgManager, authService, userService, permissionService, subscriptionService, auditService)

	loginReq := httptest.NewRequest(http.MethodGet, "/login", nil)
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected login page 200, got %d", loginRec.Code)
	}
	if !strings.Contains(loginRec.Body.String(), "账号密码登录") {
		t.Fatalf("unexpected login page body: %s", loginRec.Body.String())
	}

	form := url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}
	authReq := httptest.NewRequest(http.MethodPost, "/login/ldap", strings.NewReader(form.Encode()))
	authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authRec := httptest.NewRecorder()
	handler.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusFound {
		t.Fatalf("expected login redirect, got %d", authRec.Code)
	}
	cookies := authRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after login")
	}

	settingsReq := httptest.NewRequest(http.MethodGet, "/admin/settings", nil)
	settingsReq.AddCookie(cookies[0])
	settingsRec := httptest.NewRecorder()
	handler.ServeHTTP(settingsRec, settingsReq)
	if settingsRec.Code != http.StatusOK {
		t.Fatalf("expected settings page 200, got %d", settingsRec.Code)
	}
	body := settingsRec.Body.String()
	if !strings.Contains(body, "PostgreSQL 设置") || !strings.Contains(body, "LDAP 设置") || !strings.Contains(body, "SSO 设置") {
		t.Fatalf("unexpected settings page body: %s", body)
	}
}
