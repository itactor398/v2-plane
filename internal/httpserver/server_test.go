package httpserver

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"v2-plane/internal/config"
	"v2-plane/internal/modules/audit"
	"v2-plane/internal/modules/auth"
	"v2-plane/internal/modules/nodes"
	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/subscriptions"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"

	_ "modernc.org/sqlite"
)

func TestAuthAndPermissionSmokeFlow(t *testing.T) {
	handler := newSQLiteBackedHandler(t)

	loginPage := performRequest(t, handler, http.MethodGet, "/login", "", nil)
	if loginPage.Code != http.StatusOK {
		t.Fatalf("expected login page 200, got %d", loginPage.Code)
	}
	assertBodyContains(t, loginPage, "账号密码登录")
	assertBodyContains(t, loginPage, "SSO 登录")

	anonAdmin := performRequest(t, handler, http.MethodGet, "/admin/dashboard", "", nil)
	assertRedirect(t, anonAdmin, "/login")

	adminLogin := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	assertRedirect(t, adminLogin, "/admin/dashboard")
	adminCookie := firstCookie(t, adminLogin)

	adminWrongPassword := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"wrong"},
	}.Encode(), nil)
	assertRedirectPrefix(t, adminWrongPassword, "/login")

	aliceLogin := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"anything"},
	}.Encode(), nil)
	assertRedirect(t, aliceLogin, "/user")
	aliceCookie := firstCookie(t, aliceLogin)

	aliceAdmin := performRequest(t, handler, http.MethodGet, "/admin/dashboard", "", []*http.Cookie{aliceCookie})
	assertRedirect(t, aliceAdmin, "/user")

	contractorLogin := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"contractor"},
		"password": {"anything"},
	}.Encode(), nil)
	assertRedirectPrefix(t, contractorLogin, "/login")

	ssoLogin := performRequest(t, handler, http.MethodGet, "/callback/enterprise?email=alice@company.com", "", nil)
	assertRedirect(t, ssoLogin, "/user")

	createRule := performRequest(t, handler, http.MethodPost, "/admin/permissions/create", url.Values{
		"name":        {"Smoke Deny Alice"},
		"match_type":  {"用户"},
		"match_value": {"alice@company.com"},
		"policy":      {"拒绝登录"},
		"enabled":     {"true"},
		"selected_dn": {"OU=IT,OU=Employees,DC=company,DC=com"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, createRule, "/admin/permissions")

	aliceDenied := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"anything"},
	}.Encode(), nil)
	assertRedirectPrefix(t, aliceDenied, "/login")

	deleteRule := performRequest(t, handler, http.MethodPost, "/admin/permissions/delete", url.Values{
		"rule_id":     {"6"},
		"selected_dn": {"OU=IT,OU=Employees,DC=company,DC=com"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, deleteRule, "/admin/permissions")

	aliceRecovered := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"anything"},
	}.Encode(), nil)
	assertRedirect(t, aliceRecovered, "/user")

	settingsPage := performRequest(t, handler, http.MethodGet, "/admin/settings", "", []*http.Cookie{adminCookie})
	if settingsPage.Code != http.StatusOK {
		t.Fatalf("expected settings page 200, got %d", settingsPage.Code)
	}
	assertBodyContains(t, settingsPage, "LDAP 设置")
	assertBodyContains(t, settingsPage, "SSO 设置")
	assertBodyContains(t, settingsPage, "PostgreSQL 设置")
	assertBodyContains(t, settingsPage, "SQLite 文件")

	userPage := performRequest(t, handler, http.MethodGet, "/user", "", []*http.Cookie{aliceCookie})
	if userPage.Code != http.StatusOK {
		t.Fatalf("expected user page 200, got %d", userPage.Code)
	}
	assertBodyContains(t, userPage, "订阅中心")
	assertBodyContains(t, userPage, "可用节点")

	nodesPage := performRequest(t, handler, http.MethodGet, "/admin/nodes", "", []*http.Cookie{adminCookie})
	if nodesPage.Code != http.StatusOK {
		t.Fatalf("expected nodes page 200, got %d", nodesPage.Code)
	}
	assertBodyContains(t, nodesPage, "节点管理")

	createNode := performRequest(t, handler, http.MethodPost, "/admin/nodes/create", url.Values{
		"name":            {"Smoke HK Edge"},
		"group":           {"核心"},
		"region":          {"香港"},
		"protocol":        {"vless"},
		"class_label":     {"Lv.1"},
		"traffic_rate":    {"1.0"},
		"host":            {"hk-edge.example.com"},
		"port":            {"443"},
		"security":        {"reality"},
		"transport":       {"tcp"},
		"sni":             {"gateway.example.com"},
		"path":            {""},
		"host_header":     {""},
		"public_key":      {"pubkey-demo"},
		"short_id":        {"abcd1234"},
		"uuid":            {"uuid-demo"},
		"password":        {""},
		"cipher":          {""},
		"allow_insecure":  {"false"},
		"bandwidth_limit": {"8 TB"},
		"tags":            {"IEPL,IPv4"},
		"description":     {"smoke node"},
		"enabled":         {"true"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, createNode, "/admin/nodes")

	nodesPage = performRequest(t, handler, http.MethodGet, "/admin/nodes", "", []*http.Cookie{adminCookie})
	assertBodyContains(t, nodesPage, "hk-edge.example.com")

	subscriptionsPage := performRequest(t, handler, http.MethodGet, "/admin/subscriptions", "", []*http.Cookie{adminCookie})
	if subscriptionsPage.Code != http.StatusOK {
		t.Fatalf("expected subscriptions page 200, got %d", subscriptionsPage.Code)
	}
	assertBodyContains(t, subscriptionsPage, "客户端模板")

	createProfile := performRequest(t, handler, http.MethodPost, "/admin/subscriptions/create", url.Values{
		"name":             {"Smoke Clash Profile"},
		"client_type":      {"clash"},
		"description":      {"smoke test profile"},
		"rules":            {"默认规则\n企业内网直连"},
		"proxy_groups_raw": {"- name: 👉节点选择\n  type: select\n  proxies:\n    - '{{ALL_NODES}}'\n    - DIRECT"},
		"rules_raw":        {"- MATCH,👉节点选择"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, createProfile, "/admin/subscriptions")

	auditPage := performRequest(t, handler, http.MethodGet, "/admin/audit", "", []*http.Cookie{adminCookie})
	if auditPage.Code != http.StatusOK {
		t.Fatalf("expected audit page 200, got %d", auditPage.Code)
	}
	assertBodyContains(t, auditPage, "流量审计")
}

func newSQLiteBackedHandler(t *testing.T) http.Handler {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "control-plane.db")
	cfg := config.Default()
	cfg.Database.Enabled = true
	cfg.Database.Driver = "sqlite"
	cfg.Database.SQLitePath = dbPath
	cfgManager := config.NewManager(filepath.Join(t.TempDir(), "control-plane.yaml"), cfg)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	sqliteStore, err := storage.NewSQLiteStore(context.Background(), db)
	if err != nil {
		t.Fatalf("open sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	userService := users.NewService(sqliteStore)
	permissionService := permissions.NewService(sqliteStore)
	nodeService := nodes.NewService(sqliteStore)
	authService := auth.NewService(userService, permissionService)
	subscriptionService := subscriptions.NewService(sqliteStore, userService, nodeService)
	auditService := audit.NewService(sqliteStore)

	return New(cfgManager, authService, userService, permissionService, nodeService, subscriptionService, auditService)
}

func performRequest(t *testing.T, handler http.Handler, method, target, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func firstCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected response cookie")
	}
	return cookies[0]
}

func assertRedirect(t *testing.T, rec *httptest.ResponseRecorder, expected string) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("expected redirect %s, got status %d", expected, rec.Code)
	}
	if location := rec.Header().Get("Location"); location != expected {
		t.Fatalf("expected redirect to %s, got %s", expected, location)
	}
}

func assertRedirectPrefix(t *testing.T, rec *httptest.ResponseRecorder, expectedPrefix string) {
	t.Helper()
	if rec.Code != http.StatusFound {
		t.Fatalf("expected redirect prefix %s, got status %d", expectedPrefix, rec.Code)
	}
	if location := rec.Header().Get("Location"); !strings.HasPrefix(location, expectedPrefix) {
		t.Fatalf("expected redirect prefix %s, got %s", expectedPrefix, location)
	}
}

func assertBodyContains(t *testing.T, rec *httptest.ResponseRecorder, needle string) {
	t.Helper()
	if !strings.Contains(rec.Body.String(), needle) {
		t.Fatalf("expected body to contain %q, got %s", needle, rec.Body.String())
	}
}
