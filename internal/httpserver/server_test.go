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
	env := newSQLiteBackedEnv(t)
	handler := env.handler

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
	assertBodyContains(t, settingsPage, "审计设置")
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
	assertBodyContains(t, nodesPage, "AgentToken")
	assertBodyContains(t, nodesPage, "重置Token")

	createNode := performRequest(t, handler, http.MethodPost, "/admin/nodes/create", url.Values{
		"name":            {"Smoke HK Edge"},
		"group":           {"核心"},
		"region":          {"香港"},
		"protocol":        {"vmess"},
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
	assertBodyContains(t, auditPage, "用户审计")
	assertBodyContains(t, auditPage, "筛选条件")
	assertBodyContains(t, auditPage, "流量统计")

	searchUsersPage := performRequest(t, handler, http.MethodGet, "/admin/audit/users/search?q=alice", "", []*http.Cookie{adminCookie})
	if searchUsersPage.Code != http.StatusOK {
		t.Fatalf("expected audit user search 200, got %d", searchUsersPage.Code)
	}
	assertBodyContains(t, searchUsersPage, "alice@company.com")

	nodeToken := env.nodeService.ByID(1).AgentToken

	nodeConfigReq := httptest.NewRequest(http.MethodGet, "/api/node/config?token="+url.QueryEscape(nodeToken), nil)
	nodeConfigRec := httptest.NewRecorder()
	handler.ServeHTTP(nodeConfigRec, nodeConfigReq)
	if nodeConfigRec.Code != http.StatusOK {
		t.Fatalf("expected node config 200, got %d", nodeConfigRec.Code)
	}
	assertBodyContains(t, nodeConfigRec, "sh-01.edge.company.com")
	assertBodyContains(t, nodeConfigRec, "\"traffic_audit_enabled\":true")
	assertBodyContains(t, nodeConfigRec, "\"access_audit_enabled\":true")

	nodeUsersReq := httptest.NewRequest(http.MethodGet, "/api/node/users?token="+url.QueryEscape(nodeToken), nil)
	nodeUsersRec := httptest.NewRecorder()
	handler.ServeHTTP(nodeUsersRec, nodeUsersReq)
	if nodeUsersRec.Code != http.StatusOK {
		t.Fatalf("expected node users 200, got %d", nodeUsersRec.Code)
	}
	assertBodyContains(t, nodeUsersRec, "alice@company.com")

	heartbeatReq := httptest.NewRequest(http.MethodPost, "/api/node/heartbeat?token="+url.QueryEscape(nodeToken), nil)
	heartbeatRec := httptest.NewRecorder()
	handler.ServeHTTP(heartbeatRec, heartbeatReq)
	if heartbeatRec.Code != http.StatusOK {
		t.Fatalf("expected heartbeat 200, got %d", heartbeatRec.Code)
	}

	onlineReq := httptest.NewRequest(http.MethodPost, "/api/node/online?token="+url.QueryEscape(nodeToken), strings.NewReader(`{"online_users":42}`))
	onlineReq.Header.Set("Content-Type", "application/json")
	onlineRec := httptest.NewRecorder()
	handler.ServeHTTP(onlineRec, onlineReq)
	if onlineRec.Code != http.StatusOK {
		t.Fatalf("expected online report 200, got %d", onlineRec.Code)
	}

	trafficReq := httptest.NewRequest(http.MethodPost, "/api/node/traffic?token="+url.QueryEscape(nodeToken), strings.NewReader(`{"records":[{"user_email":"alice@company.com","upload_mb":12,"download_mb":34,"source_ip":"1.1.1.1","location":"Tokyo"}]}`))
	trafficReq.Header.Set("Content-Type", "application/json")
	trafficRec := httptest.NewRecorder()
	handler.ServeHTTP(trafficRec, trafficReq)
	if trafficRec.Code != http.StatusOK {
		t.Fatalf("expected traffic report 200, got %d", trafficRec.Code)
	}
	if env.nodeService.ByID(1).BandwidthUsed != "46 MB" {
		t.Fatalf("expected node bandwidth usage to update, got %+v", env.nodeService.ByID(1))
	}

	disableTrafficAudit := performRequest(t, handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":         {"audit"},
		"traffic_enabled": {"false"},
		"access_enabled":  {"true"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, disableTrafficAudit, "/admin/settings")

	trafficReq = httptest.NewRequest(http.MethodPost, "/api/node/traffic?token="+url.QueryEscape(nodeToken), strings.NewReader(`{"records":[{"user_email":"alice@company.com","upload_mb":20,"download_mb":40,"source_ip":"1.1.1.1","location":"Tokyo"}]}`))
	trafficReq.Header.Set("Content-Type", "application/json")
	trafficRec = httptest.NewRecorder()
	handler.ServeHTTP(trafficRec, trafficReq)
	if trafficRec.Code != http.StatusOK {
		t.Fatalf("expected disabled traffic audit report 200, got %d", trafficRec.Code)
	}
	if env.nodeService.ByID(1).BandwidthUsed != "46 MB" {
		t.Fatalf("expected node bandwidth usage to stay unchanged when traffic audit disabled, got %+v", env.nodeService.ByID(1))
	}
	if got := len(env.auditService.RecentTraffic(0)); got != 5 {
		t.Fatalf("expected traffic record count to stay 5 when traffic audit disabled, got %d", got)
	}

	disableAccessAudit := performRequest(t, handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":         {"audit"},
		"traffic_enabled": {"true"},
		"access_enabled":  {"false"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, disableAccessAudit, "/admin/settings")

	nodeConfigRec = httptest.NewRecorder()
	nodeConfigReq = httptest.NewRequest(http.MethodGet, "/api/node/config?token="+url.QueryEscape(nodeToken), nil)
	handler.ServeHTTP(nodeConfigRec, nodeConfigReq)
	if nodeConfigRec.Code != http.StatusOK {
		t.Fatalf("expected node config 200 after audit toggle, got %d", nodeConfigRec.Code)
	}
	assertBodyContains(t, nodeConfigRec, "\"traffic_audit_enabled\":true")
	assertBodyContains(t, nodeConfigRec, "\"access_audit_enabled\":false")

	onlineIPsReq := httptest.NewRequest(http.MethodPost, "/api/node/online-ips?token="+url.QueryEscape(nodeToken), strings.NewReader(`{"sessions":[{"user_email":"alice@company.com","source_ip":"1.1.1.1","last_seen_at":"2026-04-17 20:00:00","location":"Tokyo"}]}`))
	onlineIPsReq.Header.Set("Content-Type", "application/json")
	onlineIPsRec := httptest.NewRecorder()
	handler.ServeHTTP(onlineIPsRec, onlineIPsReq)
	if onlineIPsRec.Code != http.StatusOK {
		t.Fatalf("expected online ip report 200, got %d", onlineIPsRec.Code)
	}

	nodeAuditReq := httptest.NewRequest(http.MethodPost, "/api/node/audit?token="+url.QueryEscape(nodeToken), strings.NewReader(`{"events":[{"level":"info","event_type":"runtime.reload","message":"xray config reloaded","detail":"sync once completed"}]}`))
	nodeAuditReq.Header.Set("Content-Type", "application/json")
	nodeAuditRec := httptest.NewRecorder()
	handler.ServeHTTP(nodeAuditRec, nodeAuditReq)
	if nodeAuditRec.Code != http.StatusOK {
		t.Fatalf("expected node audit report 200, got %d", nodeAuditRec.Code)
	}

	accessReq := httptest.NewRequest(http.MethodPost, "/api/node/access?token="+url.QueryEscape(nodeToken), strings.NewReader(`{"records":[{"user_email":"alice@company.com","source_ip":"1.1.1.1","target":"tcp:chat.openai.com:443","target_host":"chat.openai.com","target_port":"443","network":"tcp","status":"accepted","detour":"inbound-main >> direct","occurred_at":"2026-04-17 20:01:02"},{"user_email":"alice@company.com","source_ip":"1.1.1.1","target":"udp:8.8.8.8:53","target_ip":"8.8.8.8","target_port":"53","network":"udp","status":"accepted","detour":"inbound-main >> direct","occurred_at":"2026-04-17 20:01:03"}]}`))
	accessReq.Header.Set("Content-Type", "application/json")
	accessRec := httptest.NewRecorder()
	handler.ServeHTTP(accessRec, accessReq)
	if accessRec.Code != http.StatusOK {
		t.Fatalf("expected access report 200, got %d", accessRec.Code)
	}
	if got := len(env.auditService.RecentAccessRecords(0)); got != 2 {
		t.Fatalf("expected access record count to stay 2 when access audit disabled, got %d", got)
	}

	auditPage = performRequest(t, handler, http.MethodGet, "/admin/audit", "", []*http.Cookie{adminCookie})
	if auditPage.Code != http.StatusOK {
		t.Fatalf("expected audit page 200 after node reports, got %d", auditPage.Code)
	}
	assertBodyContains(t, auditPage, "流量统计")
	assertBodyContains(t, auditPage, "46 MB")

	accessAuditPage := performRequest(t, handler, http.MethodGet, "/admin/audit?view=access", "", []*http.Cookie{adminCookie})
	if accessAuditPage.Code != http.StatusOK {
		t.Fatalf("expected access audit page 200 after node reports, got %d", accessAuditPage.Code)
	}
	assertBodyContains(t, accessAuditPage, "域名访问记录")
	assertBodyContains(t, accessAuditPage, "chat.openai.com")
	assertBodyContains(t, accessAuditPage, "外部目标 IP")

	ipOnlyAuditPage := performRequest(t, handler, http.MethodGet, "/admin/audit?view=access&target_kind=ip", "", []*http.Cookie{adminCookie})
	if ipOnlyAuditPage.Code != http.StatusOK {
		t.Fatalf("expected ip-only access audit page 200, got %d", ipOnlyAuditPage.Code)
	}
	assertBodyContains(t, ipOnlyAuditPage, "仅 IP")
	assertBodyContains(t, ipOnlyAuditPage, "8.8.8.8")

	domainOnlyAuditPage := performRequest(t, handler, http.MethodGet, "/admin/audit?view=access&target_kind=domain", "", []*http.Cookie{adminCookie})
	if domainOnlyAuditPage.Code != http.StatusOK {
		t.Fatalf("expected domain-only access audit page 200, got %d", domainOnlyAuditPage.Code)
	}
	assertBodyContains(t, domainOnlyAuditPage, "仅域名")
	assertBodyContains(t, domainOnlyAuditPage, "chat.openai.com")

	searchAuditPage := performRequest(t, handler, http.MethodGet, "/admin/audit?view=access&q=8.8.8.8", "", []*http.Cookie{adminCookie})
	if searchAuditPage.Code != http.StatusOK {
		t.Fatalf("expected searched access audit page 200, got %d", searchAuditPage.Code)
	}
	assertBodyContains(t, searchAuditPage, "8.8.8.8")
	assertBodyContains(t, searchAuditPage, "搜索当前结果")

	pagedAuditPage := performRequest(t, handler, http.MethodGet, "/admin/audit?view=access&page=2&page_size=50", "", []*http.Cookie{adminCookie})
	if pagedAuditPage.Code != http.StatusOK {
		t.Fatalf("expected paged access audit page 200, got %d", pagedAuditPage.Code)
	}
	assertBodyContains(t, pagedAuditPage, "每页")
	assertBodyContains(t, pagedAuditPage, "跳到")
}

type testEnv struct {
	handler      http.Handler
	nodeService  *nodes.Service
	auditService *audit.Service
}

func newSQLiteBackedHandler(t *testing.T) http.Handler {
	return newSQLiteBackedEnv(t).handler
}

func newSQLiteBackedEnv(t *testing.T) testEnv {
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

	return testEnv{
		handler:      New(cfgManager, authService, userService, permissionService, nodeService, subscriptionService, auditService),
		nodeService:  nodeService,
		auditService: auditService,
	}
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
