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
	"time"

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
		"password": {"alice-directory"},
	}.Encode(), nil)
	assertRedirect(t, aliceLogin, "/user")
	aliceCookie := firstCookie(t, aliceLogin)

	aliceAdmin := performRequest(t, handler, http.MethodGet, "/admin/dashboard", "", []*http.Cookie{aliceCookie})
	assertRedirect(t, aliceAdmin, "/user")

	contractorLogin := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"contractor"},
		"password": {"contractor-directory"},
	}.Encode(), nil)
	assertRedirectPrefix(t, contractorLogin, "/login")

	ssoPage := performRequest(t, handler, http.MethodGet, "/login/sso/enterprise", "", nil)
	if ssoPage.Code != http.StatusOK {
		t.Fatalf("expected sso page 200, got %d", ssoPage.Code)
	}
	ssoStateCookie := cookieByName(t, ssoPage, "ecp_oidc_state")
	ssoLogin := performRequest(t, handler, http.MethodGet, "/callback/enterprise?email=alice@example.com&state="+url.QueryEscape(ssoStateCookie.Value), "", []*http.Cookie{ssoStateCookie})
	assertRedirect(t, ssoLogin, "/user")

	createRule := performRequest(t, handler, http.MethodPost, "/admin/permissions/create", url.Values{
		"name":        {"Smoke Deny Alice"},
		"match_type":  {"用户"},
		"match_value": {"alice@example.com"},
		"policy":      {"拒绝登录"},
		"enabled":     {"true"},
		"selected_dn": {"OU=IT,OU=Employees,DC=example,DC=com"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, createRule, "/admin/permissions")

	reorderRules := performRequest(t, handler, http.MethodPost, "/admin/permissions/reorder", url.Values{
		"rule_ids": {"6,1,2,3,4,5"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, reorderRules, "/admin/permissions")

	aliceDenied := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"alice-directory"},
	}.Encode(), nil)
	assertRedirectPrefix(t, aliceDenied, "/login")

	deleteRule := performRequest(t, handler, http.MethodPost, "/admin/permissions/delete", url.Values{
		"rule_id":     {"6"},
		"selected_dn": {"OU=IT,OU=Employees,DC=example,DC=com"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, deleteRule, "/admin/permissions")

	aliceRecovered := performRequest(t, handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"alice-directory"},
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
	assertBodyContains(t, userPage, "获取订阅")
	assertBodyContains(t, userPage, "点击复制")
	assertBodyContains(t, userPage, "document.execCommand('copy')")
	assertBodyContains(t, userPage, "在线数量")
	assertBodyNotContains(t, userPage, "可用节点")
	assertBodyNotContains(t, userPage, "tab-universal")

	nodesPage := performRequest(t, handler, http.MethodGet, "/admin/nodes", "", []*http.Cookie{adminCookie})
	if nodesPage.Code != http.StatusOK {
		t.Fatalf("expected nodes page 200, got %d", nodesPage.Code)
	}
	assertBodyContains(t, nodesPage, "节点管理")
	assertBodyContains(t, nodesPage, "AgentToken")
	assertBodyContains(t, nodesPage, "重置Token")
	assertBodyContains(t, nodesPage, "document.execCommand('copy')")

	createNode := performRequest(t, handler, http.MethodPost, "/admin/nodes/create", url.Values{
		"name":            {"Smoke HK Edge"},
		"group":           {"核心"},
		"region":          {"Frankfurt"},
		"protocol":        {"vmess"},
		"class_label":     {"Lv.1"},
		"traffic_rate":    {"1.0"},
		"host":            {"hk-edge.example.com"},
		"port":            {"443"},
		"security":        {"reality"},
		"transport":       {"tcp"},
		"sni":             {"ingress.example.com"},
		"path":            {""},
		"host_header":     {""},
		"public_key":      {"pubkey-demo"},
		"short_id":        {"abcd1234"},
		"uuid":            {"uuid-demo"},
		"password":        {""},
		"cipher":          {""},
		"allow_insecure":  {"false"},
		"bandwidth_limit": {"8 TB"},
		"tags":            {"demo,ipv4"},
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
	assertBodyContains(t, subscriptionsPage, "新增模板")
	assertBodyContains(t, subscriptionsPage, "客户端类型")

	createProfile := performRequest(t, handler, http.MethodPost, "/admin/subscriptions/create", url.Values{
		"name":             {"Smoke Clash Profile"},
		"client_type":      {"clash"},
		"description":      {"smoke test profile"},
		"rules":            {"默认规则\n示例私有域名直连"},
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
	assertBodyContains(t, searchUsersPage, "alice@example.com")

	nodeToken := env.nodeService.ByID(1).AgentToken

	queryTokenReq := httptest.NewRequest(http.MethodGet, "/api/node/config?token="+url.QueryEscape(nodeToken), nil)
	queryTokenRec := httptest.NewRecorder()
	handler.ServeHTTP(queryTokenRec, queryTokenReq)
	if queryTokenRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected query token auth to be rejected, got %d", queryTokenRec.Code)
	}

	nodeConfigReq := httptest.NewRequest(http.MethodGet, "/api/node/config", nil)
	nodeConfigReq.Header.Set("Authorization", "Bearer "+nodeToken)
	nodeConfigRec := httptest.NewRecorder()
	handler.ServeHTTP(nodeConfigRec, nodeConfigReq)
	if nodeConfigRec.Code != http.StatusOK {
		t.Fatalf("expected node config 200, got %d", nodeConfigRec.Code)
	}
	assertBodyContains(t, nodeConfigRec, "tokyo-01.edge.example.com")
	assertBodyContains(t, nodeConfigRec, "\"traffic_audit_enabled\":true")
	assertBodyContains(t, nodeConfigRec, "\"access_audit_enabled\":true")

	nodeUsersReq := httptest.NewRequest(http.MethodGet, "/api/node/users", nil)
	nodeUsersReq.Header.Set("Authorization", "Bearer "+nodeToken)
	nodeUsersRec := httptest.NewRecorder()
	handler.ServeHTTP(nodeUsersRec, nodeUsersReq)
	if nodeUsersRec.Code != http.StatusOK {
		t.Fatalf("expected node users 200, got %d", nodeUsersRec.Code)
	}
	assertBodyContains(t, nodeUsersRec, "alice@example.com")

	heartbeatReq := httptest.NewRequest(http.MethodPost, "/api/node/heartbeat", nil)
	heartbeatReq.Header.Set("Authorization", "Bearer "+nodeToken)
	heartbeatRec := httptest.NewRecorder()
	handler.ServeHTTP(heartbeatRec, heartbeatReq)
	if heartbeatRec.Code != http.StatusOK {
		t.Fatalf("expected heartbeat 200, got %d", heartbeatRec.Code)
	}

	onlineReq := httptest.NewRequest(http.MethodPost, "/api/node/online", strings.NewReader(`{"online_users":42}`))
	onlineReq.Header.Set("Authorization", "Bearer "+nodeToken)
	onlineReq.Header.Set("Content-Type", "application/json")
	onlineRec := httptest.NewRecorder()
	handler.ServeHTTP(onlineRec, onlineReq)
	if onlineRec.Code != http.StatusOK {
		t.Fatalf("expected online report 200, got %d", onlineRec.Code)
	}

	trafficReq := httptest.NewRequest(http.MethodPost, "/api/node/traffic", strings.NewReader(`{"records":[{"user_email":"alice@example.com","upload_mb":12,"download_mb":34,"source_ip":"1.1.1.1","location":"Tokyo"}]}`))
	trafficReq.Header.Set("Authorization", "Bearer "+nodeToken)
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

	trafficReq = httptest.NewRequest(http.MethodPost, "/api/node/traffic", strings.NewReader(`{"records":[{"user_email":"alice@example.com","upload_mb":20,"download_mb":40,"source_ip":"1.1.1.1","location":"Tokyo"}]}`))
	trafficReq.Header.Set("Authorization", "Bearer "+nodeToken)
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
	nodeConfigReq = httptest.NewRequest(http.MethodGet, "/api/node/config", nil)
	nodeConfigReq.Header.Set("Authorization", "Bearer "+nodeToken)
	handler.ServeHTTP(nodeConfigRec, nodeConfigReq)
	if nodeConfigRec.Code != http.StatusOK {
		t.Fatalf("expected node config 200 after audit toggle, got %d", nodeConfigRec.Code)
	}
	assertBodyContains(t, nodeConfigRec, "\"traffic_audit_enabled\":true")
	assertBodyContains(t, nodeConfigRec, "\"access_audit_enabled\":false")

	onlineIPsReq := httptest.NewRequest(http.MethodPost, "/api/node/online-ips", strings.NewReader(`{"sessions":[{"user_email":"alice@example.com","source_ip":"1.1.1.1","last_seen_at":"2026-04-17 20:00:00","location":"Tokyo"}]}`))
	onlineIPsReq.Header.Set("Authorization", "Bearer "+nodeToken)
	onlineIPsReq.Header.Set("Content-Type", "application/json")
	onlineIPsRec := httptest.NewRecorder()
	handler.ServeHTTP(onlineIPsRec, onlineIPsReq)
	if onlineIPsRec.Code != http.StatusOK {
		t.Fatalf("expected online ip report 200, got %d", onlineIPsRec.Code)
	}

	nodeAuditReq := httptest.NewRequest(http.MethodPost, "/api/node/audit", strings.NewReader(`{"events":[{"level":"info","event_type":"runtime.reload","message":"xray config reloaded","detail":"sync once completed"}]}`))
	nodeAuditReq.Header.Set("Authorization", "Bearer "+nodeToken)
	nodeAuditReq.Header.Set("Content-Type", "application/json")
	nodeAuditRec := httptest.NewRecorder()
	handler.ServeHTTP(nodeAuditRec, nodeAuditReq)
	if nodeAuditRec.Code != http.StatusOK {
		t.Fatalf("expected node audit report 200, got %d", nodeAuditRec.Code)
	}

	accessReq := httptest.NewRequest(http.MethodPost, "/api/node/access", strings.NewReader(`{"records":[{"user_email":"alice@example.com","source_ip":"1.1.1.1","target":"tcp:chat.openai.com:443","target_host":"chat.openai.com","target_port":"443","network":"tcp","status":"accepted","detour":"inbound-main >> direct","occurred_at":"2026/04/17 20:01:02.000001"},{"user_email":"alice@example.com","source_ip":"1.1.1.1","target":"udp:8.8.8.8:53","target_ip":"8.8.8.8","target_port":"53","network":"udp","status":"accepted","detour":"inbound-main >> direct","occurred_at":"2026/04/17 20:01:03.000001"}]}`))
	accessReq.Header.Set("Authorization", "Bearer "+nodeToken)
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

func TestFormatTrafficSize(t *testing.T) {
	cases := []struct {
		name  string
		input float64
		want  string
	}{
		{name: "zero", input: 0, want: "0 KB"},
		{name: "small", input: 0.25, want: "256 KB"},
		{name: "round kb", input: 0.5, want: "512 KB"},
		{name: "one mb", input: 1, want: "1 MB"},
		{name: "large", input: 12.4, want: "12 MB"},
		{name: "gigabytes", input: 1536, want: "1.5 GB"},
		{name: "terabytes", input: 1572864, want: "1.5 TB"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatTrafficSize(tc.input); got != tc.want {
				t.Fatalf("formatTrafficSize(%v) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestBootstrapLoginDefaultsToLocalAdminOnly(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	loginPage := performRequest(t, env.handler, http.MethodGet, "/login", "", nil)
	if loginPage.Code != http.StatusOK {
		t.Fatalf("expected login page 200, got %d", loginPage.Code)
	}
	assertBodyNotContains(t, loginPage, "/login/sso/enterprise")

	ssoPage := performRequest(t, env.handler, http.MethodGet, "/login/sso/enterprise", "", nil)
	assertRedirectPrefix(t, ssoPage, "/login?")

	localAdminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	assertRedirect(t, localAdminLogin, "/admin/dashboard")

	ldapLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"alice-directory"},
	}.Encode(), nil)
	assertRedirectPrefix(t, ldapLogin, "/login?")
}

func TestAuthSettingsDriveLoginAvailabilityImmediately(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.DemoDirectoryEnabled = true
	env := newSQLiteBackedEnvWithConfig(t, cfg)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	enableLDAP := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":            {"ldap"},
		"enabled":            {"true"},
		"ldap_host":          {"ad.example.com:636"},
		"ldap_base_dn":       {"OU=Employees,DC=example,DC=com"},
		"ldap_bind_dn":       {"CN=svc_v2_plane,OU=Service Accounts,DC=example,DC=com"},
		"ldap_bind_password": {"demo-bind-password"},
		"ldap_login_field":   {"sAMAccountName"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, enableLDAP, "/admin/settings?")
	if location := enableLDAP.Header().Get("Location"); !strings.Contains(location, "notice=") {
		t.Fatalf("expected ldap save notice, got %s", location)
	}

	aliceLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"alice-directory"},
	}.Encode(), nil)
	assertRedirect(t, aliceLogin, "/user")

	enableOIDC := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":            {"oidc"},
		"enabled":            {"true"},
		"oidc_issuer":        {"https://sso.example.com"},
		"oidc_client_id":     {"v2-plane"},
		"oidc_client_secret": {"demo-oidc-secret"},
		"oidc_redirect_uri":  {"https://panel.example.com/_auth/callback/enterprise"},
		"oidc_email_claim":   {"email"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, enableOIDC, "/admin/settings?")

	loginPage := performRequest(t, env.handler, http.MethodGet, "/login", "", nil)
	assertBodyContains(t, loginPage, "/login/sso/enterprise")

	ssoPage := performRequest(t, env.handler, http.MethodGet, "/login/sso/enterprise", "", nil)
	if ssoPage.Code != http.StatusOK {
		t.Fatalf("expected sso page 200 after enabling oidc, got %d", ssoPage.Code)
	}
}

func TestAuthSettingsRejectIncompleteEnable(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	enableLDAP := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":            {"ldap"},
		"enabled":            {"true"},
		"ldap_host":          {""},
		"ldap_base_dn":       {"OU=Employees,DC=example,DC=com"},
		"ldap_bind_dn":       {"CN=svc_v2_plane,OU=Service Accounts,DC=example,DC=com"},
		"ldap_bind_password": {"demo-bind-password"},
		"ldap_login_field":   {"sAMAccountName"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, enableLDAP, "/admin/settings?error=")

	aliceLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"alice"},
		"password": {"alice-directory"},
	}.Encode(), nil)
	assertRedirectPrefix(t, aliceLogin, "/login?")

	enableOIDC := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":            {"oidc"},
		"enabled":            {"true"},
		"oidc_issuer":        {""},
		"oidc_client_id":     {"v2-plane"},
		"oidc_client_secret": {"demo-oidc-secret"},
		"oidc_redirect_uri":  {"https://panel.example.com/_auth/callback/enterprise"},
		"oidc_email_claim":   {"email"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, enableOIDC, "/admin/settings?error=")

	loginPage := performRequest(t, env.handler, http.MethodGet, "/login", "", nil)
	assertBodyNotContains(t, loginPage, "/login/sso/enterprise")
}

func TestLDAPConnectivityTestFromSettings(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	previousConnectivityTest := ldapConnectivityTest
	ldapConnectivityTest = func(_ config.AuthConfig) error {
		return nil
	}
	defer func() {
		ldapConnectivityTest = previousConnectivityTest
	}()

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	settingsPage := performRequest(t, env.handler, http.MethodGet, "/admin/settings", "", []*http.Cookie{adminCookie})
	assertBodyContains(t, settingsPage, "/admin/settings/test-ldap")

	testConn := performRequest(t, env.handler, http.MethodPost, "/admin/settings/test-ldap", url.Values{
		"section":            {"ldap"},
		"ldap_host":          {"ad.example.com:636"},
		"ldap_base_dn":       {"OU=Employees,DC=example,DC=com"},
		"ldap_bind_dn":       {"CN=svc_v2_plane,OU=Service Accounts,DC=example,DC=com"},
		"ldap_bind_password": {"demo-bind-password"},
		"ldap_login_field":   {"sAMAccountName"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, testConn, "/admin/settings?")
	if location := testConn.Header().Get("Location"); !strings.Contains(location, "notice=") {
		t.Fatalf("expected ldap test notice, got %s", location)
	}
}

func TestSettingsPageDoesNotRenderSensitiveValues(t *testing.T) {
	env := newSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	settingsPage := performRequest(t, env.handler, http.MethodGet, "/admin/settings", "", []*http.Cookie{adminCookie})
	if settingsPage.Code != http.StatusOK {
		t.Fatalf("expected settings page 200, got %d", settingsPage.Code)
	}

	assertBodyNotContains(t, settingsPage, "demo-bind-password")
	assertBodyNotContains(t, settingsPage, "demo-oidc-secret")
	assertBodyNotContains(t, settingsPage, "demo-db-password")
	assertBodyContains(t, settingsPage, "留空保持不变")
	assertBodyContains(t, settingsPage, "本地管理员")
	assertBodyContains(t, settingsPage, "修改密码")
	assertBodyContains(t, settingsPage, "local_admin_old_password")
	assertBodyNotContains(t, settingsPage, "管理员邮箱")
}

func TestSettingsSaveKeepsExistingSecretsWhenSubmittedBlank(t *testing.T) {
	env := newSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	saveLDAP := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":                   {"ldap"},
		"enabled":                   {"true"},
		"ldap_host":                 {"ad.example.com:636"},
		"ldap_base_dn":              {"OU=Employees,DC=example,DC=com"},
		"ldap_bind_dn":              {"CN=svc_v2_plane,OU=Service Accounts,DC=example,DC=com"},
		"ldap_bind_password":        {""},
		"ldap_login_field":          {"sAMAccountName"},
		"ldap_user_name_field":      {"displayName"},
		"ldap_email_field":          {"mail"},
		"ldap_group_field":          {"memberOf"},
		"ldap_user_filter":          {"(&(objectClass=user)(sAMAccountName={login}))"},
		"ldap_starttls":             {"false"},
		"ldap_insecure_skip_verify": {"false"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, saveLDAP, "/admin/settings?")

	saveOIDC := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":                   {"oidc"},
		"enabled":                   {"true"},
		"oidc_issuer":               {"https://sso.example.com"},
		"oidc_client_id":            {"v2-plane"},
		"oidc_client_secret":        {""},
		"oidc_redirect_uri":         {"https://panel.example.com/_auth/callback/enterprise"},
		"oidc_email_claim":          {"email"},
		"oidc_user_name_claim":      {"preferred_username"},
		"oidc_groups_claim":         {"groups"},
		"oidc_scopes":               {"openid profile email"},
		"oidc_insecure_skip_verify": {"false"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, saveOIDC, "/admin/settings?")

	saveDB := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":        {"database"},
		"enabled":        {"true"},
		"db_driver":      {"sqlite"},
		"db_sqlite_path": {env.cfgManager.Current().Database.SQLitePath},
		"db_host":        {"127.0.0.1"},
		"db_name":        {"enterprise_control_plane"},
		"db_user":        {"control_plane"},
		"db_password":    {""},
		"db_sslmode":     {"disable"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, saveDB, "/admin/settings?")

	cfg := env.cfgManager.Current()
	if cfg.Auth.LDAP.BindPassword != "demo-bind-password" {
		t.Fatalf("expected ldap bind password to be preserved, got %q", cfg.Auth.LDAP.BindPassword)
	}
	if cfg.Auth.OIDC.ClientSecret != "demo-oidc-secret" {
		t.Fatalf("expected oidc client secret to be preserved, got %q", cfg.Auth.OIDC.ClientSecret)
	}
	if cfg.Database.Password != "demo-db-password" {
		t.Fatalf("expected db password to be preserved, got %q", cfg.Database.Password)
	}
}

func TestLocalAdminSettingsRequireExternalAuthToDisable(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	disableLocalAdmin := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section": {"local_admin"},
		"enabled": {"false"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, disableLocalAdmin, "/admin/settings?error=")

	if !env.cfgManager.Current().Auth.LocalAdminEnabled {
		t.Fatal("expected local admin to remain enabled when no external auth is active")
	}
}

func TestLocalAdminPasswordChangeTakesEffectImmediately(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	changePassword := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"local_admin_old_password":     {"admin"},
		"section":                      {"local_admin_password"},
		"local_admin_password":         {"AdminPassword-2026"},
		"local_admin_password_confirm": {"AdminPassword-2026"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, changePassword, "/admin/settings?")

	oldPasswordLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	assertRedirectPrefix(t, oldPasswordLogin, "/login?")

	newPasswordLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"AdminPassword-2026"},
	}.Encode(), nil)
	assertRedirect(t, newPasswordLogin, "/admin/dashboard")
}

func TestLocalAdminPasswordChangeRequiresCorrectOldPassword(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	changePassword := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":                      {"local_admin_password"},
		"local_admin_old_password":     {"wrong"},
		"local_admin_password":         {"AdminPassword-2026"},
		"local_admin_password_confirm": {"AdminPassword-2026"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, changePassword, "/admin/settings?error=")

	oldPasswordLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	assertRedirect(t, oldPasswordLogin, "/admin/dashboard")
}

func TestDisablingLocalAdminFallsBackToSSOOnlyLogin(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.OIDCEnabled = true
	cfg.Auth.OIDC.Issuer = "https://sso.example.com"
	cfg.Auth.OIDC.ClientID = "v2-plane"
	cfg.Auth.OIDC.ClientSecret = "demo-oidc-secret"
	cfg.Auth.OIDC.RedirectURI = "https://panel.example.com/_auth/callback/enterprise"
	cfg.Auth.OIDC.EmailClaim = "email"
	env := newSQLiteBackedEnvWithConfig(t, cfg)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	disableLocalAdmin := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section": {"local_admin"},
		"enabled": {"false"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, disableLocalAdmin, "/login?")

	loginPage := performRequest(t, env.handler, http.MethodGet, "/login", "", nil)
	if loginPage.Code != http.StatusOK {
		t.Fatalf("expected login page 200, got %d", loginPage.Code)
	}
	assertBodyContains(t, loginPage, "前往 SSO 登录")
	assertBodyNotContains(t, loginPage, "账号密码登录")
}

func TestForcedLocalAdminEnvBlocksSettingsMutation(t *testing.T) {
	t.Setenv("V2_PLANE_FORCE_LOCAL_ADMIN", "true")
	t.Setenv("V2_PLANE_LOCAL_ADMIN_PASSWORD", "EmergencyReset-2026")
	env := newBootstrapSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	settingsPage := performRequest(t, env.handler, http.MethodGet, "/admin/settings", "", []*http.Cookie{adminCookie})
	assertBodyContains(t, settingsPage, "修改密码")

	disableLocalAdmin := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section": {"local_admin"},
		"enabled": {"false"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, disableLocalAdmin, "/admin/settings?error=")

	changePassword := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":                      {"local_admin_password"},
		"local_admin_old_password":     {"EmergencyReset-2026"},
		"local_admin_password":         {"AdminPassword-2026"},
		"local_admin_password_confirm": {"AdminPassword-2026"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, changePassword, "/admin/settings?error=")
}

func TestAuditSettingsSaveRetentionValuesImmediately(t *testing.T) {
	env := newSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	saveAudit := performRequest(t, env.handler, http.MethodPost, "/admin/settings/save", url.Values{
		"section":                       {"audit"},
		"traffic_enabled":               {"true"},
		"access_enabled":                {"true"},
		"log_retention_days":            {"120"},
		"traffic_retention_days":        {"45"},
		"online_session_retention_days": {"5"},
		"node_event_retention_days":     {"21"},
		"access_retention_days":         {"14"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, saveAudit, "/admin/settings")

	cfg := env.cfgManager.Current()
	if cfg.Audit.LogRetentionDays != 120 {
		t.Fatalf("expected log retention 120, got %d", cfg.Audit.LogRetentionDays)
	}
	if cfg.Audit.TrafficRetentionDays != 45 {
		t.Fatalf("expected traffic retention 45, got %d", cfg.Audit.TrafficRetentionDays)
	}
	if cfg.Audit.OnlineSessionRetentionDays != 5 {
		t.Fatalf("expected online session retention 5, got %d", cfg.Audit.OnlineSessionRetentionDays)
	}
	if cfg.Audit.NodeEventRetentionDays != 21 {
		t.Fatalf("expected node event retention 21, got %d", cfg.Audit.NodeEventRetentionDays)
	}
	if cfg.Audit.AccessRetentionDays != 14 {
		t.Fatalf("expected access retention 14, got %d", cfg.Audit.AccessRetentionDays)
	}
}

func TestAdminLogsSupportsSystemAndRuntimeViews(t *testing.T) {
	env := newSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	settingsPage := performRequest(t, env.handler, http.MethodGet, "/admin/settings", "", []*http.Cookie{adminCookie})
	if settingsPage.Code != http.StatusOK {
		t.Fatalf("expected settings page 200, got %d", settingsPage.Code)
	}
	assertBodyContains(t, settingsPage, "系统日志保留天数")

	systemLogsPage := performRequest(t, env.handler, http.MethodGet, "/admin/logs", "", []*http.Cookie{adminCookie})
	if systemLogsPage.Code != http.StatusOK {
		t.Fatalf("expected system logs page 200, got %d", systemLogsPage.Code)
	}
	assertBodyContains(t, systemLogsPage, "系统日志")
	assertBodyContains(t, systemLogsPage, "control-plane")
	assertBodyContains(t, systemLogsPage, "共 4 条")
	assertBodyContains(t, systemLogsPage, "第 1 / 1 页")
	assertBodyContains(t, systemLogsPage, "每页")
	assertBodyContains(t, systemLogsPage, "跳到")
	assertBodyContains(t, systemLogsPage, "上一页")
	assertBodyContains(t, systemLogsPage, "下一页")

	runtimeLogsPage := performRequest(t, env.handler, http.MethodGet, "/admin/logs?view=runtime", "", []*http.Cookie{adminCookie})
	if runtimeLogsPage.Code != http.StatusOK {
		t.Fatalf("expected runtime logs page 200, got %d", runtimeLogsPage.Code)
	}
	assertBodyContains(t, runtimeLogsPage, "节点运行时事件")
	assertBodyContains(t, runtimeLogsPage, "按级别筛选")
	assertBodyContains(t, runtimeLogsPage, "第 1 / 1 页")
	assertBodyContains(t, runtimeLogsPage, "runtime.reload")
	assertBodyContains(t, runtimeLogsPage, "xray config reloaded")
	assertBodyContains(t, runtimeLogsPage, "level-info")

	runtimeErrorLogsPage := performRequest(t, env.handler, http.MethodGet, "/admin/logs?view=runtime&level=error", "", []*http.Cookie{adminCookie})
	if runtimeErrorLogsPage.Code != http.StatusOK {
		t.Fatalf("expected runtime error logs page 200, got %d", runtimeErrorLogsPage.Code)
	}
	assertBodyContains(t, runtimeErrorLogsPage, "节点运行时事件")
	assertBodyNotContains(t, runtimeErrorLogsPage, "runtime.reload")
}

func TestPermissionsAndNodeFormsExposeNewUIControls(t *testing.T) {
	env := newSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	permissionsPage := performRequest(t, env.handler, http.MethodGet, "/admin/permissions", "", []*http.Cookie{adminCookie})
	if permissionsPage.Code != http.StatusOK {
		t.Fatalf("expected permissions page 200, got %d", permissionsPage.Code)
	}
	assertBodyContains(t, permissionsPage, "保存顺序")
	assertBodyContains(t, permissionsPage, "选择 OU")
	assertBodyContains(t, permissionsPage, "按名称或值搜索")
	assertBodyContains(t, permissionsPage, "未匹配规则默认拒绝")

	nodesPage := performRequest(t, env.handler, http.MethodGet, "/admin/nodes", "", []*http.Cookie{adminCookie})
	if nodesPage.Code != http.StatusOK {
		t.Fatalf("expected nodes page 200, got %d", nodesPage.Code)
	}
	assertBodyContains(t, nodesPage, "required-mark")
	assertBodyContains(t, nodesPage, "节点名称<span class=\"required-mark\">*</span>")
	assertBodyContains(t, nodesPage, "服务器地址<span class=\"required-mark\">*</span>")
	assertBodyContains(t, nodesPage, "端口<span class=\"required-mark\">*</span>")
	assertBodyContains(t, nodesPage, "高级参数")
	assertBodyContains(t, nodesPage, "特殊参数")
	assertBodyContains(t, nodesPage, "value=\"0\"")
	assertBodyContains(t, nodesPage, "create-node-uuid")

	usersPage := performRequest(t, env.handler, http.MethodGet, "/admin/users", "", []*http.Cookie{adminCookie})
	if usersPage.Code != http.StatusOK {
		t.Fatalf("expected users page 200, got %d", usersPage.Code)
	}
	assertBodyNotContains(t, usersPage, "用户详情")
	assertBodyContains(t, usersPage, "共 ")
	assertBodyContains(t, usersPage, "当前显示")
	assertBodyContains(t, usersPage, "第 1 / 1 页")
	assertBodyContains(t, usersPage, "每页")
	assertBodyContains(t, usersPage, "跳到")
	assertBodyContains(t, usersPage, "上一页")
	assertBodyContains(t, usersPage, "下一页")
}

func TestAdminDashboardRuntimeStatusReflectsConfig(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)

	dashboardPage := performRequest(t, env.handler, http.MethodGet, "/admin/dashboard", "", []*http.Cookie{adminCookie})
	if dashboardPage.Code != http.StatusOK {
		t.Fatalf("expected dashboard page 200, got %d", dashboardPage.Code)
	}
	assertBodyContains(t, dashboardPage, "运行状态")
	assertBodyContains(t, dashboardPage, "LDAP")
	assertBodyContains(t, dashboardPage, "未启用")
	assertBodyContains(t, dashboardPage, "OIDC / SSO")
	assertBodyContains(t, dashboardPage, "SQLite 已启用")
	assertBodyContains(t, dashboardPage, "暂无已启用节点")
}

func TestLoginRejectsMissingCSRF(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)

	req := httptest.NewRequest(http.MethodPost, "/login/ldap", strings.NewReader(url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected missing csrf login to be rejected, got %d", rec.Code)
	}
}

func TestLoginRateLimiterBlocksRepeatedFailures(t *testing.T) {
	env := newBootstrapSQLiteBackedEnv(t)
	previousLimiter := passwordLoginRateLimiter
	passwordLoginRateLimiter = newPasswordLoginLimiter(2, time.Hour, time.Hour)
	defer func() {
		passwordLoginRateLimiter = previousLimiter
	}()

	for i := 0; i < 2; i++ {
		rec := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
			"username": {"admin"},
			"password": {"wrong"},
		}.Encode(), nil)
		assertRedirectPrefix(t, rec, "/login")
	}

	blocked := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"wrong"},
	}.Encode(), nil)
	assertRedirectPrefix(t, blocked, "/login")
	location := blocked.Header().Get("Location")
	decodedLocation, err := url.QueryUnescape(location)
	if err != nil {
		t.Fatalf("unescape location: %v", err)
	}
	if !strings.Contains(decodedLocation, "登录尝试过于频繁") {
		t.Fatalf("expected rate limit message in redirect, got %s", decodedLocation)
	}
}

func TestOIDCCallbackRequiresState(t *testing.T) {
	env := newSQLiteBackedEnv(t)

	callback := performRequest(t, env.handler, http.MethodGet, "/callback/enterprise?email=alice@example.com", "", nil)
	assertRedirectPrefix(t, callback, "/login?")
	if location := callback.Header().Get("Location"); !strings.Contains(location, "tab=sso") {
		t.Fatalf("expected sso redirect, got %s", location)
	}
}

func TestRotateNodeTokenDoesNotLeakInRedirect(t *testing.T) {
	env := newSQLiteBackedEnv(t)

	adminLogin := performRequest(t, env.handler, http.MethodPost, "/login/ldap", url.Values{
		"username": {"admin"},
		"password": {"admin"},
	}.Encode(), nil)
	adminCookie := firstCookie(t, adminLogin)
	before := env.nodeService.ByID(1).AgentToken

	rotate := performRequest(t, env.handler, http.MethodPost, "/admin/nodes/rotate-token", url.Values{
		"node_id": {"1"},
	}.Encode(), []*http.Cookie{adminCookie})
	assertRedirectPrefix(t, rotate, "/admin/nodes?")
	after := env.nodeService.ByID(1).AgentToken
	if before == after {
		t.Fatal("expected rotated node token to change")
	}
	location := rotate.Header().Get("Location")
	if strings.Contains(location, before) || strings.Contains(location, after) {
		t.Fatalf("expected redirect location not to leak node token, got %s", location)
	}
}

type testEnv struct {
	handler      http.Handler
	cfgManager   *config.Manager
	nodeService  *nodes.Service
	auditService *audit.Service
}

func newSQLiteBackedHandler(t *testing.T) http.Handler {
	return newSQLiteBackedEnv(t).handler
}

func newSQLiteBackedEnv(t *testing.T) testEnv {
	t.Helper()

	cfg := config.Default()
	cfg.Auth.LDAPEnabled = true
	cfg.Auth.OIDCEnabled = true
	cfg.Auth.DemoDirectoryEnabled = true
	cfg.Auth.LDAP.Host = "ad.example.com:636"
	cfg.Auth.LDAP.BaseDN = "OU=Employees,DC=example,DC=com"
	cfg.Auth.LDAP.BindDN = "CN=svc_v2_plane,OU=Service Accounts,DC=example,DC=com"
	cfg.Auth.LDAP.BindPassword = "demo-bind-password"
	cfg.Auth.LDAP.LoginField = "sAMAccountName"
	cfg.Auth.LDAP.UserNameField = "displayName"
	cfg.Auth.LDAP.EmailField = "mail"
	cfg.Auth.LDAP.GroupField = "memberOf"
	cfg.Auth.OIDC.Issuer = "https://sso.example.com"
	cfg.Auth.OIDC.ClientID = "v2-plane"
	cfg.Auth.OIDC.ClientSecret = "demo-oidc-secret"
	cfg.Auth.OIDC.RedirectURI = "https://panel.example.com/_auth/callback/enterprise"
	cfg.Auth.OIDC.EmailClaim = "email"
	cfg.Auth.OIDC.UserNameClaim = "preferred_username"
	cfg.Auth.OIDC.GroupsClaim = "groups"
	cfg.Database.Password = "demo-db-password"
	return newSQLiteBackedEnvWithConfig(t, cfg)
}

func newBootstrapSQLiteBackedEnv(t *testing.T) testEnv {
	t.Helper()

	return newSQLiteBackedEnvWithConfig(t, config.Default())
}

func newSQLiteBackedEnvWithConfig(t *testing.T, cfg config.Config) testEnv {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "control-plane.db")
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
	permissionService := permissions.NewService(sqliteStore, cfg.Auth)
	nodeService := nodes.NewService(sqliteStore, cfg.Auth)
	authService, err := auth.NewService(cfg.Auth, sqliteStore, userService, permissionService)
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}
	subscriptionService := subscriptions.NewService(sqliteStore, userService, nodeService, cfg.Auth)
	auditService, err := audit.NewServiceWithDB(db, cfg.Database.Driver, cfg.Audit, cfg.Auth.DemoDirectoryEnabled)
	if err != nil {
		t.Fatalf("new audit service: %v", err)
	}

	return testEnv{
		handler:      New(cfgManager, authService, userService, permissionService, nodeService, subscriptionService, auditService),
		cfgManager:   cfgManager,
		nodeService:  nodeService,
		auditService: auditService,
	}
}

func hasCookie(cookies []*http.Cookie, name string) bool {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return true
		}
	}
	return false
}

func csrfTokenForTest(cookies []*http.Cookie) string {
	for _, cookie := range cookies {
		if cookie.Name == csrfCookieName {
			return cookie.Value
		}
	}
	return "test-csrf-token"
}

func performRequest(t *testing.T, handler http.Handler, method, target, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	if method == http.MethodPost {
		values, err := url.ParseQuery(body)
		if err != nil {
			t.Fatalf("parse form body: %v", err)
		}
		values.Set(csrfFormFieldName, csrfTokenForTest(cookies))
		body = values.Encode()
	}
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if !hasCookie(cookies, csrfCookieName) {
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfTokenForTest(cookies)})
		}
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

func cookieByName(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("expected cookie %s", name)
	return nil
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

func assertBodyNotContains(t *testing.T, rec *httptest.ResponseRecorder, needle string) {
	t.Helper()
	if strings.Contains(rec.Body.String(), needle) {
		t.Fatalf("expected body not to contain %q, got %s", needle, rec.Body.String())
	}
}
