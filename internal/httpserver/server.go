package httpserver

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"v2-plane/internal/config"
	"v2-plane/internal/modules/audit"
	"v2-plane/internal/modules/auth"
	"v2-plane/internal/modules/nodes"
	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/subscriptions"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

//go:embed templates/*.gohtml
var templateFS embed.FS

var ldapConnectivityTest = auth.TestLDAPConnectivity

const (
	oidcStateCookieName = "ecp_oidc_state"
	oidcNonceCookieName = "ecp_oidc_nonce"
	oidcStateTTL        = 5 * time.Minute
	csrfCookieName      = "ecp_csrf"
	csrfFormFieldName   = "csrf_token"
	csrfTokenTTL        = 12 * time.Hour
)

type Server struct {
	tmpl         *template.Template
	cfgManager   *config.Manager
	authService  *auth.Service
	userService  *users.Service
	permService  *permissions.Service
	nodeService  *nodes.Service
	subService   *subscriptions.Service
	auditService *audit.Service
}

type dashboardRuntimeStatus struct {
	Title  string
	Detail string
	Level  string
}

type dashboardEvent struct {
	Title  string
	Detail string
	Time   string
}

type userOnlineSourceSummary struct {
	Count     int
	SourceIPs []string
}

func New(cfgManager *config.Manager, authService *auth.Service, userService *users.Service, permService *permissions.Service, nodeService *nodes.Service, subService *subscriptions.Service, auditService *audit.Service) http.Handler {
	tmpl := template.Must(template.New("").Funcs(template.FuncMap{
		"join": strings.Join,
		"joinInt64CSV": func(items []int64) string {
			parts := make([]string, 0, len(items))
			for _, item := range items {
				parts = append(parts, strconv.FormatInt(item, 10))
			}
			return strings.Join(parts, ",")
		},
		"add":  func(a, b int) int { return a + b },
		"mul":  func(a, b int) int { return a * b },
		"sumf": func(a, b float64) float64 { return a + b },
		"countAdmins": func(items []users.User) int {
			total := 0
			for _, item := range items {
				if item.IsAdmin {
					total++
				}
			}
			return total
		},
	}).ParseFS(templateFS, "templates/*.gohtml"))

	s := &Server{
		tmpl:         tmpl,
		cfgManager:   cfgManager,
		authService:  authService,
		userService:  userService,
		permService:  permService,
		nodeService:  nodeService,
		subService:   subService,
		auditService: auditService,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/login/ldap", s.handleLDAPLogin)
	mux.HandleFunc("/login/sso/enterprise", s.handleSSOScan)
	mux.HandleFunc("/callback/enterprise", s.handleOIDCCallback)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/user", s.handleUser)
	mux.HandleFunc("/sub/", s.handleSubscription)
	mux.HandleFunc("/api/node/config", s.handleNodeAPIConfig)
	mux.HandleFunc("/api/node/users", s.handleNodeAPIUsers)
	mux.HandleFunc("/api/node/heartbeat", s.handleNodeAPIHeartbeat)
	mux.HandleFunc("/api/node/traffic", s.handleNodeAPITraffic)
	mux.HandleFunc("/api/node/online", s.handleNodeAPIOnline)
	mux.HandleFunc("/api/node/online-ips", s.handleNodeAPIOnlineIPs)
	mux.HandleFunc("/api/node/audit", s.handleNodeAPIAudit)
	mux.HandleFunc("/api/node/access", s.handleNodeAPIAccess)
	mux.HandleFunc("/admin", s.handleAdmin)
	mux.HandleFunc("/admin/dashboard", s.handleAdminDashboard)
	mux.HandleFunc("/admin/users", s.handleAdminUsers)
	mux.HandleFunc("/admin/users/archive", s.handleArchive)
	mux.HandleFunc("/admin/users/restore", s.handleRestore)
	mux.HandleFunc("/admin/users/delete", s.handleDelete)
	mux.HandleFunc("/admin/permissions", s.handleAdminPermissions)
	mux.HandleFunc("/admin/permissions/users/search", s.handlePermissionUserSearch)
	mux.HandleFunc("/admin/permissions/create", s.handlePermissionCreate)
	mux.HandleFunc("/admin/permissions/update", s.handlePermissionUpdate)
	mux.HandleFunc("/admin/permissions/delete", s.handlePermissionDelete)
	mux.HandleFunc("/admin/permissions/reorder", s.handlePermissionReorder)
	mux.HandleFunc("/admin/nodes", s.handleAdminNodes)
	mux.HandleFunc("/admin/nodes/create", s.handleNodeCreate)
	mux.HandleFunc("/admin/nodes/update", s.handleNodeUpdate)
	mux.HandleFunc("/admin/nodes/rotate-token", s.handleNodeRotateToken)
	mux.HandleFunc("/admin/nodes/delete", s.handleNodeDelete)
	mux.HandleFunc("/admin/subscriptions", s.handleAdminSubscriptions)
	mux.HandleFunc("/admin/subscriptions/create", s.handleSubscriptionProfileCreate)
	mux.HandleFunc("/admin/subscriptions/update", s.handleSubscriptionProfileUpdate)
	mux.HandleFunc("/admin/subscriptions/delete", s.handleSubscriptionProfileDelete)
	mux.HandleFunc("/admin/audit", s.handleAdminAudit)
	mux.HandleFunc("/admin/audit/users/search", s.handleAdminAuditUserSearch)
	mux.HandleFunc("/admin/settings", s.handleAdminSettings)
	mux.HandleFunc("/admin/settings/save", s.handleSettingsSave)
	mux.HandleFunc("/admin/settings/test-ldap", s.handleLDAPConnectivityTest)
	mux.HandleFunc("/admin/logs", s.handleAdminLogs)

	return noCache(mux)
}

func noCache(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if session, ok := s.authService.Current(r); ok {
		if session.IsAdmin {
			http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/user", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if session, ok := s.authService.Current(r); ok {
		if session.IsAdmin {
			http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/user", http.StatusFound)
		return
	}
	cfg := s.cfgManager.Current()
	activeTab := resolveLoginTab(cfg.Auth, strings.TrimSpace(r.URL.Query().Get("tab")))
	data := s.withCSRFToken(w, r, map[string]any{
		"Title":               "统一登录",
		"EnablePasswordLogin": passwordLoginEnabled(cfg.Auth),
		"EnableLDAP":          cfg.Auth.LDAPActive(),
		"EnableOIDC":          cfg.Auth.OIDCActive(),
		"Host":                "",
		"PublicPanelURL":      "/user",
		"ActiveTab":           activeTab,
		"Error":               strings.TrimSpace(r.URL.Query().Get("error")),
		"Username":            strings.TrimSpace(r.URL.Query().Get("username")),
	})
	if data == nil {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "login.gohtml", data)
}

func (s *Server) handleLDAPLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	clientIP := clientIPFromRequest(r)
	if passwordLoginRateLimiter.blocked(clientIP, username, time.Now()) {
		redirectToLogin(w, r, "ldap", username, "登录尝试过于频繁，请稍后再试")
		return
	}
	if !s.authService.HasLocalAccount(username) && !s.cfgManager.Current().Auth.LDAPActive() {
		redirectToLogin(w, r, "ldap", username, "LDAP 登录当前未启用")
		return
	}
	password := r.FormValue("password")
	result, err := s.authService.LoginPassword(username, password)
	if err != nil {
		passwordLoginRateLimiter.registerFailure(clientIP, username, time.Now())
		s.auditService.Append("auth.login.password", "deny", fmt.Sprintf("%s login denied: %s", normalizeActor(username), err.Error()))
		redirectToLogin(w, r, "ldap", username, err.Error())
		return
	}
	passwordLoginRateLimiter.reset(clientIP, username)
	s.authService.IssueSession(w, r, result.Session)
	s.auditService.Append("auth.login."+result.Session.Provider, "success", fmt.Sprintf("%s login success: %s", result.Session.Email, result.Decision.Reason))
	if result.Session.IsAdmin {
		http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/user", http.StatusFound)
}

func (s *Server) handleSSOScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.cfgManager.Current().Auth.OIDCActive() {
		redirectToLogin(w, r, "sso", "", "SSO 登录当前未启用")
		return
	}
	state, nonce, err := issueOIDCAuthCookies(w, r)
	if err != nil {
		http.Error(w, "failed to initialize oidc state", http.StatusInternalServerError)
		return
	}
	cfg := s.cfgManager.Current().Auth
	if !cfg.DemoDirectoryEnabled {
		target, err := oidcAuthRedirectURL(r.Context(), cfg, state, nonce)
		if err != nil {
			redirectToLogin(w, r, "sso", "", "SSO 登录初始化失败")
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "sso_scan.gohtml", map[string]any{
		"Title":            "SSO 登录",
		"AdminCallbackURL": "/callback/enterprise?email=admin@company.com&state=" + url.QueryEscape(state),
		"UserCallbackURL":  "/callback/enterprise?email=alice@company.com&state=" + url.QueryEscape(state),
	})
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.cfgManager.Current().Auth.OIDCActive() {
		redirectToLogin(w, r, "sso", "", "SSO 登录当前未启用")
		return
	}
	nonce, ok := consumeOIDCAuthCookies(w, r)
	if !ok {
		redirectToLogin(w, r, "sso", "", "SSO 登录状态校验失败，请重新发起登录")
		return
	}
	cfg := s.cfgManager.Current().Auth
	var (
		result auth.LoginResult
		err    error
		actor  string
	)
	if cfg.DemoDirectoryEnabled {
		email := strings.TrimSpace(r.URL.Query().Get("email"))
		if email == "" {
			redirectToLogin(w, r, "sso", "", "SSO 回调缺少邮箱信息")
			return
		}
		actor = email
		result, err = s.authService.LoginOIDC(email)
	} else {
		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if code == "" {
			redirectToLogin(w, r, "sso", "", "SSO 回调缺少授权码")
			return
		}
		subject, exchangeErr := exchangeOIDCCode(r.Context(), cfg, code, nonce)
		if exchangeErr != nil {
			s.auditService.Append("auth.login.oidc", "deny", fmt.Sprintf("%s login denied: %s", normalizeActor("oidc"), exchangeErr.Error()))
			redirectToLogin(w, r, "sso", "", "SSO 登录失败")
			return
		}
		actor = subject.Email
		result, err = s.authService.LoginOIDCSubject(subject)
	}
	if err != nil {
		s.auditService.Append("auth.login.oidc", "deny", fmt.Sprintf("%s login denied: %s", normalizeActor(actor), err.Error()))
		redirectToLogin(w, r, "sso", "", err.Error())
		return
	}
	s.authService.IssueSession(w, r, result.Session)
	s.auditService.Append("auth.login.oidc", "success", fmt.Sprintf("%s login success: %s", result.Session.Email, result.Decision.Reason))
	if result.Session.IsAdmin {
		http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/user", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.authService.ClearSession(w, r)
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	session, ok := s.authService.Current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	localUser := s.userService.FindByEmail(session.Email)
	if localUser == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	onlineSourceSummary := buildUserOnlineSourceSummary(session.Email, s.auditService.RecentOnlineSessions(0), 3)
	trafficSummary := s.auditService.SummaryForUser(session.Email)
	_ = s.tmpl.ExecuteTemplate(w, "user.gohtml", map[string]any{
		"Title":               "用户中心",
		"Email":               session.Email,
		"UserName":            session.UserName,
		"IsAdmin":             session.IsAdmin,
		"LastLoginAt":         localUser.LastLoginAt.Format("2006-01-02 15:04:05"),
		"AccessReason":        session.AccessReason,
		"Subscription":        s.subService.EnsureUser(session.Email, baseURL(r)),
		"ClientProfiles":      s.subService.ListProfiles(),
		"TrafficSummary":      trafficSummary,
		"RecentTraffic":       s.auditService.RecentTrafficByUser(session.Email, 6),
		"RecentEvents":        s.auditService.RecentLogsForUser(session.Email, 6),
		"AvailableNodes":      s.nodeService.Enabled(),
		"OnlineSourceCount":   onlineSourceSummary.Count,
		"OnlineSourcePreview": strings.Join(onlineSourceSummary.SourceIPs, " / "),
	})
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/sub/")
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	token := parts[0]
	clientType := "universal"
	if len(parts) > 1 {
		clientType = parts[1]
	}
	content := s.subService.RenderProfile(token, clientType)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprint(w, content)
}

func (s *Server) handleNodeAPIConfig(w http.ResponseWriter, r *http.Request) {
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node": map[string]any{
			"id":              node.ID,
			"name":            node.Name,
			"node_type":       node.NodeType,
			"protocol":        node.Protocol,
			"group":           node.Group,
			"region":          node.Region,
			"traffic_rate":    node.TrafficRate,
			"server":          node.Host,
			"port":            node.Port,
			"listen_ip":       node.ListenIP,
			"send_ip":         node.SendIP,
			"security":        node.Security,
			"transport":       node.Transport,
			"sni":             node.SNI,
			"path":            node.Path,
			"host_header":     node.HostHeader,
			"public_key":      node.PublicKey,
			"short_id":        node.ShortID,
			"uuid":            node.UUID,
			"password":        node.Password,
			"cipher":          node.Cipher,
			"allow_insecure":  node.AllowInsecure,
			"bandwidth_limit": node.BandwidthLimit,
			"tags":            node.Tags,
			"description":     node.Description,
		},
		"base_config": map[string]any{
			"pull_interval_seconds": 60,
			"push_interval_seconds": 30,
			"traffic_audit_enabled": s.cfgManager.Current().Audit.TrafficEnabled,
			"access_audit_enabled":  s.cfgManager.Current().Audit.AccessEnabled,
		},
	})
}

func (s *Server) handleNodeAPIUsers(w http.ResponseWriter, r *http.Request) {
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	usersData := s.userService.ActiveProxyUsers()
	usersPayload := make([]map[string]any, 0, len(usersData))
	for _, user := range usersData {
		usersPayload = append(usersPayload, map[string]any{
			"id":            user.ID,
			"email":         user.Email,
			"uuid":          user.ProxyUUID,
			"password":      user.ProxyPassword,
			"method":        user.ProxyMethod,
			"rate":          node.TrafficRate,
			"node_group":    node.Group,
			"class_label":   node.ClassLabel,
			"is_admin":      user.IsAdmin,
			"last_login_at": user.LastLoginAt.Format("2006-01-02 15:04:05"),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": node.ID,
		"users":   usersPayload,
	})
}

func (s *Server) handleNodeAPIHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	if err := s.nodeService.UpdateHeartbeat(node.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.auditService.Append("node.heartbeat", "success", fmt.Sprintf("%s heartbeat", node.Name))
	writeJSON(w, http.StatusOK, map[string]any{"data": true})
}

func (s *Server) handleNodeAPITraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.cfgManager.Current().Audit.TrafficEnabled {
		writeJSON(w, http.StatusOK, map[string]any{"data": true})
		return
	}
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid body"})
		return
	}
	var payload struct {
		Records []struct {
			UserEmail  string  `json:"user_email"`
			UploadMB   float64 `json:"upload_mb"`
			DownloadMB float64 `json:"download_mb"`
			SourceIP   string  `json:"source_ip"`
			Location   string  `json:"location"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	now := timeNowString()
	records := make([]audit.TrafficRecord, 0, len(payload.Records))
	for _, row := range payload.Records {
		records = append(records, audit.TrafficRecord{
			Time:         now,
			UserEmail:    row.UserEmail,
			NodeName:     node.Name,
			UploadMB:     row.UploadMB,
			DownloadMB:   row.DownloadMB,
			RequestCount: 1,
			SourceIP:     row.SourceIP,
			Location:     row.Location,
		})
	}
	_, totalMB := s.auditService.AppendCumulativeTrafficBatch(records)
	if totalMB > 0 {
		_ = s.nodeService.AddBandwidthUsage(node.ID, fmt.Sprintf("%.0f MB", totalMB))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": true})
}

func (s *Server) handleNodeAPIOnline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid body"})
		return
	}
	var payload struct {
		OnlineUsers int `json:"online_users"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	if err := s.nodeService.UpdateOnline(node.ID, payload.OnlineUsers); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.auditService.AppendOnlineEvent(node.Name, payload.OnlineUsers)
	writeJSON(w, http.StatusOK, map[string]any{"data": true})
}

func (s *Server) handleNodeAPIOnlineIPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid body"})
		return
	}
	var payload struct {
		Sessions []struct {
			UserEmail  string `json:"user_email"`
			SourceIP   string `json:"source_ip"`
			LastSeenAt string `json:"last_seen_at"`
			Location   string `json:"location"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	now := timeNowString()
	sessions := make([]audit.OnlineSession, 0, len(payload.Sessions))
	for _, row := range payload.Sessions {
		sessions = append(sessions, audit.OnlineSession{
			Time:       now,
			UserEmail:  row.UserEmail,
			NodeName:   node.Name,
			SourceIP:   row.SourceIP,
			LastSeenAt: row.LastSeenAt,
			Location:   row.Location,
		})
	}
	s.auditService.AppendOnlineSessions(sessions)
	writeJSON(w, http.StatusOK, map[string]any{"data": true})
}

func (s *Server) handleNodeAPIAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid body"})
		return
	}
	var payload struct {
		Events []struct {
			Level     string `json:"level"`
			EventType string `json:"event_type"`
			Message   string `json:"message"`
			Detail    string `json:"detail"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	now := timeNowString()
	events := make([]audit.NodeAuditEvent, 0, len(payload.Events))
	for _, row := range payload.Events {
		events = append(events, audit.NodeAuditEvent{
			Time:      now,
			NodeName:  node.Name,
			Level:     row.Level,
			EventType: row.EventType,
			Message:   row.Message,
			Detail:    row.Detail,
		})
	}
	s.auditService.AppendNodeAuditEvents(events)
	writeJSON(w, http.StatusOK, map[string]any{"data": true})
}

func (s *Server) handleNodeAPIAccess(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.cfgManager.Current().Audit.AccessEnabled {
		writeJSON(w, http.StatusOK, map[string]any{"data": true})
		return
	}
	node, ok := s.requireNode(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid body"})
		return
	}
	var payload struct {
		Records []struct {
			UserEmail  string `json:"user_email"`
			SourceIP   string `json:"source_ip"`
			Target     string `json:"target"`
			TargetHost string `json:"target_host"`
			TargetIP   string `json:"target_ip"`
			TargetPort string `json:"target_port"`
			Network    string `json:"network"`
			Status     string `json:"status"`
			Detour     string `json:"detour"`
			OccurredAt string `json:"occurred_at"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	records := make([]audit.AccessRecord, 0, len(payload.Records))
	for _, row := range payload.Records {
		recordTime := strings.TrimSpace(row.OccurredAt)
		if recordTime == "" {
			recordTime = timeNowString()
		}
		targetHost, targetIP, targetPort, network := normalizeAccessPayload(row.TargetHost, row.TargetIP, row.TargetPort, row.Network, row.Target)
		records = append(records, audit.AccessRecord{
			Time:       recordTime,
			UserEmail:  row.UserEmail,
			NodeName:   node.Name,
			SourceIP:   row.SourceIP,
			Target:     row.Target,
			TargetHost: targetHost,
			TargetIP:   targetIP,
			TargetPort: targetPort,
			Network:    network,
			Status:     row.Status,
			Detour:     row.Detour,
		})
	}
	s.auditService.AppendAccessRecords(records)
	writeJSON(w, http.StatusOK, map[string]any{"data": true})
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
}

func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	cfg := s.cfgManager.Current()
	total, archived, admins, recentLogins := s.userService.Stats()
	overview := s.auditService.Overview()
	enabledNodes := s.nodeService.Enabled()
	_ = s.tmpl.ExecuteTemplate(w, "admin_dashboard.gohtml", map[string]any{
		"Title":           "身份控制台",
		"CurrentAdmin":    session.Email,
		"SidebarSection":  "dashboard",
		"Now":             time.Now().Format("2006-01-02 15:04:05"),
		"TotalUsers":      total,
		"ArchivedUsers":   archived,
		"AdminUsers":      admins,
		"RecentLogins":    recentLogins,
		"Overview":        overview,
		"NodeTraffic":     s.auditService.NodeTraffic(8),
		"RuntimeStatuses": buildDashboardRuntimeStatuses(cfg, enabledNodes),
		"RecentEvents":    buildDashboardEvents(s.auditService.List(), 3),
	})
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	filter := parseAdminUsersFilter(r)
	usersPage, total := s.userService.Query(storage.UserListQuery{
		PageQuery: storage.PageQuery{
			Search:   filter.Search,
			Page:     filter.Page,
			PageSize: filter.PageSize,
		},
		Status: filter.Status,
		Role:   filter.Role,
	})
	totalUsers, archivedCount, adminCount, recentLogins := s.userService.Stats()
	activeCount := totalUsers - archivedCount
	pagination := buildAdminListPagination(adminListPaginationOptions{
		Page:     filter.Page,
		PageSize: filter.PageSize,
		Total:    total,
		BuildURL: func(page int) string { return buildAdminUsersURL(filter, page) },
	})
	data := s.withCSRFToken(w, r, map[string]any{
		"Title":          "用户列表",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "users",
		"Now":            "now",
		"Users":          usersPage,
		"ActiveStatus":   filter.Status,
		"ActiveRole":     filter.Role,
		"SearchQuery":    filter.Search,
		"LocalUserCount": totalUsers,
		"ActiveCount":    activeCount,
		"ArchivedCount":  archivedCount,
		"AdminCount":     adminCount,
		"RecentLogins":   recentLogins,
		"Pagination":     pagination,
		"StatusCurrentURL": buildAdminUsersURL(adminUsersFilterView{
			Search:   filter.Search,
			Status:   "current",
			Role:     filter.Role,
			PageSize: filter.PageSize,
		}, 1),
		"StatusArchivedURL": buildAdminUsersURL(adminUsersFilterView{
			Search:   filter.Search,
			Status:   "archived",
			Role:     filter.Role,
			PageSize: filter.PageSize,
		}, 1),
		"StatusAllURL": buildAdminUsersURL(adminUsersFilterView{
			Search:   filter.Search,
			Status:   "all",
			Role:     filter.Role,
			PageSize: filter.PageSize,
		}, 1),
		"PageSizeOptions": []int{10, 20, 50, 100, 200},
	})
	if data == nil {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_users.gohtml", data)
}

func (s *Server) handleArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.Archive(id)
	s.auditService.Append("user.archive", "success", fmt.Sprintf("%s archived user %d", session.Email, id))
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.Restore(id)
	s.auditService.Append("user.restore", "success", fmt.Sprintf("%s restored user %d", session.Email, id))
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.HardDelete(id)
	s.auditService.Append("user.delete", "success", fmt.Sprintf("%s hard deleted user %d", session.Email, id))
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) handleAdminPermissions(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	filter := parseAdminPermissionsFilter(r)
	selectedDN := r.URL.Query().Get("dn")
	if selectedDN == "" {
		selectedDN = s.permService.SelectedDN()
	}
	selectedRuleID, _ := strconv.ParseInt(r.URL.Query().Get("rule_id"), 10, 64)
	type treeNodeView struct {
		Name    string
		Level   int
		DN      string
		Current bool
	}
	type targetOptionView struct {
		Label string
		Value string
	}
	type ruleView struct {
		ID                int64
		Name              string
		MatchType         string
		MatchTargets      []string
		MatchTargetLabels []string
		Policy            string
		Enabled           bool
		Selected          bool
	}
	treeNodes := s.permService.Tree(selectedDN)
	groupOptions := s.permService.GroupOptions()
	ouLabels := make(map[string]string, len(treeNodes))
	tree := make([]treeNodeView, 0, len(treeNodes))
	for _, node := range treeNodes {
		ouLabels[strings.ToUpper(strings.TrimSpace(node.DN))] = node.Name
		tree = append(tree, treeNodeView{
			Name:    node.Name,
			Level:   node.Depth,
			DN:      node.DN,
			Current: node.Selected,
		})
	}
	groupLabels := make(map[string]string, len(groupOptions))
	groupTargetOptions := make([]targetOptionView, 0, len(groupOptions))
	for _, item := range groupOptions {
		groupLabels[strings.ToUpper(strings.TrimSpace(item.Value))] = item.Label
		groupTargetOptions = append(groupTargetOptions, targetOptionView{
			Label: item.Label,
			Value: item.Value,
		})
	}
	rulesData, totalRules := s.permService.Query(storage.PermissionRuleListQuery{
		PageQuery: storage.PageQuery{
			Search:   filter.Search,
			Page:     filter.Page,
			PageSize: filter.PageSize,
		},
		MatchType: filter.MatchType,
		Policy:    filter.Policy,
		Enabled:   filter.Enabled,
	})
	userLabels := s.permService.ResolveUserLabels(collectPermissionUserTargets(rulesData))
	rules := make([]ruleView, 0, len(rulesData))
	for idx, rule := range rulesData {
		selected := idx == 0
		if selectedRuleID > 0 {
			selected = rule.ID == selectedRuleID
		}
		rules = append(rules, ruleView{
			ID:                rule.ID,
			Name:              rule.Name,
			MatchType:         rule.MatchType,
			MatchTargets:      rule.Targets,
			MatchTargetLabels: permissionTargetLabels(rule.MatchType, rule.Targets, ouLabels, groupLabels, userLabels),
			Policy:            rule.Policy,
			Enabled:           rule.Enabled,
			Selected:          selected,
		})
	}
	pagination := buildAdminListPagination(adminListPaginationOptions{
		Page:     filter.Page,
		PageSize: filter.PageSize,
		Total:    totalRules,
		BuildURL: func(page int) string { return buildAdminPermissionsURL(filter, page, selectedDN, selectedRuleID) },
	})
	canReorder := filter.Search == "" && filter.MatchType == "all" && filter.Policy == "all" && filter.Enabled == "all" && pagination.TotalPages <= 1
	data := s.withCSRFToken(w, r, map[string]any{
		"Title":           "权限控制",
		"CurrentAdmin":    session.Email,
		"SidebarSection":  "permissions",
		"Now":             "now",
		"Tree":            tree,
		"GroupOptions":    groupTargetOptions,
		"Rules":           rules,
		"SelectedOUDN":    selectedDN,
		"SelectedOUName":  ouNameFromDN(selectedDN),
		"SearchQuery":     filter.Search,
		"ActiveMatchType": filter.MatchType,
		"ActivePolicy":    filter.Policy,
		"ActiveEnabled":   filter.Enabled,
		"Pagination":      pagination,
		"PageSizeOptions": []int{10, 20, 50, 100, 200},
		"CanReorder":      canReorder,
		"Notice":          strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":           strings.TrimSpace(r.URL.Query().Get("error")),
	})
	if data == nil {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_permissions.gohtml", data)
}

func collectPermissionUserTargets(rules []permissions.Rule) []string {
	out := make([]string, 0)
	seen := map[string]struct{}{}
	for _, rule := range rules {
		if normalizePermissionMatchType(rule.MatchType) != permissions.MatchTypeUser {
			continue
		}
		for _, target := range rule.Targets {
			value := strings.ToLower(strings.TrimSpace(target))
			if value == "" {
				continue
			}
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			out = append(out, value)
		}
	}
	return out
}

func (s *Server) handlePermissionUserSearch(w http.ResponseWriter, r *http.Request) {
	_, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	items := s.permService.SearchUserOptions(query, 20)
	payload := make([]map[string]any, 0, len(items))
	for _, item := range items {
		payload = append(payload, map[string]any{
			"label": item.Label,
			"value": item.Value,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": payload})
}

func permissionTargetLabels(matchType string, rawTargets []string, ouLabels, groupLabels, userLabels map[string]string) []string {
	out := make([]string, 0, len(rawTargets))
	kind := normalizePermissionMatchType(matchType)
	for _, raw := range rawTargets {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		switch kind {
		case permissions.MatchTypeOU:
			if label, ok := ouLabels[strings.ToUpper(value)]; ok && strings.TrimSpace(label) != "" {
				out = append(out, label)
				continue
			}
		case permissions.MatchTypeGroup:
			if label, ok := groupLabels[strings.ToUpper(value)]; ok && strings.TrimSpace(label) != "" {
				out = append(out, label)
				continue
			}
		case permissions.MatchTypeUser:
			if label, ok := userLabels[strings.ToLower(value)]; ok && strings.TrimSpace(label) != "" {
				out = append(out, label)
				continue
			}
		}
		out = append(out, value)
	}
	return out
}

func normalizePermissionMatchType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "ou":
		return permissions.MatchTypeOU
	case "group", "groups", "用户组":
		return permissions.MatchTypeGroup
	case "user", "users", "用户":
		return permissions.MatchTypeUser
	default:
		return strings.TrimSpace(value)
	}
}

func (s *Server) handlePermissionCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	err := s.permService.Create(
		r.FormValue("name"),
		r.FormValue("match_type"),
		r.FormValue("match_value"),
		r.FormValue("policy"),
		r.FormValue("enabled") != "false",
	)
	if err != nil {
		s.auditService.Append("permission.rule.create", "error", fmt.Sprintf("%s failed to create permission rule: %s", session.Email, err.Error()))
		redirectPermissions(w, r, permissionRedirectOptions{
			DN:    r.FormValue("selected_dn"),
			Error: err.Error(),
		})
		return
	}
	s.auditService.Append("permission.rule.create", "success", fmt.Sprintf("%s created permission rule %s", session.Email, r.FormValue("name")))
	redirectPermissions(w, r, permissionRedirectOptions{
		DN:     r.FormValue("selected_dn"),
		Notice: "规则已创建",
	})
}

func (s *Server) handlePermissionUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("rule_id"), 10, 64)
	err := s.permService.Update(
		id,
		r.FormValue("name"),
		r.FormValue("match_type"),
		r.FormValue("match_value"),
		r.FormValue("policy"),
		r.FormValue("enabled") != "false",
	)
	if err != nil {
		s.auditService.Append("permission.rule.update", "error", fmt.Sprintf("%s failed to update permission rule %d: %s", session.Email, id, err.Error()))
		redirectPermissions(w, r, permissionRedirectOptions{
			DN:     r.FormValue("selected_dn"),
			RuleID: id,
			Error:  err.Error(),
		})
		return
	}
	s.auditService.Append("permission.rule.update", "success", fmt.Sprintf("%s updated permission rule %d", session.Email, id))
	redirectPermissions(w, r, permissionRedirectOptions{
		DN:     r.FormValue("selected_dn"),
		RuleID: id,
		Notice: "规则已更新",
	})
}

func (s *Server) handlePermissionDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("rule_id"), 10, 64)
	err := s.permService.Delete(id)
	if err != nil {
		s.auditService.Append("permission.rule.delete", "error", fmt.Sprintf("%s failed to delete permission rule %d: %s", session.Email, id, err.Error()))
		redirectPermissions(w, r, permissionRedirectOptions{
			DN:    r.FormValue("selected_dn"),
			Error: err.Error(),
		})
		return
	}
	s.auditService.Append("permission.rule.delete", "success", fmt.Sprintf("%s deleted permission rule %d", session.Email, id))
	redirectPermissions(w, r, permissionRedirectOptions{
		DN:     r.FormValue("selected_dn"),
		Notice: "规则已删除",
	})
}

func (s *Server) handlePermissionReorder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	raw := strings.TrimSpace(r.FormValue("rule_ids"))
	if raw == "" {
		redirectPermissions(w, r, permissionRedirectOptions{
			Error: "规则顺序不能为空",
		})
		return
	}
	parts := strings.Split(raw, ",")
	ids := make([]int64, 0, len(parts))
	for _, part := range parts {
		id, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
		if err != nil || id <= 0 {
			redirectPermissions(w, r, permissionRedirectOptions{
				Error: "规则顺序格式不正确",
			})
			return
		}
		ids = append(ids, id)
	}
	if err := s.permService.Reorder(ids); err != nil {
		s.auditService.Append("permission.rule.reorder", "error", fmt.Sprintf("%s failed to reorder permission rules: %s", session.Email, err.Error()))
		redirectPermissions(w, r, permissionRedirectOptions{
			Error: err.Error(),
		})
		return
	}
	s.auditService.Append("permission.rule.reorder", "success", fmt.Sprintf("%s reordered permission rules", session.Email))
	redirectPermissions(w, r, permissionRedirectOptions{
		Notice: "规则顺序已更新",
	})
}

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	cfg := s.cfgManager.Current()
	data := s.withCSRFToken(w, r, map[string]any{
		"Title":                      "管理员设置",
		"CurrentAdmin":               session.Email,
		"SidebarSection":             "settings",
		"Now":                        "now",
		"Notice":                     strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":                      strings.TrimSpace(r.URL.Query().Get("error")),
		"LocalAdminEnabled":          cfg.Auth.LocalAdminEnabled,
		"LocalAdminUsername":         cfg.Auth.LocalAdmin.Username,
		"LocalAdminEmail":            cfg.Auth.LocalAdmin.Email,
		"LocalAdminForceEnabled":     localAdminForceEnabledByEnv(),
		"LocalAdminPasswordForced":   localAdminPasswordForcedByEnv(),
		"LDAPEnabled":                cfg.Auth.LDAPEnabled,
		"LDAPHost":                   cfg.Auth.LDAP.Host,
		"LDAPBaseDN":                 cfg.Auth.LDAP.BaseDN,
		"LDAPBindDN":                 cfg.Auth.LDAP.BindDN,
		"LDAPLoginField":             cfg.Auth.LDAP.LoginField,
		"LDAPUserFilter":             cfg.Auth.LDAP.UserFilter,
		"LDAPUserNameField":          cfg.Auth.LDAP.UserNameField,
		"LDAPEmailField":             cfg.Auth.LDAP.EmailField,
		"LDAPGroupField":             cfg.Auth.LDAP.GroupField,
		"LDAPStartTLS":               cfg.Auth.LDAP.StartTLS,
		"LDAPInsecure":               cfg.Auth.LDAP.InsecureSkipVerify,
		"OIDCEnabled":                cfg.Auth.OIDCEnabled,
		"OIDCIssuer":                 cfg.Auth.OIDC.Issuer,
		"OIDCClientID":               cfg.Auth.OIDC.ClientID,
		"OIDCRedirect":               cfg.Auth.OIDC.RedirectURI,
		"OIDCEmailClaim":             cfg.Auth.OIDC.EmailClaim,
		"OIDCUserNameClaim":          cfg.Auth.OIDC.UserNameClaim,
		"OIDCGroupsClaim":            cfg.Auth.OIDC.GroupsClaim,
		"OIDCScopes":                 cfg.Auth.OIDC.Scopes,
		"OIDCInsecure":               cfg.Auth.OIDC.InsecureSkipVerify,
		"TrafficAuditEnabled":        cfg.Audit.TrafficEnabled,
		"AccessAuditEnabled":         cfg.Audit.AccessEnabled,
		"LogRetentionDays":           cfg.Audit.LogRetentionDays,
		"TrafficRetentionDays":       cfg.Audit.TrafficRetentionDays,
		"OnlineSessionRetentionDays": cfg.Audit.OnlineSessionRetentionDays,
		"NodeEventRetentionDays":     cfg.Audit.NodeEventRetentionDays,
		"AccessRetentionDays":        cfg.Audit.AccessRetentionDays,
		"DBEnabled":                  cfg.Database.Enabled,
		"DBDriver":                   cfg.Database.Driver,
		"DBSQLitePath":               cfg.Database.SQLitePath,
		"DBHost":                     cfg.Database.Host,
		"DBPort":                     cfg.Database.Port,
		"DBName":                     cfg.Database.Database,
		"DBUser":                     cfg.Database.Username,
		"DBSSLMode":                  cfg.Database.SSLMode,
	})
	if data == nil {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_settings.gohtml", data)
}

func (s *Server) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}

	cfg := s.cfgManager.Current()
	section := strings.TrimSpace(r.FormValue("section"))
	switch section {
	case "local_admin":
		if localAdminForceEnabledByEnv() {
			redirectSettings(w, r, "当前服务器通过 V2_PLANE_FORCE_LOCAL_ADMIN 强制启用本地管理员，请先移除环境变量并重启后再修改")
			return
		}
		cfg.Auth.LocalAdminEnabled = r.FormValue("enabled") == "true"
		if !cfg.Auth.LocalAdminEnabled && !cfg.Auth.LDAPActive() && !cfg.Auth.OIDCActive() {
			redirectSettings(w, r, "关闭本地管理员前，至少需要启用一种外部认证方式")
			return
		}
	case "local_admin_password":
		if localAdminPasswordForcedByEnv() {
			redirectSettings(w, r, "当前服务器通过环境变量覆盖了本地管理员密码，请先移除 V2_PLANE_LOCAL_ADMIN_PASSWORD(_HASH) 并重启后再修改")
			return
		}
		oldPassword := strings.TrimSpace(r.FormValue("local_admin_old_password"))
		password := strings.TrimSpace(r.FormValue("local_admin_password"))
		confirm := strings.TrimSpace(r.FormValue("local_admin_password_confirm"))
		if err := s.authService.VerifyLocalAdminPassword(oldPassword); err != nil {
			redirectSettings(w, r, err.Error())
			return
		}
		if password == "" {
			redirectSettings(w, r, "管理员新密码不能为空")
			return
		}
		if password != confirm {
			redirectSettings(w, r, "两次输入的管理员密码不一致")
			return
		}
		cfg.Auth.LocalAdmin.Password = password
		cfg.Auth.LocalAdmin.PasswordHash = ""
	case "ldap":
		cfg.Auth.LDAPEnabled = r.FormValue("enabled") == "true"
		cfg.Auth.LDAP.Host = strings.TrimSpace(r.FormValue("ldap_host"))
		cfg.Auth.LDAP.BaseDN = strings.TrimSpace(r.FormValue("ldap_base_dn"))
		cfg.Auth.LDAP.BindDN = strings.TrimSpace(r.FormValue("ldap_bind_dn"))
		cfg.Auth.LDAP.BindPassword = preserveSecretValue(cfg.Auth.LDAP.BindPassword, r.FormValue("ldap_bind_password"))
		cfg.Auth.LDAP.LoginField = strings.TrimSpace(r.FormValue("ldap_login_field"))
		cfg.Auth.LDAP.UserFilter = strings.TrimSpace(r.FormValue("ldap_user_filter"))
		cfg.Auth.LDAP.UserNameField = strings.TrimSpace(r.FormValue("ldap_user_name_field"))
		cfg.Auth.LDAP.EmailField = strings.TrimSpace(r.FormValue("ldap_email_field"))
		cfg.Auth.LDAP.GroupField = strings.TrimSpace(r.FormValue("ldap_group_field"))
		cfg.Auth.LDAP.StartTLS = r.FormValue("ldap_starttls") == "true"
		cfg.Auth.LDAP.InsecureSkipVerify = r.FormValue("ldap_insecure_skip_verify") == "true"
		if cfg.Auth.LDAPEnabled && !cfg.Auth.LDAPConfigured() {
			redirectSettings(w, r, "LDAP 配置不完整，无法启用")
			return
		}
	case "oidc":
		cfg.Auth.OIDCEnabled = r.FormValue("enabled") == "true"
		cfg.Auth.OIDC.Issuer = strings.TrimSpace(r.FormValue("oidc_issuer"))
		cfg.Auth.OIDC.ClientID = strings.TrimSpace(r.FormValue("oidc_client_id"))
		cfg.Auth.OIDC.ClientSecret = preserveSecretValue(cfg.Auth.OIDC.ClientSecret, r.FormValue("oidc_client_secret"))
		cfg.Auth.OIDC.RedirectURI = strings.TrimSpace(r.FormValue("oidc_redirect_uri"))
		cfg.Auth.OIDC.EmailClaim = strings.TrimSpace(r.FormValue("oidc_email_claim"))
		cfg.Auth.OIDC.UserNameClaim = strings.TrimSpace(r.FormValue("oidc_user_name_claim"))
		cfg.Auth.OIDC.GroupsClaim = strings.TrimSpace(r.FormValue("oidc_groups_claim"))
		cfg.Auth.OIDC.Scopes = splitScopeValues(r.FormValue("oidc_scopes"))
		cfg.Auth.OIDC.InsecureSkipVerify = r.FormValue("oidc_insecure_skip_verify") == "true"
		if cfg.Auth.OIDCEnabled && !cfg.Auth.OIDCConfigured() {
			redirectSettings(w, r, "SSO 配置不完整，无法启用")
			return
		}
	case "database":
		cfg.Database.Enabled = r.FormValue("enabled") == "true"
		cfg.Database.Driver = strings.TrimSpace(r.FormValue("db_driver"))
		cfg.Database.SQLitePath = strings.TrimSpace(r.FormValue("db_sqlite_path"))
		cfg.Database.Host = strings.TrimSpace(r.FormValue("db_host"))
		cfg.Database.Database = strings.TrimSpace(r.FormValue("db_name"))
		cfg.Database.Username = strings.TrimSpace(r.FormValue("db_user"))
		cfg.Database.Password = preserveSecretValue(cfg.Database.Password, r.FormValue("db_password"))
		cfg.Database.SSLMode = strings.TrimSpace(r.FormValue("db_sslmode"))
		if cfg.Database.Driver == "" {
			cfg.Database.Driver = "sqlite"
		}
		if cfg.Database.Driver == "sqlite" || cfg.Database.Driver == "sqlite3" {
			if cfg.Database.SQLitePath == "" {
				redirectSettings(w, r, "SQLite 文件路径不能为空")
				return
			}
			break
		}
		port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("db_port")))
		if err != nil || port <= 0 {
			redirectSettings(w, r, "数据库端口不正确")
			return
		}
		cfg.Database.Port = port
	case "audit":
		cfg.Audit.TrafficEnabled = r.FormValue("traffic_enabled") == "true"
		cfg.Audit.AccessEnabled = r.FormValue("access_enabled") == "true"
		var err error
		cfg.Audit.LogRetentionDays, err = preserveNonNegativeInt(cfg.Audit.LogRetentionDays, r.FormValue("log_retention_days"))
		if err != nil {
			redirectSettings(w, r, "系统日志保留天数不正确")
			return
		}
		cfg.Audit.TrafficRetentionDays, err = preserveNonNegativeInt(cfg.Audit.TrafficRetentionDays, r.FormValue("traffic_retention_days"))
		if err != nil {
			redirectSettings(w, r, "流量审计保留天数不正确")
			return
		}
		cfg.Audit.OnlineSessionRetentionDays, err = preserveNonNegativeInt(cfg.Audit.OnlineSessionRetentionDays, r.FormValue("online_session_retention_days"))
		if err != nil {
			redirectSettings(w, r, "在线会话保留天数不正确")
			return
		}
		cfg.Audit.NodeEventRetentionDays, err = preserveNonNegativeInt(cfg.Audit.NodeEventRetentionDays, r.FormValue("node_event_retention_days"))
		if err != nil {
			redirectSettings(w, r, "节点运行时事件保留天数不正确")
			return
		}
		cfg.Audit.AccessRetentionDays, err = preserveNonNegativeInt(cfg.Audit.AccessRetentionDays, r.FormValue("access_retention_days"))
		if err != nil {
			redirectSettings(w, r, "访问记录保留天数不正确")
			return
		}
	default:
		redirectSettings(w, r, "未知设置分组")
		return
	}

	if err := s.cfgManager.Save(cfg); err != nil {
		s.auditService.Append("settings.save", "error", fmt.Sprintf("%s failed to save %s settings: %s", session.Email, section, err.Error()))
		redirectSettings(w, r, "保存配置失败")
		return
	}
	s.authService.UpdateConfig(cfg.Auth)
	s.permService.UpdateConfig(cfg.Auth)
	s.auditService.UpdateConfig(cfg.Audit)

	s.auditService.Append("settings.save", "success", fmt.Sprintf("%s saved %s settings", session.Email, section))
	if section == "local_admin" && !cfg.Auth.LocalAdminEnabled && session.Provider == "local" {
		s.authService.ClearSession(w, r)
		redirectToLogin(w, r, resolveLoginTab(cfg.Auth, ""), "", "本地管理员已关闭，请使用外部认证重新登录")
		return
	}
	redirectSettingsWithNotice(w, r, settingsSavedNotice(section))
}

func (s *Server) handleLDAPConnectivityTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}

	authCfg := s.cfgManager.Current().Auth
	authCfg.LDAP.Host = strings.TrimSpace(r.FormValue("ldap_host"))
	authCfg.LDAP.BaseDN = strings.TrimSpace(r.FormValue("ldap_base_dn"))
	authCfg.LDAP.BindDN = strings.TrimSpace(r.FormValue("ldap_bind_dn"))
	authCfg.LDAP.BindPassword = preserveSecretValue(authCfg.LDAP.BindPassword, r.FormValue("ldap_bind_password"))
	authCfg.LDAP.LoginField = strings.TrimSpace(r.FormValue("ldap_login_field"))
	authCfg.LDAP.UserFilter = strings.TrimSpace(r.FormValue("ldap_user_filter"))
	authCfg.LDAP.UserNameField = strings.TrimSpace(r.FormValue("ldap_user_name_field"))
	authCfg.LDAP.EmailField = strings.TrimSpace(r.FormValue("ldap_email_field"))
	authCfg.LDAP.GroupField = strings.TrimSpace(r.FormValue("ldap_group_field"))
	authCfg.LDAP.StartTLS = r.FormValue("ldap_starttls") == "true"
	authCfg.LDAP.InsecureSkipVerify = r.FormValue("ldap_insecure_skip_verify") == "true"
	if err := ldapConnectivityTest(authCfg); err != nil {
		s.auditService.Append("settings.ldap.test", "error", fmt.Sprintf("%s failed ldap connectivity test: %s", session.Email, err.Error()))
		redirectSettings(w, r, "LDAP 连通性测试失败")
		return
	}

	s.auditService.Append("settings.ldap.test", "success", fmt.Sprintf("%s verified ldap connectivity %s", session.Email, authCfg.LDAP.Host))
	redirectSettingsWithNotice(w, r, "LDAP 连通性测试成功")
}

func (s *Server) handleAdminNodes(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	filter := parseAdminNodesFilter(r)
	total, online, enabled, onlineUsers := s.nodeService.Stats()
	selectedNodeID, _ := strconv.ParseInt(r.URL.Query().Get("node_id"), 10, 64)
	selectedNode := s.nodeService.ByID(selectedNodeID)
	nodesPage, totalFiltered := s.nodeService.Query(storage.NodeListQuery{
		PageQuery: storage.PageQuery{
			Search:   filter.Search,
			Page:     filter.Page,
			PageSize: filter.PageSize,
		},
		Protocol: filter.Protocol,
		Enabled:  filter.Enabled,
		Online:   filter.Online,
	})
	pagination := buildAdminListPagination(adminListPaginationOptions{
		Page:     filter.Page,
		PageSize: filter.PageSize,
		Total:    totalFiltered,
		BuildURL: func(page int) string { return buildAdminNodesURL(filter, page) },
	})
	data := s.withCSRFToken(w, r, map[string]any{
		"Title":           "节点",
		"CurrentAdmin":    session.Email,
		"SidebarSection":  "nodes",
		"Now":             "now",
		"Nodes":           nodesPage,
		"SelectedNode":    selectedNode,
		"TotalNodes":      total,
		"OnlineNodes":     online,
		"EnabledNodes":    enabled,
		"OnlineUsers":     onlineUsers,
		"SearchQuery":     filter.Search,
		"ActiveProtocol":  filter.Protocol,
		"ActiveEnabled":   filter.Enabled,
		"ActiveOnline":    filter.Online,
		"Pagination":      pagination,
		"PageSizeOptions": []int{10, 20, 50, 100, 200},
		"Notice":          strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":           strings.TrimSpace(r.URL.Query().Get("error")),
	})
	if data == nil {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_nodes.gohtml", data)
}

func (s *Server) handleNodeCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	input, err := parseNodeInput(r)
	if err != nil {
		s.auditService.Append("node.create", "error", fmt.Sprintf("%s failed to create node: %s", session.Email, err.Error()))
		redirectNodes(w, r, 0, "", err.Error())
		return
	}
	err = s.nodeService.Create(input)
	if err != nil {
		s.auditService.Append("node.create", "error", fmt.Sprintf("%s failed to create node: %s", session.Email, err.Error()))
		redirectNodes(w, r, 0, "", err.Error())
		return
	}
	s.auditService.Append("node.create", "success", fmt.Sprintf("%s created node %s", session.Email, r.FormValue("name")))
	redirectNodes(w, r, 0, "节点已创建", "")
}

func (s *Server) handleNodeUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("node_id"), 10, 64)
	input, err := parseNodeInput(r)
	if err != nil {
		s.auditService.Append("node.update", "error", fmt.Sprintf("%s failed to update node %d: %s", session.Email, id, err.Error()))
		redirectNodes(w, r, id, "", err.Error())
		return
	}
	err = s.nodeService.Update(id, input)
	if err != nil {
		s.auditService.Append("node.update", "error", fmt.Sprintf("%s failed to update node %d: %s", session.Email, id, err.Error()))
		redirectNodes(w, r, id, "", err.Error())
		return
	}
	s.auditService.Append("node.update", "success", fmt.Sprintf("%s updated node %d", session.Email, id))
	redirectNodes(w, r, id, "节点已更新", "")
}

func (s *Server) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("node_id"), 10, 64)
	err := s.nodeService.Delete(id)
	if err != nil {
		s.auditService.Append("node.delete", "error", fmt.Sprintf("%s failed to delete node %d: %s", session.Email, id, err.Error()))
		redirectNodes(w, r, 0, "", err.Error())
		return
	}
	s.auditService.Append("node.delete", "success", fmt.Sprintf("%s deleted node %d", session.Email, id))
	redirectNodes(w, r, 0, "节点已删除", "")
}

func (s *Server) handleNodeRotateToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("node_id"), 10, 64)
	_, err := s.nodeService.RegenerateAgentToken(id)
	if err != nil {
		s.auditService.Append("node.rotate_token", "error", fmt.Sprintf("%s failed to rotate node token %d: %s", session.Email, id, err.Error()))
		redirectNodes(w, r, id, "", err.Error())
		return
	}
	s.auditService.Append("node.rotate_token", "success", fmt.Sprintf("%s rotated node token %d", session.Email, id))
	redirectNodes(w, r, id, "AgentToken 已重置，请重新复制并更新 node-agent 配置", "")
}

func (s *Server) handleAdminSubscriptions(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	filter := parseAdminSubscriptionsFilter(r)
	profilesPage, filteredProfiles := s.subService.QueryProfiles(storage.SubscriptionProfileListQuery{
		PageQuery: storage.PageQuery{
			Search:   filter.ProfileSearch,
			Page:     filter.ProfilePage,
			PageSize: filter.ProfilePageSize,
		},
		ClientType: filter.ProfileType,
		Enabled:    filter.ProfileEnabled,
	})
	subUsersPage, filteredSubUsers := s.subService.QueryUsers(storage.SubscriptionUserListQuery{
		PageQuery: storage.PageQuery{
			Search:   filter.UserSearch,
			Page:     filter.UserPage,
			PageSize: filter.UserPageSize,
		},
	}, baseURL(r))
	profiles := s.subService.ListProfiles()
	var selectedProfile *subscriptions.ClientProfile
	if idValue := r.URL.Query().Get("profile_id"); idValue != "" {
		if id, err := strconv.ParseInt(idValue, 10, 64); err == nil {
			selectedProfile = s.subService.ProfileByID(id)
		}
	}
	userSubs := s.subService.ListUserSubscriptions(baseURL(r))
	enabledProfiles := 0
	for _, profile := range profiles {
		if profile.Enabled {
			enabledProfiles++
		}
	}
	profilePagination := buildAdminListPagination(adminListPaginationOptions{
		Page:     filter.ProfilePage,
		PageSize: filter.ProfilePageSize,
		Total:    filteredProfiles,
		BuildURL: func(page int) string { return buildAdminSubscriptionsProfileURL(filter, page) },
	})
	userPagination := buildAdminListPagination(adminListPaginationOptions{
		Page:     filter.UserPage,
		PageSize: filter.UserPageSize,
		Total:    filteredSubUsers,
		BuildURL: func(page int) string { return buildAdminSubscriptionsUserURL(filter, page) },
	})
	data := s.withCSRFToken(w, r, map[string]any{
		"Title":                "订阅",
		"CurrentAdmin":         session.Email,
		"SidebarSection":       "subscriptions",
		"Now":                  "now",
		"Nodes":                s.nodeService.List(),
		"Profiles":             profilesPage,
		"SubscriptionUsers":    subUsersPage,
		"SelectedProfile":      selectedProfile,
		"AddressRuleHint":      "http://ip/sub/{token}/{client}",
		"SampleAddress":        baseURL(r) + "/sub/{token}/{client}",
		"TotalProfiles":        len(profiles),
		"EnabledProfiles":      enabledProfiles,
		"TotalUsers":           len(userSubs),
		"ProfileSearchQuery":   filter.ProfileSearch,
		"ActiveProfileType":    filter.ProfileType,
		"ActiveProfileEnabled": filter.ProfileEnabled,
		"UserSearchQuery":      filter.UserSearch,
		"ProfilePagination":    profilePagination,
		"UserPagination":       userPagination,
		"PageSizeOptions":      []int{10, 20, 50, 100, 200},
		"Notice":               strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":                strings.TrimSpace(r.URL.Query().Get("error")),
	})
	if data == nil {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_subscriptions.gohtml", data)
}

func (s *Server) handleSubscriptionProfileCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	rules := splitLines(r.FormValue("rules"))
	assignedNodeIDs := parseSelectedNodeIDs(r)
	enabled := r.FormValue("enabled") != "false"
	if err := s.subService.CreateProfile(
		r.FormValue("name"),
		r.FormValue("client_type"),
		r.FormValue("description"),
		rules,
		r.FormValue("proxy_groups_raw"),
		r.FormValue("rules_raw"),
		assignedNodeIDs,
		enabled,
	); err != nil {
		s.auditService.Append("subscription.profile.create", "error", fmt.Sprintf("%s failed to create subscription profile: %s", session.Email, err.Error()))
		redirectSubscriptions(w, r, 0, "", err.Error())
		return
	}
	s.auditService.Append("subscription.profile.create", "success", fmt.Sprintf("%s created subscription profile %s", session.Email, r.FormValue("name")))
	redirectSubscriptions(w, r, 0, "订阅模板已创建", "")
}

func (s *Server) handleSubscriptionProfileUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("profile_id"), 10, 64)
	rules := splitLines(r.FormValue("rules"))
	assignedNodeIDs := parseSelectedNodeIDs(r)
	enabled := r.FormValue("enabled") == "true"
	if err := s.subService.UpdateProfile(
		id,
		r.FormValue("name"),
		r.FormValue("client_type"),
		r.FormValue("description"),
		rules,
		r.FormValue("proxy_groups_raw"),
		r.FormValue("rules_raw"),
		assignedNodeIDs,
		enabled,
	); err != nil {
		s.auditService.Append("subscription.profile.update", "error", fmt.Sprintf("%s failed to update subscription profile %d: %s", session.Email, id, err.Error()))
		redirectSubscriptions(w, r, id, "", err.Error())
		return
	}
	s.auditService.Append("subscription.profile.update", "success", fmt.Sprintf("%s updated subscription profile %d", session.Email, id))
	redirectSubscriptions(w, r, id, "订阅模板已更新", "")
}

func (s *Server) handleSubscriptionProfileDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if !requireCSRF(w, r) {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("profile_id"), 10, 64)
	if err := s.subService.DeleteProfile(id); err != nil {
		s.auditService.Append("subscription.profile.delete", "error", fmt.Sprintf("%s failed to delete subscription profile %d: %s", session.Email, id, err.Error()))
		redirectSubscriptions(w, r, 0, "", err.Error())
		return
	}
	s.auditService.Append("subscription.profile.delete", "success", fmt.Sprintf("%s deleted subscription profile %d", session.Email, id))
	redirectSubscriptions(w, r, 0, "订阅模板已删除", "")
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	filter := parseAuditFilter(r)
	trafficRows := s.auditService.TrafficRecords(filter.UserEmail, filter.Start, filter.End, 0)
	accessRows := s.auditService.AccessRecords(filter.UserEmail, filter.Start, filter.End, filter.TargetKind, 0)
	trafficViewRows := buildTrafficAuditRows(trafficRows)
	accessViewRows := buildAccessAuditRows(accessRows)
	if filter.View == "access" && filter.Query != "" {
		accessViewRows = filterAccessAuditRows(accessViewRows, filter.Query)
	}
	trafficPagination := buildAuditPagination(filter, "traffic", len(trafficViewRows))
	accessPagination := buildAuditPagination(filter, "access", len(accessViewRows))
	if filter.View == "traffic" {
		trafficViewRows = paginateAuditRows(trafficViewRows, trafficPagination.Page, trafficPagination.PageSize)
	} else {
		accessViewRows = paginateAuditRows(accessViewRows, accessPagination.Page, accessPagination.PageSize)
	}
	selectedUserLabel := "全部用户"
	if filter.UserEmail != "" {
		selectedUserLabel = filter.UserEmail
		if user := s.userService.FindByEmail(filter.UserEmail); user != nil {
			selectedUserLabel = fmt.Sprintf("%s · %s", user.UserName, user.Email)
		}
	}
	tabURLs := buildAuditTabURLs(filter)
	kindURLs := buildAccessTargetKindURLs(filter)
	_ = s.tmpl.ExecuteTemplate(w, "admin_audit.gohtml", map[string]any{
		"Title":               "审计",
		"CurrentAdmin":        session.Email,
		"SidebarSection":      "audit",
		"Now":                 "now",
		"Filter":              filter,
		"SelectedUser":        selectedUserLabel,
		"TrafficRecords":      trafficViewRows,
		"AccessRecords":       accessViewRows,
		"TrafficCount":        trafficPagination.Total,
		"AccessLogCount":      accessPagination.Total,
		"TrafficTotalMB":      sumTrafficAuditRows(buildTrafficAuditRows(trafficRows)),
		"TrafficTabURL":       tabURLs["traffic"],
		"AccessTabURL":        tabURLs["access"],
		"AccessKindAllURL":    kindURLs["all"],
		"AccessKindDomainURL": kindURLs["domain"],
		"AccessKindIPURL":     kindURLs["ip"],
		"Pagination":          chooseAuditPagination(filter.View, trafficPagination, accessPagination),
	})
}

func (s *Server) handleAdminAuditUserSearch(w http.ResponseWriter, r *http.Request) {
	_, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	query := strings.TrimSpace(r.URL.Query().Get("q"))
	if len([]rune(query)) < 2 {
		writeJSON(w, http.StatusOK, map[string]any{
			"items": []map[string]any{},
		})
		return
	}

	items := s.userService.SearchByEmail(query, 20)
	payload := make([]map[string]any, 0, len(items))
	for _, item := range items {
		payload = append(payload, map[string]any{
			"email":     item.Email,
			"user_name": item.UserName,
			"label":     auditUserLabel(item),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": payload,
	})
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	type systemLogView struct {
		Time   string
		Actor  string
		Action string
		Target string
		Result string
		Source string
	}
	type runtimeEventView struct {
		Time       string
		Node       string
		Event      string
		Level      string
		LevelClass string
		Message    string
		Detail     string
	}

	activeView := strings.TrimSpace(r.URL.Query().Get("view"))
	if activeView != "runtime" {
		activeView = "system"
	}
	activeLevel := normalizeRuntimeEventLevel(r.URL.Query().Get("level"))
	pageSize := normalizeAdminLogsLimit(r.URL.Query().Get("limit"))
	page := normalizeAdminLogsPage(r.URL.Query().Get("page"))

	rawLogs := s.auditService.List()
	systemLogs := make([]systemLogView, 0, len(rawLogs))
	for _, row := range rawLogs {
		systemLogs = append(systemLogs, systemLogView{
			Time:   row.Time,
			Actor:  "system",
			Action: row.EventType,
			Target: "-",
			Result: row.Result,
			Source: "control-plane",
		})
	}

	rawRuntimeEvents := s.auditService.RecentNodeAudit(0)
	runtimeEvents := make([]runtimeEventView, 0, len(rawRuntimeEvents))
	for _, row := range rawRuntimeEvents {
		if activeView == "runtime" && !matchesRuntimeEventLevel(row.Level, activeLevel) {
			continue
		}
		runtimeEvents = append(runtimeEvents, runtimeEventView{
			Time:       row.Time,
			Node:       row.NodeName,
			Event:      row.EventType,
			Level:      normalizeRuntimeEventLevelLabel(row.Level),
			LevelClass: runtimeEventLevelClass(row.Level),
			Message:    row.Message,
			Detail:     row.Detail,
		})
	}

	total := len(systemLogs)
	if activeView == "runtime" {
		total = len(runtimeEvents)
	}
	pagination := buildAdminLogsPagination(activeView, activeLevel, total, page, pageSize)
	systemLogs = paginateAuditRows(systemLogs, pagination.Page, pagination.PageSize)
	runtimeEvents = paginateAuditRows(runtimeEvents, pagination.Page, pagination.PageSize)

	_ = s.tmpl.ExecuteTemplate(w, "admin_logs.gohtml", map[string]any{
		"Title":                "日志",
		"CurrentAdmin":         session.Email,
		"SidebarSection":       "logs",
		"Now":                  "now",
		"ActiveView":           activeView,
		"ActiveRuntimeLevel":   activeLevel,
		"DisplayLimitOptions":  []int{50, 100, 200, 500},
		"SystemLogsURL":        buildAdminLogsURL("system", "all", 1, pageSize),
		"RuntimeEventsURL":     buildAdminLogsURL("runtime", activeLevel, 1, pageSize),
		"RuntimeLevelAllURL":   buildAdminLogsURL("runtime", "all", 1, pageSize),
		"RuntimeLevelInfoURL":  buildAdminLogsURL("runtime", "info", 1, pageSize),
		"RuntimeLevelWarnURL":  buildAdminLogsURL("runtime", "warn", 1, pageSize),
		"RuntimeLevelErrorURL": buildAdminLogsURL("runtime", "error", 1, pageSize),
		"SystemLogs":           systemLogs,
		"RuntimeEvents":        runtimeEvents,
		"Pagination":           pagination,
	})
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	session, ok := s.authService.Current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return auth.Session{}, false
	}
	if !session.IsAdmin {
		http.Redirect(w, r, "/user", http.StatusFound)
		return auth.Session{}, false
	}
	return session, true
}

func ouNameFromDN(dn string) string {
	for _, part := range strings.Split(dn, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToUpper(part), "OU=") {
			return strings.TrimPrefix(strings.TrimPrefix(part, "OU="), "ou=")
		}
	}
	return dn
}

func baseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwarded := r.Header.Get("X-Forwarded-Proto"); forwarded != "" {
		scheme = forwarded
	}
	return scheme + "://" + r.Host
}

func splitLines(value string) []string {
	lines := strings.Split(value, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func parseSelectedNodeIDs(r *http.Request) []int64 {
	_ = r.ParseForm()
	rawValues := r.Form["node_ids"]
	if len(rawValues) == 0 {
		return nil
	}
	out := make([]int64, 0, len(rawValues))
	seen := map[int64]struct{}{}
	for _, raw := range rawValues {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

type permissionRedirectOptions struct {
	DN     string
	RuleID int64
	Notice string
	Error  string
}

func redirectToLogin(w http.ResponseWriter, r *http.Request, tab, username, message string) {
	values := url.Values{}
	if tab != "" {
		values.Set("tab", tab)
	}
	if username != "" {
		values.Set("username", username)
	}
	if message != "" {
		values.Set("error", message)
	}
	target := "/login"
	if encoded := values.Encode(); encoded != "" {
		target += "?" + encoded
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func redirectPermissions(w http.ResponseWriter, r *http.Request, opts permissionRedirectOptions) {
	values := url.Values{}
	if opts.DN != "" {
		values.Set("dn", opts.DN)
	}
	if opts.RuleID > 0 {
		values.Set("rule_id", strconv.FormatInt(opts.RuleID, 10))
	}
	if opts.Notice != "" {
		values.Set("notice", opts.Notice)
	}
	if opts.Error != "" {
		values.Set("error", opts.Error)
	}
	target := "/admin/permissions"
	if encoded := values.Encode(); encoded != "" {
		target += "?" + encoded
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func redirectSettings(w http.ResponseWriter, r *http.Request, message string) {
	target := "/admin/settings"
	if message != "" {
		target += "?error=" + url.QueryEscape(message)
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func redirectSettingsWithNotice(w http.ResponseWriter, r *http.Request, message string) {
	target := "/admin/settings"
	if message != "" {
		target += "?notice=" + url.QueryEscape(message)
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func settingsSavedNotice(section string) string {
	switch section {
	case "local_admin_password":
		return "本地管理员密码修改成功"
	case "local_admin":
		return "本地管理员设置已保存"
	case "ldap", "oidc", "audit":
		return "配置已保存，立即生效"
	default:
		return "配置已保存，重启后生效"
	}
}

func buildDashboardRuntimeStatuses(cfg config.Config, enabledNodes []nodes.Node) []dashboardRuntimeStatus {
	statuses := []dashboardRuntimeStatus{
		{
			Title:  "LDAP",
			Detail: "未启用",
			Level:  "warn",
		},
		{
			Title:  "OIDC / SSO",
			Detail: "未启用",
			Level:  "warn",
		},
	}

	if cfg.Auth.LDAPEnabled {
		statuses[0] = dashboardRuntimeStatus{
			Title:  "LDAP",
			Detail: "已启用但配置不完整",
			Level:  "danger",
		}
		if cfg.Auth.LDAPActive() {
			statuses[0] = dashboardRuntimeStatus{
				Title:  "LDAP",
				Detail: "已启用并完成配置",
				Level:  "ok",
			}
		}
	}
	if cfg.Auth.OIDCEnabled {
		statuses[1] = dashboardRuntimeStatus{
			Title:  "OIDC / SSO",
			Detail: "已启用但配置不完整",
			Level:  "danger",
		}
		if cfg.Auth.OIDCActive() {
			statuses[1] = dashboardRuntimeStatus{
				Title:  "OIDC / SSO",
				Detail: "已启用并完成配置",
				Level:  "ok",
			}
		}
	}

	dbStatus := dashboardRuntimeStatus{
		Title:  "数据存储",
		Detail: "内存模式",
		Level:  "warn",
	}
	if cfg.Database.Enabled {
		driver := strings.ToLower(strings.TrimSpace(cfg.Database.Driver))
		switch driver {
		case "sqlite", "sqlite3", "":
			dbStatus = dashboardRuntimeStatus{
				Title:  "数据存储",
				Detail: "SQLite 已启用",
				Level:  "ok",
			}
		default:
			dbStatus = dashboardRuntimeStatus{
				Title:  "数据存储",
				Detail: fmt.Sprintf("%s 已启用", strings.ToUpper(driver)),
				Level:  "ok",
			}
		}
	}

	nodeStatus := dashboardRuntimeStatus{
		Title:  "节点联动",
		Detail: "暂无已启用节点",
		Level:  "warn",
	}
	if total := len(enabledNodes); total > 0 {
		online := countOnlineNodes(enabledNodes)
		level := "danger"
		if online > 0 {
			level = "ok"
		}
		nodeStatus = dashboardRuntimeStatus{
			Title:  "节点联动",
			Detail: fmt.Sprintf("%d / %d 节点在线", online, total),
			Level:  level,
		}
	}

	return append(statuses, dbStatus, nodeStatus)
}

func buildDashboardEvents(logs []audit.Log, limit int) []dashboardEvent {
	if limit <= 0 || len(logs) == 0 {
		return nil
	}
	if len(logs) > limit {
		logs = logs[:limit]
	}
	events := make([]dashboardEvent, 0, len(logs))
	for _, row := range logs {
		events = append(events, dashboardEvent{
			Title:  row.EventType,
			Detail: row.Message,
			Time:   row.Time,
		})
	}
	return events
}

func buildUserOnlineSourceSummary(email string, sessions []audit.OnlineSession, previewLimit int) userOnlineSourceSummary {
	email = strings.ToLower(strings.TrimSpace(email))
	seen := map[string]struct{}{}
	preview := make([]string, 0, previewLimit)
	for _, row := range sessions {
		if email == "" || !strings.EqualFold(strings.TrimSpace(row.UserEmail), email) {
			continue
		}
		sourceIP := strings.TrimSpace(row.SourceIP)
		if sourceIP == "" {
			continue
		}
		if _, ok := seen[sourceIP]; ok {
			continue
		}
		seen[sourceIP] = struct{}{}
		if previewLimit <= 0 || len(preview) < previewLimit {
			preview = append(preview, sourceIP)
		}
	}
	return userOnlineSourceSummary{
		Count:     len(seen),
		SourceIPs: preview,
	}
}

func passwordLoginEnabled(cfg config.AuthConfig) bool {
	return cfg.LocalAdminEnabled || cfg.LDAPActive()
}

func resolveLoginTab(cfg config.AuthConfig, requested string) string {
	requested = strings.TrimSpace(requested)
	if requested == "sso" && cfg.OIDCActive() {
		return "sso"
	}
	if passwordLoginEnabled(cfg) {
		return "ldap"
	}
	if cfg.OIDCActive() {
		return "sso"
	}
	return "ldap"
}

func localAdminForceEnabledByEnv() bool {
	return envFlagEnabled("V2_PLANE_FORCE_LOCAL_ADMIN")
}

func localAdminPasswordForcedByEnv() bool {
	return strings.TrimSpace(os.Getenv("V2_PLANE_LOCAL_ADMIN_PASSWORD")) != "" ||
		strings.TrimSpace(os.Getenv("V2_PLANE_LOCAL_ADMIN_PASSWORD_HASH")) != ""
}

func envFlagEnabled(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func (s *Server) withCSRFToken(w http.ResponseWriter, r *http.Request, data map[string]any) map[string]any {
	token, err := ensureCSRFCookie(w, r)
	if err != nil {
		http.Error(w, "failed to initialize csrf token", http.StatusInternalServerError)
		return nil
	}
	data["CSRFToken"] = token
	return data
}

func ensureCSRFCookie(w http.ResponseWriter, r *http.Request) (string, error) {
	if r != nil {
		if cookie, err := r.Cookie(csrfCookieName); err == nil {
			token := strings.TrimSpace(cookie.Value)
			if token != "" {
				return token, nil
			}
		}
	}

	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	expiresAt := time.Now().Add(csrfTokenTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   usesSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		MaxAge:   int(csrfTokenTTL.Seconds()),
	})
	return token, nil
}

func requireCSRF(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return false
	}
	expected := strings.TrimSpace(cookie.Value)
	if expected == "" {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return false
	}

	provided := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if provided == "" {
		provided = strings.TrimSpace(r.FormValue(csrfFormFieldName))
	}
	if provided == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) != 1 {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return false
	}
	return true
}

func redirectNodes(w http.ResponseWriter, r *http.Request, nodeID int64, notice, message string) {
	target := "/admin/nodes"
	values := url.Values{}
	if nodeID > 0 {
		values.Set("node_id", strconv.FormatInt(nodeID, 10))
	}
	if notice != "" {
		values.Set("notice", notice)
	}
	if message != "" {
		values.Set("error", message)
	}
	if encoded := values.Encode(); encoded != "" {
		target += "?" + encoded
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func redirectSubscriptions(w http.ResponseWriter, r *http.Request, profileID int64, notice, message string) {
	target := "/admin/subscriptions"
	values := url.Values{}
	if profileID > 0 {
		values.Set("profile_id", strconv.FormatInt(profileID, 10))
	}
	if notice != "" {
		values.Set("notice", notice)
	}
	if message != "" {
		values.Set("error", message)
	}
	if encoded := values.Encode(); encoded != "" {
		target += "?" + encoded
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func normalizeActor(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "unknown"
	}
	return value
}

func countOnlineNodes(nodes []nodes.Node) int {
	total := 0
	for _, node := range nodes {
		if node.Online {
			total++
		}
	}
	return total
}

func parseNodeInput(r *http.Request) (nodes.Input, error) {
	port, err := nodes.ParsePort(r.FormValue("port"))
	if err != nil {
		return nodes.Input{}, fmt.Errorf("端口格式不正确")
	}
	return nodes.Input{
		Name:           r.FormValue("name"),
		Group:          r.FormValue("group"),
		Region:         r.FormValue("region"),
		Protocol:       r.FormValue("protocol"),
		NodeType:       r.FormValue("node_type"),
		ClassLabel:     r.FormValue("class_label"),
		TrafficRate:    r.FormValue("traffic_rate"),
		Host:           r.FormValue("host"),
		Port:           port,
		ListenIP:       r.FormValue("listen_ip"),
		SendIP:         r.FormValue("send_ip"),
		Security:       r.FormValue("security"),
		Transport:      r.FormValue("transport"),
		SNI:            r.FormValue("sni"),
		Path:           r.FormValue("path"),
		HostHeader:     r.FormValue("host_header"),
		PublicKey:      r.FormValue("public_key"),
		ShortID:        r.FormValue("short_id"),
		UUID:           r.FormValue("uuid"),
		Password:       r.FormValue("password"),
		Cipher:         r.FormValue("cipher"),
		AllowInsecure:  r.FormValue("allow_insecure") == "true",
		AgentToken:     r.FormValue("agent_token"),
		BandwidthLimit: r.FormValue("bandwidth_limit"),
		Tags:           r.FormValue("tags"),
		Description:    r.FormValue("description"),
		Enabled:        r.FormValue("enabled") != "false",
	}, nil
}

func (s *Server) requireNode(w http.ResponseWriter, r *http.Request) (nodes.Node, bool) {
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Node-Token"))
	}
	if token == "" {
		if strings.TrimSpace(r.URL.Query().Get("token")) != "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "node token query parameter is not allowed"})
			return nodes.Node{}, false
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "missing node token"})
		return nodes.Node{}, false
	}
	node := s.nodeService.ByAgentToken(token)
	if node == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid node token"})
		return nodes.Node{}, false
	}
	if !node.Enabled {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "node disabled"})
		return nodes.Node{}, false
	}
	return *node, true
}

func issueOIDCAuthCookies(w http.ResponseWriter, r *http.Request) (string, string, error) {
	state, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	nonce, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	expiresAt := time.Now().Add(oidcStateTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state,
		Path:     "/callback/enterprise",
		HttpOnly: true,
		Secure:   usesSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		MaxAge:   int(oidcStateTTL.Seconds()),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     oidcNonceCookieName,
		Value:    nonce,
		Path:     "/callback/enterprise",
		HttpOnly: true,
		Secure:   usesSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		MaxAge:   int(oidcStateTTL.Seconds()),
	})
	return state, nonce, nil
}

func consumeOIDCAuthCookies(w http.ResponseWriter, r *http.Request) (string, bool) {
	queryState := strings.TrimSpace(r.URL.Query().Get("state"))
	stateCookie, err := r.Cookie(oidcStateCookieName)
	if err != nil {
		clearOIDCAuthCookies(w, r)
		return "", false
	}
	nonceCookie, err := r.Cookie(oidcNonceCookieName)
	clearOIDCAuthCookies(w, r)
	cookieState := strings.TrimSpace(stateCookie.Value)
	if queryState == "" || cookieState == "" {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(queryState), []byte(cookieState)) != 1 {
		return "", false
	}
	if err != nil {
		return "", true
	}
	return strings.TrimSpace(nonceCookie.Value), true
}

func clearOIDCAuthCookies(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/callback/enterprise",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   usesSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     oidcNonceCookieName,
		Value:    "",
		Path:     "/callback/enterprise",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   usesSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func splitScopeValues(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' '
	})
	out := make([]string, 0, len(parts))
	seen := map[string]struct{}{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, ok := seen[part]; ok {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
}

func preserveSecretValue(current, submitted string) string {
	if strings.TrimSpace(submitted) == "" {
		return current
	}
	return submitted
}

func preserveNonNegativeInt(current int, submitted string) (int, error) {
	submitted = strings.TrimSpace(submitted)
	if submitted == "" {
		return current, nil
	}
	value, err := strconv.Atoi(submitted)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("invalid non-negative integer")
	}
	return value, nil
}

func normalizeRuntimeEventLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return "all"
	case "info":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error", "fatal":
		return "error"
	default:
		return "all"
	}
}

func matchesRuntimeEventLevel(level, active string) bool {
	if active == "all" {
		return true
	}
	switch normalizeRuntimeEventLevel(level) {
	case "warn":
		return active == "warn"
	case "error":
		return active == "error"
	case "info":
		return active == "info"
	default:
		return false
	}
}

func runtimeEventLevelClass(level string) string {
	switch normalizeRuntimeEventLevel(level) {
	case "warn":
		return "level-warn"
	case "error":
		return "level-error"
	default:
		return "level-info"
	}
}

func normalizeRuntimeEventLevelLabel(level string) string {
	switch normalizeRuntimeEventLevel(level) {
	case "warn":
		return "WARN"
	case "error":
		return "ERROR"
	default:
		return "INFO"
	}
}

func normalizeAdminLogsLimit(raw string) int {
	switch strings.TrimSpace(raw) {
	case "50":
		return 50
	case "200":
		return 200
	case "500":
		return 500
	default:
		return 100
	}
}

func normalizeAdminLogsPage(raw string) int {
	page, _ := strconv.Atoi(strings.TrimSpace(raw))
	if page <= 0 {
		return 1
	}
	return page
}

func buildAdminLogsPagination(view, level string, total, page, pageSize int) auditPaginationView {
	if pageSize <= 0 {
		pageSize = 100
	}
	totalPages := 1
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}
	if page <= 0 {
		page = 1
	}
	if page > totalPages {
		page = totalPages
	}

	start := 0
	end := 0
	if total > 0 {
		start = (page-1)*pageSize + 1
		end = start + pageSize - 1
		if end > total {
			end = total
		}
	}

	pagination := auditPaginationView{
		Page:       page,
		PageSize:   pageSize,
		Total:      total,
		TotalPages: totalPages,
		Start:      start,
		End:        end,
		HasPrev:    page > 1,
		HasNext:    page < totalPages,
	}
	if pagination.HasPrev {
		pagination.PrevURL = buildAdminLogsURL(view, level, page-1, pageSize)
	}
	if pagination.HasNext {
		pagination.NextURL = buildAdminLogsURL(view, level, page+1, pageSize)
	}
	return pagination
}

func buildAdminLogsURL(view, level string, page, limit int) string {
	values := url.Values{}
	values.Set("view", view)
	values.Set("limit", strconv.Itoa(normalizeAdminLogsLimit(strconv.Itoa(limit))))
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	if view == "runtime" {
		values.Set("level", normalizeRuntimeEventLevel(level))
	}
	return "/admin/logs?" + values.Encode()
}

func usesSecureCookies(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	forwardedProto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(forwardedProto, "https")
}

func randomToken(length int) (string, error) {
	buf := make([]byte, (length/2)+1)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf)[:length], nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func timeNowString() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

type auditFilterView struct {
	UserEmail  string
	View       string
	Range      string
	TargetKind string
	Query      string
	Page       int
	PageSize   int
	From       string
	To         string
	RangeLabel string
	Start      time.Time
	End        time.Time
}

type auditUserOptionView struct {
	Email    string
	UserName string
	Status   string
	Selected bool
}

type trafficAuditRowView struct {
	Time         string
	UserEmail    string
	NodeName     string
	UploadMB     float64
	DownloadMB   float64
	TotalMB      float64
	RequestCount int
}

type accessAuditRowView struct {
	Time         string
	UserEmail    string
	NodeName     string
	TargetDomain string
	TargetIP     string
	TargetPort   string
	Network      string
	Status       string
}

type auditPaginationView struct {
	Page       int
	PageSize   int
	Total      int
	TotalPages int
	Start      int
	End        int
	HasPrev    bool
	HasNext    bool
	PrevURL    string
	NextURL    string
}

type adminListPaginationOptions struct {
	Page     int
	PageSize int
	Total    int
	BuildURL func(page int) string
}

type adminUsersFilterView struct {
	Search   string
	Status   string
	Role     string
	Page     int
	PageSize int
}

type adminNodesFilterView struct {
	Search   string
	Protocol string
	Enabled  string
	Online   string
	Page     int
	PageSize int
}

type adminSubscriptionsFilterView struct {
	ProfileSearch   string
	ProfileType     string
	ProfileEnabled  string
	ProfilePage     int
	ProfilePageSize int
	UserSearch      string
	UserPage        int
	UserPageSize    int
}

type adminPermissionsFilterView struct {
	Search    string
	MatchType string
	Policy    string
	Enabled   string
	Page      int
	PageSize  int
}

func parseAuditFilter(r *http.Request) auditFilterView {
	page, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("page")))
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("page_size")))
	switch pageSize {
	case 50, 100, 200:
	default:
		pageSize = 100
	}
	filter := auditFilterView{
		UserEmail:  strings.TrimSpace(r.URL.Query().Get("user")),
		View:       strings.ToLower(strings.TrimSpace(r.URL.Query().Get("view"))),
		Range:      strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range"))),
		TargetKind: strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target_kind"))),
		Query:      strings.TrimSpace(r.URL.Query().Get("q")),
		Page:       page,
		PageSize:   pageSize,
		From:       strings.TrimSpace(r.URL.Query().Get("from")),
		To:         strings.TrimSpace(r.URL.Query().Get("to")),
	}
	if filter.View != "access" {
		filter.View = "traffic"
	}
	switch filter.TargetKind {
	case "", "all", "domain", "ip":
	default:
		filter.TargetKind = "all"
	}
	if filter.TargetKind == "" {
		filter.TargetKind = "all"
	}
	switch filter.Range {
	case "1d", "7d", "1m", "custom":
	default:
		filter.Range = "7d"
	}
	filter.Start, filter.End, filter.RangeLabel = resolveAuditRange(filter.Range, filter.From, filter.To, time.Now())
	return filter
}

func parseAdminUsersFilter(r *http.Request) adminUsersFilterView {
	return adminUsersFilterView{
		Search:   strings.TrimSpace(r.URL.Query().Get("q")),
		Status:   normalizeUsersStatus(r.URL.Query().Get("status")),
		Role:     normalizeUsersRole(r.URL.Query().Get("role")),
		Page:     normalizeAdminListPage(r.URL.Query().Get("page")),
		PageSize: normalizeAdminListPageSize(r.URL.Query().Get("page_size")),
	}
}

func parseAdminNodesFilter(r *http.Request) adminNodesFilterView {
	return adminNodesFilterView{
		Search:   strings.TrimSpace(r.URL.Query().Get("q")),
		Protocol: normalizeNodesProtocol(r.URL.Query().Get("protocol")),
		Enabled:  normalizeToggleFilter(r.URL.Query().Get("enabled")),
		Online:   normalizeToggleFilter(r.URL.Query().Get("online")),
		Page:     normalizeAdminListPage(r.URL.Query().Get("page")),
		PageSize: normalizeAdminListPageSize(r.URL.Query().Get("page_size")),
	}
}

func parseAdminSubscriptionsFilter(r *http.Request) adminSubscriptionsFilterView {
	return adminSubscriptionsFilterView{
		ProfileSearch:   strings.TrimSpace(r.URL.Query().Get("profile_q")),
		ProfileType:     normalizeSubscriptionClientType(r.URL.Query().Get("profile_type")),
		ProfileEnabled:  normalizeToggleFilter(r.URL.Query().Get("profile_enabled")),
		ProfilePage:     normalizeAdminListPage(r.URL.Query().Get("profile_page")),
		ProfilePageSize: normalizeAdminListPageSize(r.URL.Query().Get("profile_page_size")),
		UserSearch:      strings.TrimSpace(r.URL.Query().Get("user_q")),
		UserPage:        normalizeAdminListPage(r.URL.Query().Get("user_page")),
		UserPageSize:    normalizeAdminListPageSize(r.URL.Query().Get("user_page_size")),
	}
}

func parseAdminPermissionsFilter(r *http.Request) adminPermissionsFilterView {
	return adminPermissionsFilterView{
		Search:    strings.TrimSpace(r.URL.Query().Get("q")),
		MatchType: normalizePermissionsMatchTypeFilter(r.URL.Query().Get("match_type")),
		Policy:    normalizePermissionsPolicyFilter(r.URL.Query().Get("policy")),
		Enabled:   normalizeToggleFilter(r.URL.Query().Get("enabled")),
		Page:      normalizeAdminListPage(r.URL.Query().Get("page")),
		PageSize:  normalizeAdminListPageSize(r.URL.Query().Get("page_size")),
	}
}

func normalizeAdminListPage(raw string) int {
	page, _ := strconv.Atoi(strings.TrimSpace(raw))
	if page <= 0 {
		return 1
	}
	return page
}

func normalizeAdminListPageSize(raw string) int {
	value, _ := strconv.Atoi(strings.TrimSpace(raw))
	switch value {
	case 10, 20, 50, 100, 200:
		return value
	default:
		return 20
	}
}

func normalizeUsersStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "all":
		return "all"
	case "archived":
		return "archived"
	default:
		return "current"
	}
}

func normalizeUsersRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "admin":
		return "admin"
	case "member", "user":
		return "member"
	default:
		return "all"
	}
}

func normalizeNodesProtocol(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	switch value {
	case "", "all", "vmess", "trojan", "shadowsocks", "hysteria2":
		return value
	default:
		return "all"
	}
}

func normalizeToggleFilter(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "enabled", "online":
		return "true"
	case "false", "disabled", "offline":
		return "false"
	default:
		return "all"
	}
}

func normalizeSubscriptionClientType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all", "clash", "singbox", "v2ray":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "all"
	}
}

func normalizePermissionsMatchTypeFilter(raw string) string {
	switch normalizePermissionMatchType(raw) {
	case permissions.MatchTypeOU, permissions.MatchTypeGroup, permissions.MatchTypeUser:
		return normalizePermissionMatchType(raw)
	default:
		return "all"
	}
}

func normalizePermissionsPolicyFilter(raw string) string {
	switch normalizePolicyFilterValue(raw) {
	case permissions.PolicyAdmin, permissions.PolicyAllow, permissions.PolicyDeny:
		return normalizePolicyFilterValue(raw)
	default:
		return "all"
	}
}

func normalizePolicyFilterValue(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "admin", "管理员":
		return permissions.PolicyAdmin
	case "allow", "allow_login", "允许", "允许登录":
		return permissions.PolicyAllow
	case "deny", "deny_login", "拒绝", "拒绝登录":
		return permissions.PolicyDeny
	default:
		return ""
	}
}

func buildAdminListPagination(opts adminListPaginationOptions) auditPaginationView {
	pageSize := opts.PageSize
	if pageSize <= 0 {
		pageSize = 20
	}

	totalPages := 1
	if opts.Total > 0 {
		totalPages = (opts.Total + pageSize - 1) / pageSize
	}

	page := opts.Page
	if page <= 0 {
		page = 1
	}
	if page > totalPages {
		page = totalPages
	}

	start, end := 0, 0
	if opts.Total > 0 {
		start = (page-1)*pageSize + 1
		end = start + pageSize - 1
		if end > opts.Total {
			end = opts.Total
		}
	}

	pagination := auditPaginationView{
		Page:       page,
		PageSize:   pageSize,
		Total:      opts.Total,
		TotalPages: totalPages,
		Start:      start,
		End:        end,
		HasPrev:    page > 1,
		HasNext:    page < totalPages,
	}
	if opts.BuildURL != nil && pagination.HasPrev {
		pagination.PrevURL = opts.BuildURL(page - 1)
	}
	if opts.BuildURL != nil && pagination.HasNext {
		pagination.NextURL = opts.BuildURL(page + 1)
	}
	return pagination
}

func buildAdminUsersURL(filter adminUsersFilterView, page int) string {
	values := url.Values{}
	if filter.Search != "" {
		values.Set("q", filter.Search)
	}
	if filter.Status != "" && filter.Status != "current" {
		values.Set("status", filter.Status)
	}
	if filter.Role != "" && filter.Role != "all" {
		values.Set("role", filter.Role)
	}
	if filter.PageSize > 0 {
		values.Set("page_size", strconv.Itoa(filter.PageSize))
	}
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	return "/admin/users?" + values.Encode()
}

func buildAdminNodesURL(filter adminNodesFilterView, page int) string {
	values := url.Values{}
	if filter.Search != "" {
		values.Set("q", filter.Search)
	}
	if filter.Protocol != "" && filter.Protocol != "all" {
		values.Set("protocol", filter.Protocol)
	}
	if filter.Enabled != "" && filter.Enabled != "all" {
		values.Set("enabled", filter.Enabled)
	}
	if filter.Online != "" && filter.Online != "all" {
		values.Set("online", filter.Online)
	}
	if filter.PageSize > 0 {
		values.Set("page_size", strconv.Itoa(filter.PageSize))
	}
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	return "/admin/nodes?" + values.Encode()
}

func buildAdminSubscriptionsProfileURL(filter adminSubscriptionsFilterView, page int) string {
	values := url.Values{}
	if filter.ProfileSearch != "" {
		values.Set("profile_q", filter.ProfileSearch)
	}
	if filter.ProfileType != "" && filter.ProfileType != "all" {
		values.Set("profile_type", filter.ProfileType)
	}
	if filter.ProfileEnabled != "" && filter.ProfileEnabled != "all" {
		values.Set("profile_enabled", filter.ProfileEnabled)
	}
	if filter.ProfilePageSize > 0 {
		values.Set("profile_page_size", strconv.Itoa(filter.ProfilePageSize))
	}
	if filter.UserSearch != "" {
		values.Set("user_q", filter.UserSearch)
	}
	if filter.UserPage > 1 {
		values.Set("user_page", strconv.Itoa(filter.UserPage))
	}
	if filter.UserPageSize > 0 {
		values.Set("user_page_size", strconv.Itoa(filter.UserPageSize))
	}
	if page > 1 {
		values.Set("profile_page", strconv.Itoa(page))
	}
	return "/admin/subscriptions?" + values.Encode()
}

func buildAdminSubscriptionsUserURL(filter adminSubscriptionsFilterView, page int) string {
	values := url.Values{}
	if filter.ProfileSearch != "" {
		values.Set("profile_q", filter.ProfileSearch)
	}
	if filter.ProfileType != "" && filter.ProfileType != "all" {
		values.Set("profile_type", filter.ProfileType)
	}
	if filter.ProfileEnabled != "" && filter.ProfileEnabled != "all" {
		values.Set("profile_enabled", filter.ProfileEnabled)
	}
	if filter.ProfilePage > 1 {
		values.Set("profile_page", strconv.Itoa(filter.ProfilePage))
	}
	if filter.ProfilePageSize > 0 {
		values.Set("profile_page_size", strconv.Itoa(filter.ProfilePageSize))
	}
	if filter.UserSearch != "" {
		values.Set("user_q", filter.UserSearch)
	}
	if filter.UserPageSize > 0 {
		values.Set("user_page_size", strconv.Itoa(filter.UserPageSize))
	}
	if page > 1 {
		values.Set("user_page", strconv.Itoa(page))
	}
	return "/admin/subscriptions?" + values.Encode()
}

func buildAdminPermissionsURL(filter adminPermissionsFilterView, page int, selectedDN string, ruleID int64) string {
	values := url.Values{}
	if filter.Search != "" {
		values.Set("q", filter.Search)
	}
	if filter.MatchType != "" && filter.MatchType != "all" {
		values.Set("match_type", filter.MatchType)
	}
	if filter.Policy != "" && filter.Policy != "all" {
		values.Set("policy", filter.Policy)
	}
	if filter.Enabled != "" && filter.Enabled != "all" {
		values.Set("enabled", filter.Enabled)
	}
	if filter.PageSize > 0 {
		values.Set("page_size", strconv.Itoa(filter.PageSize))
	}
	if selectedDN != "" {
		values.Set("dn", selectedDN)
	}
	if ruleID > 0 {
		values.Set("rule_id", strconv.FormatInt(ruleID, 10))
	}
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	return "/admin/permissions?" + values.Encode()
}

func buildAuditUserOptions(items []users.User, selectedEmail string) []auditUserOptionView {
	sort.Slice(items, func(i, j int) bool {
		return strings.ToLower(items[i].Email) < strings.ToLower(items[j].Email)
	})

	selectedEmail = strings.TrimSpace(selectedEmail)
	seen := map[string]struct{}{}
	out := make([]auditUserOptionView, 0, len(items))
	for _, item := range items {
		email := strings.TrimSpace(item.Email)
		if email == "" {
			continue
		}
		key := strings.ToLower(email)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, auditUserOptionView{
			Email:    email,
			UserName: item.UserName,
			Status:   item.Status,
			Selected: strings.EqualFold(email, selectedEmail),
		})
	}
	return out
}

func auditUserLabel(user users.User) string {
	if strings.TrimSpace(user.UserName) == "" {
		return strings.TrimSpace(user.Email)
	}
	return fmt.Sprintf("%s · %s", strings.TrimSpace(user.UserName), strings.TrimSpace(user.Email))
}

func resolveAuditRange(rangeKey, fromRaw, toRaw string, now time.Time) (time.Time, time.Time, string) {
	loc := time.Local
	todayStart := time.Date(now.In(loc).Year(), now.In(loc).Month(), now.In(loc).Day(), 0, 0, 0, 0, loc)

	switch rangeKey {
	case "1d":
		return todayStart, todayStart.AddDate(0, 0, 1), "1天"
	case "1m":
		return todayStart.AddDate(0, -1, 0), todayStart.AddDate(0, 0, 1), "1月"
	case "custom":
		startDate, _ := parseAuditDate(fromRaw)
		endDate, _ := parseAuditDate(toRaw)
		if !startDate.IsZero() && !endDate.IsZero() && endDate.Before(startDate) {
			startDate, endDate = endDate, startDate
		}
		var endExclusive time.Time
		if !endDate.IsZero() {
			endExclusive = endDate.AddDate(0, 0, 1)
		}
		return startDate, endExclusive, auditCustomRangeLabel(fromRaw, toRaw)
	case "7d":
		fallthrough
	default:
		return todayStart.AddDate(0, 0, -6), todayStart.AddDate(0, 0, 1), "1周"
	}
}

func parseAuditDate(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	return time.ParseInLocation("2006-01-02", raw, time.Local)
}

func auditCustomRangeLabel(fromRaw, toRaw string) string {
	fromRaw = strings.TrimSpace(fromRaw)
	toRaw = strings.TrimSpace(toRaw)
	switch {
	case fromRaw != "" && toRaw != "":
		return fmt.Sprintf("%s 至 %s", fromRaw, toRaw)
	case fromRaw != "":
		return fmt.Sprintf("%s 之后", fromRaw)
	case toRaw != "":
		return fmt.Sprintf("%s 之前", toRaw)
	default:
		return "自定义时间"
	}
}

func buildAuditTabURLs(filter auditFilterView) map[string]string {
	views := []string{"traffic", "access"}
	out := make(map[string]string, len(views))
	for _, view := range views {
		values := url.Values{}
		if filter.UserEmail != "" {
			values.Set("user", filter.UserEmail)
		}
		if filter.Range != "" {
			values.Set("range", filter.Range)
		}
		if filter.TargetKind != "" {
			values.Set("target_kind", filter.TargetKind)
		}
		if filter.PageSize > 0 {
			values.Set("page_size", strconv.Itoa(filter.PageSize))
		}
		if filter.From != "" {
			values.Set("from", filter.From)
		}
		if filter.To != "" {
			values.Set("to", filter.To)
		}
		if view == "access" && filter.Query != "" {
			values.Set("q", filter.Query)
		}
		values.Set("view", view)
		out[view] = "/admin/audit?" + values.Encode()
	}
	return out
}

func buildAccessTargetKindURLs(filter auditFilterView) map[string]string {
	kinds := []string{"all", "domain", "ip"}
	out := make(map[string]string, len(kinds))
	for _, kind := range kinds {
		values := url.Values{}
		if filter.UserEmail != "" {
			values.Set("user", filter.UserEmail)
		}
		if filter.Range != "" {
			values.Set("range", filter.Range)
		}
		if filter.PageSize > 0 {
			values.Set("page_size", strconv.Itoa(filter.PageSize))
		}
		if filter.From != "" {
			values.Set("from", filter.From)
		}
		if filter.To != "" {
			values.Set("to", filter.To)
		}
		if filter.Query != "" {
			values.Set("q", filter.Query)
		}
		values.Set("view", "access")
		values.Set("target_kind", kind)
		out[kind] = "/admin/audit?" + values.Encode()
	}
	return out
}

func buildTrafficAuditRows(rows []audit.TrafficRecord) []trafficAuditRowView {
	out := make([]trafficAuditRowView, 0, len(rows))
	for _, row := range rows {
		out = append(out, trafficAuditRowView{
			Time:         row.Time,
			UserEmail:    row.UserEmail,
			NodeName:     row.NodeName,
			UploadMB:     row.UploadMB,
			DownloadMB:   row.DownloadMB,
			TotalMB:      row.UploadMB + row.DownloadMB,
			RequestCount: row.RequestCount,
		})
	}
	return out
}

func buildAccessAuditRows(rows []audit.AccessRecord) []accessAuditRowView {
	out := make([]accessAuditRowView, 0, len(rows))
	for _, row := range rows {
		targetDomain, targetIP := splitAuditTarget(row.TargetHost, row.TargetIP, row.Target)
		out = append(out, accessAuditRowView{
			Time:         row.Time,
			UserEmail:    row.UserEmail,
			NodeName:     row.NodeName,
			TargetDomain: targetDomain,
			TargetIP:     targetIP,
			TargetPort:   row.TargetPort,
			Network:      row.Network,
			Status:       row.Status,
		})
	}
	return out
}

func filterAccessAuditRows(rows []accessAuditRowView, query string) []accessAuditRowView {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return rows
	}
	out := make([]accessAuditRowView, 0, len(rows))
	for _, row := range rows {
		if containsAuditSearch(row.Time, query) ||
			containsAuditSearch(row.UserEmail, query) ||
			containsAuditSearch(row.NodeName, query) ||
			containsAuditSearch(row.TargetDomain, query) ||
			containsAuditSearch(row.TargetIP, query) ||
			containsAuditSearch(row.TargetPort, query) ||
			containsAuditSearch(row.Network, query) ||
			containsAuditSearch(row.Status, query) {
			out = append(out, row)
		}
	}
	return out
}

func containsAuditSearch(value, query string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(value)), query)
}

func sumTrafficAuditRows(rows []trafficAuditRowView) float64 {
	var total float64
	for _, row := range rows {
		total += row.TotalMB
	}
	return total
}

func buildAuditPagination(filter auditFilterView, view string, total int) auditPaginationView {
	pageSize := filter.PageSize
	if pageSize <= 0 {
		pageSize = 100
	}

	totalPages := 1
	if total > 0 {
		totalPages = (total + pageSize - 1) / pageSize
	}

	page := filter.Page
	if page <= 0 {
		page = 1
	}
	if page > totalPages {
		page = totalPages
	}

	start := 0
	end := 0
	if total > 0 {
		start = (page-1)*pageSize + 1
		end = start + pageSize - 1
		if end > total {
			end = total
		}
	}

	pagination := auditPaginationView{
		Page:       page,
		PageSize:   pageSize,
		Total:      total,
		TotalPages: totalPages,
		Start:      start,
		End:        end,
		HasPrev:    page > 1,
		HasNext:    page < totalPages,
	}
	if pagination.HasPrev {
		pagination.PrevURL = buildAuditPageURL(filter, view, page-1)
	}
	if pagination.HasNext {
		pagination.NextURL = buildAuditPageURL(filter, view, page+1)
	}
	return pagination
}

func buildAuditPageURL(filter auditFilterView, view string, page int) string {
	values := url.Values{}
	if filter.UserEmail != "" {
		values.Set("user", filter.UserEmail)
	}
	if filter.Range != "" {
		values.Set("range", filter.Range)
	}
	if filter.PageSize > 0 {
		values.Set("page_size", strconv.Itoa(filter.PageSize))
	}
	if view == "access" && filter.TargetKind != "" {
		values.Set("target_kind", filter.TargetKind)
	}
	if filter.From != "" {
		values.Set("from", filter.From)
	}
	if filter.To != "" {
		values.Set("to", filter.To)
	}
	if view == "access" && filter.Query != "" {
		values.Set("q", filter.Query)
	}
	values.Set("view", view)
	if page > 1 {
		values.Set("page", strconv.Itoa(page))
	}
	return "/admin/audit?" + values.Encode()
}

func chooseAuditPagination(view string, traffic, access auditPaginationView) auditPaginationView {
	if view == "access" {
		return access
	}
	return traffic
}

func paginateAuditRows[T any](rows []T, page, pageSize int) []T {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		return rows
	}
	start := (page - 1) * pageSize
	if start >= len(rows) {
		return []T{}
	}
	end := start + pageSize
	if end > len(rows) {
		end = len(rows)
	}
	return rows[start:end]
}

func splitAuditTarget(targetHost, targetIP, rawTarget string) (domain string, ip string) {
	targetHost = strings.TrimSpace(targetHost)
	targetIP = strings.TrimSpace(targetIP)
	if targetHost == "" && targetIP == "" {
		targetHost, targetIP, _, _ = parseAuditRawTarget(rawTarget)
	}
	if targetHost == "" && targetIP == "" {
		return "-", "-"
	}
	if targetHost != "" {
		return targetHost, valueOrDash(targetIP)
	}
	return "-", valueOrDash(targetIP)
}

func parseAuditRawTarget(rawTarget string) (host, ip, port, network string) {
	rawTarget = strings.TrimSpace(rawTarget)
	if rawTarget == "" {
		return "", "", "", ""
	}
	if parsed, err := url.Parse(rawTarget); err == nil && parsed.Host != "" {
		host, ip = splitAuditTargetHost(parsed.Hostname())
		return host, ip, parsed.Port(), strings.ToUpper(parsed.Scheme)
	}
	if idx := strings.Index(rawTarget, ":"); idx > 0 {
		prefix := strings.ToLower(rawTarget[:idx])
		switch prefix {
		case "tcp", "udp", "unix":
			network = strings.ToUpper(prefix)
			rawTarget = rawTarget[idx+1:]
		}
	}
	hostValue, port, err := net.SplitHostPort(rawTarget)
	if err == nil {
		host, ip = splitAuditTargetHost(strings.Trim(hostValue, "[]"))
		return host, ip, port, network
	}
	host, ip = splitAuditTargetHost(rawTarget)
	return host, ip, "", network
}

func normalizeAccessPayload(targetHost, targetIP, targetPort, network, rawTarget string) (string, string, string, string) {
	targetHost = strings.TrimSpace(targetHost)
	targetIP = strings.TrimSpace(targetIP)
	targetPort = strings.TrimSpace(targetPort)
	network = strings.TrimSpace(network)
	if targetHost != "" && targetIP == "" {
		if host, ip := splitAuditTargetHost(targetHost); ip != "" {
			targetHost = host
			targetIP = ip
		}
	}
	if targetHost == "" || targetIP == "" || targetPort == "" || network == "" {
		host, ip, port, parsedNetwork := parseAuditRawTarget(rawTarget)
		if targetHost == "" {
			targetHost = host
		}
		if targetIP == "" {
			targetIP = ip
		}
		if targetPort == "" {
			targetPort = port
		}
		if network == "" {
			network = strings.ToLower(parsedNetwork)
		}
	}
	return targetHost, targetIP, targetPort, network
}

func splitAuditTargetHost(value string) (host string, ip string) {
	value = strings.Trim(strings.TrimSpace(value), "[]")
	if value == "" {
		return "", ""
	}
	if parsed := net.ParseIP(value); parsed != nil {
		return "", value
	}
	return value, ""
}

func valueOrDash(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	return value
}
