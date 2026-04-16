package httpserver

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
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
)

//go:embed templates/*.gohtml
var templateFS embed.FS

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

func New(cfgManager *config.Manager, authService *auth.Service, userService *users.Service, permService *permissions.Service, nodeService *nodes.Service, subService *subscriptions.Service, auditService *audit.Service) http.Handler {
	tmpl := template.Must(template.New("").Funcs(template.FuncMap{
		"join": strings.Join,
		"add":  func(a, b int) int { return a + b },
		"mul":  func(a, b int) int { return a * b },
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
	mux.HandleFunc("/admin/permissions/create", s.handlePermissionCreate)
	mux.HandleFunc("/admin/permissions/update", s.handlePermissionUpdate)
	mux.HandleFunc("/admin/permissions/delete", s.handlePermissionDelete)
	mux.HandleFunc("/admin/nodes", s.handleAdminNodes)
	mux.HandleFunc("/admin/nodes/create", s.handleNodeCreate)
	mux.HandleFunc("/admin/nodes/update", s.handleNodeUpdate)
	mux.HandleFunc("/admin/nodes/delete", s.handleNodeDelete)
	mux.HandleFunc("/admin/subscriptions", s.handleAdminSubscriptions)
	mux.HandleFunc("/admin/subscriptions/create", s.handleSubscriptionProfileCreate)
	mux.HandleFunc("/admin/subscriptions/update", s.handleSubscriptionProfileUpdate)
	mux.HandleFunc("/admin/subscriptions/delete", s.handleSubscriptionProfileDelete)
	mux.HandleFunc("/admin/audit", s.handleAdminAudit)
	mux.HandleFunc("/admin/settings", s.handleAdminSettings)
	mux.HandleFunc("/admin/settings/save", s.handleSettingsSave)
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
	activeTab := strings.TrimSpace(r.URL.Query().Get("tab"))
	if activeTab != "sso" {
		activeTab = "ldap"
	}
	_ = s.tmpl.ExecuteTemplate(w, "login.gohtml", map[string]any{
		"Title":          "统一登录",
		"EnableLDAP":     true,
		"EnableOIDC":     true,
		"Host":           "",
		"PublicPanelURL": "/user",
		"ActiveTab":      activeTab,
		"Error":          strings.TrimSpace(r.URL.Query().Get("error")),
		"Username":       strings.TrimSpace(r.URL.Query().Get("username")),
	})
}

func (s *Server) handleLDAPLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	if !s.authService.HasLocalAccount(username) && !s.cfgManager.Current().Auth.LDAPEnabled {
		redirectToLogin(w, r, "ldap", username, "LDAP 登录当前未启用")
		return
	}
	password := r.FormValue("password")
	result, err := s.authService.LoginPassword(username, password)
	if err != nil {
		s.auditService.Append("auth.login.password", "deny", fmt.Sprintf("%s login denied: %s", normalizeActor(username), err.Error()))
		redirectToLogin(w, r, "ldap", username, err.Error())
		return
	}
	s.authService.IssueSession(w, result.Session)
	s.auditService.Append("auth.login."+result.Session.Provider, "success", fmt.Sprintf("%s login success: %s", result.Session.Email, result.Decision.Reason))
	if result.Session.IsAdmin {
		http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/user", http.StatusFound)
}

func (s *Server) handleSSOScan(w http.ResponseWriter, r *http.Request) {
	if !s.cfgManager.Current().Auth.OIDCEnabled {
		redirectToLogin(w, r, "sso", "", "SSO 登录当前未启用")
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "sso_scan.gohtml", map[string]any{
		"Title": "SSO 登录",
	})
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.cfgManager.Current().Auth.OIDCEnabled {
		redirectToLogin(w, r, "sso", "", "SSO 登录当前未启用")
		return
	}
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	if email == "" {
		redirectToLogin(w, r, "sso", "", "SSO 回调缺少邮箱信息")
		return
	}
	result, err := s.authService.LoginOIDC(email)
	if err != nil {
		s.auditService.Append("auth.login.oidc", "deny", fmt.Sprintf("%s login denied: %s", normalizeActor(email), err.Error()))
		redirectToLogin(w, r, "sso", "", err.Error())
		return
	}
	s.authService.IssueSession(w, result.Session)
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
	trafficSummary := s.auditService.SummaryForUser(session.Email)
	_ = s.tmpl.ExecuteTemplate(w, "user.gohtml", map[string]any{
		"Title":           "用户中心",
		"Email":           session.Email,
		"UserName":        session.UserName,
		"IsAdmin":         session.IsAdmin,
		"LastLoginAt":     localUser.LastLoginAt.Format("2006-01-02 15:04:05"),
		"AccessReason":    session.AccessReason,
		"Subscription":    s.subService.EnsureUser(session.Email, baseURL(r)),
		"ClientProfiles":  s.subService.ListProfiles(),
		"TrafficSummary":  trafficSummary,
		"RecentTraffic":   s.auditService.RecentTrafficByUser(session.Email, 6),
		"RecentEvents":    s.auditService.RecentLogsForUser(session.Email, 6),
		"AvailableNodes":  s.nodeService.Enabled(),
		"OnlineNodeTotal": countOnlineNodes(s.nodeService.Enabled()),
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
	var totalMB float64
	for _, row := range payload.Records {
		totalMB += row.UploadMB + row.DownloadMB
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
	s.auditService.AppendTrafficBatch(records)
	_ = s.nodeService.AddBandwidthUsage(node.ID, fmt.Sprintf("%.0f MB", totalMB))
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
		records = append(records, audit.AccessRecord{
			Time:       recordTime,
			UserEmail:  row.UserEmail,
			NodeName:   node.Name,
			SourceIP:   row.SourceIP,
			Target:     row.Target,
			TargetHost: row.TargetHost,
			TargetPort: row.TargetPort,
			Network:    row.Network,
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
	total, archived, admins, recentLogins := s.userService.Stats()
	_ = s.tmpl.ExecuteTemplate(w, "admin_dashboard.gohtml", map[string]any{
		"Title":          "身份控制台",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "dashboard",
		"Now":            "now",
		"TotalUsers":     total,
		"ArchivedUsers":  archived,
		"AdminUsers":     admins,
		"RecentLogins":   recentLogins,
	})
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	currentUsers, archivedUsers := s.userService.CurrentAndArchived()
	_ = s.tmpl.ExecuteTemplate(w, "admin_users.gohtml", map[string]any{
		"Title":          "用户列表",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "users",
		"Now":            "now",
		"CurrentUsers":   currentUsers,
		"ArchivedUsers":  archivedUsers,
		"LocalUserCount": len(currentUsers) + len(archivedUsers),
		"ArchivedCount":  len(archivedUsers),
	})
}

func (s *Server) handleArchive(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.Archive(id)
	s.auditService.Append("user.archive", "success", fmt.Sprintf("%s archived user %d", session.Email, id))
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.Restore(id)
	s.auditService.Append("user.restore", "success", fmt.Sprintf("%s restored user %d", session.Email, id))
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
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
	type ruleView struct {
		ID           int64
		Name         string
		MatchType    string
		MatchTargets []string
		Policy       string
		Enabled      bool
		Selected     bool
	}
	treeNodes := s.permService.Tree(selectedDN)
	tree := make([]treeNodeView, 0, len(treeNodes))
	for _, node := range treeNodes {
		tree = append(tree, treeNodeView{
			Name:    node.Name,
			Level:   node.Depth,
			DN:      node.DN,
			Current: node.Selected,
		})
	}
	rulesData := s.permService.Rules()
	rules := make([]ruleView, 0, len(rulesData))
	for idx, rule := range rulesData {
		selected := idx == 0
		if selectedRuleID > 0 {
			selected = rule.ID == selectedRuleID
		}
		rules = append(rules, ruleView{
			ID:           rule.ID,
			Name:         rule.Name,
			MatchType:    rule.MatchType,
			MatchTargets: rule.Targets,
			Policy:       rule.Policy,
			Enabled:      rule.Enabled,
			Selected:     selected,
		})
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_permissions.gohtml", map[string]any{
		"Title":          "权限控制",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "permissions",
		"Now":            "now",
		"Tree":           tree,
		"Rules":          rules,
		"SelectedOUDN":   selectedDN,
		"SelectedOUName": ouNameFromDN(selectedDN),
		"DefaultPolicy":  s.permService.DefaultPolicy(),
		"Notice":         strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":          strings.TrimSpace(r.URL.Query().Get("error")),
	})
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

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	cfg := s.cfgManager.Current()
	_ = s.tmpl.ExecuteTemplate(w, "admin_settings.gohtml", map[string]any{
		"Title":          "管理员设置",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "settings",
		"Now":            "now",
		"Notice":         strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":          strings.TrimSpace(r.URL.Query().Get("error")),
		"LDAPEnabled":    cfg.Auth.LDAPEnabled,
		"LDAPHost":       cfg.Auth.LDAP.Host,
		"LDAPBaseDN":     cfg.Auth.LDAP.BaseDN,
		"LDAPBindDN":     cfg.Auth.LDAP.BindDN,
		"LDAPLoginField": cfg.Auth.LDAP.LoginField,
		"OIDCEnabled":    cfg.Auth.OIDCEnabled,
		"OIDCIssuer":     cfg.Auth.OIDC.Issuer,
		"OIDCClientID":   cfg.Auth.OIDC.ClientID,
		"OIDCRedirect":   cfg.Auth.OIDC.RedirectURI,
		"OIDCEmailClaim": cfg.Auth.OIDC.EmailClaim,
		"DBEnabled":      cfg.Database.Enabled,
		"DBDriver":       cfg.Database.Driver,
		"DBSQLitePath":   cfg.Database.SQLitePath,
		"DBHost":         cfg.Database.Host,
		"DBPort":         cfg.Database.Port,
		"DBName":         cfg.Database.Database,
		"DBUser":         cfg.Database.Username,
		"DBPassword":     cfg.Database.Password,
		"DBSSLMode":      cfg.Database.SSLMode,
	})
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

	cfg := s.cfgManager.Current()
	section := strings.TrimSpace(r.FormValue("section"))
	switch section {
	case "ldap":
		cfg.Auth.LDAPEnabled = r.FormValue("enabled") == "true"
		cfg.Auth.LDAP.Host = strings.TrimSpace(r.FormValue("ldap_host"))
		cfg.Auth.LDAP.BaseDN = strings.TrimSpace(r.FormValue("ldap_base_dn"))
		cfg.Auth.LDAP.BindDN = strings.TrimSpace(r.FormValue("ldap_bind_dn"))
		cfg.Auth.LDAP.LoginField = strings.TrimSpace(r.FormValue("ldap_login_field"))
	case "oidc":
		cfg.Auth.OIDCEnabled = r.FormValue("enabled") == "true"
		cfg.Auth.OIDC.Issuer = strings.TrimSpace(r.FormValue("oidc_issuer"))
		cfg.Auth.OIDC.ClientID = strings.TrimSpace(r.FormValue("oidc_client_id"))
		cfg.Auth.OIDC.RedirectURI = strings.TrimSpace(r.FormValue("oidc_redirect_uri"))
		cfg.Auth.OIDC.EmailClaim = strings.TrimSpace(r.FormValue("oidc_email_claim"))
	case "database":
		cfg.Database.Enabled = r.FormValue("enabled") == "true"
		cfg.Database.Driver = strings.TrimSpace(r.FormValue("db_driver"))
		cfg.Database.SQLitePath = strings.TrimSpace(r.FormValue("db_sqlite_path"))
		cfg.Database.Host = strings.TrimSpace(r.FormValue("db_host"))
		cfg.Database.Database = strings.TrimSpace(r.FormValue("db_name"))
		cfg.Database.Username = strings.TrimSpace(r.FormValue("db_user"))
		cfg.Database.Password = r.FormValue("db_password")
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
	default:
		redirectSettings(w, r, "未知设置分组")
		return
	}

	if err := s.cfgManager.Save(cfg); err != nil {
		s.auditService.Append("settings.save", "error", fmt.Sprintf("%s failed to save %s settings: %s", session.Email, section, err.Error()))
		redirectSettings(w, r, "保存配置失败")
		return
	}

	s.auditService.Append("settings.save", "success", fmt.Sprintf("%s saved %s settings", session.Email, section))
	redirectSettingsWithNotice(w, r, "配置已保存，重启后生效")
}

func (s *Server) handleAdminNodes(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	total, online, enabled, onlineUsers := s.nodeService.Stats()
	selectedNodeID, _ := strconv.ParseInt(r.URL.Query().Get("node_id"), 10, 64)
	selectedNode := s.nodeService.ByID(selectedNodeID)
	_ = s.tmpl.ExecuteTemplate(w, "admin_nodes.gohtml", map[string]any{
		"Title":          "节点",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "nodes",
		"Now":            "now",
		"Nodes":          s.nodeService.List(),
		"SelectedNode":   selectedNode,
		"TotalNodes":     total,
		"OnlineNodes":    online,
		"EnabledNodes":   enabled,
		"OnlineUsers":    onlineUsers,
		"Notice":         strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":          strings.TrimSpace(r.URL.Query().Get("error")),
	})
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

func (s *Server) handleAdminSubscriptions(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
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
	_ = s.tmpl.ExecuteTemplate(w, "admin_subscriptions.gohtml", map[string]any{
		"Title":             "订阅",
		"CurrentAdmin":      session.Email,
		"SidebarSection":    "subscriptions",
		"Now":               "now",
		"Profiles":          profiles,
		"SelectedProfile":   selectedProfile,
		"UserSubscriptions": userSubs,
		"SampleAddress":     baseURL(r) + "/sub/{token}/{client}",
		"TotalProfiles":     len(profiles),
		"EnabledProfiles":   enabledProfiles,
		"TotalUsers":        len(userSubs),
		"Notice":            strings.TrimSpace(r.URL.Query().Get("notice")),
		"Error":             strings.TrimSpace(r.URL.Query().Get("error")),
	})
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
	rules := splitLines(r.FormValue("rules"))
	if err := s.subService.CreateProfile(
		r.FormValue("name"),
		r.FormValue("client_type"),
		r.FormValue("description"),
		rules,
		r.FormValue("proxy_groups_raw"),
		r.FormValue("rules_raw"),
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
	id, _ := strconv.ParseInt(r.FormValue("profile_id"), 10, 64)
	rules := splitLines(r.FormValue("rules"))
	enabled := r.FormValue("enabled") == "true"
	if err := s.subService.UpdateProfile(
		id,
		r.FormValue("name"),
		r.FormValue("client_type"),
		r.FormValue("description"),
		rules,
		r.FormValue("proxy_groups_raw"),
		r.FormValue("rules_raw"),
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
	overview := s.auditService.Overview()
	_ = s.tmpl.ExecuteTemplate(w, "admin_audit.gohtml", map[string]any{
		"Title":                "审计",
		"CurrentAdmin":         session.Email,
		"SidebarSection":       "audit",
		"Now":                  "now",
		"Overview":             overview,
		"RecentTraffic":        s.auditService.RecentTraffic(10),
		"NodeTraffic":          s.auditService.NodeTraffic(8),
		"RecentAccessRecords":  s.auditService.RecentAccessRecords(10),
		"RecentOnlineSessions": s.auditService.RecentOnlineSessions(10),
		"RecentNodeAudit":      s.auditService.RecentNodeAudit(10),
		"RecentAuditLogs":      s.auditService.List(),
	})
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	type logView struct {
		Time   string
		Actor  string
		Action string
		Target string
		Result string
		Source string
	}
	rawLogs := s.auditService.List()
	logs := make([]logView, 0, len(rawLogs))
	for _, row := range rawLogs {
		logs = append(logs, logView{
			Time:   row.Time,
			Actor:  "system",
			Action: row.EventType,
			Target: "-",
			Result: row.Result,
			Source: "control-plane",
		})
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_logs.gohtml", map[string]any{
		"Title":          "日志",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "logs",
		"Now":            "now",
		"Logs":           logs,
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
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Node-Token"))
	}
	if token == "" {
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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func timeNowString() string {
	return time.Now().Format("2006-01-02 15:04:05")
}
