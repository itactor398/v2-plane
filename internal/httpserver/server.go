package httpserver

import (
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"enterprise-control-plane/internal/modules/audit"
	"enterprise-control-plane/internal/modules/auth"
	"enterprise-control-plane/internal/modules/permissions"
	"enterprise-control-plane/internal/modules/subscriptions"
	"enterprise-control-plane/internal/modules/users"
)

//go:embed templates/*.gohtml
var templateFS embed.FS

type Server struct {
	tmpl        *template.Template
	authService *auth.Service
	userService *users.Service
	permService *permissions.Service
	subService *subscriptions.Service
	auditService *audit.Service
}

func New(authService *auth.Service, userService *users.Service, permService *permissions.Service, subService *subscriptions.Service, auditService *audit.Service) http.Handler {
	tmpl := template.Must(template.New("").Funcs(template.FuncMap{
		"join": strings.Join,
		"add": func(a, b int) int { return a + b },
		"mul": func(a, b int) int { return a * b },
	}).ParseFS(templateFS, "templates/*.gohtml"))

	s := &Server{
		tmpl:         tmpl,
		authService:  authService,
		userService:  userService,
		permService:  permService,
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
	mux.HandleFunc("/admin/subscriptions", s.handleAdminSubscriptions)
	mux.HandleFunc("/admin/audit", s.handleAdminAudit)
	mux.HandleFunc("/admin/settings", s.handleAdminSettings)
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
	if _, ok := s.authService.Current(r); ok {
		http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleLogin(w http.ResponseWriter, _ *http.Request) {
	_ = s.tmpl.ExecuteTemplate(w, "login.gohtml", map[string]any{
		"Title":       "统一登录",
		"EnableLDAP":  true,
		"EnableOIDC":  true,
		"Host":        "",
		"PublicPanelURL": "/user",
	})
}

func (s *Server) handleLDAPLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	user := s.authService.LoginLDAP(r.FormValue("username"))
	s.authService.IssueSession(w, user)
	if user.IsAdmin {
		http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/user", http.StatusFound)
}

func (s *Server) handleSSOScan(w http.ResponseWriter, _ *http.Request) {
	_ = s.tmpl.ExecuteTemplate(w, "sso_scan.gohtml", map[string]any{
		"Title": "SSO 登录",
	})
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	if email == "" {
		email = "admin@company.com"
	}
	user := s.authService.LoginOIDC(email)
	s.authService.IssueSession(w, user)
	if user.IsAdmin {
		http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/user", http.StatusFound)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.authService.ClearSession(w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	session, ok := s.authService.Current(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "user.gohtml", map[string]any{
		"Title":         "用户中心",
		"Email":         session.Email,
		"IsAdmin":       session.IsAdmin,
		"LastLoginAt":   "just now",
		"Subscription":  s.subService.EnsureUser(session.Email, baseURL(r)),
		"ClientProfiles": s.subService.ListProfiles(),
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
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.Archive(id)
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.Restore(id)
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
	_ = s.userService.HardDelete(id)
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
	type treeNodeView struct {
		Name     string
		Level    int
		DN       string
		Current  bool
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
		rules = append(rules, ruleView{
			ID:           rule.ID,
			Name:         rule.Name,
			MatchType:    rule.MatchType,
			MatchTargets: rule.Targets,
			Policy:       rule.Policy,
			Enabled:      rule.Enabled,
			Selected:     idx == 0,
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
	})
}

func (s *Server) handlePermissionCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	_ = s.permService.Create(r.FormValue("name"), r.FormValue("match_type"), r.FormValue("match_value"), r.FormValue("policy"))
	http.Redirect(w, r, "/admin/permissions", http.StatusFound)
}

func (s *Server) handlePermissionUpdate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("rule_id"), 10, 64)
	_ = s.permService.Update(id, r.FormValue("name"), r.FormValue("match_type"), r.FormValue("match_value"), r.FormValue("policy"))
	http.Redirect(w, r, "/admin/permissions", http.StatusFound)
}

func (s *Server) handlePermissionDelete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("rule_id"), 10, 64)
	_ = s.permService.Delete(id)
	http.Redirect(w, r, "/admin/permissions", http.StatusFound)
}

func (s *Server) handleAdminSettings(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_settings.gohtml", map[string]any{
		"Title":          "管理员设置",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "settings",
		"Now":            "now",
		"LDAPHost":       "ad.company.com:636",
		"LDAPBaseDN":     "OU=Employees,DC=company,DC=com",
		"OIDCIssuer":     "https://sso.company.com",
		"OIDCClientID":   "enterprise-control-plane",
	})
}

func (s *Server) handleAdminNodes(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_nodes.gohtml", map[string]any{
		"Title":          "节点",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "nodes",
		"Now":            "now",
	})
}

func (s *Server) handleAdminSubscriptions(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_subscriptions.gohtml", map[string]any{
		"Title":           "订阅",
		"CurrentAdmin":    session.Email,
		"SidebarSection":  "subscriptions",
		"Now":             "now",
		"Profiles":        s.subService.ListProfiles(),
		"SampleAddress":   baseURL(r) + "/sub/{token}/{client}",
	})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	_ = s.tmpl.ExecuteTemplate(w, "admin_audit.gohtml", map[string]any{
		"Title":          "审计",
		"CurrentAdmin":   session.Email,
		"SidebarSection": "audit",
		"Now":            "now",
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
