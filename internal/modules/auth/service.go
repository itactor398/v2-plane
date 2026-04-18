package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"v2-plane/internal/config"
	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

const (
	DefaultLocalAdminUsername = "admin"
	DefaultLocalAdminPassword = "admin"
	DefaultLocalAdminEmail    = "admin@local"
	DefaultLocalAdminName     = "本地管理员"
	sessionStoreKey           = "auth_sessions"
)

type Session struct {
	Email        string
	UserName     string
	Provider     string
	IsAdmin      bool
	AccessReason string
	OUDN         string
	GroupDNs     []string
}

type Subject struct {
	Email    string
	UserName string
	OUDN     string
	GroupDNs []string
}

type Service struct {
	mu              sync.RWMutex
	cfg             config.AuthConfig
	store           storage.Store
	sessions        map[string]sessionRecord
	users           *users.Service
	permissions     *permissions.Service
	localByUsername map[string]localAccount
	localByEmail    map[string]localAccount
	directoryByMail map[string]directoryIdentity
	aliases         map[string]string
	sessionDuration time.Duration
}

type LoginResult struct {
	Session  Session
	User     users.User
	Decision permissions.Decision
}

type sessionRecord struct {
	Email     string    `json:"email"`
	UserName  string    `json:"user_name"`
	Provider  string    `json:"provider"`
	OUDN      string    `json:"ou_dn"`
	GroupDNs  []string  `json:"group_dns"`
	ExpiresAt time.Time `json:"expires_at"`
}

type localAccount struct {
	Username string
	Password string
	Email    string
	UserName string
	IsAdmin  bool
}

type directoryIdentity struct {
	Subject
	Password string
}

func NewService(cfg config.AuthConfig, store storage.Store, usersService *users.Service, permissionService *permissions.Service) (*Service, error) {
	service := &Service{
		store:           store,
		sessions:        map[string]sessionRecord{},
		users:           usersService,
		permissions:     permissionService,
		localByUsername: map[string]localAccount{},
		localByEmail:    map[string]localAccount{},
		directoryByMail: map[string]directoryIdentity{},
		aliases:         map[string]string{},
	}
	service.UpdateConfig(cfg)
	if err := service.loadSessions(); err != nil {
		return nil, err
	}
	return service, nil
}

func (s *Service) UpdateConfig(cfg config.AuthConfig) {
	defaultAccount := normalizeLocalAdmin(cfg.LocalAdmin)
	directoryByMail, aliases := demoDirectory(cfg.DemoDirectoryEnabled)

	s.mu.Lock()
	s.cfg = cfg
	s.localByUsername = map[string]localAccount{}
	s.localByEmail = map[string]localAccount{}
	s.directoryByMail = directoryByMail
	s.aliases = aliases
	s.sessionDuration = cfg.SessionDuration()
	s.registerLocalAccount(defaultAccount)
	s.mu.Unlock()

	s.users.EnsureDefaultLocalAdmin(defaultAccount.Email, defaultAccount.UserName)
}

func (s *Service) LoginPassword(username, password string) (LoginResult, error) {
	if strings.TrimSpace(username) == "" || password == "" {
		return LoginResult{}, fmt.Errorf("账号或密码错误")
	}
	if account, ok := s.resolveLocalByUsername(username); ok {
		if !secureEqual(account.Password, password) {
			return LoginResult{}, fmt.Errorf("账号或密码错误")
		}
		return s.loginLocal(account)
	}
	return s.LoginLDAP(username, password)
}

func (s *Service) HasLocalAccount(username string) bool {
	_, ok := s.resolveLocalByUsername(username)
	return ok
}

func (s *Service) LoginLocal(username, password string) (LoginResult, error) {
	account, ok := s.resolveLocalByUsername(username)
	if !ok {
		return LoginResult{}, fmt.Errorf("本地账号不存在")
	}
	if !secureEqual(account.Password, password) {
		return LoginResult{}, fmt.Errorf("账号或密码错误")
	}
	return s.loginLocal(account)
}

func (s *Service) LoginLDAP(username, password string) (LoginResult, error) {
	cfg := s.currentConfig()
	if strings.TrimSpace(username) == "" || password == "" {
		return LoginResult{}, fmt.Errorf("账号或密码错误")
	}
	if cfg.DemoDirectoryEnabled {
		identity, ok := s.resolveByAlias(username)
		if !ok {
			return LoginResult{}, fmt.Errorf("账号不存在或不在演示目录中")
		}
		if !secureEqual(identity.Password, password) {
			return LoginResult{}, fmt.Errorf("账号或密码错误")
		}
		return s.loginSubject(identity.Subject, "ldap")
	}
	if !cfg.LDAPActive() {
		return LoginResult{}, fmt.Errorf("LDAP 登录当前未启用")
	}
	subject, err := authenticateLDAP(cfg, username, password)
	if err != nil {
		return LoginResult{}, err
	}
	return s.loginSubject(subject, "ldap")
}

func (s *Service) LoginOIDC(email string) (LoginResult, error) {
	cfg := s.currentConfig()
	if !cfg.DemoDirectoryEnabled {
		return LoginResult{}, fmt.Errorf("SSO 演示目录当前未启用")
	}
	identity, ok := s.resolveByEmail(email)
	if !ok {
		return LoginResult{}, fmt.Errorf("SSO 回调账号不存在或不在演示目录中")
	}
	return s.loginSubject(identity.Subject, "oidc")
}

func (s *Service) LoginOIDCSubject(subject Subject) (LoginResult, error) {
	return s.loginSubject(subject, "oidc")
}

func (s *Service) IssueSession(w http.ResponseWriter, r *http.Request, session Session) {
	token := randomToken(32)
	expiresAt := time.Now().Add(s.sessionDuration)

	s.mu.Lock()
	s.sessions[token] = sessionRecord{
		Email:     session.Email,
		UserName:  session.UserName,
		Provider:  session.Provider,
		OUDN:      session.OUDN,
		GroupDNs:  append([]string(nil), session.GroupDNs...),
		ExpiresAt: expiresAt,
	}
	_ = s.saveSessionsLocked()
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "ecp_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   usesSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
		MaxAge:   int(s.sessionDuration.Seconds()),
	})
}

func (s *Service) ClearSession(w http.ResponseWriter, r *http.Request) {
	if token, ok := s.sessionToken(r); ok {
		s.deleteSession(token)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "ecp_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   usesSecureCookies(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Service) Current(r *http.Request) (Session, bool) {
	token, ok := s.sessionToken(r)
	if !ok {
		return Session{}, false
	}

	s.mu.RLock()
	record, ok := s.sessions[token]
	s.mu.RUnlock()
	if !ok {
		return Session{}, false
	}
	if time.Now().After(record.ExpiresAt) {
		s.deleteSession(token)
		return Session{}, false
	}

	switch record.Provider {
	case "local":
		account, ok := s.resolveLocalByEmail(record.Email)
		if !ok {
			s.deleteSession(token)
			return Session{}, false
		}
		user := s.users.EnsureDefaultLocalAdmin(account.Email, account.UserName)
		return Session{
			Email:        user.Email,
			UserName:     user.UserName,
			Provider:     "local",
			IsAdmin:      true,
			AccessReason: "内置本地管理员账号",
		}, true
	case "ldap", "oidc":
		subject := record.subject()
		if strings.TrimSpace(subject.Email) == "" {
			s.deleteSession(token)
			return Session{}, false
		}
		localUser := s.users.FindByEmail(subject.Email)
		if localUser == nil || localUser.Status != "active" {
			s.deleteSession(token)
			return Session{}, false
		}
		decision := s.permissions.Evaluate(subject.toPermissionIdentity())
		if !decision.Allowed {
			s.deleteSession(token)
			return Session{}, false
		}
		s.users.SyncAuthorization(subject.Email, decision.IsAdmin)
		return Session{
			Email:        subject.Email,
			UserName:     subject.UserName,
			Provider:     record.Provider,
			IsAdmin:      decision.IsAdmin,
			AccessReason: decision.Reason,
			OUDN:         subject.OUDN,
			GroupDNs:     append([]string(nil), subject.GroupDNs...),
		}, true
	default:
		s.deleteSession(token)
		return Session{}, false
	}
}

func (s *Service) registerLocalAccount(account localAccount) {
	usernameKey := strings.ToLower(strings.TrimSpace(account.Username))
	emailKey := strings.ToLower(strings.TrimSpace(account.Email))
	s.localByUsername[usernameKey] = account
	s.localByEmail[emailKey] = account
}

func (s *Service) loginLocal(account localAccount) (LoginResult, error) {
	s.users.EnsureDefaultLocalAdmin(account.Email, account.UserName)
	user := s.users.SyncIdentity(account.Email, account.UserName, "local", true)
	decision := permissions.Decision{
		Allowed: true,
		IsAdmin: true,
		Reason:  "内置本地管理员账号",
	}
	session := Session{
		Email:        user.Email,
		UserName:     user.UserName,
		Provider:     "local",
		IsAdmin:      true,
		AccessReason: decision.Reason,
	}
	return LoginResult{
		Session:  session,
		User:     user,
		Decision: decision,
	}, nil
}

func (s *Service) loginSubject(subject Subject, provider string) (LoginResult, error) {
	if existing := s.users.FindByEmail(subject.Email); existing != nil && existing.Status == "archived" {
		return LoginResult{}, fmt.Errorf("账号已归档，禁止登录")
	}
	decision := s.permissions.Evaluate(subject.toPermissionIdentity())
	if !decision.Allowed {
		return LoginResult{}, fmt.Errorf("%s", decision.Reason)
	}

	user := s.users.SyncIdentity(subject.Email, subject.UserName, provider, decision.IsAdmin)
	session := Session{
		Email:        user.Email,
		UserName:     user.UserName,
		Provider:     provider,
		IsAdmin:      decision.IsAdmin,
		AccessReason: decision.Reason,
		OUDN:         subject.OUDN,
		GroupDNs:     append([]string(nil), subject.GroupDNs...),
	}
	return LoginResult{
		Session:  session,
		User:     user,
		Decision: decision,
	}, nil
}

func (s *Service) resolveLocalByUsername(raw string) (localAccount, bool) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if key == "" {
		return localAccount{}, false
	}
	s.mu.RLock()
	account, ok := s.localByUsername[key]
	s.mu.RUnlock()
	if ok {
		return account, true
	}
	return s.resolveLocalByEmail(key)
}

func (s *Service) resolveLocalByEmail(raw string) (localAccount, bool) {
	key := strings.ToLower(strings.TrimSpace(raw))
	s.mu.RLock()
	account, ok := s.localByEmail[key]
	s.mu.RUnlock()
	return account, ok
}

func (s *Service) resolveByAlias(raw string) (directoryIdentity, bool) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if key == "" {
		return directoryIdentity{}, false
	}
	s.mu.RLock()
	email, ok := s.aliases[key]
	s.mu.RUnlock()
	if ok {
		return s.resolveByEmail(email)
	}
	if !strings.Contains(key, "@") {
		key += "@company.com"
	}
	return s.resolveByEmail(key)
}

func (s *Service) resolveByEmail(raw string) (directoryIdentity, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	s.mu.RLock()
	identity, ok := s.directoryByMail[email]
	s.mu.RUnlock()
	return identity, ok
}

func (s *Service) currentConfig() config.AuthConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Service) sessionToken(r *http.Request) (string, bool) {
	cookie, err := r.Cookie("ecp_session")
	if err != nil {
		return "", false
	}
	token := strings.TrimSpace(cookie.Value)
	if token == "" {
		return "", false
	}
	return token, true
}

func (s *Service) deleteSession(token string) {
	s.mu.Lock()
	delete(s.sessions, token)
	_ = s.saveSessionsLocked()
	s.mu.Unlock()
}

func (r sessionRecord) subject() Subject {
	return Subject{
		Email:    r.Email,
		UserName: r.UserName,
		OUDN:     r.OUDN,
		GroupDNs: append([]string(nil), r.GroupDNs...),
	}
}

func (s Subject) toPermissionIdentity() permissions.Identity {
	return permissions.Identity{
		Email:    s.Email,
		UserName: s.UserName,
		OUDN:     s.OUDN,
		GroupDNs: append([]string(nil), s.GroupDNs...),
	}
}

func randomToken(length int) string {
	buf := make([]byte, (length/2)+1)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)[:length]
}

func secureEqual(expected, actual string) bool {
	expected = strings.TrimSpace(expected)
	actual = strings.TrimSpace(actual)
	if len(expected) == 0 || len(actual) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1
}

func normalizeLocalAdmin(cfg config.LocalAdminConfig) localAccount {
	username := strings.TrimSpace(cfg.Username)
	if username == "" {
		username = DefaultLocalAdminUsername
	}
	password := cfg.Password
	if strings.TrimSpace(password) == "" {
		password = DefaultLocalAdminPassword
	}
	email := strings.TrimSpace(cfg.Email)
	if email == "" {
		email = DefaultLocalAdminEmail
	}
	userName := strings.TrimSpace(cfg.UserName)
	if userName == "" {
		userName = DefaultLocalAdminName
	}
	return localAccount{
		Username: username,
		Password: password,
		Email:    email,
		UserName: userName,
		IsAdmin:  true,
	}
}

func demoDirectory(enabled bool) (map[string]directoryIdentity, map[string]string) {
	if !enabled {
		return map[string]directoryIdentity{}, map[string]string{}
	}
	identities := []directoryIdentity{
		{
			Subject: Subject{
				Email:    "admin@company.com",
				UserName: "平台管理员",
				OUDN:     "OU=IT,OU=Employees,DC=company,DC=com",
				GroupDNs: []string{"CN=VPN-Platform-Admins,OU=Groups,DC=company,DC=com"},
			},
			Password: "admin-directory",
		},
		{
			Subject: Subject{
				Email:    "alice@company.com",
				UserName: "Alice",
				OUDN:     "OU=产品研发,OU=Employees,DC=company,DC=com",
				GroupDNs: []string{"CN=VPN-Users,OU=Groups,DC=company,DC=com"},
			},
			Password: "alice-directory",
		},
		{
			Subject: Subject{
				Email:    "contractor@company.com",
				UserName: "外包账号",
				OUDN:     "OU=Contractors,DC=company,DC=com",
				GroupDNs: []string{"CN=Contractors,OU=Groups,DC=company,DC=com"},
			},
			Password: "contractor-directory",
		},
	}
	directoryByMail := make(map[string]directoryIdentity, len(identities))
	aliases := map[string]string{
		"admin":                  "admin@company.com",
		"admin@company.com":      "admin@company.com",
		"alice":                  "alice@company.com",
		"alice@company.com":      "alice@company.com",
		"contractor":             "contractor@company.com",
		"contractor@company.com": "contractor@company.com",
	}
	for _, identity := range identities {
		directoryByMail[identity.Email] = identity
	}
	return directoryByMail, aliases
}

func (s *Service) loadSessions() error {
	if s.store == nil {
		return nil
	}
	if err := s.store.Load(sessionStoreKey, &s.sessions); err != nil {
		if err == storage.ErrNotFound {
			return nil
		}
		return err
	}
	return s.pruneExpiredSessions()
}

func (s *Service) pruneExpiredSessions() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneExpiredSessionsLocked(time.Now())
}

func (s *Service) pruneExpiredSessionsLocked(now time.Time) error {
	changed := false
	for token, record := range s.sessions {
		if record.ExpiresAt.IsZero() || !record.ExpiresAt.After(now) {
			delete(s.sessions, token)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveSessionsLocked()
}

func (s *Service) saveSessionsLocked() error {
	if s.store == nil {
		return nil
	}
	return s.store.Save(sessionStoreKey, s.sessions)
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
