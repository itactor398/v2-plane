package auth

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"v2-plane/internal/modules/permissions"
	"v2-plane/internal/modules/users"
)

const (
	DefaultLocalAdminUsername = "admin"
	DefaultLocalAdminPassword = "admin"
	DefaultLocalAdminEmail    = "admin@local"
	DefaultLocalAdminName     = "本地管理员"
)

type Session struct {
	Email        string
	UserName     string
	Provider     string
	IsAdmin      bool
	AccessReason string
}

type Service struct {
	mu              sync.RWMutex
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
	Email     string
	Provider  string
	ExpiresAt time.Time
}

type localAccount struct {
	Username string
	Password string
	Email    string
	UserName string
	IsAdmin  bool
}

type directoryIdentity struct {
	Email    string
	UserName string
	OUDN     string
	GroupDNs []string
}

func NewService(usersService *users.Service, permissionService *permissions.Service) *Service {
	defaultAccount := localAccount{
		Username: DefaultLocalAdminUsername,
		Password: DefaultLocalAdminPassword,
		Email:    DefaultLocalAdminEmail,
		UserName: DefaultLocalAdminName,
		IsAdmin:  true,
	}

	usersService.EnsureDefaultLocalAdmin(defaultAccount.Email, defaultAccount.UserName)

	identities := []directoryIdentity{
		{
			Email:    "admin@company.com",
			UserName: "平台管理员",
			OUDN:     "OU=IT,OU=Employees,DC=company,DC=com",
			GroupDNs: []string{"CN=VPN-Platform-Admins,OU=Groups,DC=company,DC=com"},
		},
		{
			Email:    "alice@company.com",
			UserName: "Alice",
			OUDN:     "OU=产品研发,OU=Employees,DC=company,DC=com",
			GroupDNs: []string{"CN=VPN-Users,OU=Groups,DC=company,DC=com"},
		},
		{
			Email:    "contractor@company.com",
			UserName: "外包账号",
			OUDN:     "OU=Contractors,DC=company,DC=com",
			GroupDNs: []string{"CN=Contractors,OU=Groups,DC=company,DC=com"},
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

	service := &Service{
		sessions:        map[string]sessionRecord{},
		users:           usersService,
		permissions:     permissionService,
		localByUsername: map[string]localAccount{},
		localByEmail:    map[string]localAccount{},
		directoryByMail: directoryByMail,
		aliases:         aliases,
		sessionDuration: 12 * time.Hour,
	}
	service.registerLocalAccount(defaultAccount)
	return service
}

func (s *Service) LoginPassword(username, password string) (LoginResult, error) {
	if account, ok := s.resolveLocalByUsername(username); ok {
		if account.Password != password {
			return LoginResult{}, fmt.Errorf("账号或密码错误")
		}
		return s.loginLocal(account)
	}
	return s.LoginLDAP(username)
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
	if account.Password != password {
		return LoginResult{}, fmt.Errorf("账号或密码错误")
	}
	return s.loginLocal(account)
}

func (s *Service) LoginLDAP(username string) (LoginResult, error) {
	identity, ok := s.resolveByAlias(username)
	if !ok {
		return LoginResult{}, fmt.Errorf("账号不存在或不在演示目录中")
	}
	return s.loginDirectory(identity, "ldap")
}

func (s *Service) LoginOIDC(email string) (LoginResult, error) {
	identity, ok := s.resolveByEmail(email)
	if !ok {
		return LoginResult{}, fmt.Errorf("SSO 回调账号不存在或不在演示目录中")
	}
	return s.loginDirectory(identity, "oidc")
}

func (s *Service) IssueSession(w http.ResponseWriter, session Session) {
	token := randomToken(32)
	expiresAt := time.Now().Add(s.sessionDuration)

	s.mu.Lock()
	s.sessions[token] = sessionRecord{
		Email:     session.Email,
		Provider:  session.Provider,
		ExpiresAt: expiresAt,
	}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "ecp_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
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
		identity, ok := s.resolveByEmail(record.Email)
		if !ok {
			s.deleteSession(token)
			return Session{}, false
		}
		localUser := s.users.FindByEmail(record.Email)
		if localUser == nil || localUser.Status != "active" {
			s.deleteSession(token)
			return Session{}, false
		}
		decision := s.permissions.Evaluate(identity.toPermissionIdentity())
		if !decision.Allowed {
			s.deleteSession(token)
			return Session{}, false
		}
		s.users.SyncAuthorization(record.Email, decision.IsAdmin)
		return Session{
			Email:        record.Email,
			UserName:     identity.UserName,
			Provider:     record.Provider,
			IsAdmin:      decision.IsAdmin,
			AccessReason: decision.Reason,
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

func (s *Service) loginDirectory(identity directoryIdentity, provider string) (LoginResult, error) {
	if existing := s.users.FindByEmail(identity.Email); existing != nil && existing.Status == "archived" {
		return LoginResult{}, fmt.Errorf("账号已归档，禁止登录")
	}
	decision := s.permissions.Evaluate(identity.toPermissionIdentity())
	if !decision.Allowed {
		return LoginResult{}, fmt.Errorf("%s", decision.Reason)
	}

	user := s.users.SyncIdentity(identity.Email, identity.UserName, provider, decision.IsAdmin)
	session := Session{
		Email:        identity.Email,
		UserName:     identity.UserName,
		Provider:     provider,
		IsAdmin:      decision.IsAdmin,
		AccessReason: decision.Reason,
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
	if account, ok := s.localByUsername[key]; ok {
		return account, true
	}
	return s.resolveLocalByEmail(key)
}

func (s *Service) resolveLocalByEmail(raw string) (localAccount, bool) {
	key := strings.ToLower(strings.TrimSpace(raw))
	account, ok := s.localByEmail[key]
	return account, ok
}

func (s *Service) resolveByAlias(raw string) (directoryIdentity, bool) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if key == "" {
		return directoryIdentity{}, false
	}
	if email, ok := s.aliases[key]; ok {
		return s.resolveByEmail(email)
	}
	if !strings.Contains(key, "@") {
		key += "@company.com"
	}
	return s.resolveByEmail(key)
}

func (s *Service) resolveByEmail(raw string) (directoryIdentity, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	identity, ok := s.directoryByMail[email]
	return identity, ok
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
	s.mu.Unlock()
}

func (i directoryIdentity) toPermissionIdentity() permissions.Identity {
	return permissions.Identity{
		Email:    i.Email,
		UserName: i.UserName,
		OUDN:     i.OUDN,
		GroupDNs: append([]string(nil), i.GroupDNs...),
	}
}

func randomToken(length int) string {
	buf := make([]byte, (length/2)+1)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)[:length]
}
