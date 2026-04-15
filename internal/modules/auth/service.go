package auth

import (
	"net/http"
	"strings"
	"sync"

	"enterprise-control-plane/internal/modules/users"
)

type Session struct {
	Email   string
	IsAdmin bool
}

type Service struct {
	mu       sync.RWMutex
	sessions map[string]Session
	users    *users.Service
}

func NewService(usersService *users.Service) *Service {
	return &Service{
		sessions: map[string]Session{},
		users:    usersService,
	}
}

func (s *Service) LoginLDAP(username string) users.User {
	isAdmin := strings.EqualFold(strings.TrimSpace(username), "admin@company.com") || strings.EqualFold(strings.TrimSpace(username), "admin")
	provider := "ldap"
	return s.users.EnsureByEmail(username, provider, isAdmin)
}

func (s *Service) LoginOIDC(email string) users.User {
	isAdmin := strings.EqualFold(strings.TrimSpace(email), "admin@company.com")
	provider := "oidc"
	return s.users.EnsureByEmail(email, provider, isAdmin)
}

func (s *Service) IssueSession(w http.ResponseWriter, user users.User) {
	http.SetCookie(w, &http.Cookie{
		Name:     "ecp_session",
		Value:    user.Email + "|" + boolString(user.IsAdmin),
		Path:     "/",
		HttpOnly: true,
	})
}

func (s *Service) ClearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "ecp_session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})
}

func (s *Service) Current(r *http.Request) (Session, bool) {
	cookie, err := r.Cookie("ecp_session")
	if err != nil {
		return Session{}, false
	}
	parts := strings.Split(cookie.Value, "|")
	if len(parts) != 2 {
		return Session{}, false
	}
	return Session{
		Email:   parts[0],
		IsAdmin: parts[1] == "1",
	}, true
}

func boolString(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
