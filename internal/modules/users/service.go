package users

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"enterprise-control-plane/internal/storage"
)

type User struct {
	ID          int64
	Email       string
	UserName    string
	Status      string
	Providers   []string
	IsAdmin     bool
	LastLoginAt time.Time
}

type Service struct {
	mu     sync.RWMutex
	nextID int64
	users  []User
	filePath string
}

func NewService(filePath string) *Service {
	now := time.Now()
	s := &Service{
		nextID: 1004,
		filePath: filePath,
		users: []User{
			{ID: 1001, Email: "admin@company.com", UserName: "平台管理员", Status: "active", Providers: []string{"ldap", "oidc"}, IsAdmin: true, LastLoginAt: now},
			{ID: 1002, Email: "alice@company.com", UserName: "Alice", Status: "active", Providers: []string{"ldap", "oidc"}, IsAdmin: false, LastLoginAt: now},
			{ID: 1003, Email: "archived+bob_at_company.com@archive.local", UserName: "Bob [ARCHIVED]", Status: "archived", Providers: []string{"ldap"}, IsAdmin: false, LastLoginAt: now},
		},
	}
	_ = s.load()
	return s
}

func (s *Service) Stats() (total, archived, admins, recentLogins int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, user := range s.users {
		total++
		if user.Status == "archived" {
			archived++
		}
		if user.IsAdmin {
			admins++
		}
		if !user.LastLoginAt.IsZero() {
			recentLogins++
		}
	}
	return
}

func (s *Service) List() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, len(s.users))
	copy(out, s.users)
	return out
}

func (s *Service) CurrentAndArchived() (current []User, archived []User) {
	for _, user := range s.List() {
		if user.Status == "archived" {
			archived = append(archived, user)
		} else {
			current = append(current, user)
		}
	}
	return
}

func (s *Service) FindByEmail(email string) *User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	email = strings.ToLower(strings.TrimSpace(email))
	for _, user := range s.users {
		if strings.EqualFold(user.Email, email) {
			copyUser := user
			return &copyUser
		}
	}
	return nil
}

func (s *Service) FindByID(id int64) *User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, user := range s.users {
		if user.ID == id {
			copyUser := user
			return &copyUser
		}
	}
	return nil
}

func (s *Service) EnsureByEmail(email, provider string, isAdmin bool) User {
	s.mu.Lock()
	defer s.mu.Unlock()

	email = normalizeEmail(email)
	for i := range s.users {
		if strings.EqualFold(s.users[i].Email, email) {
			s.users[i].LastLoginAt = time.Now()
			s.users[i].IsAdmin = s.users[i].IsAdmin || isAdmin
			if !contains(s.users[i].Providers, provider) {
				s.users[i].Providers = append(s.users[i].Providers, provider)
			}
			_ = s.saveLocked()
			return s.users[i]
		}
	}

	user := User{
		ID:          s.nextID,
		Email:       email,
		UserName:    defaultUserName(email),
		Status:      "active",
		Providers:   []string{provider},
		IsAdmin:     isAdmin,
		LastLoginAt: time.Now(),
	}
	s.nextID++
	s.users = append(s.users, user)
	_ = s.saveLocked()
	return user
}

func (s *Service) Archive(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].ID == id {
			s.users[i].Status = "archived"
			if !strings.Contains(s.users[i].UserName, "[ARCHIVED]") {
				s.users[i].UserName += " [ARCHIVED]"
			}
			if !strings.HasPrefix(s.users[i].Email, "archived+") {
				s.users[i].Email = fmt.Sprintf("archived+%d+%s@archive.local", s.users[i].ID, strings.ReplaceAll(strings.ToLower(s.users[i].Email), "@", "_at_"))
			}
			_ = s.saveLocked()
			return nil
		}
	}
	return fmt.Errorf("user not found")
}

func (s *Service) Restore(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].ID == id {
			s.users[i].Status = "active"
			s.users[i].UserName = strings.ReplaceAll(s.users[i].UserName, " [ARCHIVED]", "")
			if strings.HasPrefix(s.users[i].Email, "archived+") {
				base := strings.SplitN(strings.TrimPrefix(s.users[i].Email, fmt.Sprintf("archived+%d+", s.users[i].ID)), "@archive.local", 2)[0]
				s.users[i].Email = strings.ReplaceAll(base, "_at_", "@")
			}
			_ = s.saveLocked()
			return nil
		}
	}
	return fmt.Errorf("user not found")
}

func (s *Service) HardDelete(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].ID == id {
			if s.users[i].Status != "archived" {
				return fmt.Errorf("hard delete only allowed for archived users")
			}
			s.users = append(s.users[:i], s.users[i+1:]...)
			_ = s.saveLocked()
			return nil
		}
	}
	return fmt.Errorf("user not found")
}

func normalizeEmail(email string) string {
	email = strings.TrimSpace(strings.ToLower(email))
	if email == "" {
		return "unknown@local"
	}
	if !strings.Contains(email, "@") {
		return email + "@company.com"
	}
	return email
}

func defaultUserName(email string) string {
	parts := strings.SplitN(email, "@", 2)
	return parts[0]
}

func contains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func (s *Service) load() error {
	if err := storage.Load(s.filePath, &s.users); err != nil {
		return err
	}
	var maxID int64
	for _, user := range s.users {
		if user.ID > maxID {
			maxID = user.ID
		}
	}
	if maxID >= s.nextID {
		s.nextID = maxID + 1
	}
	return nil
}

func (s *Service) saveLocked() error {
	if s.filePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o755); err != nil {
		return err
	}
	return storage.Save(s.filePath, s.users)
}
