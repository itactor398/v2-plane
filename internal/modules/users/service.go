package users

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"v2-plane/internal/storage"
)

type User struct {
	ID            int64
	Email         string
	UserName      string
	Status        string
	Providers     []string
	IsAdmin       bool
	ProxyUUID     string
	ProxyPassword string
	ProxyMethod   string
	LastLoginAt   time.Time
}

type Service struct {
	mu     sync.RWMutex
	nextID int64
	users  []User
	store  storage.Store
}

func NewService(store storage.Store) *Service {
	now := time.Now()
	s := &Service{
		nextID: 1004,
		store:  store,
		users: []User{
			{ID: 1001, Email: "admin@local", UserName: "本地管理员", Status: "active", Providers: []string{"local"}, IsAdmin: true, LastLoginAt: now},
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

func (s *Service) SearchByEmail(query string, limit int) []User {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return nil
	}

	items := s.List()
	out := make([]User, 0, len(items))
	for _, user := range items {
		if !strings.Contains(strings.ToLower(strings.TrimSpace(user.Email)), query) {
			continue
		}
		out = append(out, user)
	}

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Email) < strings.ToLower(out[j].Email)
	})

	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *Service) ActiveProxyUsers() []User {
	users := s.List()
	out := make([]User, 0, len(users))
	for _, user := range users {
		if user.Status != "active" {
			continue
		}
		if strings.TrimSpace(user.ProxyUUID) == "" || strings.TrimSpace(user.ProxyPassword) == "" {
			continue
		}
		out = append(out, user)
	}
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
	return s.SyncIdentity(email, defaultUserName(email), provider, isAdmin)
}

func (s *Service) SyncIdentity(email, userName, provider string, isAdmin bool) User {
	s.mu.Lock()
	defer s.mu.Unlock()

	email = normalizeEmail(email)
	userName = strings.TrimSpace(userName)
	if userName == "" {
		userName = defaultUserName(email)
	}
	for i := range s.users {
		if strings.EqualFold(s.users[i].Email, email) {
			s.users[i].LastLoginAt = time.Now()
			s.users[i].IsAdmin = isAdmin
			s.users[i].UserName = userName
			ensureProxyIdentity(&s.users[i])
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
		UserName:    userName,
		Status:      "active",
		Providers:   []string{provider},
		IsAdmin:     isAdmin,
		LastLoginAt: time.Now(),
	}
	ensureProxyIdentity(&user)
	s.nextID++
	s.users = append(s.users, user)
	_ = s.saveLocked()
	return user
}

func (s *Service) SyncAuthorization(email string, isAdmin bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	email = normalizeEmail(email)
	for i := range s.users {
		if !strings.EqualFold(s.users[i].Email, email) {
			continue
		}
		if s.users[i].IsAdmin == isAdmin {
			return
		}
		s.users[i].IsAdmin = isAdmin
		_ = s.saveLocked()
		return
	}
}

func (s *Service) EnsureDefaultLocalAdmin(email, userName string) User {
	s.mu.Lock()
	defer s.mu.Unlock()

	email = normalizeEmail(email)
	userName = strings.TrimSpace(userName)
	if userName == "" {
		userName = defaultUserName(email)
	}
	for i := range s.users {
		if !strings.EqualFold(s.users[i].Email, email) {
			continue
		}
		changed := false
		if s.users[i].Status != "active" {
			s.users[i].Status = "active"
			changed = true
		}
		if s.users[i].UserName != userName {
			s.users[i].UserName = userName
			changed = true
		}
		if !s.users[i].IsAdmin {
			s.users[i].IsAdmin = true
			changed = true
		}
		if !contains(s.users[i].Providers, "local") {
			s.users[i].Providers = append(s.users[i].Providers, "local")
			changed = true
		}
		beforeUUID := s.users[i].ProxyUUID
		beforePassword := s.users[i].ProxyPassword
		beforeMethod := s.users[i].ProxyMethod
		ensureProxyIdentity(&s.users[i])
		if s.users[i].ProxyUUID != beforeUUID || s.users[i].ProxyPassword != beforePassword || s.users[i].ProxyMethod != beforeMethod {
			changed = true
		}
		if changed {
			_ = s.saveLocked()
		}
		return s.users[i]
	}

	user := User{
		ID:          s.nextID,
		Email:       email,
		UserName:    userName,
		Status:      "active",
		Providers:   []string{"local"},
		IsAdmin:     true,
		LastLoginAt: time.Now(),
	}
	ensureProxyIdentity(&user)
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
	if s.store == nil {
		return nil
	}
	if err := s.store.Load("users", &s.users); err != nil {
		if err == storage.ErrNotFound {
			return nil
		}
		return err
	}
	var maxID int64
	for _, user := range s.users {
		ensureProxyIdentity(&user)
		if user.ID > maxID {
			maxID = user.ID
		}
	}
	changed := false
	for i := range s.users {
		beforeUUID := s.users[i].ProxyUUID
		beforePassword := s.users[i].ProxyPassword
		beforeMethod := s.users[i].ProxyMethod
		ensureProxyIdentity(&s.users[i])
		if s.users[i].ProxyUUID != beforeUUID || s.users[i].ProxyPassword != beforePassword || s.users[i].ProxyMethod != beforeMethod {
			changed = true
		}
	}
	if maxID >= s.nextID {
		s.nextID = maxID + 1
	}
	if changed {
		_ = s.saveLocked()
	}
	return nil
}

func (s *Service) saveLocked() error {
	if s.store == nil {
		return nil
	}
	return s.store.Save("users", s.users)
}

func ensureProxyIdentity(user *User) {
	if strings.TrimSpace(user.ProxyUUID) == "" {
		user.ProxyUUID = uuid.NewString()
	}
	if strings.TrimSpace(user.ProxyPassword) == "" {
		user.ProxyPassword = randomSecret(16)
	}
	if strings.TrimSpace(user.ProxyMethod) == "" {
		user.ProxyMethod = "chacha20-ietf-poly1305"
	}
}

func randomSecret(length int) string {
	buf := make([]byte, (length/2)+1)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)[:length]
}
