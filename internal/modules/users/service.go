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
	mu       sync.RWMutex
	nextID   int64
	users    []User
	store    storage.Store
	rowStore storage.UserRowStore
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
	if rowStore, ok := store.(storage.UserRowStore); ok {
		s.rowStore = rowStore
	}
	_ = s.load()
	return s
}

func (s *Service) Stats() (total, archived, admins, recentLogins int) {
	for _, user := range s.List() {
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

func (s *Service) Query(query storage.UserListQuery) ([]User, int) {
	if s.rowStore != nil {
		items, total, err := s.rowStore.QueryUsers(query)
		if err == nil {
			users := fromStorageUsers(items)
			s.mu.Lock()
			s.users = users
			s.mu.Unlock()
			return users, total
		}
	}

	items := s.List()
	filtered := make([]User, 0, len(items))
	search := strings.ToLower(strings.TrimSpace(query.Search))
	status := strings.ToLower(strings.TrimSpace(query.Status))
	provider := strings.ToLower(strings.TrimSpace(query.Provider))
	role := strings.ToLower(strings.TrimSpace(query.Role))
	for _, user := range items {
		if status == "current" || status == "active" {
			if user.Status != "active" {
				continue
			}
		} else if status == "archived" {
			if user.Status != "archived" {
				continue
			}
		}
		if role == "admin" && !user.IsAdmin {
			continue
		}
		if (role == "member" || role == "user") && user.IsAdmin {
			continue
		}
		if provider != "" && provider != "all" {
			matched := false
			for _, item := range user.Providers {
				if strings.Contains(strings.ToLower(item), provider) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if search != "" {
			haystack := strings.ToLower(strings.TrimSpace(user.Email + " " + user.UserName + " " + strings.Join(user.Providers, " ")))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		filtered = append(filtered, user)
	}
	total := len(filtered)
	page, pageSize := normalizePage(query.Page, query.PageSize)
	start := (page - 1) * pageSize
	if start >= total {
		return nil, total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return filtered[start:end], total
}

func (s *Service) List() []User {
	if s.rowStore != nil {
		if users, ok := s.listFromRowStore(); ok {
			return users
		}
	}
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
	if s.rowStore != nil {
		if user, ok := s.findByEmailFromRowStore(email); ok {
			return user
		}
	}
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
	if s.rowStore != nil {
		if user, ok := s.findByIDFromRowStore(id); ok {
			return user
		}
	}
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
	if s.rowStore != nil {
		if user, ok := s.syncIdentityRowLocked(email, userName, provider, isAdmin); ok {
			return user
		}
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
	if s.rowStore != nil {
		if s.syncAuthorizationRowLocked(email, isAdmin) {
			return
		}
	}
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
	if s.rowStore != nil {
		if user, ok := s.ensureDefaultLocalAdminRowLocked(email, userName); ok {
			return user
		}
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
	if s.rowStore != nil {
		if err, ok := s.archiveRowLocked(id); ok {
			return err
		}
	}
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
	if s.rowStore != nil {
		if err, ok := s.restoreRowLocked(id); ok {
			return err
		}
	}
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
	if s.rowStore != nil {
		if err, ok := s.hardDeleteRowLocked(id); ok {
			return err
		}
	}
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
	if s.rowStore != nil {
		return s.loadFromRowStore()
	}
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

func (s *Service) loadFromRowStore() error {
	items, err := s.rowStore.ListUsers()
	if err != nil {
		return err
	}
	if len(items) == 0 && len(s.users) > 0 {
		for i := range s.users {
			ensureProxyIdentity(&s.users[i])
			if err := s.rowStore.SaveUser(toStorageUser(s.users[i])); err != nil {
				return err
			}
		}
		items, err = s.rowStore.ListUsers()
		if err != nil {
			return err
		}
	}
	users := fromStorageUsers(items)
	s.users = users
	for _, user := range users {
		if user.ID >= s.nextID {
			s.nextID = user.ID + 1
		}
	}
	return nil
}

func (s *Service) listFromRowStore() ([]User, bool) {
	items, err := s.rowStore.ListUsers()
	if err != nil {
		return nil, false
	}
	users := fromStorageUsers(items)
	s.mu.Lock()
	s.users = users
	s.mu.Unlock()
	return users, true
}

func (s *Service) findByEmailFromRowStore(email string) (*User, bool) {
	item, err := s.rowStore.GetUserByEmail(normalizeEmail(email))
	if err != nil {
		if err == storage.ErrNotFound {
			return nil, true
		}
		return nil, false
	}
	user := fromStorageUser(*item)
	s.mu.Lock()
	s.upsertCacheLocked(user)
	s.mu.Unlock()
	return &user, true
}

func (s *Service) findByIDFromRowStore(id int64) (*User, bool) {
	item, err := s.rowStore.GetUserByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return nil, true
		}
		return nil, false
	}
	user := fromStorageUser(*item)
	s.mu.Lock()
	s.upsertCacheLocked(user)
	s.mu.Unlock()
	return &user, true
}

func (s *Service) syncIdentityRowLocked(email, userName, provider string, isAdmin bool) (User, bool) {
	item, err := s.rowStore.GetUserByEmail(email)
	switch err {
	case nil:
		user := fromStorageUser(*item)
		user.LastLoginAt = time.Now()
		user.IsAdmin = isAdmin
		user.UserName = userName
		ensureProxyIdentity(&user)
		if !contains(user.Providers, provider) {
			user.Providers = append(user.Providers, provider)
		}
		if err := s.rowStore.SaveUser(toStorageUser(user)); err != nil {
			return User{}, false
		}
		s.upsertCacheLocked(user)
		return user, true
	case storage.ErrNotFound:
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
		if err := s.rowStore.SaveUser(toStorageUser(user)); err != nil {
			return User{}, false
		}
		s.nextID++
		s.upsertCacheLocked(user)
		return user, true
	default:
		return User{}, false
	}
}

func (s *Service) syncAuthorizationRowLocked(email string, isAdmin bool) bool {
	item, err := s.rowStore.GetUserByEmail(email)
	if err != nil {
		return err == storage.ErrNotFound
	}
	user := fromStorageUser(*item)
	if user.IsAdmin == isAdmin {
		return true
	}
	user.IsAdmin = isAdmin
	if err := s.rowStore.SaveUser(toStorageUser(user)); err != nil {
		return false
	}
	s.upsertCacheLocked(user)
	return true
}

func (s *Service) ensureDefaultLocalAdminRowLocked(email, userName string) (User, bool) {
	item, err := s.rowStore.GetUserByEmail(email)
	switch err {
	case nil:
		user := fromStorageUser(*item)
		changed := false
		if user.Status != "active" {
			user.Status = "active"
			changed = true
		}
		if user.UserName != userName {
			user.UserName = userName
			changed = true
		}
		if !user.IsAdmin {
			user.IsAdmin = true
			changed = true
		}
		if !contains(user.Providers, "local") {
			user.Providers = append(user.Providers, "local")
			changed = true
		}
		beforeUUID, beforePassword, beforeMethod := user.ProxyUUID, user.ProxyPassword, user.ProxyMethod
		ensureProxyIdentity(&user)
		if user.ProxyUUID != beforeUUID || user.ProxyPassword != beforePassword || user.ProxyMethod != beforeMethod {
			changed = true
		}
		if changed {
			if err := s.rowStore.SaveUser(toStorageUser(user)); err != nil {
				return User{}, false
			}
		}
		s.upsertCacheLocked(user)
		return user, true
	case storage.ErrNotFound:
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
		if err := s.rowStore.SaveUser(toStorageUser(user)); err != nil {
			return User{}, false
		}
		s.nextID++
		s.upsertCacheLocked(user)
		return user, true
	default:
		return User{}, false
	}
}

func (s *Service) archiveRowLocked(id int64) (error, bool) {
	item, err := s.rowStore.GetUserByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("user not found"), true
		}
		return nil, false
	}
	user := fromStorageUser(*item)
	user.Status = "archived"
	if !strings.Contains(user.UserName, "[ARCHIVED]") {
		user.UserName += " [ARCHIVED]"
	}
	if !strings.HasPrefix(user.Email, "archived+") {
		user.Email = fmt.Sprintf("archived+%d+%s@archive.local", user.ID, strings.ReplaceAll(strings.ToLower(user.Email), "@", "_at_"))
	}
	if err := s.rowStore.SaveUser(toStorageUser(user)); err != nil {
		return nil, false
	}
	s.upsertCacheLocked(user)
	return nil, true
}

func (s *Service) restoreRowLocked(id int64) (error, bool) {
	item, err := s.rowStore.GetUserByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("user not found"), true
		}
		return nil, false
	}
	user := fromStorageUser(*item)
	user.Status = "active"
	user.UserName = strings.ReplaceAll(user.UserName, " [ARCHIVED]", "")
	if strings.HasPrefix(user.Email, "archived+") {
		base := strings.SplitN(strings.TrimPrefix(user.Email, fmt.Sprintf("archived+%d+", user.ID)), "@archive.local", 2)[0]
		user.Email = strings.ReplaceAll(base, "_at_", "@")
	}
	if err := s.rowStore.SaveUser(toStorageUser(user)); err != nil {
		return nil, false
	}
	s.upsertCacheLocked(user)
	return nil, true
}

func (s *Service) hardDeleteRowLocked(id int64) (error, bool) {
	item, err := s.rowStore.GetUserByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("user not found"), true
		}
		return nil, false
	}
	user := fromStorageUser(*item)
	if user.Status != "archived" {
		return fmt.Errorf("hard delete only allowed for archived users"), true
	}
	if err := s.rowStore.DeleteUser(id); err != nil {
		return nil, false
	}
	s.removeFromCacheLocked(id)
	return nil, true
}

func (s *Service) upsertCacheLocked(user User) {
	for i := range s.users {
		if s.users[i].ID == user.ID {
			s.users[i] = user
			return
		}
	}
	s.users = append(s.users, user)
}

func (s *Service) removeFromCacheLocked(id int64) {
	for i := range s.users {
		if s.users[i].ID == id {
			s.users = append(s.users[:i], s.users[i+1:]...)
			return
		}
	}
}

func toStorageUser(user User) storage.UserRecord {
	return storage.UserRecord{
		ID:            user.ID,
		Email:         user.Email,
		UserName:      user.UserName,
		Status:        user.Status,
		Providers:     append([]string(nil), user.Providers...),
		IsAdmin:       user.IsAdmin,
		ProxyUUID:     user.ProxyUUID,
		ProxyPassword: user.ProxyPassword,
		ProxyMethod:   user.ProxyMethod,
		LastLoginAt:   user.LastLoginAt,
	}
}

func fromStorageUsers(items []storage.UserRecord) []User {
	out := make([]User, 0, len(items))
	for _, item := range items {
		out = append(out, fromStorageUser(item))
	}
	return out
}

func fromStorageUser(item storage.UserRecord) User {
	return User{
		ID:            item.ID,
		Email:         item.Email,
		UserName:      item.UserName,
		Status:        item.Status,
		Providers:     append([]string(nil), item.Providers...),
		IsAdmin:       item.IsAdmin,
		ProxyUUID:     item.ProxyUUID,
		ProxyPassword: item.ProxyPassword,
		ProxyMethod:   item.ProxyMethod,
		LastLoginAt:   item.LastLoginAt,
	}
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

func normalizePage(page, pageSize int) (int, int) {
	if page <= 0 {
		page = 1
	}
	switch pageSize {
	case 10, 20, 50, 100, 200:
	default:
		pageSize = 20
	}
	return page, pageSize
}
