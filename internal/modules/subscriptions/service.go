package subscriptions

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"enterprise-control-plane/internal/storage"
)

type ClientProfile struct {
	Name        string   `json:"name"`
	ClientType  string   `json:"client_type"`
	Enabled     bool     `json:"enabled"`
	Rules       []string `json:"rules"`
	Description string   `json:"description"`
}

type UserSubscription struct {
	Email string            `json:"email"`
	Token string            `json:"token"`
	URLs  map[string]string `json:"urls"`
}

type Service struct {
	mu       sync.RWMutex
	filePath string
	users    map[string]UserSubscription
	profiles []ClientProfile
}

type persisted struct {
	Users    map[string]UserSubscription `json:"users"`
	Profiles []ClientProfile             `json:"profiles"`
}

func NewService(filePath string) *Service {
	s := &Service{
		filePath: filePath,
		users:    map[string]UserSubscription{},
		profiles: []ClientProfile{
			{Name: "Clash Meta 标准", ClientType: "clash", Enabled: true, Rules: []string{"默认规则", "企业内网直连"}, Description: "适用于 Clash Meta / Mihomo"},
			{Name: "sing-box 标准", ClientType: "singbox", Enabled: true, Rules: []string{"默认规则", "企业内网直连"}, Description: "适用于 sing-box"},
			{Name: "v2rayN 标准", ClientType: "v2ray", Enabled: true, Rules: []string{"默认规则"}, Description: "适用于 v2rayN / v2rayNG"},
		},
	}
	_ = s.load()
	return s
}

func (s *Service) EnsureUser(email, baseURL string) UserSubscription {
	s.mu.Lock()
	defer s.mu.Unlock()
	email = strings.ToLower(strings.TrimSpace(email))
	if existing, ok := s.users[email]; ok {
		existing.URLs = s.buildURLs(existing.Token, baseURL)
		s.users[email] = existing
		_ = s.saveLocked()
		return existing
	}
	sub := UserSubscription{
		Email: email,
		Token: randomToken(20),
	}
	sub.URLs = s.buildURLs(sub.Token, baseURL)
	s.users[email] = sub
	_ = s.saveLocked()
	return sub
}

func (s *Service) ListProfiles() []ClientProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ClientProfile, len(s.profiles))
	copy(out, s.profiles)
	return out
}

func (s *Service) CreateProfile(name, clientType, description string, rules []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles = append(s.profiles, ClientProfile{
		Name:        name,
		ClientType:  clientType,
		Enabled:     true,
		Rules:       rules,
		Description: description,
	})
	return s.saveLocked()
}

func (s *Service) GetByToken(token string) *UserSubscription {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sub := range s.users {
		if sub.Token == token {
			copySub := sub
			return &copySub
		}
	}
	return nil
}

func (s *Service) RenderProfile(token, clientType string) string {
	sub := s.GetByToken(token)
	if sub == nil {
		return "subscription not found\n"
	}
	now := time.Now().Format(time.RFC3339)
	switch clientType {
	case "clash":
		return fmt.Sprintf("# clash profile\n# email: %s\n# generated: %s\nproxy-groups:\n  - name: default\n", sub.Email, now)
	case "singbox":
		return fmt.Sprintf("{\n  \"email\": %q,\n  \"generated_at\": %q,\n  \"type\": \"sing-box\"\n}\n", sub.Email, now)
	default:
		return fmt.Sprintf("# subscription\n# email: %s\n# generated: %s\n", sub.Email, now)
	}
}

func (s *Service) load() error {
	var data persisted
	if err := storage.Load(s.filePath, &data); err != nil {
		return err
	}
	if data.Users != nil {
		s.users = data.Users
	}
	if len(data.Profiles) > 0 {
		s.profiles = data.Profiles
	}
	return nil
}

func (s *Service) saveLocked() error {
	return storage.Save(s.filePath, persisted{
		Users:    s.users,
		Profiles: s.profiles,
	})
}

func (s *Service) buildURLs(token, baseURL string) map[string]string {
	baseURL = strings.TrimRight(baseURL, "/")
	return map[string]string{
		"universal": fmt.Sprintf("%s/sub/%s", baseURL, token),
		"clash":     fmt.Sprintf("%s/sub/%s/clash", baseURL, token),
		"singbox":   fmt.Sprintf("%s/sub/%s/singbox", baseURL, token),
		"v2ray":     fmt.Sprintf("%s/sub/%s/v2ray", baseURL, token),
	}
}

func randomToken(length int) string {
	buf := make([]byte, (length/2)+1)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)[:length]
}
