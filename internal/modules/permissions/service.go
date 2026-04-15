package permissions

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"enterprise-control-plane/internal/storage"
)

type DirectoryNode struct {
	Name     string
	Depth    int
	DN       string
	Selected bool
}

type Rule struct {
	ID         int64
	Name       string
	MatchType  string
	Targets    []string
	Policy     string
	Enabled    bool
}

type Service struct {
	mu      sync.RWMutex
	nextID  int64
	nodes   []DirectoryNode
	rules   []Rule
	filePath string
}

type persisted struct {
	Rules []Rule `json:"rules"`
}

func NewService(filePath string) *Service {
	s := &Service{
		nextID: 6,
		filePath: filePath,
		nodes: []DirectoryNode{
			{Name: "Company", Depth: 0, DN: "DC=company,DC=com"},
			{Name: "Employees", Depth: 1, DN: "OU=Employees,DC=company,DC=com"},
			{Name: "IT", Depth: 2, DN: "OU=IT,OU=Employees,DC=company,DC=com", Selected: true},
			{Name: "HR", Depth: 2, DN: "OU=HR,OU=Employees,DC=company,DC=com"},
			{Name: "产品研发", Depth: 2, DN: "OU=产品研发,OU=Employees,DC=company,DC=com"},
			{Name: "Sales", Depth: 2, DN: "OU=Sales,OU=Employees,DC=company,DC=com"},
			{Name: "Contractors", Depth: 1, DN: "OU=Contractors,DC=company,DC=com"},
		},
		rules: []Rule{
			{ID: 1, Name: "IT 管理员", MatchType: "OU", Targets: []string{"OU=IT,OU=Employees,DC=company,DC=com"}, Policy: "管理员", Enabled: true},
			{ID: 2, Name: "产研登录组", MatchType: "OU", Targets: []string{"OU=产品研发,OU=Employees,DC=company,DC=com"}, Policy: "允许登录", Enabled: true},
			{ID: 3, Name: "平台运维组", MatchType: "用户组", Targets: []string{"CN=VPN-Platform-Admins,OU=Groups,DC=company,DC=com"}, Policy: "管理员", Enabled: true},
			{ID: 4, Name: "外包限制组", MatchType: "用户组", Targets: []string{"CN=Contractors,OU=Groups,DC=company,DC=com"}, Policy: "拒绝登录", Enabled: true},
			{ID: 5, Name: "临时例外用户", MatchType: "用户", Targets: []string{"alice@company.com"}, Policy: "允许登录", Enabled: true},
		},
	}
	_ = s.load()
	return s
}

func (s *Service) DefaultPolicy() string {
	return "未命中任何规则组时拒绝登录"
}

func (s *Service) Tree(selectedDN string) []DirectoryNode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DirectoryNode, len(s.nodes))
	copy(out, s.nodes)
	if selectedDN == "" {
		return out
	}
	for i := range out {
		out[i].Selected = out[i].DN == selectedDN
	}
	return out
}

func (s *Service) SelectedDN() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, node := range s.nodes {
		if node.Selected {
			return node.DN
		}
	}
	if len(s.nodes) > 0 {
		return s.nodes[0].DN
	}
	return ""
}

func (s *Service) Rules() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

func (s *Service) RuleByID(id int64) *Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rule := range s.rules {
		if rule.ID == id {
			copyRule := rule
			return &copyRule
		}
	}
	return nil
}

func (s *Service) Create(name, matchType, matchValue, policy string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(name) == "" || strings.TrimSpace(matchType) == "" || strings.TrimSpace(matchValue) == "" || strings.TrimSpace(policy) == "" {
		return fmt.Errorf("name, match type, match value and policy are required")
	}
	rule := Rule{
		ID:        s.nextID,
		Name:      name,
		MatchType: matchType,
		Targets:   splitTargets(matchValue),
		Policy:    policy,
		Enabled:   true,
	}
	s.nextID++
	s.rules = append(s.rules, rule)
	return s.saveLocked()
}

func (s *Service) Update(id int64, name, matchType, matchValue, policy string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules[i].Name = name
			s.rules[i].MatchType = matchType
			s.rules[i].Targets = splitTargets(matchValue)
			s.rules[i].Policy = policy
			return s.saveLocked()
		}
	}
	return fmt.Errorf("rule not found")
}

func (s *Service) Delete(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules = append(s.rules[:i], s.rules[i+1:]...)
			return s.saveLocked()
		}
	}
	return fmt.Errorf("rule not found")
}

func splitTargets(raw string) []string {
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (s *Service) load() error {
	var data persisted
	if err := storage.Load(s.filePath, &data); err != nil {
		return err
	}
	if len(data.Rules) > 0 {
		s.rules = data.Rules
	}
	var maxID int64
	for _, rule := range s.rules {
		if rule.ID > maxID {
			maxID = rule.ID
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
	return storage.Save(s.filePath, persisted{Rules: s.rules})
}
