package permissions

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"v2-plane/internal/storage"
)

const (
	MatchTypeOU    = "OU"
	MatchTypeGroup = "用户组"
	MatchTypeUser  = "用户"

	PolicyAdmin = "管理员"
	PolicyAllow = "允许登录"
	PolicyDeny  = "拒绝登录"
)

type DirectoryNode struct {
	Name     string
	Depth    int
	DN       string
	Selected bool
}

type Rule struct {
	ID        int64
	Name      string
	MatchType string
	Targets   []string
	Policy    string
	Enabled   bool
}

type Identity struct {
	Email    string
	UserName string
	OUDN     string
	GroupDNs []string
}

type Decision struct {
	Allowed      bool
	IsAdmin      bool
	Reason       string
	MatchedRules []Rule
}

type Service struct {
	mu     sync.RWMutex
	nextID int64
	nodes  []DirectoryNode
	rules  []Rule
	store  storage.Store
}

type persisted struct {
	Rules []Rule `json:"rules"`
}

func NewService(store storage.Store) *Service {
	s := &Service{
		nextID: 6,
		store:  store,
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

func (s *Service) Evaluate(identity Identity) Decision {
	s.mu.RLock()
	rules := make([]Rule, len(s.rules))
	copy(rules, s.rules)
	s.mu.RUnlock()

	identity = normalizeIdentity(identity)
	if identity.Email == "" {
		return Decision{
			Allowed: false,
			Reason:  s.DefaultPolicy(),
		}
	}

	var denyMatches []Rule
	var adminMatches []Rule
	var allowMatches []Rule
	for _, rule := range rules {
		if !rule.Enabled || !matchesRule(rule, identity) {
			continue
		}
		switch normalizePolicy(rule.Policy) {
		case PolicyDeny:
			denyMatches = append(denyMatches, rule)
		case PolicyAdmin:
			adminMatches = append(adminMatches, rule)
		case PolicyAllow:
			allowMatches = append(allowMatches, rule)
		}
	}

	if len(denyMatches) > 0 {
		return Decision{
			Allowed:      false,
			Reason:       "命中拒绝规则：" + joinRuleNames(denyMatches),
			MatchedRules: denyMatches,
		}
	}
	if len(adminMatches) > 0 {
		return Decision{
			Allowed:      true,
			IsAdmin:      true,
			Reason:       "命中管理员规则：" + joinRuleNames(adminMatches),
			MatchedRules: adminMatches,
		}
	}
	if len(allowMatches) > 0 {
		return Decision{
			Allowed:      true,
			Reason:       "命中允许规则：" + joinRuleNames(allowMatches),
			MatchedRules: allowMatches,
		}
	}
	return Decision{
		Allowed: false,
		Reason:  s.DefaultPolicy(),
	}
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

func (s *Service) Create(name, matchType, matchValue, policy string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	matchType = normalizeMatchType(matchType)
	policy = normalizePolicy(policy)
	targets := splitTargets(matchValue)
	if strings.TrimSpace(name) == "" || matchType == "" || len(targets) == 0 || policy == "" {
		return fmt.Errorf("规则名称、匹配类型、匹配目标和权限策略不能为空")
	}
	rule := Rule{
		ID:        s.nextID,
		Name:      name,
		MatchType: matchType,
		Targets:   targets,
		Policy:    policy,
		Enabled:   enabled,
	}
	s.nextID++
	s.rules = append(s.rules, rule)
	return s.saveLocked()
}

func (s *Service) Update(id int64, name, matchType, matchValue, policy string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	matchType = normalizeMatchType(matchType)
	policy = normalizePolicy(policy)
	targets := splitTargets(matchValue)
	if strings.TrimSpace(name) == "" || matchType == "" || len(targets) == 0 || policy == "" {
		return fmt.Errorf("规则名称、匹配类型、匹配目标和权限策略不能为空")
	}
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules[i].Name = name
			s.rules[i].MatchType = matchType
			s.rules[i].Targets = targets
			s.rules[i].Policy = policy
			s.rules[i].Enabled = enabled
			return s.saveLocked()
		}
	}
	return fmt.Errorf("规则不存在")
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
	return fmt.Errorf("规则不存在")
}

func splitTargets(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ';' || r == '；' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !slices.Contains(out, part) {
			out = append(out, part)
		}
	}
	return out
}

func (s *Service) load() error {
	var data persisted
	if s.store == nil {
		return nil
	}
	if err := s.store.Load("permissions", &data); err != nil {
		if err == storage.ErrNotFound {
			return nil
		}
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
	if s.store == nil {
		return nil
	}
	return s.store.Save("permissions", persisted{Rules: s.rules})
}

func normalizeIdentity(identity Identity) Identity {
	identity.Email = strings.ToLower(strings.TrimSpace(identity.Email))
	identity.UserName = strings.TrimSpace(identity.UserName)
	identity.OUDN = canonicalDN(identity.OUDN)
	for i := range identity.GroupDNs {
		identity.GroupDNs[i] = canonicalDN(identity.GroupDNs[i])
	}
	return identity
}

func matchesRule(rule Rule, identity Identity) bool {
	matchType := normalizeMatchType(rule.MatchType)
	for _, target := range rule.Targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		switch matchType {
		case MatchTypeOU:
			if matchesOU(identity.OUDN, target) {
				return true
			}
		case MatchTypeGroup:
			if matchesGroup(identity.GroupDNs, target) {
				return true
			}
		case MatchTypeUser:
			if strings.EqualFold(identity.Email, strings.ToLower(target)) {
				return true
			}
		}
	}
	return false
}

func matchesOU(identityDN, targetDN string) bool {
	identityDN = canonicalDN(identityDN)
	targetDN = canonicalDN(targetDN)
	if identityDN == "" || targetDN == "" {
		return false
	}
	return identityDN == targetDN || strings.HasSuffix(identityDN, ","+targetDN)
}

func matchesGroup(groups []string, targetDN string) bool {
	targetDN = canonicalDN(targetDN)
	for _, group := range groups {
		if canonicalDN(group) == targetDN {
			return true
		}
	}
	return false
}

func joinRuleNames(rules []Rule) string {
	names := make([]string, 0, len(rules))
	for _, rule := range rules {
		names = append(names, strings.TrimSpace(rule.Name))
	}
	return strings.Join(names, "、")
}

func normalizeMatchType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "ou":
		return MatchTypeOU
	case "group", "groups", "用户组":
		return MatchTypeGroup
	case "user", "users", "用户":
		return MatchTypeUser
	default:
		return strings.TrimSpace(value)
	}
}

func normalizePolicy(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "admin", "管理员":
		return PolicyAdmin
	case "allow", "allow_login", "允许", "允许登录":
		return PolicyAllow
	case "deny", "deny_login", "拒绝", "拒绝登录":
		return PolicyDeny
	default:
		return strings.TrimSpace(value)
	}
}

func canonicalDN(value string) string {
	return strings.ToUpper(strings.TrimSpace(value))
}
