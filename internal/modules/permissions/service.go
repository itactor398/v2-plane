package permissions

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"v2-plane/internal/config"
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

type TargetOption struct {
	Label string
	Value string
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
	mu            sync.RWMutex
	nextID        int64
	nodes         []DirectoryNode
	rules         []Rule
	store         storage.Store
	rowStore      storage.PermissionRowStore
	cfg           config.AuthConfig
	ldapNodes     []DirectoryNode
	ldapGroups    []TargetOption
	ldapUsers     []TargetOption
	lastTreeFetch time.Time
}

type persisted struct {
	Rules []Rule `json:"rules"`
}

func NewService(store storage.Store, authCfg ...config.AuthConfig) *Service {
	cfg := config.AuthConfig{}
	useDemoDefaults := true
	if len(authCfg) > 0 {
		cfg = authCfg[0]
		useDemoDefaults = cfg.DemoDirectoryEnabled
	}
	nodes := []DirectoryNode{}
	rules := []Rule{}
	if useDemoDefaults {
		nodes = []DirectoryNode{
			{Name: "Company", Depth: 0, DN: "DC=example,DC=com"},
			{Name: "Employees", Depth: 1, DN: "OU=Employees,DC=example,DC=com"},
			{Name: "IT", Depth: 2, DN: "OU=IT,OU=Employees,DC=example,DC=com", Selected: true},
			{Name: "HR", Depth: 2, DN: "OU=HR,OU=Employees,DC=example,DC=com"},
			{Name: "产品研发", Depth: 2, DN: "OU=产品研发,OU=Employees,DC=example,DC=com"},
			{Name: "Sales", Depth: 2, DN: "OU=Sales,OU=Employees,DC=example,DC=com"},
			{Name: "Contractors", Depth: 1, DN: "OU=Contractors,DC=example,DC=com"},
		}
		rules = []Rule{
			{ID: 1, Name: "IT 管理员", MatchType: "OU", Targets: []string{"OU=IT,OU=Employees,DC=example,DC=com"}, Policy: "管理员", Enabled: true},
			{ID: 2, Name: "产研登录组", MatchType: "OU", Targets: []string{"OU=产品研发,OU=Employees,DC=example,DC=com"}, Policy: "允许登录", Enabled: true},
			{ID: 3, Name: "平台运维组", MatchType: "用户组", Targets: []string{"CN=VPN-Platform-Admins,OU=Groups,DC=example,DC=com"}, Policy: "管理员", Enabled: true},
			{ID: 4, Name: "外包限制组", MatchType: "用户组", Targets: []string{"CN=Contractors,OU=Groups,DC=example,DC=com"}, Policy: "拒绝登录", Enabled: true},
			{ID: 5, Name: "临时例外用户", MatchType: "用户", Targets: []string{"alice@example.com"}, Policy: "允许登录", Enabled: true},
		}
	}
	s := &Service{
		nextID: 6,
		store:  store,
		cfg:    cfg,
		nodes:  nodes,
		rules:  rules,
	}
	if rowStore, ok := store.(storage.PermissionRowStore); ok {
		s.rowStore = rowStore
	}
	_ = s.load()
	return s
}

func (s *Service) UpdateConfig(cfg config.AuthConfig) {
	s.mu.Lock()
	s.cfg = cfg
	s.ldapNodes = nil
	s.ldapGroups = nil
	s.ldapUsers = nil
	s.lastTreeFetch = time.Time{}
	s.mu.Unlock()
}

func (s *Service) DefaultPolicy() string {
	return "登录失败：请联系管理员"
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

	for _, rule := range rules {
		if !rule.Enabled || !matchesRule(rule, identity) {
			continue
		}
		switch normalizePolicy(rule.Policy) {
		case PolicyDeny:
			return Decision{
				Allowed:      false,
				Reason:       "命中拒绝规则：" + strings.TrimSpace(rule.Name),
				MatchedRules: []Rule{rule},
			}
		case PolicyAdmin:
			return Decision{
				Allowed:      true,
				IsAdmin:      true,
				Reason:       "命中管理员规则：" + strings.TrimSpace(rule.Name),
				MatchedRules: []Rule{rule},
			}
		case PolicyAllow:
			return Decision{
				Allowed:      true,
				Reason:       "命中允许规则：" + strings.TrimSpace(rule.Name),
				MatchedRules: []Rule{rule},
			}
		}
	}
	return Decision{
		Allowed: false,
		Reason:  s.DefaultPolicy(),
	}
}

func (s *Service) Query(query storage.PermissionRuleListQuery) ([]Rule, int) {
	if s.rowStore != nil {
		items, total, err := s.rowStore.QueryPermissionRules(query)
		if err == nil {
			return fromStorageRules(items), total
		}
	}

	items := s.Rules()
	filtered := make([]Rule, 0, len(items))
	search := strings.ToLower(strings.TrimSpace(query.Search))
	matchType := normalizeMatchType(query.MatchType)
	policy := normalizePolicy(query.Policy)
	enabled := strings.ToLower(strings.TrimSpace(query.Enabled))
	for _, rule := range items {
		if matchType != "" && strings.ToLower(matchType) != "all" && rule.MatchType != matchType {
			continue
		}
		if policy != "" && strings.ToLower(policy) != "all" && rule.Policy != policy {
			continue
		}
		if enabled == "true" || enabled == "enabled" {
			if !rule.Enabled {
				continue
			}
		} else if enabled == "false" || enabled == "disabled" {
			if rule.Enabled {
				continue
			}
		}
		if search != "" {
			haystack := strings.ToLower(strings.TrimSpace(rule.Name + " " + rule.MatchType + " " + rule.Policy + " " + strings.Join(rule.Targets, " ")))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		filtered = append(filtered, rule)
	}
	total := len(filtered)
	page, pageSize := normalizePermissionPage(query.Page, query.PageSize)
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

func (s *Service) Tree(selectedDN string) []DirectoryNode {
	out := s.currentTree()
	if selectedDN == "" {
		return out
	}
	for i := range out {
		out[i].Selected = out[i].DN == selectedDN
	}
	return out
}

func (s *Service) SelectedDN() string {
	for _, node := range s.currentTree() {
		if node.Selected {
			return node.DN
		}
	}
	tree := s.currentTree()
	if len(tree) > 0 {
		return tree[0].DN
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

func (s *Service) GroupOptions() []TargetOption {
	_, groups, _ := s.selectionOptions()
	return append([]TargetOption(nil), groups...)
}

func (s *Service) UserOptions() []TargetOption {
	_, _, users := s.selectionOptions()
	return append([]TargetOption(nil), users...)
}

func (s *Service) SearchUserOptions(query string, limit int) []TargetOption {
	query = strings.TrimSpace(query)
	if len([]rune(query)) < 2 {
		return nil
	}
	s.mu.RLock()
	cfg := s.cfg
	staticUsers := staticUserOptions(s.rules)
	s.mu.RUnlock()

	if !shouldUseLDAPTree(cfg) {
		return filterTargetOptions(staticUsers, query, limit)
	}
	items, err := searchLDAPUserOptions(cfg.LDAP, query, limit)
	if err != nil {
		return filterTargetOptions(staticUsers, query, limit)
	}
	return items
}

func (s *Service) ResolveUserLabels(values []string) map[string]string {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()

	labels := make(map[string]string, len(values))
	for _, item := range staticUserOptions(s.rules) {
		labels[strings.ToLower(strings.TrimSpace(item.Value))] = item.Label
	}
	if !shouldUseLDAPTree(cfg) {
		return labels
	}
	resolved, err := resolveLDAPUserLabels(cfg.LDAP, values)
	if err != nil {
		return labels
	}
	for key, value := range resolved {
		labels[key] = value
	}
	return labels
}

func (s *Service) RuleByID(id int64) *Rule {
	if s.rowStore != nil {
		if rule, ok := s.ruleByIDFromRowStore(id); ok {
			return rule
		}
	}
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
	name = strings.TrimSpace(name)
	matchType = normalizeMatchType(matchType)
	policy = normalizePolicy(policy)
	targets := splitTargets(matchValue)
	if name == "" || matchType == "" || len(targets) == 0 || policy == "" {
		return fmt.Errorf("规则名称、匹配类型、匹配目标和权限策略不能为空")
	}
	if s.ruleNameExistsLocked(0, name) {
		return fmt.Errorf("规则名称不能重复")
	}
	rule := Rule{
		ID:        s.nextID,
		Name:      name,
		MatchType: matchType,
		Targets:   targets,
		Policy:    policy,
		Enabled:   enabled,
	}
	if s.rowStore != nil {
		if err := s.rowStore.SavePermissionRule(toStorageRule(rule, len(s.rules))); err == nil {
			s.nextID++
			s.rules = append(s.rules, rule)
			return nil
		}
	}
	s.nextID++
	s.rules = append(s.rules, rule)
	return s.saveLocked()
}

func (s *Service) Update(id int64, name, matchType, matchValue, policy string, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	matchType = normalizeMatchType(matchType)
	policy = normalizePolicy(policy)
	targets := splitTargets(matchValue)
	if name == "" || matchType == "" || len(targets) == 0 || policy == "" {
		return fmt.Errorf("规则名称、匹配类型、匹配目标和权限策略不能为空")
	}
	if s.ruleNameExistsLocked(id, name) {
		return fmt.Errorf("规则名称不能重复")
	}
	if s.rowStore != nil {
		if err := s.updateRuleRowLocked(id, name, matchType, targets, policy, enabled); err == nil {
			return nil
		}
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

func (s *Service) ruleNameExistsLocked(excludeID int64, name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, rule := range s.rules {
		if excludeID > 0 && rule.ID == excludeID {
			continue
		}
		if strings.ToLower(strings.TrimSpace(rule.Name)) == name {
			return true
		}
	}
	return false
}

func (s *Service) Delete(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rowStore != nil {
		if err, ok := s.deleteRuleRowLocked(id); ok {
			return err
		}
	}
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules = append(s.rules[:i], s.rules[i+1:]...)
			return s.saveLocked()
		}
	}
	return fmt.Errorf("规则不存在")
}

func (s *Service) Reorder(ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(ids) == 0 {
		return fmt.Errorf("规则顺序不能为空")
	}
	currentByID := make(map[int64]Rule, len(s.rules))
	for _, rule := range s.rules {
		currentByID[rule.ID] = rule
	}
	if len(currentByID) != len(ids) {
		return fmt.Errorf("规则数量不匹配")
	}
	seen := make(map[int64]struct{}, len(ids))
	ordered := make([]Rule, 0, len(ids))
	for _, id := range ids {
		rule, ok := currentByID[id]
		if !ok {
			return fmt.Errorf("规则不存在")
		}
		if _, ok := seen[id]; ok {
			return fmt.Errorf("规则顺序包含重复项")
		}
		seen[id] = struct{}{}
		ordered = append(ordered, rule)
	}
	s.rules = ordered
	if s.rowStore != nil {
		if err := s.rowStore.ReorderPermissionRules(ids); err == nil {
			return nil
		}
	}
	return s.saveLocked()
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
	if s.rowStore != nil {
		return s.loadFromRowStore()
	}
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
	s.rules = data.Rules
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

func (s *Service) loadFromRowStore() error {
	items, err := s.rowStore.ListPermissionRules()
	if err != nil {
		return err
	}
	if len(items) == 0 && len(s.rules) > 0 {
		for idx, rule := range s.rules {
			if err := s.rowStore.SavePermissionRule(toStorageRule(rule, idx)); err != nil {
				return err
			}
		}
		items, err = s.rowStore.ListPermissionRules()
		if err != nil {
			return err
		}
	}
	s.rules = fromStorageRules(items)
	for _, rule := range s.rules {
		if rule.ID >= s.nextID {
			s.nextID = rule.ID + 1
		}
	}
	return nil
}

func (s *Service) ruleByIDFromRowStore(id int64) (*Rule, bool) {
	item, err := s.rowStore.GetPermissionRuleByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return nil, true
		}
		return nil, false
	}
	rule := fromStorageRule(*item)
	s.mu.Lock()
	s.upsertRuleCacheLocked(rule)
	s.mu.Unlock()
	return &rule, true
}

func (s *Service) updateRuleRowLocked(id int64, name, matchType string, targets []string, policy string, enabled bool) error {
	for i := range s.rules {
		if s.rules[i].ID != id {
			continue
		}
		rule := s.rules[i]
		rule.Name = name
		rule.MatchType = matchType
		rule.Targets = targets
		rule.Policy = policy
		rule.Enabled = enabled
		if err := s.rowStore.SavePermissionRule(toStorageRule(rule, i)); err != nil {
			return err
		}
		s.rules[i] = rule
		return nil
	}
	return fmt.Errorf("规则不存在")
}

func (s *Service) deleteRuleRowLocked(id int64) (error, bool) {
	index := -1
	for i := range s.rules {
		if s.rules[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return fmt.Errorf("规则不存在"), true
	}
	if err := s.rowStore.DeletePermissionRule(id); err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("规则不存在"), true
		}
		return nil, false
	}
	s.rules = append(s.rules[:index], s.rules[index+1:]...)
	if err := s.rowStore.ReorderPermissionRules(ruleIDs(s.rules)); err != nil {
		return nil, false
	}
	return nil, true
}

func (s *Service) upsertRuleCacheLocked(rule Rule) {
	for i := range s.rules {
		if s.rules[i].ID == rule.ID {
			s.rules[i] = rule
			return
		}
	}
	s.rules = append(s.rules, rule)
}

func toStorageRule(rule Rule, sortOrder int) storage.PermissionRuleRecord {
	return storage.PermissionRuleRecord{
		ID:        rule.ID,
		SortOrder: sortOrder,
		Name:      rule.Name,
		MatchType: rule.MatchType,
		Targets:   append([]string(nil), rule.Targets...),
		Policy:    rule.Policy,
		Enabled:   rule.Enabled,
	}
}

func fromStorageRules(items []storage.PermissionRuleRecord) []Rule {
	out := make([]Rule, 0, len(items))
	for _, item := range items {
		out = append(out, fromStorageRule(item))
	}
	return out
}

func fromStorageRule(item storage.PermissionRuleRecord) Rule {
	return Rule{
		ID:        item.ID,
		Name:      item.Name,
		MatchType: item.MatchType,
		Targets:   append([]string(nil), item.Targets...),
		Policy:    item.Policy,
		Enabled:   item.Enabled,
	}
}

func ruleIDs(items []Rule) []int64 {
	out := make([]int64, 0, len(items))
	for _, item := range items {
		out = append(out, item.ID)
	}
	return out
}

func normalizePermissionPage(page, pageSize int) (int, int) {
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

func (s *Service) currentTree() []DirectoryNode {
	nodes := s.baseNodes()
	out := make([]DirectoryNode, len(nodes))
	copy(out, nodes)
	return out
}

func (s *Service) baseNodes() []DirectoryNode {
	s.mu.RLock()
	cfg := s.cfg
	cached := append([]DirectoryNode(nil), s.ldapNodes...)
	cachedGroups := append([]TargetOption(nil), s.ldapGroups...)
	cachedUsers := append([]TargetOption(nil), s.ldapUsers...)
	lastFetch := s.lastTreeFetch
	staticNodes := append([]DirectoryNode(nil), s.nodes...)
	s.mu.RUnlock()

	if !shouldUseLDAPTree(cfg) {
		return staticNodes
	}
	if len(cached) > 0 && time.Since(lastFetch) < time.Minute {
		return cached
	}

	fetchedTree, fetchedGroups, fetchedUsers, err := fetchLDAPDirectoryData(cfg.LDAP)
	if err != nil || len(fetchedTree) == 0 {
		return staticNodes
	}

	s.mu.Lock()
	s.ldapNodes = fetchedTree
	s.ldapGroups = fetchedGroups
	s.ldapUsers = fetchedUsers
	s.lastTreeFetch = time.Now()
	s.mu.Unlock()
	_ = cachedGroups
	_ = cachedUsers
	return fetchedTree
}

func (s *Service) selectionOptions() ([]DirectoryNode, []TargetOption, []TargetOption) {
	s.mu.RLock()
	cfg := s.cfg
	cachedTree := append([]DirectoryNode(nil), s.ldapNodes...)
	cachedGroups := append([]TargetOption(nil), s.ldapGroups...)
	cachedUsers := append([]TargetOption(nil), s.ldapUsers...)
	lastFetch := s.lastTreeFetch
	staticNodes := append([]DirectoryNode(nil), s.nodes...)
	staticGroups := staticGroupOptions(s.rules)
	staticUsers := staticUserOptions(s.rules)
	s.mu.RUnlock()

	if !shouldUseLDAPTree(cfg) {
		return staticNodes, staticGroups, staticUsers
	}
	if len(cachedTree) > 0 && time.Since(lastFetch) < time.Minute {
		return cachedTree, cachedGroups, cachedUsers
	}
	fetchedTree, fetchedGroups, fetchedUsers, err := fetchLDAPDirectoryData(cfg.LDAP)
	if err != nil || len(fetchedTree) == 0 {
		return staticNodes, staticGroups, staticUsers
	}
	s.mu.Lock()
	s.ldapNodes = fetchedTree
	s.ldapGroups = fetchedGroups
	s.ldapUsers = fetchedUsers
	s.lastTreeFetch = time.Now()
	s.mu.Unlock()
	return fetchedTree, fetchedGroups, fetchedUsers
}

func shouldUseLDAPTree(cfg config.AuthConfig) bool {
	return !cfg.DemoDirectoryEnabled && cfg.LDAPEnabled && cfg.LDAPConfigured()
}

func fetchLDAPDirectoryData(cfg config.LDAPConfig) ([]DirectoryNode, []TargetOption, []TargetOption, error) {
	conn, err := dialPermissionsLDAP(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	defer conn.Close()

	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return nil, nil, nil, err
	}

	baseDN := strings.TrimSpace(cfg.BaseDN)
	searchBase := treeAnchorDN(baseDN)
	request := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		5,
		false,
		"(objectClass=organizationalUnit)",
		[]string{},
		nil,
	)
	result, err := conn.Search(request)
	if err != nil {
		return nil, nil, nil, err
	}

	dns := make([]string, 0, len(result.Entries)+1)
	dns = append(dns, searchBase)
	for _, entry := range result.Entries {
		dn := strings.TrimSpace(entry.DN)
		if dn == "" {
			continue
		}
		dns = append(dns, dn)
	}
	groups, err := fetchLDAPGroupOptions(conn, searchBase)
	if err != nil {
		return nil, nil, nil, err
	}
	users, err := fetchLDAPUserOptions(conn, searchBase, cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	return buildDirectoryTree(baseDN, dns), groups, users, nil
}

func dialPermissionsLDAP(cfg config.LDAPConfig) (*ldap.Conn, error) {
	rawURL, tlsConfig, err := ldapConnectionConfig(cfg)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	opts := []ldap.DialOpt{ldap.DialWithDialer(dialer)}
	if strings.HasPrefix(rawURL, "ldaps://") {
		opts = append(opts, ldap.DialWithTLSConfig(tlsConfig))
	}
	conn, err := ldap.DialURL(rawURL, opts...)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(rawURL, "ldap://") && cfg.StartTLS {
		if err := conn.StartTLS(tlsConfig); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	conn.SetTimeout(5 * time.Second)
	return conn, nil
}

func ldapConnectionConfig(cfg config.LDAPConfig) (string, *tls.Config, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return "", nil, fmt.Errorf("LDAP 地址不能为空")
	}
	if !strings.Contains(host, "://") {
		if _, port, err := net.SplitHostPort(host); err == nil && port == "636" {
			host = "ldaps://" + host
		} else {
			host = "ldap://" + host
		}
	}
	parsed, err := url.Parse(host)
	if err != nil {
		return "", nil, err
	}
	serverName := parsed.Hostname()
	if serverName == "" {
		return "", nil, fmt.Errorf("LDAP 地址不能为空")
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
	return parsed.String(), tlsConfig, nil
}

func buildDirectoryTree(baseDN string, dns []string) []DirectoryNode {
	anchorDN := treeAnchorDN(baseDN)
	type nodeMeta struct {
		DN       string
		Name     string
		ParentDN string
	}

	seen := map[string]nodeMeta{}
	if strings.TrimSpace(anchorDN) != "" {
		seen[canonicalDN(anchorDN)] = nodeMeta{
			DN:   anchorDN,
			Name: directoryNodeName(splitDNParts(anchorDN)),
		}
	}
	for _, raw := range dns {
		parts := splitDNParts(raw)
		for i := len(parts) - 2; i >= 0; i-- {
			segmentParts := parts[i:]
			if !includeDirectorySegment(segmentParts) {
				continue
			}
			dn := strings.Join(segmentParts, ",")
			if !isWithinTreeAnchor(dn, anchorDN) {
				continue
			}
			if !startsWithOU(segmentParts) && canonicalDN(dn) != canonicalDN(anchorDN) {
				continue
			}
			key := canonicalDN(dn)
			if _, ok := seen[key]; ok {
				continue
			}
			parentDN := parentDirectoryDNWithinAnchor(parts, i, anchorDN)
			seen[key] = nodeMeta{
				DN:       dn,
				Name:     directoryNodeName(segmentParts),
				ParentDN: parentDN,
			}
		}
	}

	children := map[string][]nodeMeta{}
	roots := make([]nodeMeta, 0)
	for _, meta := range seen {
		if meta.ParentDN == "" {
			roots = append(roots, meta)
			continue
		}
		children[meta.ParentDN] = append(children[meta.ParentDN], meta)
	}

	sort.Slice(roots, func(i, j int) bool { return strings.ToLower(roots[i].Name) < strings.ToLower(roots[j].Name) })
	for parent := range children {
		sort.Slice(children[parent], func(i, j int) bool {
			return strings.ToLower(children[parent][i].Name) < strings.ToLower(children[parent][j].Name)
		})
	}

	out := make([]DirectoryNode, 0, len(seen))
	var walk func(items []nodeMeta, depth int)
	walk = func(items []nodeMeta, depth int) {
		for _, item := range items {
			out = append(out, DirectoryNode{Name: item.Name, Depth: depth, DN: item.DN})
			walk(children[item.DN], depth+1)
		}
	}
	walk(roots, 0)
	return out
}

func splitDNParts(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func includeDirectorySegment(parts []string) bool {
	if len(parts) == 0 {
		return false
	}
	head := strings.ToUpper(strings.TrimSpace(parts[0]))
	if strings.HasPrefix(head, "OU=") {
		return true
	}
	if strings.HasPrefix(head, "DC=") {
		return len(parts) >= 2 && allDCSegments(parts)
	}
	return false
}

func startsWithOU(parts []string) bool {
	if len(parts) == 0 {
		return false
	}
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(parts[0])), "OU=")
}

func allDCSegments(parts []string) bool {
	for _, part := range parts {
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(part)), "DC=") {
			return false
		}
	}
	return true
}

func parentDirectoryDNWithinAnchor(parts []string, index int, anchorDN string) string {
	for i := index + 1; i < len(parts); i++ {
		segmentParts := parts[i:]
		if includeDirectorySegment(segmentParts) {
			dn := strings.Join(segmentParts, ",")
			if isWithinTreeAnchor(dn, anchorDN) {
				return dn
			}
		}
	}
	return ""
}

func directoryNodeName(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	head := strings.TrimSpace(parts[0])
	upper := strings.ToUpper(head)
	if strings.HasPrefix(upper, "OU=") {
		return strings.TrimSpace(head[3:])
	}
	if allDCSegments(parts) {
		values := make([]string, 0, len(parts))
		for _, part := range parts {
			values = append(values, strings.TrimSpace(part[3:]))
		}
		return strings.Join(values, ".")
	}
	if idx := strings.Index(head, "="); idx > 0 {
		return strings.TrimSpace(head[idx+1:])
	}
	return head
}

func treeAnchorDN(baseDN string) string {
	parts := splitDNParts(baseDN)
	if len(parts) == 0 {
		return ""
	}
	for i := len(parts) - 1; i >= 0; i-- {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(parts[i])), "OU=") {
			return strings.Join(parts[i:], ",")
		}
	}
	return strings.Join(parts, ",")
}

func isWithinTreeAnchor(dn, anchorDN string) bool {
	dn = canonicalDN(dn)
	anchorDN = canonicalDN(anchorDN)
	if dn == "" || anchorDN == "" {
		return false
	}
	return dn == anchorDN || strings.HasSuffix(dn, ","+anchorDN)
}

func fetchLDAPGroupOptions(conn *ldap.Conn, searchBase string) ([]TargetOption, error) {
	request := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		5,
		false,
		"(objectClass=group)",
		[]string{"cn"},
		nil,
	)
	result, err := conn.Search(request)
	if err != nil {
		return nil, err
	}
	out := make([]TargetOption, 0, len(result.Entries))
	seen := map[string]struct{}{}
	for _, entry := range result.Entries {
		value := strings.TrimSpace(entry.DN)
		if value == "" {
			continue
		}
		key := canonicalDN(value)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		label := strings.TrimSpace(entry.GetAttributeValue("cn"))
		if label == "" {
			label = value
		}
		out = append(out, TargetOption{Label: label, Value: value})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label) })
	return out, nil
}

func fetchLDAPUserOptions(conn *ldap.Conn, searchBase string, cfg config.LDAPConfig) ([]TargetOption, error) {
	return fetchLDAPUserOptionsWithFilter(conn, searchBase, cfg, "(&(objectClass=user)(!(objectClass=computer)))", 0)
}

func fetchLDAPUserOptionsWithFilter(conn *ldap.Conn, searchBase string, cfg config.LDAPConfig, filter string, limit int) ([]TargetOption, error) {
	emailField := strings.TrimSpace(cfg.EmailField)
	if emailField == "" {
		emailField = "mail"
	}
	userNameField := strings.TrimSpace(cfg.UserNameField)
	if userNameField == "" {
		userNameField = "displayName"
	}
	loginField := strings.TrimSpace(cfg.LoginField)
	if loginField == "" {
		loginField = "sAMAccountName"
	}
	request := ldap.NewSearchRequest(
		searchBase,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		limit,
		5,
		false,
		filter,
		[]string{emailField, userNameField, loginField, "cn"},
		nil,
	)
	result, err := conn.Search(request)
	if err != nil {
		return nil, err
	}
	out := make([]TargetOption, 0, len(result.Entries))
	seen := map[string]struct{}{}
	for _, entry := range result.Entries {
		email := strings.TrimSpace(entry.GetAttributeValue(emailField))
		if email == "" {
			fallback := strings.TrimSpace(entry.GetAttributeValue(loginField))
			if strings.Contains(fallback, "@") {
				email = fallback
			}
		}
		if email == "" {
			continue
		}
		email = strings.ToLower(email)
		if _, ok := seen[email]; ok {
			continue
		}
		seen[email] = struct{}{}
		label := strings.TrimSpace(entry.GetAttributeValue(userNameField))
		if label == "" {
			label = strings.TrimSpace(entry.GetAttributeValue("cn"))
		}
		if label == "" {
			label = email
		} else {
			label = label + " · " + email
		}
		out = append(out, TargetOption{Label: label, Value: email})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label) })
	return out, nil
}

func searchLDAPUserOptions(cfg config.LDAPConfig, query string, limit int) ([]TargetOption, error) {
	conn, err := dialPermissionsLDAP(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return nil, err
	}
	searchBase := treeAnchorDN(strings.TrimSpace(cfg.BaseDN))
	loginField := strings.TrimSpace(cfg.LoginField)
	if loginField == "" {
		loginField = "sAMAccountName"
	}
	emailField := strings.TrimSpace(cfg.EmailField)
	if emailField == "" {
		emailField = "mail"
	}
	userNameField := strings.TrimSpace(cfg.UserNameField)
	if userNameField == "" {
		userNameField = "displayName"
	}
	escaped := ldap.EscapeFilter(strings.TrimSpace(query))
	filter := fmt.Sprintf("(&(objectClass=user)(!(objectClass=computer))(|(%s=*%s*)(%s=*%s*)(%s=*%s*)(cn=*%s*)))", loginField, escaped, emailField, escaped, userNameField, escaped, escaped)
	if limit <= 0 {
		limit = 20
	}
	return fetchLDAPUserOptionsWithFilter(conn, searchBase, cfg, filter, limit)
}

func resolveLDAPUserLabels(cfg config.LDAPConfig, values []string) (map[string]string, error) {
	conn, err := dialPermissionsLDAP(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		return nil, err
	}
	searchBase := treeAnchorDN(strings.TrimSpace(cfg.BaseDN))
	emailField := strings.TrimSpace(cfg.EmailField)
	if emailField == "" {
		emailField = "mail"
	}
	out := map[string]string{}
	for _, value := range values {
		email := strings.ToLower(strings.TrimSpace(value))
		if email == "" {
			continue
		}
		filter := fmt.Sprintf("(&(objectClass=user)(!(objectClass=computer))(|(%s=%s)(userPrincipalName=%s)))", emailField, ldap.EscapeFilter(email), ldap.EscapeFilter(email))
		items, err := fetchLDAPUserOptionsWithFilter(conn, searchBase, cfg, filter, 1)
		if err != nil || len(items) == 0 {
			continue
		}
		out[email] = items[0].Label
	}
	return out, nil
}

func staticGroupOptions(rules []Rule) []TargetOption {
	out := make([]TargetOption, 0)
	seen := map[string]struct{}{}
	for _, rule := range rules {
		if normalizeMatchType(rule.MatchType) != MatchTypeGroup {
			continue
		}
		for _, target := range rule.Targets {
			value := strings.TrimSpace(target)
			if value == "" {
				continue
			}
			key := canonicalDN(value)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, TargetOption{Label: value, Value: value})
		}
	}
	return out
}

func staticUserOptions(rules []Rule) []TargetOption {
	out := []TargetOption{
		{Label: "admin@example.com", Value: "admin@example.com"},
		{Label: "alice@example.com", Value: "alice@example.com"},
		{Label: "contractor@example.com", Value: "contractor@example.com"},
	}
	seen := map[string]struct{}{
		"admin@example.com":      {},
		"alice@example.com":      {},
		"contractor@example.com": {},
	}
	for _, rule := range rules {
		if normalizeMatchType(rule.MatchType) != MatchTypeUser {
			continue
		}
		for _, target := range rule.Targets {
			value := strings.ToLower(strings.TrimSpace(target))
			if value == "" {
				continue
			}
			if _, ok := seen[value]; ok {
				continue
			}
			seen[value] = struct{}{}
			out = append(out, TargetOption{Label: value, Value: value})
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Label) < strings.ToLower(out[j].Label) })
	return out
}

func filterTargetOptions(items []TargetOption, query string, limit int) []TargetOption {
	query = strings.ToLower(strings.TrimSpace(query))
	out := make([]TargetOption, 0, len(items))
	for _, item := range items {
		if !strings.Contains(strings.ToLower(item.Label), query) && !strings.Contains(strings.ToLower(item.Value), query) {
			continue
		}
		out = append(out, item)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}
