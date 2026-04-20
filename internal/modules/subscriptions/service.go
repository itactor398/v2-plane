package subscriptions

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"v2-plane/internal/config"
	"v2-plane/internal/modules/nodes"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

type ClientProfile struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	ClientType      string   `json:"client_type"`
	Enabled         bool     `json:"enabled"`
	AssignedNodeIDs []int64  `json:"assigned_node_ids"`
	Rules           []string `json:"rules"`
	ProxyGroupsRaw  string   `json:"proxy_groups_raw"`
	RulesRaw        string   `json:"rules_raw"`
	Description     string   `json:"description"`
}

type UserSubscription struct {
	Email string            `json:"email"`
	Token string            `json:"token"`
	URLs  map[string]string `json:"urls"`
}

type Service struct {
	mu          sync.RWMutex
	store       storage.Store
	userService *users.Service
	nodeService *nodes.Service
	nextID      int64
	users       map[string]UserSubscription
	profiles    []ClientProfile
	rowStore    storage.SubscriptionRowStore
}

type persisted struct {
	Users    map[string]UserSubscription `json:"users"`
	Profiles []ClientProfile             `json:"profiles"`
}

func NewService(store storage.Store, userService *users.Service, nodeService *nodes.Service, authCfg ...config.AuthConfig) *Service {
	useDemoDefaults := true
	if len(authCfg) > 0 {
		useDemoDefaults = authCfg[0].DemoDirectoryEnabled
	}
	profiles := []ClientProfile{}
	nextID := int64(1)
	if useDemoDefaults {
		profiles = []ClientProfile{
			{
				ID:             1,
				Name:           "Clash Meta 标准",
				ClientType:     "clash",
				Enabled:        true,
				Rules:          []string{"默认规则", "示例私有域名直连"},
				ProxyGroupsRaw: "- name: Proxy\n  type: select\n  proxies:\n    - Auto\n    - '{{ALL_NODES}}'\n    - DIRECT\n",
				RulesRaw:       "- GEOIP,PRIVATE,DIRECT\n- DOMAIN-SUFFIX,internal.example.com,DIRECT\n- DOMAIN-SUFFIX,home.arpa,DIRECT\n- MATCH,Proxy\n",
				Description:    "适用于 Clash Meta / Mihomo",
			},
			{ID: 2, Name: "sing-box 标准", ClientType: "singbox", Enabled: true, Description: "适用于 sing-box"},
			{ID: 3, Name: "v2rayN 标准", ClientType: "v2ray", Enabled: true, Description: "适用于 v2rayN / v2rayNG"},
		}
		nextID = 4
	}
	s := &Service{
		store:       store,
		userService: userService,
		nodeService: nodeService,
		nextID:      nextID,
		users:       map[string]UserSubscription{},
		profiles:    profiles,
	}
	if rowStore, ok := store.(storage.SubscriptionRowStore); ok {
		s.rowStore = rowStore
	}
	_ = s.load()
	return s
}

func (s *Service) EnsureUser(email, baseURL string) UserSubscription {
	email = strings.ToLower(strings.TrimSpace(email))
	if s.rowStore != nil {
		s.mu.Lock()
		if sub, ok := s.ensureUserRowLocked(email, baseURL); ok {
			s.mu.Unlock()
			return sub
		}
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.users[email]; ok {
		existing.URLs = s.buildURLs(existing.Token, baseURL)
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

func (s *Service) QueryProfiles(query storage.SubscriptionProfileListQuery) ([]ClientProfile, int) {
	if s.rowStore != nil {
		items, total, err := s.rowStore.QuerySubscriptionProfiles(query)
		if err == nil {
			profiles := fromStorageProfiles(items)
			s.mu.Lock()
			s.profiles = profiles
			s.mu.Unlock()
			return profiles, total
		}
	}

	items := s.ListProfiles()
	filtered := make([]ClientProfile, 0, len(items))
	search := strings.ToLower(strings.TrimSpace(query.Search))
	clientType := strings.ToLower(strings.TrimSpace(query.ClientType))
	enabled := strings.ToLower(strings.TrimSpace(query.Enabled))
	for _, profile := range items {
		if clientType != "" && clientType != "all" && strings.ToLower(profile.ClientType) != clientType {
			continue
		}
		if enabled == "true" || enabled == "enabled" {
			if !profile.Enabled {
				continue
			}
		} else if enabled == "false" || enabled == "disabled" {
			if profile.Enabled {
				continue
			}
		}
		if search != "" {
			haystack := strings.ToLower(strings.TrimSpace(profile.Name + " " + profile.Description + " " + strings.Join(profile.Rules, " ") + " " + profile.ProxyGroupsRaw + " " + profile.RulesRaw))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		filtered = append(filtered, profile)
	}
	total := len(filtered)
	page, pageSize := normalizeSubscriptionPage(query.Page, query.PageSize)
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

func (s *Service) QueryUsers(query storage.SubscriptionUserListQuery, baseURL string) ([]UserSubscription, int) {
	if s.rowStore != nil {
		items, total, err := s.rowStore.QuerySubscriptionUsers(query)
		if err == nil {
			out := make([]UserSubscription, 0, len(items))
			cache := make(map[string]UserSubscription, len(items))
			for _, item := range items {
				sub := fromStorageSubscriptionUser(item)
				sub.URLs = s.buildURLs(sub.Token, baseURL)
				out = append(out, sub)
				cache[sub.Email] = sub
			}
			s.mu.Lock()
			for key, value := range cache {
				s.users[key] = value
			}
			s.mu.Unlock()
			return out, total
		}
	}

	items := s.ListUserSubscriptions(baseURL)
	filtered := make([]UserSubscription, 0, len(items))
	search := strings.ToLower(strings.TrimSpace(query.Search))
	for _, item := range items {
		if search != "" {
			haystack := strings.ToLower(strings.TrimSpace(item.Email + " " + item.Token))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		filtered = append(filtered, item)
	}
	total := len(filtered)
	page, pageSize := normalizeSubscriptionPage(query.Page, query.PageSize)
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

func (s *Service) ListProfiles() []ClientProfile {
	if s.rowStore != nil {
		if profiles, ok := s.listProfilesFromRowStore(); ok {
			return profiles
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ClientProfile, len(s.profiles))
	copy(out, s.profiles)
	return out
}

func (s *Service) CreateProfile(name, clientType, description string, rules []string, proxyGroupsRaw, rulesRaw string, assignedNodeIDs []int64, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	name = strings.TrimSpace(name)
	clientType = normalizeProfileClientType(clientType)
	description = strings.TrimSpace(description)
	rules, proxyGroupsRaw, rulesRaw = normalizeProfileConfigByClientType(clientType, rules, proxyGroupsRaw, rulesRaw)
	assignedNodeIDs = normalizeAssignedNodeIDs(assignedNodeIDs, s.nodeService.List())
	if name == "" || clientType == "" {
		return fmt.Errorf("模板名称和客户端类型不能为空")
	}
	if !supportedProfileClientType(clientType) {
		return fmt.Errorf("不支持的客户端类型")
	}
	if profileSupportsRules(clientType) && len(rules) == 0 {
		return fmt.Errorf("Clash 模板规则不能为空")
	}
	if profileSupportsRules(clientType) {
		if _, err := parseProxyGroupsRaw(proxyGroupsRaw, s.filterNodesForAssignment(s.nodeService.Enabled(), assignedNodeIDs)); err != nil {
			return err
		}
		if _, err := parseRulesRaw(rulesRaw); err != nil {
			return err
		}
	}

	profile := ClientProfile{
		ID:              s.nextID,
		Name:            name,
		ClientType:      clientType,
		Enabled:         enabled,
		AssignedNodeIDs: assignedNodeIDs,
		Rules:           rules,
		ProxyGroupsRaw:  proxyGroupsRaw,
		RulesRaw:        rulesRaw,
		Description:     description,
	}
	if s.rowStore != nil {
		if err := s.rowStore.SaveSubscriptionProfile(toStorageProfile(profile)); err == nil {
			s.nextID++
			s.upsertProfileCacheLocked(profile)
			return nil
		}
	}
	s.profiles = append(s.profiles, profile)
	s.nextID++
	return s.saveLocked()
}

func (s *Service) UpdateProfile(id int64, name, clientType, description string, rules []string, proxyGroupsRaw, rulesRaw string, assignedNodeIDs []int64, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	name = strings.TrimSpace(name)
	clientType = normalizeProfileClientType(clientType)
	description = strings.TrimSpace(description)
	rules, proxyGroupsRaw, rulesRaw = normalizeProfileConfigByClientType(clientType, rules, proxyGroupsRaw, rulesRaw)
	assignedNodeIDs = normalizeAssignedNodeIDs(assignedNodeIDs, s.nodeService.List())
	if name == "" || clientType == "" {
		return fmt.Errorf("模板名称和客户端类型不能为空")
	}
	if !supportedProfileClientType(clientType) {
		return fmt.Errorf("不支持的客户端类型")
	}
	if profileSupportsRules(clientType) && len(rules) == 0 {
		return fmt.Errorf("Clash 模板规则不能为空")
	}
	if profileSupportsRules(clientType) {
		if _, err := parseProxyGroupsRaw(proxyGroupsRaw, s.filterNodesForAssignment(s.nodeService.Enabled(), assignedNodeIDs)); err != nil {
			return err
		}
		if _, err := parseRulesRaw(rulesRaw); err != nil {
			return err
		}
	}

	if s.rowStore != nil {
		if err := s.updateProfileRowLocked(id, name, clientType, description, rules, proxyGroupsRaw, rulesRaw, assignedNodeIDs, enabled); err == nil {
			return nil
		}
	}
	for i := range s.profiles {
		if s.profiles[i].ID == id {
			s.profiles[i].Name = name
			s.profiles[i].ClientType = clientType
			s.profiles[i].Description = description
			s.profiles[i].Rules = rules
			s.profiles[i].ProxyGroupsRaw = proxyGroupsRaw
			s.profiles[i].RulesRaw = rulesRaw
			s.profiles[i].AssignedNodeIDs = assignedNodeIDs
			s.profiles[i].Enabled = enabled
			return s.saveLocked()
		}
	}
	return fmt.Errorf("模板不存在")
}

func (s *Service) DeleteProfile(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rowStore != nil {
		if err, ok := s.deleteProfileRowLocked(id); ok {
			return err
		}
	}
	for i := range s.profiles {
		if s.profiles[i].ID == id {
			s.profiles = append(s.profiles[:i], s.profiles[i+1:]...)
			return s.saveLocked()
		}
	}
	return fmt.Errorf("模板不存在")
}

func (s *Service) ProfileByID(id int64) *ClientProfile {
	if s.rowStore != nil {
		if profile, ok := s.profileByIDFromRowStore(id); ok {
			return profile
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, profile := range s.profiles {
		if profile.ID == id {
			copyProfile := profile
			return &copyProfile
		}
	}
	return nil
}

func (s *Service) ListUserSubscriptions(baseURL string) []UserSubscription {
	if s.rowStore != nil {
		if items, ok := s.listUserSubscriptionsFromRowStore(baseURL); ok {
			return items
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]UserSubscription, 0, len(s.users))
	for email, sub := range s.users {
		sub.URLs = s.buildURLs(sub.Token, baseURL)
		s.users[email] = sub
		out = append(out, sub)
	}
	_ = s.saveLocked()
	return out
}

func (s *Service) GetByToken(token string) *UserSubscription {
	if s.rowStore != nil {
		if sub, ok := s.getByTokenFromRowStore(token); ok {
			return sub
		}
	}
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
	user := s.userService.FindByEmail(sub.Email)
	if user == nil {
		return "user not found\n"
	}
	profile := s.profileFor(clientType)
	nodeList := s.nodeService.Enabled()
	nodeList = s.filterNodesForProfile(profile, nodeList)
	if len(nodeList) == 0 {
		return "no enabled nodes\n"
	}
	now := time.Now().Format(time.RFC3339)

	switch clientType {
	case "clash":
		return s.renderClash(sub, user, nodeList, profile, now)
	case "singbox":
		return s.renderSingBox(sub, user, nodeList, profile, now)
	case "v2ray":
		return s.renderShareLinks(sub, user, nodeList, profile, now)
	default:
		return s.renderUniversal(sub, user, nodeList, profile, now)
	}
}

func (s *Service) load() error {
	if s.rowStore != nil {
		return s.loadFromRowStore()
	}
	var data persisted
	if s.store == nil {
		return nil
	}
	if err := s.store.Load("subscriptions", &data); err != nil {
		if err == storage.ErrNotFound {
			return nil
		}
		return err
	}
	if data.Users == nil {
		s.users = map[string]UserSubscription{}
	} else {
		s.users = data.Users
	}
	changed := false
	s.profiles = data.Profiles
	seenIDs := map[int64]struct{}{}
	var maxID int64
	for _, profile := range s.profiles {
		if profile.ID > maxID {
			maxID = profile.ID
		}
	}
	for i := range s.profiles {
		normalizedProfile := normalizeClientProfile(s.profiles[i])
		if normalizedProfile.ClientType != s.profiles[i].ClientType ||
			len(normalizedProfile.Rules) != len(s.profiles[i].Rules) ||
			normalizedProfile.ProxyGroupsRaw != s.profiles[i].ProxyGroupsRaw ||
			normalizedProfile.RulesRaw != s.profiles[i].RulesRaw {
			s.profiles[i] = normalizedProfile
			changed = true
		}
		if s.profiles[i].ID <= 0 {
			maxID++
			s.profiles[i].ID = maxID
			changed = true
		}
		if _, ok := seenIDs[s.profiles[i].ID]; ok {
			maxID++
			s.profiles[i].ID = maxID
			changed = true
		}
		seenIDs[s.profiles[i].ID] = struct{}{}
		if s.profiles[i].ID >= s.nextID {
			s.nextID = s.profiles[i].ID + 1
		}
		normalizedNodeIDs := normalizeAssignedNodeIDs(s.profiles[i].AssignedNodeIDs, s.nodeService.List())
		if len(normalizedNodeIDs) != len(s.profiles[i].AssignedNodeIDs) {
			s.profiles[i].AssignedNodeIDs = normalizedNodeIDs
			changed = true
		}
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
	return s.store.Save("subscriptions", persisted{
		Users:    s.users,
		Profiles: s.profiles,
	})
}

func (s *Service) loadFromRowStore() error {
	profiles, err := s.rowStore.ListSubscriptionProfiles()
	if err != nil {
		return err
	}
	if len(profiles) == 0 && len(s.profiles) > 0 {
		for _, profile := range s.profiles {
			if err := s.rowStore.SaveSubscriptionProfile(toStorageProfile(profile)); err != nil {
				return err
			}
		}
		profiles, err = s.rowStore.ListSubscriptionProfiles()
		if err != nil {
			return err
		}
	}
	users, err := s.rowStore.ListSubscriptionUsers()
	if err != nil {
		return err
	}
	s.profiles = fromStorageProfiles(profiles)
	s.users = fromStorageSubscriptionUsers(users)
	for _, profile := range s.profiles {
		if profile.ID >= s.nextID {
			s.nextID = profile.ID + 1
		}
	}
	return nil
}

func (s *Service) ensureUserRowLocked(email, baseURL string) (UserSubscription, bool) {
	item, err := s.rowStore.GetSubscriptionUserByEmail(email)
	switch err {
	case nil:
		sub := fromStorageSubscriptionUser(*item)
		sub.URLs = s.buildURLs(sub.Token, baseURL)
		s.users[email] = sub
		return sub, true
	case storage.ErrNotFound:
		sub := UserSubscription{
			Email: email,
			Token: randomToken(20),
			URLs:  map[string]string{},
		}
		sub.URLs = s.buildURLs(sub.Token, baseURL)
		if err := s.rowStore.SaveSubscriptionUser(toStorageSubscriptionUser(sub)); err != nil {
			return UserSubscription{}, false
		}
		s.users[email] = sub
		return sub, true
	default:
		return UserSubscription{}, false
	}
}

func (s *Service) listProfilesFromRowStore() ([]ClientProfile, bool) {
	items, err := s.rowStore.ListSubscriptionProfiles()
	if err != nil {
		return nil, false
	}
	profiles := fromStorageProfiles(items)
	s.mu.Lock()
	s.profiles = profiles
	s.mu.Unlock()
	return profiles, true
}

func (s *Service) profileByIDFromRowStore(id int64) (*ClientProfile, bool) {
	item, err := s.rowStore.GetSubscriptionProfileByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return nil, true
		}
		return nil, false
	}
	profile := fromStorageProfile(*item)
	s.mu.Lock()
	s.upsertProfileCacheLocked(profile)
	s.mu.Unlock()
	return &profile, true
}

func (s *Service) listUserSubscriptionsFromRowStore(baseURL string) ([]UserSubscription, bool) {
	items, err := s.rowStore.ListSubscriptionUsers()
	if err != nil {
		return nil, false
	}
	out := make([]UserSubscription, 0, len(items))
	cache := make(map[string]UserSubscription, len(items))
	for _, item := range items {
		sub := fromStorageSubscriptionUser(item)
		sub.URLs = s.buildURLs(sub.Token, baseURL)
		out = append(out, sub)
		cache[sub.Email] = sub
	}
	s.mu.Lock()
	s.users = cache
	s.mu.Unlock()
	return out, true
}

func (s *Service) getByTokenFromRowStore(token string) (*UserSubscription, bool) {
	item, err := s.rowStore.GetSubscriptionUserByToken(strings.TrimSpace(token))
	if err != nil {
		if err == storage.ErrNotFound {
			return nil, true
		}
		return nil, false
	}
	sub := fromStorageSubscriptionUser(*item)
	s.mu.Lock()
	s.users[sub.Email] = sub
	s.mu.Unlock()
	return &sub, true
}

func (s *Service) updateProfileRowLocked(id int64, name, clientType, description string, rules []string, proxyGroupsRaw, rulesRaw string, assignedNodeIDs []int64, enabled bool) error {
	item, err := s.rowStore.GetSubscriptionProfileByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("模板不存在")
		}
		return err
	}
	profile := fromStorageProfile(*item)
	profile.Name = name
	profile.ClientType = clientType
	profile.Description = description
	profile.Rules = append([]string(nil), rules...)
	profile.ProxyGroupsRaw = proxyGroupsRaw
	profile.RulesRaw = rulesRaw
	profile.AssignedNodeIDs = append([]int64(nil), assignedNodeIDs...)
	profile.Enabled = enabled
	if err := s.rowStore.SaveSubscriptionProfile(toStorageProfile(profile)); err != nil {
		return err
	}
	s.upsertProfileCacheLocked(profile)
	return nil
}

func (s *Service) deleteProfileRowLocked(id int64) (error, bool) {
	if err := s.rowStore.DeleteSubscriptionProfile(id); err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("模板不存在"), true
		}
		return nil, false
	}
	s.removeProfileCacheLocked(id)
	return nil, true
}

func (s *Service) upsertProfileCacheLocked(profile ClientProfile) {
	for i := range s.profiles {
		if s.profiles[i].ID == profile.ID {
			s.profiles[i] = profile
			return
		}
	}
	s.profiles = append(s.profiles, profile)
}

func (s *Service) removeProfileCacheLocked(id int64) {
	for i := range s.profiles {
		if s.profiles[i].ID == id {
			s.profiles = append(s.profiles[:i], s.profiles[i+1:]...)
			return
		}
	}
}

func toStorageProfile(profile ClientProfile) storage.SubscriptionProfileRecord {
	profile.ClientType = normalizeProfileClientType(profile.ClientType)
	profile.Rules, profile.ProxyGroupsRaw, profile.RulesRaw = normalizeProfileConfigByClientType(profile.ClientType, profile.Rules, profile.ProxyGroupsRaw, profile.RulesRaw)
	return storage.SubscriptionProfileRecord{
		ID:              profile.ID,
		Name:            profile.Name,
		ClientType:      profile.ClientType,
		Enabled:         profile.Enabled,
		AssignedNodeIDs: append([]int64(nil), profile.AssignedNodeIDs...),
		Rules:           append([]string(nil), profile.Rules...),
		ProxyGroupsRaw:  profile.ProxyGroupsRaw,
		RulesRaw:        profile.RulesRaw,
		Description:     profile.Description,
	}
}

func fromStorageProfiles(items []storage.SubscriptionProfileRecord) []ClientProfile {
	out := make([]ClientProfile, 0, len(items))
	for _, item := range items {
		out = append(out, fromStorageProfile(item))
	}
	return out
}

func fromStorageProfile(item storage.SubscriptionProfileRecord) ClientProfile {
	return normalizeClientProfile(ClientProfile{
		ID:              item.ID,
		Name:            item.Name,
		ClientType:      normalizeProfileClientType(item.ClientType),
		Enabled:         item.Enabled,
		AssignedNodeIDs: append([]int64(nil), item.AssignedNodeIDs...),
		Rules:           append([]string(nil), item.Rules...),
		ProxyGroupsRaw:  item.ProxyGroupsRaw,
		RulesRaw:        item.RulesRaw,
		Description:     item.Description,
	})
}

func toStorageSubscriptionUser(sub UserSubscription) storage.SubscriptionUserRecord {
	return storage.SubscriptionUserRecord{
		Email: sub.Email,
		Token: sub.Token,
		URLs:  copyStringMap(sub.URLs),
	}
}

func fromStorageSubscriptionUsers(items []storage.SubscriptionUserRecord) map[string]UserSubscription {
	out := make(map[string]UserSubscription, len(items))
	for _, item := range items {
		sub := fromStorageSubscriptionUser(item)
		out[sub.Email] = sub
	}
	return out
}

func fromStorageSubscriptionUser(item storage.SubscriptionUserRecord) UserSubscription {
	return UserSubscription{
		Email: item.Email,
		Token: item.Token,
		URLs:  copyStringMap(item.URLs),
	}
}

func copyStringMap(items map[string]string) map[string]string {
	if len(items) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(items))
	for key, value := range items {
		out[key] = value
	}
	return out
}

func normalizeSubscriptionPage(page, pageSize int) (int, int) {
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

func (s *Service) buildURLs(token, baseURL string) map[string]string {
	baseURL = strings.TrimRight(baseURL, "/")
	return map[string]string{
		"universal": fmt.Sprintf("%s/sub/%s", baseURL, token),
		"clash":     fmt.Sprintf("%s/sub/%s/clash", baseURL, token),
		"singbox":   fmt.Sprintf("%s/sub/%s/singbox", baseURL, token),
		"v2ray":     fmt.Sprintf("%s/sub/%s/v2ray", baseURL, token),
	}
}

func (s *Service) profileFor(clientType string) *ClientProfile {
	profiles := s.ListProfiles()
	for i := len(profiles) - 1; i >= 0; i-- {
		profile := profiles[i]
		if !profile.Enabled {
			continue
		}
		if profile.ClientType == clientType {
			copyProfile := profile
			return &copyProfile
		}
	}
	return nil
}

func (s *Service) filterNodesForProfile(profile *ClientProfile, nodeList []nodes.Node) []nodes.Node {
	if profile == nil || len(profile.AssignedNodeIDs) == 0 {
		return nodeList
	}
	return s.filterNodesForAssignment(nodeList, profile.AssignedNodeIDs)
}

func (s *Service) filterNodesForAssignment(nodeList []nodes.Node, assignedNodeIDs []int64) []nodes.Node {
	if len(assignedNodeIDs) == 0 {
		return nodeList
	}
	allowed := make(map[int64]struct{}, len(assignedNodeIDs))
	for _, id := range assignedNodeIDs {
		allowed[id] = struct{}{}
	}
	out := make([]nodes.Node, 0, len(nodeList))
	for _, node := range nodeList {
		if _, ok := allowed[node.ID]; ok {
			out = append(out, node)
		}
	}
	return out
}

func normalizeAssignedNodeIDs(nodeIDs []int64, available []nodes.Node) []int64 {
	if len(nodeIDs) == 0 {
		return nil
	}
	availableIDs := make(map[int64]struct{}, len(available))
	for _, node := range available {
		availableIDs[node.ID] = struct{}{}
	}
	seen := map[int64]struct{}{}
	out := make([]int64, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id <= 0 {
			continue
		}
		if _, ok := availableIDs[id]; !ok {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Service) renderUniversal(sub *UserSubscription, user *users.User, nodeList []nodes.Node, profile *ClientProfile, generatedAt string) string {
	var lines []string
	lines = append(lines,
		"# direct-node subscription",
		"# email: "+sub.Email,
		"# generated: "+generatedAt,
		"# available nodes: "+fmt.Sprintf("%d", len(nodeList)),
	)
	if profile != nil && len(profile.Rules) > 0 {
		lines = append(lines, "# rule-pack: "+strings.Join(profile.Rules, " / "))
	}
	lines = append(lines, "", "# links")
	lines = append(lines, s.shareLinks(user, nodeList)...)
	return strings.Join(lines, "\n") + "\n"
}

func (s *Service) renderShareLinks(_ *UserSubscription, user *users.User, nodeList []nodes.Node, profile *ClientProfile, generatedAt string) string {
	var lines []string
	lines = append(lines,
		"# v2ray / share links",
		"# generated: "+generatedAt,
	)
	if profile != nil {
		lines = append(lines, "# template: "+profile.Name)
		if len(profile.Rules) > 0 {
			lines = append(lines, "# rules: "+strings.Join(profile.Rules, " / "))
		}
	}
	lines = append(lines, s.shareLinks(user, nodeList)...)
	return strings.Join(lines, "\n") + "\n"
}

func (s *Service) renderClash(sub *UserSubscription, user *users.User, nodeList []nodes.Node, profile *ClientProfile, generatedAt string) string {
	proxies := make([]map[string]any, 0, len(nodeList))
	proxyNames := make([]string, 0, len(nodeList)+1)
	for _, node := range nodeList {
		entry := clashProxy(node, user)
		if entry == nil {
			continue
		}
		proxies = append(proxies, entry)
		proxyNames = append(proxyNames, node.Name)
	}
	if len(proxies) == 0 {
		return "# no supported clash nodes\n"
	}

	proxyGroups, err := buildClashProxyGroups(profile, nodeList, proxyNames)
	if err != nil {
		return fmt.Sprintf("# clash proxy-groups error: %v\n", err)
	}
	rules, err := buildClashRules(profile)
	if err != nil {
		return fmt.Sprintf("# clash rules error: %v\n", err)
	}

	data := map[string]any{
		"mixed-port": 7890,
		"allow-lan":  true,
		"mode":       "rule",
		"log-level":  "info",
		"profile": map[string]any{
			"store-selected": true,
		},
		"proxies":      proxies,
		"proxy-groups": proxyGroups,
		"rules":        rules,
	}

	var builder strings.Builder
	builder.WriteString("# generated by v2-plan\n")
	builder.WriteString("# email: " + sub.Email + "\n")
	builder.WriteString("# generated: " + generatedAt + "\n")
	if profile != nil {
		builder.WriteString("# template: " + profile.Name + "\n")
	}
	raw, err := yaml.Marshal(data)
	if err != nil {
		return fmt.Sprintf("# clash subscription render error: %v\n", err)
	}
	builder.Write(raw)
	return builder.String()
}

func (s *Service) renderSingBox(sub *UserSubscription, user *users.User, nodeList []nodes.Node, profile *ClientProfile, generatedAt string) string {
	outbounds := []map[string]any{
		{
			"type": "selector",
			"tag":  "Proxy",
			"outbounds": append([]string{
				"Auto",
			}, nodeNames(nodeList)...),
		},
		{
			"type":      "urltest",
			"tag":       "Auto",
			"url":       "http://www.gstatic.com/generate_204",
			"interval":  "5m",
			"outbounds": nodeNames(nodeList),
		},
		{
			"type": "direct",
			"tag":  "DIRECT",
		},
		{
			"type": "block",
			"tag":  "BLOCK",
		},
	}
	for _, node := range nodeList {
		entry := singBoxOutbound(node, user)
		if entry == nil {
			continue
		}
		outbounds = append(outbounds, entry)
	}

	data := map[string]any{
		"log": map[string]any{
			"level": "info",
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface": true,
			"final":                 "Proxy",
			"rules":                 singBoxRules(profile),
		},
	}
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Sprintf("{\"error\":%q}\n", err.Error())
	}
	var builder strings.Builder
	builder.WriteString("// generated by v2-plan\n")
	builder.WriteString("// email: " + sub.Email + "\n")
	builder.WriteString("// generated: " + generatedAt + "\n")
	if profile != nil {
		builder.WriteString("// template: " + profile.Name + "\n")
	}
	builder.Write(raw)
	builder.WriteString("\n")
	return builder.String()
}

func clashProxy(node nodes.Node, user *users.User) map[string]any {
	switch node.Protocol {
	case "vmess":
		entry := map[string]any{
			"name":             node.Name,
			"type":             "vmess",
			"server":           node.Host,
			"port":             node.Port,
			"uuid":             user.ProxyUUID,
			"alterId":          0,
			"cipher":           "auto",
			"network":          node.Transport,
			"udp":              true,
			"tls":              node.Security != "none",
			"skip-cert-verify": node.AllowInsecure,
		}
		if node.SNI != "" {
			entry["servername"] = node.SNI
		}
		if node.Security == "reality" {
			entry["client-fingerprint"] = "chrome"
			entry["reality-opts"] = map[string]any{
				"public-key": node.PublicKey,
				"short-id":   node.ShortID,
			}
		}
		if node.Transport == "ws" {
			entry["ws-opts"] = map[string]any{
				"path": node.Path,
				"headers": map[string]any{
					"Host": nonEmpty(node.HostHeader, node.SNI),
				},
			}
		}
		return entry
	case "trojan":
		entry := map[string]any{
			"name":             node.Name,
			"type":             "trojan",
			"server":           node.Host,
			"port":             node.Port,
			"password":         user.ProxyPassword,
			"sni":              nonEmpty(node.SNI, node.Host),
			"network":          node.Transport,
			"udp":              true,
			"skip-cert-verify": node.AllowInsecure,
		}
		if node.Transport == "ws" {
			entry["ws-opts"] = map[string]any{
				"path": node.Path,
				"headers": map[string]any{
					"Host": nonEmpty(node.HostHeader, node.SNI),
				},
			}
		}
		if node.Transport == "grpc" {
			entry["grpc-opts"] = map[string]any{
				"grpc-service-name": node.Path,
			}
		}
		return entry
	case "shadowsocks":
		return map[string]any{
			"name":     node.Name,
			"type":     "ss",
			"server":   node.Host,
			"port":     node.Port,
			"cipher":   nonEmpty(node.Cipher, user.ProxyMethod),
			"password": user.ProxyPassword,
			"udp":      true,
		}
	case "hysteria2":
		return map[string]any{
			"name":             node.Name,
			"type":             "hysteria2",
			"server":           node.Host,
			"port":             node.Port,
			"password":         user.ProxyPassword,
			"sni":              nonEmpty(node.SNI, node.Host),
			"skip-cert-verify": node.AllowInsecure,
		}
	default:
		return nil
	}
}

func singBoxOutbound(node nodes.Node, user *users.User) map[string]any {
	switch node.Protocol {
	case "vmess":
		entry := map[string]any{
			"type":        "vmess",
			"tag":         node.Name,
			"server":      node.Host,
			"server_port": node.Port,
			"uuid":        user.ProxyUUID,
			"security":    "auto",
		}
		if node.Security != "none" {
			tls := map[string]any{
				"enabled":     true,
				"server_name": nonEmpty(node.SNI, node.Host),
				"insecure":    node.AllowInsecure,
			}
			if node.Security == "reality" {
				tls["utls"] = map[string]any{
					"enabled":     true,
					"fingerprint": "chrome",
				}
				tls["reality"] = map[string]any{
					"enabled":    true,
					"public_key": node.PublicKey,
					"short_id":   node.ShortID,
				}
			}
			entry["tls"] = tls
		}
		if node.Transport == "ws" {
			entry["transport"] = map[string]any{
				"type": "ws",
				"path": node.Path,
				"headers": map[string]any{
					"Host": nonEmpty(node.HostHeader, node.SNI),
				},
			}
		}
		return entry
	case "trojan":
		entry := map[string]any{
			"type":        "trojan",
			"tag":         node.Name,
			"server":      node.Host,
			"server_port": node.Port,
			"password":    user.ProxyPassword,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": nonEmpty(node.SNI, node.Host),
				"insecure":    node.AllowInsecure,
			},
		}
		if node.Transport == "ws" {
			entry["transport"] = map[string]any{
				"type": "ws",
				"path": node.Path,
				"headers": map[string]any{
					"Host": nonEmpty(node.HostHeader, node.SNI),
				},
			}
		}
		return entry
	case "shadowsocks":
		return map[string]any{
			"type":        "shadowsocks",
			"tag":         node.Name,
			"server":      node.Host,
			"server_port": node.Port,
			"method":      nonEmpty(node.Cipher, user.ProxyMethod),
			"password":    user.ProxyPassword,
		}
	case "hysteria2":
		return map[string]any{
			"type":        "hysteria2",
			"tag":         node.Name,
			"server":      node.Host,
			"server_port": node.Port,
			"password":    user.ProxyPassword,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": nonEmpty(node.SNI, node.Host),
				"insecure":    node.AllowInsecure,
			},
		}
	default:
		return nil
	}
}

func clashRules(profile *ClientProfile) []string {
	rules := []string{
		"GEOIP,PRIVATE,DIRECT",
		"DOMAIN,localhost,DIRECT",
	}
	if hasRule(profile, "示例私有域名直连") {
		rules = append(rules,
			"DOMAIN-SUFFIX,internal.example.com,DIRECT",
			"DOMAIN-SUFFIX,home.arpa,DIRECT",
		)
	}
	rules = append(rules, "MATCH,Proxy")
	return rules
}

func buildClashProxyGroups(profile *ClientProfile, nodeList []nodes.Node, proxyNames []string) ([]map[string]any, error) {
	if profile != nil && strings.TrimSpace(profile.ProxyGroupsRaw) != "" {
		return parseProxyGroupsRaw(profile.ProxyGroupsRaw, nodeList)
	}
	groupMembers := append([]string{"Auto"}, proxyNames...)
	groupMembers = append(groupMembers, "DIRECT")
	return []map[string]any{
		{
			"name":     "Auto",
			"type":     "url-test",
			"url":      "http://www.gstatic.com/generate_204",
			"interval": 300,
			"proxies":  proxyNames,
		},
		{
			"name":    "Proxy",
			"type":    "select",
			"proxies": groupMembers,
		},
	}, nil
}

func buildClashRules(profile *ClientProfile) ([]string, error) {
	if profile != nil && strings.TrimSpace(profile.RulesRaw) != "" {
		return parseRulesRaw(profile.RulesRaw)
	}
	return clashRules(profile), nil
}

func singBoxRules(profile *ClientProfile) []map[string]any {
	rules := []map[string]any{
		{
			"rule_set": []string{"geoip-private"},
			"outbound": "DIRECT",
		},
	}
	return rules
}

func hasRule(profile *ClientProfile, rule string) bool {
	if profile == nil {
		return false
	}
	for _, item := range profile.Rules {
		if item == rule {
			return true
		}
	}
	return false
}

func parseProxyGroupsRaw(raw string, nodeList []nodes.Node) ([]map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var wrapped struct {
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
	}
	content := raw
	if !strings.Contains(raw, "proxy-groups:") {
		content = "proxy-groups:\n" + indentYAML(raw, 2)
	}
	if err := yaml.Unmarshal([]byte(content), &wrapped); err != nil {
		return nil, fmt.Errorf("代理组配置格式不正确")
	}
	for i := range wrapped.ProxyGroups {
		if proxies, ok := wrapped.ProxyGroups[i]["proxies"].([]any); ok {
			expanded := make([]any, 0, len(proxies))
			for _, item := range proxies {
				str, ok := item.(string)
				if !ok {
					expanded = append(expanded, item)
					continue
				}
				values := expandNodePlaceholder(str, nodeList)
				if len(values) == 0 {
					expanded = append(expanded, str)
					continue
				}
				for _, value := range values {
					expanded = append(expanded, value)
				}
			}
			wrapped.ProxyGroups[i]["proxies"] = dedupeAny(expanded)
		}
	}
	return wrapped.ProxyGroups, nil
}

func parseRulesRaw(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var wrapped struct {
		Rules []string `yaml:"rules"`
	}
	content := raw
	if !strings.Contains(raw, "rules:") {
		content = "rules:\n" + indentYAML(raw, 2)
	}
	if err := yaml.Unmarshal([]byte(content), &wrapped); err != nil {
		return nil, fmt.Errorf("规则配置格式不正确")
	}
	return wrapped.Rules, nil
}

func expandNodePlaceholder(value string, nodeList []nodes.Node) []string {
	value = strings.TrimSpace(value)
	switch {
	case value == "{{ALL_NODES}}":
		return nodeNames(nodeList)
	case strings.HasPrefix(value, "{{GROUP:") && strings.HasSuffix(value, "}}"):
		group := strings.TrimSuffix(strings.TrimPrefix(value, "{{GROUP:"), "}}")
		return nodeNamesBy(nodeList, func(node nodes.Node) bool { return node.Group == group })
	case strings.HasPrefix(value, "{{REGION:") && strings.HasSuffix(value, "}}"):
		region := strings.TrimSuffix(strings.TrimPrefix(value, "{{REGION:"), "}}")
		return nodeNamesBy(nodeList, func(node nodes.Node) bool { return node.Region == region })
	case strings.HasPrefix(value, "{{TAG:") && strings.HasSuffix(value, "}}"):
		tag := strings.TrimSuffix(strings.TrimPrefix(value, "{{TAG:"), "}}")
		return nodeNamesBy(nodeList, func(node nodes.Node) bool {
			for _, item := range node.Tags {
				if item == tag {
					return true
				}
			}
			return false
		})
	default:
		return nil
	}
}

func nodeNames(nodeList []nodes.Node) []string {
	out := make([]string, 0, len(nodeList))
	for _, node := range nodeList {
		out = append(out, node.Name)
	}
	return out
}

func nodeNamesBy(nodeList []nodes.Node, match func(nodes.Node) bool) []string {
	out := make([]string, 0, len(nodeList))
	for _, node := range nodeList {
		if match(node) {
			out = append(out, node.Name)
		}
	}
	return out
}

func dedupeAny(items []any) []any {
	seen := map[string]struct{}{}
	out := make([]any, 0, len(items))
	for _, item := range items {
		key := fmt.Sprintf("%v", item)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	return out
}

func indentYAML(value string, spaces int) string {
	prefix := strings.Repeat(" ", spaces)
	lines := strings.Split(strings.TrimSpace(value), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n") + "\n"
}

func normalizeProfileYAML(value string) string {
	return strings.TrimSpace(value)
}

func normalizeProfileRules(rules []string) []string {
	out := make([]string, 0, len(rules))
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule != "" {
			out = append(out, rule)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeProfileClientType(clientType string) string {
	return strings.ToLower(strings.TrimSpace(clientType))
}

func supportedProfileClientType(clientType string) bool {
	switch normalizeProfileClientType(clientType) {
	case "clash", "singbox", "v2ray":
		return true
	default:
		return false
	}
}

func profileSupportsRules(clientType string) bool {
	return normalizeProfileClientType(clientType) == "clash"
}

func normalizeProfileConfigByClientType(clientType string, rules []string, proxyGroupsRaw, rulesRaw string) ([]string, string, string) {
	clientType = normalizeProfileClientType(clientType)
	rules = normalizeProfileRules(rules)
	if !profileSupportsRules(clientType) {
		return nil, "", ""
	}
	return rules, normalizeProfileYAML(proxyGroupsRaw), normalizeProfileYAML(rulesRaw)
}

func normalizeClientProfile(profile ClientProfile) ClientProfile {
	profile.ClientType = normalizeProfileClientType(profile.ClientType)
	profile.Rules, profile.ProxyGroupsRaw, profile.RulesRaw = normalizeProfileConfigByClientType(profile.ClientType, profile.Rules, profile.ProxyGroupsRaw, profile.RulesRaw)
	return profile
}

func (s *Service) shareLinks(user *users.User, nodeList []nodes.Node) []string {
	out := make([]string, 0, len(nodeList))
	for _, node := range nodeList {
		if link := shareLink(node, user); link != "" {
			out = append(out, link)
		}
	}
	return out
}

func shareLink(node nodes.Node, user *users.User) string {
	name := url.QueryEscape(node.Name)
	switch node.Protocol {
	case "vmess":
		payload := map[string]any{
			"v":    "2",
			"ps":   node.Name,
			"add":  node.Host,
			"port": fmt.Sprintf("%d", node.Port),
			"id":   user.ProxyUUID,
			"aid":  "0",
			"scy":  "auto",
			"net":  node.Transport,
			"type": "none",
			"host": nonEmpty(node.HostHeader, node.SNI),
			"path": node.Path,
			"tls":  node.Security,
			"sni":  node.SNI,
		}
		if node.Security == "reality" {
			payload["fp"] = "chrome"
			payload["pbk"] = node.PublicKey
			payload["sid"] = node.ShortID
		}
		raw, _ := json.Marshal(payload)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)
	case "trojan":
		values := url.Values{}
		values.Set("security", nonEmpty(node.Security, "tls"))
		values.Set("type", node.Transport)
		if node.SNI != "" {
			values.Set("sni", node.SNI)
		}
		if node.Path != "" {
			values.Set("path", node.Path)
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", user.ProxyPassword, node.Host, node.Port, values.Encode(), name)
	case "shadowsocks":
		userInfo := fmt.Sprintf("%s:%s", nonEmpty(node.Cipher, user.ProxyMethod), user.ProxyPassword)
		encoded := base64.RawURLEncoding.EncodeToString([]byte(userInfo))
		return fmt.Sprintf("ss://%s@%s:%d#%s", encoded, node.Host, node.Port, name)
	case "hysteria2":
		values := url.Values{}
		if node.SNI != "" {
			values.Set("sni", node.SNI)
		}
		if node.AllowInsecure {
			values.Set("insecure", "1")
		}
		return fmt.Sprintf("hy2://%s@%s:%d?%s#%s", user.ProxyPassword, node.Host, node.Port, values.Encode(), name)
	default:
		return ""
	}
}

func randomToken(length int) string {
	buf := make([]byte, (length/2)+1)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)[:length]
}

func nonEmpty(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}
