package subscriptions

import (
	"strings"
	"testing"

	"v2-plane/internal/modules/nodes"
	"v2-plane/internal/modules/users"
	"v2-plane/internal/storage"
)

func TestRenderProfileUsesDirectNodeCredentials(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)

	user := userService.SyncIdentity("alice@example.com", "Alice", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")

	clash := service.RenderProfile(sub.Token, "clash")
	if !strings.Contains(clash, "tokyo-01.edge.example.com") {
		t.Fatalf("expected clash config to include node host, got %s", clash)
	}
	if !strings.Contains(clash, user.ProxyUUID) && !strings.Contains(clash, user.ProxyPassword) {
		t.Fatalf("expected clash config to include user credential, got %s", clash)
	}

	singbox := service.RenderProfile(sub.Token, "singbox")
	if !strings.Contains(singbox, "\"server\": \"tokyo-01.edge.example.com\"") {
		t.Fatalf("expected sing-box config to include node host, got %s", singbox)
	}

	v2ray := service.RenderProfile(sub.Token, "v2ray")
	if !strings.Contains(v2ray, "vmess://") {
		t.Fatalf("expected v2ray links to include share links, got %s", v2ray)
	}
}

func TestCreateProfileSupportsCustomClashRules(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)

	err := service.CreateProfile(
		"Clash 自定义模板",
		"clash",
		"custom clash profile",
		[]string{"自定义规则"},
		"- name: 👉节点选择\n  type: select\n  proxies:\n    - '{{ALL_NODES}}'\n    - DIRECT\n",
		"- MATCH,👉节点选择\n",
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("expected create profile to succeed, got %v", err)
	}

	user := userService.SyncIdentity("bob@example.com", "Bob", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")
	clash := service.RenderProfile(sub.Token, "clash")
	if !strings.Contains(clash, "节点选择") {
		t.Fatalf("expected clash config to include custom group name, got %s", clash)
	}
	if !strings.Contains(clash, "Tokyo Edge 01") {
		t.Fatalf("expected clash config to expand node placeholder, got %s", clash)
	}
}

func TestCreateProfileAllowsNonClashWithoutRules(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)

	err := service.CreateProfile(
		"sing-box 简版模板",
		"singbox",
		"non clash profile",
		nil,
		"- name: ignored\n  type: select\n",
		"- MATCH,DIRECT\n",
		nil,
		true,
	)
	if err != nil {
		t.Fatalf("expected non-clash profile create to succeed without rules, got %v", err)
	}

	profiles := service.ListProfiles()
	profile := profiles[len(profiles)-1]
	if profile.ClientType != "singbox" {
		t.Fatalf("expected singbox profile, got %+v", profile)
	}
	if len(profile.Rules) != 0 || profile.ProxyGroupsRaw != "" || profile.RulesRaw != "" {
		t.Fatalf("expected non-clash profile to drop clash-only fields, got %+v", profile)
	}
}

func TestLoadBackfillsMissingProfileIDs(t *testing.T) {
	store := storage.NewMemoryStore()
	_ = store.Save("subscriptions", map[string]any{
		"users": map[string]any{},
		"profiles": []map[string]any{
			{
				"id":          0,
				"name":        "Clash Meta 标准",
				"client_type": "clash",
				"enabled":     true,
				"rules":       []string{"默认规则"},
				"description": "legacy profile",
			},
		},
	})

	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)
	profiles := service.ListProfiles()
	if len(profiles) != 1 {
		t.Fatalf("expected one profile, got %d", len(profiles))
	}
	if profiles[0].ID == 0 {
		t.Fatalf("expected profile id to be backfilled, got %+v", profiles[0])
	}
}

func TestRenderClashVMessRealityIncludesRealityOpts(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)

	node := nodeService.ByID(1)
	if node == nil {
		t.Fatal("expected default node to exist")
	}
	err := nodeService.Update(1, nodes.Input{
		Name:           node.Name,
		Group:          node.Group,
		Region:         node.Region,
		Protocol:       "vmess",
		NodeType:       node.NodeType,
		ClassLabel:     node.ClassLabel,
		TrafficRate:    node.TrafficRate,
		Host:           "192.168.33.50",
		Port:           8443,
		ListenIP:       node.ListenIP,
		SendIP:         node.SendIP,
		Security:       "reality",
		Transport:      "tcp",
		SNI:            "ingress.example.com",
		Path:           node.Path,
		HostHeader:     node.HostHeader,
		PublicKey:      "demo-public-key",
		ShortID:        "a1b2c3d4",
		UUID:           node.UUID,
		Password:       node.Password,
		Cipher:         node.Cipher,
		AllowInsecure:  false,
		AgentToken:     node.AgentToken,
		BandwidthLimit: node.BandwidthLimit,
		Tags:           strings.Join(node.Tags, ","),
		Description:    node.Description,
		Enabled:        true,
	})
	if err != nil {
		t.Fatalf("update node: %v", err)
	}

	user := userService.SyncIdentity("alice@example.com", "Alice", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")

	clash := service.RenderProfile(sub.Token, "clash")
	if !strings.Contains(clash, "type: vmess") {
		t.Fatalf("expected clash config to render vmess node, got %s", clash)
	}
	if !strings.Contains(clash, "reality-opts:") || !strings.Contains(clash, "public-key: demo-public-key") {
		t.Fatalf("expected clash config to include vmess reality opts, got %s", clash)
	}
	if !strings.Contains(clash, "client-fingerprint: chrome") {
		t.Fatalf("expected clash config to include client fingerprint, got %s", clash)
	}
}

func TestRenderProfileUsesAssignedNodesWhenConfigured(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)

	if err := service.UpdateProfile(1, "Clash Meta 标准", "clash", "只分配单个节点", []string{"默认规则"}, "", "", []int64{2}, true); err != nil {
		t.Fatalf("update profile: %v", err)
	}

	user := userService.SyncIdentity("alice@example.com", "Alice", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")

	clash := service.RenderProfile(sub.Token, "clash")
	if !strings.Contains(clash, "frankfurt-02.edge.example.com") {
		t.Fatalf("expected assigned hk node to be present, got %s", clash)
	}
	if strings.Contains(clash, "tokyo-01.edge.example.com") {
		t.Fatalf("expected unassigned sh node to be excluded, got %s", clash)
	}
}

func TestRenderProfileFallsBackToAllEnabledNodesWhenAssignmentEmpty(t *testing.T) {
	store := storage.NewMemoryStore()
	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)

	if err := service.UpdateProfile(1, "Clash Meta 标准", "clash", "默认全部节点", []string{"默认规则"}, "", "", nil, true); err != nil {
		t.Fatalf("update profile: %v", err)
	}

	user := userService.SyncIdentity("alice@example.com", "Alice", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")

	clash := service.RenderProfile(sub.Token, "clash")
	if !strings.Contains(clash, "tokyo-01.edge.example.com") || !strings.Contains(clash, "frankfurt-02.edge.example.com") {
		t.Fatalf("expected empty assignment to keep all enabled nodes, got %s", clash)
	}
}

func TestRenderSingBoxIgnoresLegacyRuleFields(t *testing.T) {
	store := storage.NewMemoryStore()
	_ = store.Save("subscriptions", map[string]any{
		"users": map[string]any{},
		"profiles": []map[string]any{
			{
				"id":               2,
				"name":             "sing-box 标准",
				"client_type":      "singbox",
				"enabled":          true,
				"rules":            []string{"示例私有域名直连"},
				"proxy_groups_raw": "- name: should-be-ignored",
				"rules_raw":        "- DOMAIN-SUFFIX,internal.example.com,DIRECT",
				"description":      "legacy non-clash profile",
			},
		},
	})

	userService := users.NewService(store)
	nodeService := nodes.NewService(store)
	service := NewService(store, userService, nodeService)

	user := userService.SyncIdentity("alice@example.com", "Alice", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")

	singbox := service.RenderProfile(sub.Token, "singbox")
	if strings.Contains(singbox, "\"domain_suffix\"") || strings.Contains(singbox, "internal.example.com") {
		t.Fatalf("expected sing-box render to ignore legacy rule fields, got %s", singbox)
	}

	profile := service.ListProfiles()[0]
	if len(profile.Rules) != 0 || profile.ProxyGroupsRaw != "" || profile.RulesRaw != "" {
		t.Fatalf("expected loaded non-clash profile to drop legacy rule fields, got %+v", profile)
	}
}
