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

	user := userService.SyncIdentity("alice@company.com", "Alice", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")

	clash := service.RenderProfile(sub.Token, "clash")
	if !strings.Contains(clash, "sh-01.edge.company.com") {
		t.Fatalf("expected clash config to include node host, got %s", clash)
	}
	if !strings.Contains(clash, user.ProxyUUID) && !strings.Contains(clash, user.ProxyPassword) {
		t.Fatalf("expected clash config to include user credential, got %s", clash)
	}

	singbox := service.RenderProfile(sub.Token, "singbox")
	if !strings.Contains(singbox, "\"server\": \"sh-01.edge.company.com\"") {
		t.Fatalf("expected sing-box config to include node host, got %s", singbox)
	}

	v2ray := service.RenderProfile(sub.Token, "v2ray")
	if !strings.Contains(v2ray, "vless://") && !strings.Contains(v2ray, "vmess://") {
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
	)
	if err != nil {
		t.Fatalf("expected create profile to succeed, got %v", err)
	}

	user := userService.SyncIdentity("bob@company.com", "Bob", "ldap", false)
	sub := service.EnsureUser(user.Email, "https://panel.example.com")
	clash := service.RenderProfile(sub.Token, "clash")
	if !strings.Contains(clash, "节点选择") {
		t.Fatalf("expected clash config to include custom group name, got %s", clash)
	}
	if !strings.Contains(clash, "上海 IEPL 01") {
		t.Fatalf("expected clash config to expand node placeholder, got %s", clash)
	}
}

func TestLoadBackfillsMissingProfileIDs(t *testing.T) {
	store := storage.NewMemoryStore()
	_ = store.Save("subscriptions", map[string]any{
		"users": map[string]any{},
		"profiles": []map[string]any{
			{
				"id":           0,
				"name":         "Clash Meta 标准",
				"client_type":  "clash",
				"enabled":      true,
				"rules":        []string{"默认规则"},
				"description":  "legacy profile",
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
