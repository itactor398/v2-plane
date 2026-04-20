package storage

import (
	"context"
	"database/sql"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestSQLiteStoreLegacyStateRoundTrip(t *testing.T) {
	store, _ := newSQLiteTestStore(t)

	value := map[string]any{"name": "alice", "admin": true}
	if err := store.Save("auth_sessions", value); err != nil {
		t.Fatalf("save: %v", err)
	}

	var loaded map[string]any
	if err := store.Load("auth_sessions", &loaded); err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded["name"] != "alice" {
		t.Fatalf("unexpected loaded value: %+v", loaded)
	}
}

func TestSQLiteStoreStructuredAuthSessionsRoundTrip(t *testing.T) {
	store, db := newSQLiteTestStore(t)

	session := AuthSessionRecord{
		Token:     "session-token",
		Email:     "alice@example.com",
		UserName:  "Alice",
		Provider:  "ldap",
		OUDN:      "OU=IT,OU=Employees,DC=example,DC=com",
		GroupDNs:  []string{"CN=VPN-Users,OU=Groups,DC=example,DC=com"},
		AuthAt:    time.Date(2026, 4, 20, 8, 30, 0, 0, time.UTC),
		ReauthAt:  time.Date(2026, 4, 20, 8, 35, 0, 0, time.UTC),
		ExpiresAt: time.Date(2026, 4, 20, 20, 30, 0, 0, time.UTC),
	}

	if err := store.SaveAuthSession(session); err != nil {
		t.Fatalf("save auth session: %v", err)
	}
	assertSQLiteRowCount(t, db, "control_plane_auth_sessions", 1)

	loaded, err := store.ListAuthSessions()
	if err != nil {
		t.Fatalf("list auth sessions: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected one auth session, got %d", len(loaded))
	}
	if !reflect.DeepEqual(loaded[0], session) {
		t.Fatalf("unexpected auth session: got %+v want %+v", loaded[0], session)
	}

	if err := store.DeleteAuthSession(session.Token); err != nil {
		t.Fatalf("delete auth session: %v", err)
	}
	assertSQLiteRowCount(t, db, "control_plane_auth_sessions", 0)
}

func TestSQLiteStoreStructuredUsersRoundTrip(t *testing.T) {
	store, db := newSQLiteTestStore(t)

	now := time.Date(2026, 4, 20, 8, 30, 0, 0, time.UTC)
	users := []storedUser{
		{
			ID:            1001,
			Email:         "alice@example.com",
			UserName:      "Alice",
			Status:        "active",
			Providers:     []string{"ldap", "oidc"},
			IsAdmin:       true,
			ProxyUUID:     "uuid-alice",
			ProxyPassword: "secret-alice",
			ProxyMethod:   "chacha20-ietf-poly1305",
			LastLoginAt:   now,
		},
	}

	if err := store.Save("users", users); err != nil {
		t.Fatalf("save users: %v", err)
	}
	assertSQLiteRowCount(t, db, "control_plane_users", 1)
	assertStructuredMarker(t, db, "users")

	var loaded []storedUser
	if err := store.Load("users", &loaded); err != nil {
		t.Fatalf("load users: %v", err)
	}
	if !reflect.DeepEqual(loaded, users) {
		t.Fatalf("unexpected users: got %+v want %+v", loaded, users)
	}
}

func TestSQLiteStoreStructuredPermissionsRoundTrip(t *testing.T) {
	store, db := newSQLiteTestStore(t)

	payload := storedPermissionsPayload{
		Rules: []storedPermissionRule{
			{
				ID:        7,
				Name:      "平台管理员",
				MatchType: "用户组",
				Targets:   []string{"CN=VPN-Platform-Admins,OU=Groups,DC=example,DC=com"},
				Policy:    "管理员",
				Enabled:   true,
			},
		},
	}

	if err := store.Save("permissions", payload); err != nil {
		t.Fatalf("save permissions: %v", err)
	}
	assertSQLiteRowCount(t, db, "control_plane_permission_rules", 1)
	assertStructuredMarker(t, db, "permissions")

	var loaded storedPermissionsPayload
	if err := store.Load("permissions", &loaded); err != nil {
		t.Fatalf("load permissions: %v", err)
	}
	if !reflect.DeepEqual(loaded, payload) {
		t.Fatalf("unexpected permissions: got %+v want %+v", loaded, payload)
	}
}

func TestSQLiteStoreStructuredNodesRoundTrip(t *testing.T) {
	store, db := newSQLiteTestStore(t)

	nodes := []storedNode{
		{
			ID:             1,
			Name:           "Tokyo Edge 01",
			Group:          "Core",
			Region:         "Tokyo",
			Protocol:       "vmess",
			NodeType:       "xray",
			ClassLabel:     "Lv.1",
			TrafficRate:    "1.0",
			Host:           "tokyo-01.edge.example.com",
			Port:           443,
			ListenIP:       "0.0.0.0",
			SendIP:         "0.0.0.0",
			Security:       "reality",
			Transport:      "tcp",
			SNI:            "ingress.example.com",
			Path:           "",
			HostHeader:     "",
			PublicKey:      "public-key",
			ShortID:        "a1b2c3d4",
			UUID:           "9b2cbdb1-6d6a-4f77-b6cc-2f8879360c01",
			Password:       "",
			Cipher:         "",
			AllowInsecure:  false,
			AgentToken:     "agent-token",
			LastCheckAt:    "2026-04-20T08:30:00Z",
			LastPushAt:     "2026-04-20T08:31:00Z",
			Online:         true,
			OnlineUsers:    12,
			BandwidthUsed:  "640 MB",
			BandwidthLimit: "0",
			Enabled:        true,
			Tags:           []string{"demo", "low-latency"},
			Description:    "Primary demo node",
		},
	}

	if err := store.Save("nodes", nodes); err != nil {
		t.Fatalf("save nodes: %v", err)
	}
	assertSQLiteRowCount(t, db, "control_plane_nodes", 1)
	assertStructuredMarker(t, db, "nodes")

	var loaded []storedNode
	if err := store.Load("nodes", &loaded); err != nil {
		t.Fatalf("load nodes: %v", err)
	}
	if !reflect.DeepEqual(loaded, nodes) {
		t.Fatalf("unexpected nodes: got %+v want %+v", loaded, nodes)
	}
}

func TestSQLiteStoreStructuredSubscriptionsRoundTrip(t *testing.T) {
	store, db := newSQLiteTestStore(t)

	payload := storedSubscriptionsPayload{
		Users: map[string]storedUserSubscription{
			"alice@example.com": {
				Email: "alice@example.com",
				Token: "sub-token",
				URLs: map[string]string{
					"clash": "https://panel.example.com/sub/sub-token/clash",
					"v2ray": "https://panel.example.com/sub/sub-token/v2ray",
				},
			},
		},
		Profiles: []storedClientProfile{
			{
				ID:              1,
				Name:            "Clash Meta 标准",
				ClientType:      "clash",
				Enabled:         true,
				AssignedNodeIDs: []int64{1, 2},
				Rules:           []string{"默认规则", "示例私有域名直连"},
				ProxyGroupsRaw:  "- name: Proxy\n  type: select\n",
				RulesRaw:        "- MATCH,Proxy\n",
				Description:     "适用于 Clash Meta / Mihomo",
			},
		},
	}

	if err := store.Save("subscriptions", payload); err != nil {
		t.Fatalf("save subscriptions: %v", err)
	}
	assertSQLiteRowCount(t, db, "control_plane_subscription_users", 1)
	assertSQLiteRowCount(t, db, "control_plane_subscription_profiles", 1)
	assertStructuredMarker(t, db, "subscriptions")

	var loaded storedSubscriptionsPayload
	if err := store.Load("subscriptions", &loaded); err != nil {
		t.Fatalf("load subscriptions: %v", err)
	}
	if !reflect.DeepEqual(loaded, payload) {
		t.Fatalf("unexpected subscriptions: got %+v want %+v", loaded, payload)
	}
}

func newSQLiteTestStore(t *testing.T) (*SQLiteStore, *sql.DB) {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "control-plane.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
	})

	store, err := NewSQLiteStore(context.Background(), db)
	if err != nil {
		t.Fatalf("new sqlite store: %v", err)
	}
	return store, db
}

func assertSQLiteRowCount(t *testing.T, db *sql.DB, table string, want int) {
	t.Helper()

	row := db.QueryRow(`SELECT COUNT(1) FROM ` + table)
	var got int
	if err := row.Scan(&got); err != nil {
		t.Fatalf("count rows in %s: %v", table, err)
	}
	if got != want {
		t.Fatalf("unexpected row count for %s: got %d want %d", table, got, want)
	}
}

func assertStructuredMarker(t *testing.T, db *sql.DB, key string) {
	t.Helper()

	row := db.QueryRow(`SELECT payload FROM control_plane_state WHERE module_key = ?`, key)
	var payload string
	if err := row.Scan(&payload); err != nil {
		t.Fatalf("load state marker for %s: %v", key, err)
	}
	if !strings.Contains(payload, `"_storage":"structured"`) {
		t.Fatalf("expected structured marker for %s, got %s", key, payload)
	}
}
