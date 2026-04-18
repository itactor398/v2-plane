package permissions

import (
	"testing"

	"v2-plane/internal/config"
	"v2-plane/internal/storage"
)

func TestEvaluateUsesRulePriority(t *testing.T) {
	service := NewService(storage.NewMemoryStore())

	adminDecision := service.Evaluate(Identity{
		Email:    "admin@company.com",
		UserName: "平台管理员",
		OUDN:     "OU=IT,OU=Employees,DC=company,DC=com",
		GroupDNs: []string{"CN=VPN-Platform-Admins,OU=Groups,DC=company,DC=com"},
	})
	if !adminDecision.Allowed || !adminDecision.IsAdmin {
		t.Fatalf("expected admin access, got %+v", adminDecision)
	}

	userDecision := service.Evaluate(Identity{
		Email:    "alice@company.com",
		UserName: "Alice",
		OUDN:     "OU=产品研发,OU=Employees,DC=company,DC=com",
		GroupDNs: []string{"CN=VPN-Users,OU=Groups,DC=company,DC=com"},
	})
	if !userDecision.Allowed || userDecision.IsAdmin {
		t.Fatalf("expected allow without admin, got %+v", userDecision)
	}

	denyDecision := service.Evaluate(Identity{
		Email:    "contractor@company.com",
		UserName: "外包账号",
		OUDN:     "OU=Contractors,DC=company,DC=com",
		GroupDNs: []string{"CN=Contractors,OU=Groups,DC=company,DC=com"},
	})
	if denyDecision.Allowed {
		t.Fatalf("expected deny decision, got %+v", denyDecision)
	}
}

func TestEvaluateDefaultsToDeny(t *testing.T) {
	service := NewService(storage.NewMemoryStore())

	decision := service.Evaluate(Identity{
		Email:    "hr@company.com",
		UserName: "HR",
		OUDN:     "OU=HR,OU=Employees,DC=company,DC=com",
		GroupDNs: []string{"CN=HR,OU=Groups,DC=company,DC=com"},
	})
	if decision.Allowed {
		t.Fatalf("expected default deny, got %+v", decision)
	}
	if decision.Reason != service.DefaultPolicy() {
		t.Fatalf("expected default policy reason, got %q", decision.Reason)
	}
}

func TestEvaluateUsesFirstMatchingRuleOrder(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), config.AuthConfig{DemoDirectoryEnabled: false})
	if err := service.Create("先允许", "用户", "alice@company.com", "允许登录", true); err != nil {
		t.Fatalf("create allow rule: %v", err)
	}
	if err := service.Create("后拒绝", "用户", "alice@company.com", "拒绝登录", true); err != nil {
		t.Fatalf("create deny rule: %v", err)
	}

	decision := service.Evaluate(Identity{
		Email:    "alice@company.com",
		UserName: "Alice",
	})
	if !decision.Allowed || decision.Reason != "命中允许规则：先允许" {
		t.Fatalf("expected first matching allow rule to win, got %+v", decision)
	}
}

func TestReorderChangesRulePriority(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), config.AuthConfig{DemoDirectoryEnabled: false})
	if err := service.Create("先允许", "用户", "alice@company.com", "允许登录", true); err != nil {
		t.Fatalf("create allow rule: %v", err)
	}
	if err := service.Create("后拒绝", "用户", "alice@company.com", "拒绝登录", true); err != nil {
		t.Fatalf("create deny rule: %v", err)
	}

	rules := service.Rules()
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}
	if err := service.Reorder([]int64{rules[1].ID, rules[0].ID}); err != nil {
		t.Fatalf("reorder rules: %v", err)
	}

	decision := service.Evaluate(Identity{
		Email:    "alice@company.com",
		UserName: "Alice",
	})
	if decision.Allowed || decision.Reason != "命中拒绝规则：后拒绝" {
		t.Fatalf("expected reordered deny rule to win, got %+v", decision)
	}
}

func TestCreateRejectsDuplicateRuleNames(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), config.AuthConfig{DemoDirectoryEnabled: false})
	if err := service.Create("重复规则", "用户", "alice@company.com", "允许登录", true); err != nil {
		t.Fatalf("create first rule: %v", err)
	}
	if err := service.Create("重复规则", "用户", "bob@company.com", "拒绝登录", true); err == nil {
		t.Fatal("expected duplicate rule name to be rejected")
	}
}

func TestUpdateRejectsDuplicateRuleNames(t *testing.T) {
	service := NewService(storage.NewMemoryStore(), config.AuthConfig{DemoDirectoryEnabled: false})
	if err := service.Create("规则A", "用户", "alice@company.com", "允许登录", true); err != nil {
		t.Fatalf("create first rule: %v", err)
	}
	if err := service.Create("规则B", "用户", "bob@company.com", "拒绝登录", true); err != nil {
		t.Fatalf("create second rule: %v", err)
	}
	rules := service.Rules()
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}
	if err := service.Update(rules[1].ID, "规则A", "用户", "bob@company.com", "拒绝登录", true); err == nil {
		t.Fatal("expected duplicate rule name on update to be rejected")
	}
}

func TestBuildDirectoryTreeBuildsOUHierarchy(t *testing.T) {
	tree := buildDirectoryTree("OU=Employees,DC=company,DC=com", []string{
		"OU=Employees,DC=company,DC=com",
		"OU=IT,OU=Employees,DC=company,DC=com",
		"OU=HR,OU=Employees,DC=company,DC=com",
		"OU=Backend,OU=IT,OU=Employees,DC=company,DC=com",
	})

	if len(tree) != 4 {
		t.Fatalf("expected 4 tree nodes, got %d: %+v", len(tree), tree)
	}
	if tree[0].DN != "OU=Employees,DC=company,DC=com" || tree[0].Depth != 0 {
		t.Fatalf("unexpected root node: %+v", tree[0])
	}
	if tree[1].DN != "OU=HR,OU=Employees,DC=company,DC=com" || tree[1].Depth != 1 {
		t.Fatalf("unexpected hr node: %+v", tree[1])
	}
	if tree[2].DN != "OU=IT,OU=Employees,DC=company,DC=com" || tree[2].Depth != 1 {
		t.Fatalf("unexpected it node: %+v", tree[2])
	}
	if tree[3].DN != "OU=Backend,OU=IT,OU=Employees,DC=company,DC=com" || tree[3].Depth != 2 {
		t.Fatalf("unexpected it node: %+v", tree[3])
	}
}

func TestBuildDirectoryTreeUsesLastOUInBaseDNAsRoot(t *testing.T) {
	tree := buildDirectoryTree("OU=IT,OU=home,DC=dc,DC=home,DC=com", []string{
		"OU=IT,OU=home,DC=dc,DC=home,DC=com",
		"OU=Backend,OU=IT,OU=home,DC=dc,DC=home,DC=com",
		"OU=Test,OU=IT,OU=home,DC=dc,DC=home,DC=com",
	})

	if len(tree) != 4 {
		t.Fatalf("expected 4 tree nodes, got %d: %+v", len(tree), tree)
	}
	if tree[0].DN != "OU=home,DC=dc,DC=home,DC=com" || tree[0].Depth != 0 {
		t.Fatalf("expected home to be the root node, got %+v", tree[0])
	}
	if tree[1].DN != "OU=IT,OU=home,DC=dc,DC=home,DC=com" || tree[1].Depth != 1 {
		t.Fatalf("expected IT to be the second node, got %+v", tree[1])
	}
}
