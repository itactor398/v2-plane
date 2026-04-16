package permissions

import (
	"testing"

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
