package nodes

import (
	"testing"

	"v2-plane/internal/storage"
)

func TestRegenerateAgentToken(t *testing.T) {
	svc := NewService(storage.NewMemoryStore())
	node := svc.ByID(1)
	if node == nil {
		t.Fatal("expected default node to exist")
	}
	before := node.AgentToken
	if len(before) != defaultAgentTokenLength {
		t.Fatalf("expected default token length %d, got %d", defaultAgentTokenLength, len(before))
	}

	after, err := svc.RegenerateAgentToken(1)
	if err != nil {
		t.Fatalf("regenerate token: %v", err)
	}
	if len(after) != defaultAgentTokenLength {
		t.Fatalf("expected regenerated token length %d, got %d", defaultAgentTokenLength, len(after))
	}
	if after == before {
		t.Fatalf("expected regenerated token to change, got same value %s", after)
	}
}

func TestCreateAssignsDefaultUUIDAndUnlimitedBandwidth(t *testing.T) {
	svc := NewService(storage.NewMemoryStore())

	err := svc.Create(Input{
		Name:    "Test Node",
		Host:    "node.example.com",
		Port:    443,
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	nodes := svc.List()
	if len(nodes) == 0 {
		t.Fatal("expected created node to exist")
	}
	node := nodes[len(nodes)-1]
	if node.UUID == "" {
		t.Fatal("expected created node UUID to be auto generated")
	}
	if node.BandwidthLimit != "0" {
		t.Fatalf("expected default bandwidth limit 0, got %q", node.BandwidthLimit)
	}
}
