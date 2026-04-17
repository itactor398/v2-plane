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
