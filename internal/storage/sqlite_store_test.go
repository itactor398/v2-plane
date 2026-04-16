package storage

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestSQLiteStoreRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "control-plane.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	store, err := NewSQLiteStore(context.Background(), db)
	if err != nil {
		t.Fatalf("new sqlite store: %v", err)
	}

	value := map[string]any{"name": "alice", "admin": true}
	if err := store.Save("users", value); err != nil {
		t.Fatalf("save: %v", err)
	}

	var loaded map[string]any
	if err := store.Load("users", &loaded); err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded["name"] != "alice" {
		t.Fatalf("unexpected loaded value: %+v", loaded)
	}
}
