package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"v2-plane/internal/config"
	"v2-plane/internal/storage"
)

func TestBootstrapStateStoreCopiesAllPersistedKeysToSQLite(t *testing.T) {
	src := storage.NewFileStore(t.TempDir())
	dst := newTestSQLiteStore(t)

	expected := map[string]json.RawMessage{
		"users":         json.RawMessage(`[{"id":1001,"email":"alice@company.com"}]`),
		"permissions":   json.RawMessage(`[{"id":1,"name":"allow-alice"}]`),
		"nodes":         json.RawMessage(`[{"id":1,"name":"sh-01"}]`),
		"subscriptions": json.RawMessage(`{"alice@company.com":{"email":"alice@company.com","token":"token-1"}}`),
	}

	for key, payload := range expected {
		if err := src.Save(key, payload); err != nil {
			t.Fatalf("save %s to file store: %v", key, err)
		}
	}

	if err := bootstrapStateStore(src, dst); err != nil {
		t.Fatalf("bootstrap state store: %v", err)
	}

	for key, want := range expected {
		var got json.RawMessage
		if err := dst.Load(key, &got); err != nil {
			t.Fatalf("load %s from sqlite store: %v", key, err)
		}
		assertJSONEqual(t, key, want, got)
	}
}

func TestBootstrapStateStoreDoesNotOverwriteExistingDestinationData(t *testing.T) {
	src := storage.NewFileStore(t.TempDir())
	dst := newTestSQLiteStore(t)

	sourcePayload := json.RawMessage(`{"alice@company.com":{"email":"alice@company.com","token":"token-source"}}`)
	existingPayload := json.RawMessage(`{"bob@company.com":{"email":"bob@company.com","token":"token-existing"}}`)

	if err := src.Save("subscriptions", sourcePayload); err != nil {
		t.Fatalf("save source payload: %v", err)
	}
	if err := dst.Save("subscriptions", existingPayload); err != nil {
		t.Fatalf("seed destination payload: %v", err)
	}

	if err := bootstrapStateStore(src, dst); err != nil {
		t.Fatalf("bootstrap state store: %v", err)
	}

	var got json.RawMessage
	if err := dst.Load("subscriptions", &got); err != nil {
		t.Fatalf("load destination payload: %v", err)
	}
	assertJSONEqual(t, "subscriptions", existingPayload, got)
}

func TestValidateStartupConfigRejectsExternalDefaultAdminPassword(t *testing.T) {
	cfg := config.Default()
	cfg.Server.PublicBaseURL = "https://control.company.com"

	err := validateStartupConfig(cfg)
	if err == nil {
		t.Fatal("expected external deployment with default admin password to be rejected")
	}
}

func TestValidateStartupConfigRejectsExternalDemoDirectory(t *testing.T) {
	cfg := config.Default()
	cfg.Server.PublicBaseURL = "https://control.company.com"
	cfg.Auth.LocalAdmin.Password = "StrongAdminPassword-2026"
	cfg.Auth.DemoDirectoryEnabled = true

	err := validateStartupConfig(cfg)
	if err == nil {
		t.Fatal("expected external deployment with demo directory enabled to be rejected")
	}
}

func newTestSQLiteStore(t *testing.T) storage.Store {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "control-plane.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
	})

	store, err := storage.NewSQLiteStore(context.Background(), db)
	if err != nil {
		t.Fatalf("new sqlite store: %v", err)
	}
	return store
}

func assertJSONEqual(t *testing.T, key string, want, got json.RawMessage) {
	t.Helper()

	var wantDecoded any
	if err := json.Unmarshal(want, &wantDecoded); err != nil {
		t.Fatalf("unmarshal expected %s: %v", key, err)
	}

	var gotDecoded any
	if err := json.Unmarshal(got, &gotDecoded); err != nil {
		t.Fatalf("unmarshal actual %s: %v", key, err)
	}

	wantCanonical, err := json.Marshal(wantDecoded)
	if err != nil {
		t.Fatalf("marshal expected %s: %v", key, err)
	}

	gotCanonical, err := json.Marshal(gotDecoded)
	if err != nil {
		t.Fatalf("marshal actual %s: %v", key, err)
	}

	if string(wantCanonical) != string(gotCanonical) {
		t.Fatalf("%s mismatch: want %s, got %s", key, string(wantCanonical), string(gotCanonical))
	}
}
