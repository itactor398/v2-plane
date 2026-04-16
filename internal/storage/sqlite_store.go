package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type SQLiteStore struct {
	db *sql.DB
}

func NewSQLiteStore(ctx context.Context, db *sql.DB) (*SQLiteStore, error) {
	store := &SQLiteStore{db: db}
	if err := store.ensureSchema(ctx); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *SQLiteStore) Load(key string, target any) error {
	var raw []byte
	err := s.db.QueryRow(
		`SELECT payload FROM control_plane_state WHERE module_key = ?`,
		key,
	).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return json.Unmarshal(raw, target)
}

func (s *SQLiteStore) Save(key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO control_plane_state (module_key, payload, updated_at)
		 VALUES (?, json(?), ?)
		 ON CONFLICT(module_key)
		 DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at`,
		key,
		string(raw),
		time.Now().UTC(),
	)
	return err
}

func (s *SQLiteStore) ensureSchema(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS control_plane_state (
	module_key TEXT PRIMARY KEY,
	payload TEXT NOT NULL,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
)`)
	return err
}
