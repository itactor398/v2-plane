package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type PostgresStore struct {
	db         *sql.DB
	table      string
	structured *sqlStructuredStore
}

func NewPostgresStore(ctx context.Context, db *sql.DB) (*PostgresStore, error) {
	store := &PostgresStore{
		db:         db,
		table:      "control_plane_state",
		structured: newSQLStructuredStore(db, sqlDialectPostgres),
	}
	if err := store.ensureSchema(ctx); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *PostgresStore) Load(key string, target any) error {
	if handled, err := s.structured.load(key, target); handled {
		return err
	}
	var raw []byte
	err := s.db.QueryRow(
		`SELECT payload FROM control_plane_state WHERE module_key = $1`,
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

func (s *PostgresStore) Save(key string, value any) error {
	if handled, err := s.structured.save(key, value); handled {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO control_plane_state (module_key, payload, updated_at)
		 VALUES ($1, $2::jsonb, $3)
		 ON CONFLICT (module_key)
		 DO UPDATE SET payload = EXCLUDED.payload, updated_at = EXCLUDED.updated_at`,
		key,
		string(raw),
		time.Now().UTC(),
	)
	return err
}

func (s *PostgresStore) ensureSchema(ctx context.Context) error {
	stmt := fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS %s (
	module_key TEXT PRIMARY KEY,
	payload JSONB NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`, s.table)
	if _, err := s.db.ExecContext(ctx, stmt); err != nil {
		return err
	}
	return s.structured.ensureSchema(ctx)
}

func (s *PostgresStore) ListUsers() ([]UserRecord, error) {
	return s.structured.ListUsers()
}

func (s *PostgresStore) QueryUsers(query UserListQuery) ([]UserRecord, int, error) {
	return s.structured.QueryUsers(query)
}

func (s *PostgresStore) GetUserByEmail(email string) (*UserRecord, error) {
	return s.structured.GetUserByEmail(email)
}

func (s *PostgresStore) GetUserByID(id int64) (*UserRecord, error) {
	return s.structured.GetUserByID(id)
}

func (s *PostgresStore) SaveUser(user UserRecord) error {
	return s.structured.SaveUser(user)
}

func (s *PostgresStore) DeleteUser(id int64) error {
	return s.structured.DeleteUser(id)
}

func (s *PostgresStore) MaxUserID() (int64, error) {
	return s.structured.MaxUserID()
}

func (s *PostgresStore) ListAuthSessions() ([]AuthSessionRecord, error) {
	return s.structured.ListAuthSessions()
}

func (s *PostgresStore) SaveAuthSession(session AuthSessionRecord) error {
	return s.structured.SaveAuthSession(session)
}

func (s *PostgresStore) DeleteAuthSession(token string) error {
	return s.structured.DeleteAuthSession(token)
}

func (s *PostgresStore) ListPermissionRules() ([]PermissionRuleRecord, error) {
	return s.structured.ListPermissionRules()
}

func (s *PostgresStore) QueryPermissionRules(query PermissionRuleListQuery) ([]PermissionRuleRecord, int, error) {
	return s.structured.QueryPermissionRules(query)
}

func (s *PostgresStore) GetPermissionRuleByID(id int64) (*PermissionRuleRecord, error) {
	return s.structured.GetPermissionRuleByID(id)
}

func (s *PostgresStore) SavePermissionRule(rule PermissionRuleRecord) error {
	return s.structured.SavePermissionRule(rule)
}

func (s *PostgresStore) DeletePermissionRule(id int64) error {
	return s.structured.DeletePermissionRule(id)
}

func (s *PostgresStore) ReorderPermissionRules(ids []int64) error {
	return s.structured.ReorderPermissionRules(ids)
}

func (s *PostgresStore) MaxPermissionRuleID() (int64, error) {
	return s.structured.MaxPermissionRuleID()
}

func (s *PostgresStore) ListNodes() ([]NodeRecord, error) {
	return s.structured.ListNodes()
}

func (s *PostgresStore) QueryNodes(query NodeListQuery) ([]NodeRecord, int, error) {
	return s.structured.QueryNodes(query)
}

func (s *PostgresStore) GetNodeByID(id int64) (*NodeRecord, error) {
	return s.structured.GetNodeByID(id)
}

func (s *PostgresStore) GetNodeByAgentToken(token string) (*NodeRecord, error) {
	return s.structured.GetNodeByAgentToken(token)
}

func (s *PostgresStore) SaveNode(node NodeRecord) error {
	return s.structured.SaveNode(node)
}

func (s *PostgresStore) DeleteNode(id int64) error {
	return s.structured.DeleteNode(id)
}

func (s *PostgresStore) MaxNodeID() (int64, error) {
	return s.structured.MaxNodeID()
}

func (s *PostgresStore) UpdateNodeHeartbeat(id int64, checkedAt string) error {
	return s.structured.UpdateNodeHeartbeat(id, checkedAt)
}

func (s *PostgresStore) UpdateNodeOnline(id int64, onlineUsers int, pushedAt string) error {
	return s.structured.UpdateNodeOnline(id, onlineUsers, pushedAt)
}

func (s *PostgresStore) UpdateNodeBandwidth(id int64, bandwidthUsed string, pushedAt string) error {
	return s.structured.UpdateNodeBandwidth(id, bandwidthUsed, pushedAt)
}

func (s *PostgresStore) ListSubscriptionUsers() ([]SubscriptionUserRecord, error) {
	return s.structured.ListSubscriptionUsers()
}

func (s *PostgresStore) QuerySubscriptionUsers(query SubscriptionUserListQuery) ([]SubscriptionUserRecord, int, error) {
	return s.structured.QuerySubscriptionUsers(query)
}

func (s *PostgresStore) GetSubscriptionUserByEmail(email string) (*SubscriptionUserRecord, error) {
	return s.structured.GetSubscriptionUserByEmail(email)
}

func (s *PostgresStore) GetSubscriptionUserByToken(token string) (*SubscriptionUserRecord, error) {
	return s.structured.GetSubscriptionUserByToken(token)
}

func (s *PostgresStore) SaveSubscriptionUser(user SubscriptionUserRecord) error {
	return s.structured.SaveSubscriptionUser(user)
}

func (s *PostgresStore) ListSubscriptionProfiles() ([]SubscriptionProfileRecord, error) {
	return s.structured.ListSubscriptionProfiles()
}

func (s *PostgresStore) QuerySubscriptionProfiles(query SubscriptionProfileListQuery) ([]SubscriptionProfileRecord, int, error) {
	return s.structured.QuerySubscriptionProfiles(query)
}

func (s *PostgresStore) GetSubscriptionProfileByID(id int64) (*SubscriptionProfileRecord, error) {
	return s.structured.GetSubscriptionProfileByID(id)
}

func (s *PostgresStore) SaveSubscriptionProfile(profile SubscriptionProfileRecord) error {
	return s.structured.SaveSubscriptionProfile(profile)
}

func (s *PostgresStore) DeleteSubscriptionProfile(id int64) error {
	return s.structured.DeleteSubscriptionProfile(id)
}

func (s *PostgresStore) MaxSubscriptionProfileID() (int64, error) {
	return s.structured.MaxSubscriptionProfileID()
}
