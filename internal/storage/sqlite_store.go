package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type SQLiteStore struct {
	db         *sql.DB
	structured *sqlStructuredStore
}

func NewSQLiteStore(ctx context.Context, db *sql.DB) (*SQLiteStore, error) {
	store := &SQLiteStore{
		db:         db,
		structured: newSQLStructuredStore(db, sqlDialectSQLite),
	}
	if err := store.ensureSchema(ctx); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *SQLiteStore) Load(key string, target any) error {
	if handled, err := s.structured.load(key, target); handled {
		return err
	}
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
	if handled, err := s.structured.save(key, value); handled {
		return err
	}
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
	if err != nil {
		return err
	}
	return s.structured.ensureSchema(ctx)
}

func (s *SQLiteStore) ListUsers() ([]UserRecord, error) {
	return s.structured.ListUsers()
}

func (s *SQLiteStore) QueryUsers(query UserListQuery) ([]UserRecord, int, error) {
	return s.structured.QueryUsers(query)
}

func (s *SQLiteStore) GetUserByEmail(email string) (*UserRecord, error) {
	return s.structured.GetUserByEmail(email)
}

func (s *SQLiteStore) GetUserByID(id int64) (*UserRecord, error) {
	return s.structured.GetUserByID(id)
}

func (s *SQLiteStore) SaveUser(user UserRecord) error {
	return s.structured.SaveUser(user)
}

func (s *SQLiteStore) DeleteUser(id int64) error {
	return s.structured.DeleteUser(id)
}

func (s *SQLiteStore) MaxUserID() (int64, error) {
	return s.structured.MaxUserID()
}

func (s *SQLiteStore) ListAuthSessions() ([]AuthSessionRecord, error) {
	return s.structured.ListAuthSessions()
}

func (s *SQLiteStore) SaveAuthSession(session AuthSessionRecord) error {
	return s.structured.SaveAuthSession(session)
}

func (s *SQLiteStore) DeleteAuthSession(token string) error {
	return s.structured.DeleteAuthSession(token)
}

func (s *SQLiteStore) ListPermissionRules() ([]PermissionRuleRecord, error) {
	return s.structured.ListPermissionRules()
}

func (s *SQLiteStore) QueryPermissionRules(query PermissionRuleListQuery) ([]PermissionRuleRecord, int, error) {
	return s.structured.QueryPermissionRules(query)
}

func (s *SQLiteStore) GetPermissionRuleByID(id int64) (*PermissionRuleRecord, error) {
	return s.structured.GetPermissionRuleByID(id)
}

func (s *SQLiteStore) SavePermissionRule(rule PermissionRuleRecord) error {
	return s.structured.SavePermissionRule(rule)
}

func (s *SQLiteStore) DeletePermissionRule(id int64) error {
	return s.structured.DeletePermissionRule(id)
}

func (s *SQLiteStore) ReorderPermissionRules(ids []int64) error {
	return s.structured.ReorderPermissionRules(ids)
}

func (s *SQLiteStore) MaxPermissionRuleID() (int64, error) {
	return s.structured.MaxPermissionRuleID()
}

func (s *SQLiteStore) ListNodes() ([]NodeRecord, error) {
	return s.structured.ListNodes()
}

func (s *SQLiteStore) QueryNodes(query NodeListQuery) ([]NodeRecord, int, error) {
	return s.structured.QueryNodes(query)
}

func (s *SQLiteStore) GetNodeByID(id int64) (*NodeRecord, error) {
	return s.structured.GetNodeByID(id)
}

func (s *SQLiteStore) GetNodeByAgentToken(token string) (*NodeRecord, error) {
	return s.structured.GetNodeByAgentToken(token)
}

func (s *SQLiteStore) SaveNode(node NodeRecord) error {
	return s.structured.SaveNode(node)
}

func (s *SQLiteStore) DeleteNode(id int64) error {
	return s.structured.DeleteNode(id)
}

func (s *SQLiteStore) MaxNodeID() (int64, error) {
	return s.structured.MaxNodeID()
}

func (s *SQLiteStore) UpdateNodeHeartbeat(id int64, checkedAt string) error {
	return s.structured.UpdateNodeHeartbeat(id, checkedAt)
}

func (s *SQLiteStore) UpdateNodeOnline(id int64, onlineUsers int, pushedAt string) error {
	return s.structured.UpdateNodeOnline(id, onlineUsers, pushedAt)
}

func (s *SQLiteStore) UpdateNodeBandwidth(id int64, bandwidthUsed string, pushedAt string) error {
	return s.structured.UpdateNodeBandwidth(id, bandwidthUsed, pushedAt)
}

func (s *SQLiteStore) ListSubscriptionUsers() ([]SubscriptionUserRecord, error) {
	return s.structured.ListSubscriptionUsers()
}

func (s *SQLiteStore) QuerySubscriptionUsers(query SubscriptionUserListQuery) ([]SubscriptionUserRecord, int, error) {
	return s.structured.QuerySubscriptionUsers(query)
}

func (s *SQLiteStore) GetSubscriptionUserByEmail(email string) (*SubscriptionUserRecord, error) {
	return s.structured.GetSubscriptionUserByEmail(email)
}

func (s *SQLiteStore) GetSubscriptionUserByToken(token string) (*SubscriptionUserRecord, error) {
	return s.structured.GetSubscriptionUserByToken(token)
}

func (s *SQLiteStore) SaveSubscriptionUser(user SubscriptionUserRecord) error {
	return s.structured.SaveSubscriptionUser(user)
}

func (s *SQLiteStore) ListSubscriptionProfiles() ([]SubscriptionProfileRecord, error) {
	return s.structured.ListSubscriptionProfiles()
}

func (s *SQLiteStore) QuerySubscriptionProfiles(query SubscriptionProfileListQuery) ([]SubscriptionProfileRecord, int, error) {
	return s.structured.QuerySubscriptionProfiles(query)
}

func (s *SQLiteStore) GetSubscriptionProfileByID(id int64) (*SubscriptionProfileRecord, error) {
	return s.structured.GetSubscriptionProfileByID(id)
}

func (s *SQLiteStore) SaveSubscriptionProfile(profile SubscriptionProfileRecord) error {
	return s.structured.SaveSubscriptionProfile(profile)
}

func (s *SQLiteStore) DeleteSubscriptionProfile(id int64) error {
	return s.structured.DeleteSubscriptionProfile(id)
}

func (s *SQLiteStore) MaxSubscriptionProfileID() (int64, error) {
	return s.structured.MaxSubscriptionProfileID()
}
