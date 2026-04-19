package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	sqlDialectSQLite   = "sqlite"
	sqlDialectPostgres = "postgres"

	structuredStateStorage = "structured"
	structuredStateVersion = 1
)

type sqlStructuredStore struct {
	db      *sql.DB
	dialect string
}

type structuredStateMarker struct {
	Storage string `json:"_storage"`
	Version int    `json:"_version"`
}

type storedUser = UserRecord

type storedPermissionRule = PermissionRuleRecord

type storedPermissionsPayload struct {
	Rules []storedPermissionRule `json:"rules"`
}

type storedNode = NodeRecord

type storedClientProfile = SubscriptionProfileRecord

type storedUserSubscription = SubscriptionUserRecord

type storedSubscriptionsPayload struct {
	Users    map[string]storedUserSubscription `json:"users"`
	Profiles []storedClientProfile             `json:"profiles"`
}

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func newSQLStructuredStore(db *sql.DB, dialect string) *sqlStructuredStore {
	return &sqlStructuredStore{
		db:      db,
		dialect: dialect,
	}
}

func (s *sqlStructuredStore) ensureSchema(ctx context.Context) error {
	for _, stmt := range s.schemaStatements() {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStructuredStore) schemaStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS control_plane_users (
			id BIGINT PRIMARY KEY,
			sort_order INTEGER NOT NULL,
			email TEXT NOT NULL,
			user_name TEXT NOT NULL,
			status TEXT NOT NULL,
			providers_json TEXT NOT NULL,
			is_admin BOOLEAN NOT NULL,
			proxy_uuid TEXT NOT NULL,
			proxy_password TEXT NOT NULL,
			proxy_method TEXT NOT NULL,
			last_login_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_users_sort_order ON control_plane_users(sort_order)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_users_email ON control_plane_users(email)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_control_plane_users_email_unique ON control_plane_users(email)`,
		`CREATE TABLE IF NOT EXISTS control_plane_auth_sessions (
			token TEXT PRIMARY KEY,
			email TEXT NOT NULL,
			user_name TEXT NOT NULL,
			provider TEXT NOT NULL,
			ou_dn TEXT NOT NULL,
			group_dns_json TEXT NOT NULL,
			auth_at TEXT NOT NULL,
			reauth_at TEXT NOT NULL,
			expires_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_auth_sessions_expires_at ON control_plane_auth_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS control_plane_permission_rules (
			id BIGINT PRIMARY KEY,
			sort_order INTEGER NOT NULL,
			name TEXT NOT NULL,
			match_type TEXT NOT NULL,
			targets_json TEXT NOT NULL,
			policy TEXT NOT NULL,
			enabled BOOLEAN NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_permission_rules_sort_order ON control_plane_permission_rules(sort_order)`,
		`CREATE TABLE IF NOT EXISTS control_plane_nodes (
			id BIGINT PRIMARY KEY,
			sort_order INTEGER NOT NULL,
			name TEXT NOT NULL,
			group_name TEXT NOT NULL,
			region TEXT NOT NULL,
			protocol TEXT NOT NULL,
			node_type TEXT NOT NULL,
			class_label TEXT NOT NULL,
			traffic_rate TEXT NOT NULL,
			host TEXT NOT NULL,
			port INTEGER NOT NULL,
			listen_ip TEXT NOT NULL,
			send_ip TEXT NOT NULL,
			security TEXT NOT NULL,
			transport TEXT NOT NULL,
			sni TEXT NOT NULL,
			path TEXT NOT NULL,
			host_header TEXT NOT NULL,
			public_key TEXT NOT NULL,
			short_id TEXT NOT NULL,
			uuid TEXT NOT NULL,
			password TEXT NOT NULL,
			cipher TEXT NOT NULL,
			allow_insecure BOOLEAN NOT NULL,
			agent_token TEXT NOT NULL,
			last_check_at TEXT NOT NULL,
			last_push_at TEXT NOT NULL,
			online BOOLEAN NOT NULL,
			online_users INTEGER NOT NULL,
			bandwidth_used TEXT NOT NULL,
			bandwidth_limit TEXT NOT NULL,
			enabled BOOLEAN NOT NULL,
			tags_json TEXT NOT NULL,
			description TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_nodes_sort_order ON control_plane_nodes(sort_order)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_nodes_enabled ON control_plane_nodes(enabled)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_nodes_agent_token ON control_plane_nodes(agent_token)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_control_plane_nodes_agent_token_unique ON control_plane_nodes(agent_token)`,
		`CREATE TABLE IF NOT EXISTS control_plane_subscription_users (
			email TEXT PRIMARY KEY,
			token TEXT NOT NULL,
			urls_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_subscription_users_token ON control_plane_subscription_users(token)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_control_plane_subscription_users_token_unique ON control_plane_subscription_users(token)`,
		`CREATE TABLE IF NOT EXISTS control_plane_subscription_profiles (
			id BIGINT PRIMARY KEY,
			sort_order INTEGER NOT NULL,
			name TEXT NOT NULL,
			client_type TEXT NOT NULL,
			enabled BOOLEAN NOT NULL,
			assigned_node_ids_json TEXT NOT NULL,
			rules_json TEXT NOT NULL,
			proxy_groups_raw TEXT NOT NULL,
			rules_raw TEXT NOT NULL,
			description TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_control_plane_subscription_profiles_sort_order ON control_plane_subscription_profiles(sort_order)`,
	}
}

func (s *sqlStructuredStore) load(key string, target any) (bool, error) {
	switch key {
	case "users":
		return true, s.loadUsers(target)
	case "permissions":
		return true, s.loadPermissions(target)
	case "nodes":
		return true, s.loadNodes(target)
	case "subscriptions":
		return true, s.loadSubscriptions(target)
	default:
		return false, nil
	}
}

func (s *sqlStructuredStore) save(key string, value any) (bool, error) {
	switch key {
	case "users":
		return true, s.saveUsers(value)
	case "permissions":
		return true, s.savePermissions(value)
	case "nodes":
		return true, s.saveNodes(value)
	case "subscriptions":
		return true, s.saveSubscriptions(value)
	default:
		return false, nil
	}
}

func (s *sqlStructuredStore) loadUsers(target any) error {
	return s.loadStructuredModule(
		"users",
		target,
		func() (bool, error) {
			return s.tableHasRows("control_plane_users")
		},
		func() (any, error) {
			return s.readUsers()
		},
	)
}

func (s *sqlStructuredStore) loadPermissions(target any) error {
	return s.loadStructuredModule(
		"permissions",
		target,
		func() (bool, error) {
			return s.tableHasRows("control_plane_permission_rules")
		},
		func() (any, error) {
			return s.readPermissions()
		},
	)
}

func (s *sqlStructuredStore) loadNodes(target any) error {
	return s.loadStructuredModule(
		"nodes",
		target,
		func() (bool, error) {
			return s.tableHasRows("control_plane_nodes")
		},
		func() (any, error) {
			return s.readNodes()
		},
	)
}

func (s *sqlStructuredStore) loadSubscriptions(target any) error {
	return s.loadStructuredModule(
		"subscriptions",
		target,
		func() (bool, error) {
			usersPresent, err := s.tableHasRows("control_plane_subscription_users")
			if err != nil {
				return false, err
			}
			if usersPresent {
				return true, nil
			}
			return s.tableHasRows("control_plane_subscription_profiles")
		},
		func() (any, error) {
			return s.readSubscriptions()
		},
	)
}

func (s *sqlStructuredStore) loadStructuredModule(key string, target any, hasRows func() (bool, error), readPayload func() (any, error)) error {
	stateRaw, err := s.loadStatePayload(key)
	if err == nil {
		if !isStructuredStateMarker(stateRaw) {
			return fmt.Errorf("unsupported state format for %s: expected structured marker", key)
		}
		payload, err := readPayload()
		if err != nil {
			return err
		}
		return assignJSON(target, payload)
	}
	if !errors.Is(err, ErrNotFound) {
		return err
	}

	present, err := hasRows()
	if err != nil {
		return err
	}
	if !present {
		return ErrNotFound
	}
	payload, err := readPayload()
	if err != nil {
		return err
	}
	if err := s.saveStateMarker(key); err != nil {
		return err
	}
	return assignJSON(target, payload)
}

func (s *sqlStructuredStore) saveUsers(value any) error {
	var users []storedUser
	if err := decodeJSONValue(value, &users); err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_users`); err != nil {
		return err
	}

	query := s.insertUsersQuery()
	for i, user := range users {
		providersJSON, err := json.Marshal(nonNilStringSlice(user.Providers))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			query,
			user.ID,
			i,
			user.Email,
			user.UserName,
			user.Status,
			string(providersJSON),
			user.IsAdmin,
			user.ProxyUUID,
			user.ProxyPassword,
			user.ProxyMethod,
			formatStoredTime(user.LastLoginAt),
		); err != nil {
			return err
		}
	}

	if err := s.saveStateMarkerTx(ctx, tx, "users"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) savePermissions(value any) error {
	var payload storedPermissionsPayload
	if err := decodeJSONValue(value, &payload); err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_permission_rules`); err != nil {
		return err
	}

	query := s.insertPermissionRulesQuery()
	for i, rule := range payload.Rules {
		targetsJSON, err := json.Marshal(nonNilStringSlice(rule.Targets))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			query,
			rule.ID,
			i,
			rule.Name,
			rule.MatchType,
			string(targetsJSON),
			rule.Policy,
			rule.Enabled,
		); err != nil {
			return err
		}
	}

	if err := s.saveStateMarkerTx(ctx, tx, "permissions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) saveNodes(value any) error {
	var nodes []storedNode
	if err := decodeJSONValue(value, &nodes); err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_nodes`); err != nil {
		return err
	}

	query := s.insertNodesQuery()
	for i, node := range nodes {
		tagsJSON, err := json.Marshal(nonNilStringSlice(node.Tags))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			query,
			node.ID,
			i,
			node.Name,
			node.Group,
			node.Region,
			node.Protocol,
			node.NodeType,
			node.ClassLabel,
			node.TrafficRate,
			node.Host,
			node.Port,
			node.ListenIP,
			node.SendIP,
			node.Security,
			node.Transport,
			node.SNI,
			node.Path,
			node.HostHeader,
			node.PublicKey,
			node.ShortID,
			node.UUID,
			node.Password,
			node.Cipher,
			node.AllowInsecure,
			node.AgentToken,
			node.LastCheckAt,
			node.LastPushAt,
			node.Online,
			node.OnlineUsers,
			node.BandwidthUsed,
			node.BandwidthLimit,
			node.Enabled,
			string(tagsJSON),
			node.Description,
		); err != nil {
			return err
		}
	}

	if err := s.saveStateMarkerTx(ctx, tx, "nodes"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) saveSubscriptions(value any) error {
	var payload storedSubscriptionsPayload
	if err := decodeJSONValue(value, &payload); err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_subscription_users`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_subscription_profiles`); err != nil {
		return err
	}

	userQuery := s.insertSubscriptionUsersQuery()
	for email, sub := range nonNilSubscriptionUsers(payload.Users) {
		urlsJSON, err := json.Marshal(nonNilStringMap(sub.URLs))
		if err != nil {
			return err
		}
		keyEmail := strings.TrimSpace(email)
		if keyEmail == "" {
			keyEmail = strings.TrimSpace(sub.Email)
		}
		if _, err := tx.ExecContext(
			ctx,
			userQuery,
			keyEmail,
			sub.Token,
			string(urlsJSON),
		); err != nil {
			return err
		}
	}

	profileQuery := s.insertSubscriptionProfilesQuery()
	for i, profile := range payload.Profiles {
		assignedJSON, err := json.Marshal(nonNilInt64Slice(profile.AssignedNodeIDs))
		if err != nil {
			return err
		}
		rulesJSON, err := json.Marshal(nonNilStringSlice(profile.Rules))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			profileQuery,
			profile.ID,
			i,
			profile.Name,
			profile.ClientType,
			profile.Enabled,
			string(assignedJSON),
			string(rulesJSON),
			profile.ProxyGroupsRaw,
			profile.RulesRaw,
			profile.Description,
		); err != nil {
			return err
		}
	}

	if err := s.saveStateMarkerTx(ctx, tx, "subscriptions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) ListPermissionRules() ([]PermissionRuleRecord, error) {
	payload, err := s.readPermissions()
	if err != nil {
		return nil, err
	}
	return payload.Rules, nil
}

func (s *sqlStructuredStore) QueryPermissionRules(query PermissionRuleListQuery) ([]PermissionRuleRecord, int, error) {
	conditions := make([]string, 0)
	args := make([]any, 0)
	appendArg := func(value any) string {
		args = append(args, value)
		return s.placeholder(len(args))
	}

	if matchType := strings.TrimSpace(query.MatchType); matchType != "" && strings.ToLower(matchType) != "all" {
		conditions = append(conditions, "match_type = "+appendArg(matchType))
	}
	if policy := strings.TrimSpace(query.Policy); policy != "" && strings.ToLower(policy) != "all" {
		conditions = append(conditions, "policy = "+appendArg(policy))
	}
	switch strings.ToLower(strings.TrimSpace(query.Enabled)) {
	case "true", "enabled":
		conditions = append(conditions, "enabled = "+appendArg(true))
	case "false", "disabled":
		conditions = append(conditions, "enabled = "+appendArg(false))
	}
	if search := strings.ToLower(strings.TrimSpace(query.Search)); search != "" {
		like := "%" + search + "%"
		conditions = append(conditions,
			"(lower(name) LIKE "+appendArg(like)+" OR lower(targets_json) LIKE "+appendArg(like)+")")
	}

	where := joinSQLConditions(conditions)
	total, err := s.countRows("control_plane_permission_rules", where, args)
	if err != nil {
		return nil, 0, err
	}

	_, pageSize, offset := normalizedPageQuery(query.PageQuery)
	querySQL := `SELECT id, sort_order, name, match_type, targets_json, policy, enabled
		FROM control_plane_permission_rules`
	if where != "" {
		querySQL += " WHERE " + where
	}
	querySQL += " ORDER BY sort_order ASC, id ASC"
	querySQL += " LIMIT " + s.placeholder(len(args)+1) + " OFFSET " + s.placeholder(len(args)+2)
	rows, err := s.db.Query(querySQL, append(args, pageSize, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]PermissionRuleRecord, 0)
	for rows.Next() {
		item, err := scanPermissionRuleRecord(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (s *sqlStructuredStore) ListAuthSessions() ([]AuthSessionRecord, error) {
	rows, err := s.db.Query(
		`SELECT token, email, user_name, provider, ou_dn, group_dns_json, auth_at, reauth_at, expires_at
		 FROM control_plane_auth_sessions
		 ORDER BY expires_at ASC, token ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AuthSessionRecord, 0)
	for rows.Next() {
		item, err := scanAuthSessionRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *sqlStructuredStore) SaveAuthSession(session AuthSessionRecord) error {
	groupDNSJSON, err := json.Marshal(nonNilStringSlice(session.GroupDNs))
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO control_plane_auth_sessions (
			token, email, user_name, provider, ou_dn, group_dns_json, auth_at, reauth_at, expires_at
		) VALUES (`+s.placeholders(9)+`)
		ON CONFLICT(token)
		DO UPDATE SET
			email = excluded.email,
			user_name = excluded.user_name,
			provider = excluded.provider,
			ou_dn = excluded.ou_dn,
			group_dns_json = excluded.group_dns_json,
			auth_at = excluded.auth_at,
			reauth_at = excluded.reauth_at,
			expires_at = excluded.expires_at`,
		session.Token,
		session.Email,
		session.UserName,
		session.Provider,
		session.OUDN,
		string(groupDNSJSON),
		formatStoredTime(session.AuthAt),
		formatStoredTime(session.ReauthAt),
		formatStoredTime(session.ExpiresAt),
	)
	return err
}

func (s *sqlStructuredStore) DeleteAuthSession(token string) error {
	result, err := s.db.Exec(
		`DELETE FROM control_plane_auth_sessions WHERE token = `+s.placeholder(1),
		strings.TrimSpace(token),
	)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *sqlStructuredStore) GetPermissionRuleByID(id int64) (*PermissionRuleRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, sort_order, name, match_type, targets_json, policy, enabled
		 FROM control_plane_permission_rules
		 WHERE id = `+s.placeholder(1),
		id,
	)
	item, err := scanPermissionRuleRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) SavePermissionRule(rule PermissionRuleRecord) error {
	targetsJSON, err := json.Marshal(nonNilStringSlice(rule.Targets))
	if err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO control_plane_permission_rules (
			id, sort_order, name, match_type, targets_json, policy, enabled
		) VALUES (`+s.placeholders(7)+`)
		ON CONFLICT(id)
		DO UPDATE SET
			sort_order = excluded.sort_order,
			name = excluded.name,
			match_type = excluded.match_type,
			targets_json = excluded.targets_json,
			policy = excluded.policy,
			enabled = excluded.enabled`,
		rule.ID,
		rule.SortOrder,
		rule.Name,
		rule.MatchType,
		string(targetsJSON),
		rule.Policy,
		rule.Enabled,
	); err != nil {
		return err
	}
	if err := s.saveStateMarkerTx(ctx, tx, "permissions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) DeletePermissionRule(id int64) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	result, err := tx.ExecContext(ctx, `DELETE FROM control_plane_permission_rules WHERE id = `+s.placeholder(1), id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	if err := s.saveStateMarkerTx(ctx, tx, "permissions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) ReorderPermissionRules(ids []int64) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	for idx, id := range ids {
		result, err := tx.ExecContext(
			ctx,
			`UPDATE control_plane_permission_rules
			 SET sort_order = `+s.placeholder(1)+`
			 WHERE id = `+s.placeholder(2),
			idx,
			id,
		)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err == nil && affected == 0 {
			return ErrNotFound
		}
	}
	if err := s.saveStateMarkerTx(ctx, tx, "permissions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) MaxPermissionRuleID() (int64, error) {
	return s.maxID("control_plane_permission_rules")
}

func (s *sqlStructuredStore) readUsers() ([]storedUser, error) {
	rows, err := s.db.Query(
		`SELECT id, email, user_name, status, providers_json, is_admin, proxy_uuid, proxy_password, proxy_method, last_login_at
		 FROM control_plane_users
		 ORDER BY sort_order ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]storedUser, 0)
	for rows.Next() {
		var (
			item         storedUser
			providersRaw string
			lastLoginRaw string
		)
		if err := rows.Scan(
			&item.ID,
			&item.Email,
			&item.UserName,
			&item.Status,
			&providersRaw,
			&item.IsAdmin,
			&item.ProxyUUID,
			&item.ProxyPassword,
			&item.ProxyMethod,
			&lastLoginRaw,
		); err != nil {
			return nil, err
		}
		if err := decodeJSONString(providersRaw, &item.Providers); err != nil {
			return nil, err
		}
		lastLoginAt, err := parseStoredTime(lastLoginRaw)
		if err != nil {
			return nil, err
		}
		item.LastLoginAt = lastLoginAt
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *sqlStructuredStore) readPermissions() (storedPermissionsPayload, error) {
	rows, err := s.db.Query(
		`SELECT id, sort_order, name, match_type, targets_json, policy, enabled
		 FROM control_plane_permission_rules
		 ORDER BY sort_order ASC, id ASC`,
	)
	if err != nil {
		return storedPermissionsPayload{}, err
	}
	defer rows.Close()

	payload := storedPermissionsPayload{
		Rules: make([]storedPermissionRule, 0),
	}
	for rows.Next() {
		var (
			item       storedPermissionRule
			targetsRaw string
		)
		if err := rows.Scan(
			&item.ID,
			&item.SortOrder,
			&item.Name,
			&item.MatchType,
			&targetsRaw,
			&item.Policy,
			&item.Enabled,
		); err != nil {
			return storedPermissionsPayload{}, err
		}
		if err := decodeJSONString(targetsRaw, &item.Targets); err != nil {
			return storedPermissionsPayload{}, err
		}
		payload.Rules = append(payload.Rules, item)
	}
	return payload, rows.Err()
}

func (s *sqlStructuredStore) readNodes() ([]storedNode, error) {
	rows, err := s.db.Query(
		`SELECT id, name, group_name, region, protocol, node_type, class_label, traffic_rate, host, port,
		        listen_ip, send_ip, security, transport, sni, path, host_header, public_key, short_id,
		        uuid, password, cipher, allow_insecure, agent_token, last_check_at, last_push_at, online,
		        online_users, bandwidth_used, bandwidth_limit, enabled, tags_json, description
		 FROM control_plane_nodes
		 ORDER BY sort_order ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]storedNode, 0)
	for rows.Next() {
		var (
			item    storedNode
			tagsRaw string
		)
		if err := rows.Scan(
			&item.ID,
			&item.Name,
			&item.Group,
			&item.Region,
			&item.Protocol,
			&item.NodeType,
			&item.ClassLabel,
			&item.TrafficRate,
			&item.Host,
			&item.Port,
			&item.ListenIP,
			&item.SendIP,
			&item.Security,
			&item.Transport,
			&item.SNI,
			&item.Path,
			&item.HostHeader,
			&item.PublicKey,
			&item.ShortID,
			&item.UUID,
			&item.Password,
			&item.Cipher,
			&item.AllowInsecure,
			&item.AgentToken,
			&item.LastCheckAt,
			&item.LastPushAt,
			&item.Online,
			&item.OnlineUsers,
			&item.BandwidthUsed,
			&item.BandwidthLimit,
			&item.Enabled,
			&tagsRaw,
			&item.Description,
		); err != nil {
			return nil, err
		}
		if err := decodeJSONString(tagsRaw, &item.Tags); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *sqlStructuredStore) readSubscriptions() (storedSubscriptionsPayload, error) {
	payload := storedSubscriptionsPayload{
		Users:    map[string]storedUserSubscription{},
		Profiles: make([]storedClientProfile, 0),
	}

	userRows, err := s.db.Query(
		`SELECT email, token, urls_json
		 FROM control_plane_subscription_users
		 ORDER BY email ASC`,
	)
	if err != nil {
		return storedSubscriptionsPayload{}, err
	}
	defer userRows.Close()

	for userRows.Next() {
		var (
			item    storedUserSubscription
			urlsRaw string
		)
		if err := userRows.Scan(&item.Email, &item.Token, &urlsRaw); err != nil {
			return storedSubscriptionsPayload{}, err
		}
		if err := decodeJSONString(urlsRaw, &item.URLs); err != nil {
			return storedSubscriptionsPayload{}, err
		}
		payload.Users[item.Email] = item
	}
	if err := userRows.Err(); err != nil {
		return storedSubscriptionsPayload{}, err
	}

	profileRows, err := s.db.Query(
		`SELECT id, name, client_type, enabled, assigned_node_ids_json, rules_json, proxy_groups_raw, rules_raw, description
		 FROM control_plane_subscription_profiles
		 ORDER BY sort_order ASC, id ASC`,
	)
	if err != nil {
		return storedSubscriptionsPayload{}, err
	}
	defer profileRows.Close()

	for profileRows.Next() {
		var (
			item        storedClientProfile
			assignedRaw string
			rulesRaw    string
		)
		if err := profileRows.Scan(
			&item.ID,
			&item.Name,
			&item.ClientType,
			&item.Enabled,
			&assignedRaw,
			&rulesRaw,
			&item.ProxyGroupsRaw,
			&item.RulesRaw,
			&item.Description,
		); err != nil {
			return storedSubscriptionsPayload{}, err
		}
		if err := decodeJSONString(assignedRaw, &item.AssignedNodeIDs); err != nil {
			return storedSubscriptionsPayload{}, err
		}
		if err := decodeJSONString(rulesRaw, &item.Rules); err != nil {
			return storedSubscriptionsPayload{}, err
		}
		payload.Profiles = append(payload.Profiles, item)
	}
	if err := profileRows.Err(); err != nil {
		return storedSubscriptionsPayload{}, err
	}

	return payload, nil
}

func (s *sqlStructuredStore) ListUsers() ([]UserRecord, error) {
	return s.readUsers()
}

func (s *sqlStructuredStore) QueryUsers(query UserListQuery) ([]UserRecord, int, error) {
	conditions := make([]string, 0)
	args := make([]any, 0)
	appendArg := func(value any) string {
		args = append(args, value)
		return s.placeholder(len(args))
	}

	switch strings.ToLower(strings.TrimSpace(query.Status)) {
	case "current", "active":
		conditions = append(conditions, "status = "+appendArg("active"))
	case "archived":
		conditions = append(conditions, "status = "+appendArg("archived"))
	}
	switch strings.ToLower(strings.TrimSpace(query.Role)) {
	case "admin":
		conditions = append(conditions, "is_admin = "+appendArg(true))
	case "member", "user":
		conditions = append(conditions, "is_admin = "+appendArg(false))
	}
	if provider := strings.ToLower(strings.TrimSpace(query.Provider)); provider != "" && provider != "all" {
		conditions = append(conditions, "lower(providers_json) LIKE "+appendArg("%"+provider+"%"))
	}
	if search := strings.ToLower(strings.TrimSpace(query.Search)); search != "" {
		like := "%" + search + "%"
		conditions = append(conditions,
			"(lower(email) LIKE "+appendArg(like)+" OR lower(user_name) LIKE "+appendArg(like)+" OR lower(providers_json) LIKE "+appendArg(like)+")")
	}

	where := joinSQLConditions(conditions)
	total, err := s.countRows("control_plane_users", where, args)
	if err != nil {
		return nil, 0, err
	}

	_, pageSize, offset := normalizedPageQuery(query.PageQuery)
	querySQL := `SELECT id, email, user_name, status, providers_json, is_admin, proxy_uuid, proxy_password, proxy_method, last_login_at
		FROM control_plane_users`
	if where != "" {
		querySQL += " WHERE " + where
	}
	querySQL += " ORDER BY sort_order ASC, id ASC"
	querySQL += " LIMIT " + s.placeholder(len(args)+1) + " OFFSET " + s.placeholder(len(args)+2)
	rows, err := s.db.Query(querySQL, append(args, pageSize, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]UserRecord, 0)
	for rows.Next() {
		item, err := scanUserRecord(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (s *sqlStructuredStore) GetUserByEmail(email string) (*UserRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, email, user_name, status, providers_json, is_admin, proxy_uuid, proxy_password, proxy_method, last_login_at
		 FROM control_plane_users
		 WHERE lower(email) = lower(`+s.placeholder(1)+`)`,
		strings.TrimSpace(email),
	)
	item, err := scanUserRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) GetUserByID(id int64) (*UserRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, email, user_name, status, providers_json, is_admin, proxy_uuid, proxy_password, proxy_method, last_login_at
		 FROM control_plane_users
		 WHERE id = `+s.placeholder(1),
		id,
	)
	item, err := scanUserRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) SaveUser(user UserRecord) error {
	providersJSON, err := json.Marshal(nonNilStringSlice(user.Providers))
	if err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO control_plane_users (
			id, sort_order, email, user_name, status, providers_json, is_admin, proxy_uuid, proxy_password, proxy_method, last_login_at
		) VALUES (`+s.placeholders(11)+`)
		ON CONFLICT(id)
		DO UPDATE SET
			sort_order = excluded.sort_order,
			email = excluded.email,
			user_name = excluded.user_name,
			status = excluded.status,
			providers_json = excluded.providers_json,
			is_admin = excluded.is_admin,
			proxy_uuid = excluded.proxy_uuid,
			proxy_password = excluded.proxy_password,
			proxy_method = excluded.proxy_method,
			last_login_at = excluded.last_login_at`,
		user.ID,
		user.ID,
		user.Email,
		user.UserName,
		user.Status,
		string(providersJSON),
		user.IsAdmin,
		user.ProxyUUID,
		user.ProxyPassword,
		user.ProxyMethod,
		formatStoredTime(user.LastLoginAt),
	); err != nil {
		return err
	}

	if err := s.saveStateMarkerTx(ctx, tx, "users"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) DeleteUser(id int64) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_users WHERE id = `+s.placeholder(1), id); err != nil {
		return err
	}
	if err := s.saveStateMarkerTx(ctx, tx, "users"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) MaxUserID() (int64, error) {
	return s.maxID("control_plane_users")
}

func (s *sqlStructuredStore) ListNodes() ([]NodeRecord, error) {
	return s.readNodes()
}

func (s *sqlStructuredStore) QueryNodes(query NodeListQuery) ([]NodeRecord, int, error) {
	conditions := make([]string, 0)
	args := make([]any, 0)
	appendArg := func(value any) string {
		args = append(args, value)
		return s.placeholder(len(args))
	}

	if protocol := strings.ToLower(strings.TrimSpace(query.Protocol)); protocol != "" && protocol != "all" {
		conditions = append(conditions, "lower(protocol) = "+appendArg(protocol))
	}
	switch strings.ToLower(strings.TrimSpace(query.Enabled)) {
	case "true", "enabled":
		conditions = append(conditions, "enabled = "+appendArg(true))
	case "false", "disabled":
		conditions = append(conditions, "enabled = "+appendArg(false))
	}
	switch strings.ToLower(strings.TrimSpace(query.Online)) {
	case "true", "online":
		conditions = append(conditions, "online = "+appendArg(true))
	case "false", "offline":
		conditions = append(conditions, "online = "+appendArg(false))
	}
	if search := strings.ToLower(strings.TrimSpace(query.Search)); search != "" {
		like := "%" + search + "%"
		conditions = append(conditions,
			"(lower(name) LIKE "+appendArg(like)+" OR lower(host) LIKE "+appendArg(like)+" OR lower(region) LIKE "+appendArg(like)+" OR lower(tags_json) LIKE "+appendArg(like)+" OR lower(description) LIKE "+appendArg(like)+")")
	}

	where := joinSQLConditions(conditions)
	total, err := s.countRows("control_plane_nodes", where, args)
	if err != nil {
		return nil, 0, err
	}

	_, pageSize, offset := normalizedPageQuery(query.PageQuery)
	querySQL := `SELECT id, name, group_name, region, protocol, node_type, class_label, traffic_rate, host, port,
	        listen_ip, send_ip, security, transport, sni, path, host_header, public_key, short_id,
	        uuid, password, cipher, allow_insecure, agent_token, last_check_at, last_push_at, online,
	        online_users, bandwidth_used, bandwidth_limit, enabled, tags_json, description
		FROM control_plane_nodes`
	if where != "" {
		querySQL += " WHERE " + where
	}
	querySQL += " ORDER BY sort_order ASC, id ASC"
	querySQL += " LIMIT " + s.placeholder(len(args)+1) + " OFFSET " + s.placeholder(len(args)+2)
	rows, err := s.db.Query(querySQL, append(args, pageSize, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]NodeRecord, 0)
	for rows.Next() {
		item, err := scanNodeRecord(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (s *sqlStructuredStore) GetNodeByID(id int64) (*NodeRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, name, group_name, region, protocol, node_type, class_label, traffic_rate, host, port,
		        listen_ip, send_ip, security, transport, sni, path, host_header, public_key, short_id,
		        uuid, password, cipher, allow_insecure, agent_token, last_check_at, last_push_at, online,
		        online_users, bandwidth_used, bandwidth_limit, enabled, tags_json, description
		 FROM control_plane_nodes
		 WHERE id = `+s.placeholder(1),
		id,
	)
	item, err := scanNodeRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) GetNodeByAgentToken(token string) (*NodeRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, name, group_name, region, protocol, node_type, class_label, traffic_rate, host, port,
		        listen_ip, send_ip, security, transport, sni, path, host_header, public_key, short_id,
		        uuid, password, cipher, allow_insecure, agent_token, last_check_at, last_push_at, online,
		        online_users, bandwidth_used, bandwidth_limit, enabled, tags_json, description
		 FROM control_plane_nodes
		 WHERE agent_token = `+s.placeholder(1),
		strings.TrimSpace(token),
	)
	item, err := scanNodeRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) SaveNode(node NodeRecord) error {
	tagsJSON, err := json.Marshal(nonNilStringSlice(node.Tags))
	if err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO control_plane_nodes (
			id, sort_order, name, group_name, region, protocol, node_type, class_label, traffic_rate, host, port,
			listen_ip, send_ip, security, transport, sni, path, host_header, public_key, short_id, uuid, password,
			cipher, allow_insecure, agent_token, last_check_at, last_push_at, online, online_users, bandwidth_used,
			bandwidth_limit, enabled, tags_json, description
		) VALUES (`+s.placeholders(34)+`)
		ON CONFLICT(id)
		DO UPDATE SET
			sort_order = excluded.sort_order,
			name = excluded.name,
			group_name = excluded.group_name,
			region = excluded.region,
			protocol = excluded.protocol,
			node_type = excluded.node_type,
			class_label = excluded.class_label,
			traffic_rate = excluded.traffic_rate,
			host = excluded.host,
			port = excluded.port,
			listen_ip = excluded.listen_ip,
			send_ip = excluded.send_ip,
			security = excluded.security,
			transport = excluded.transport,
			sni = excluded.sni,
			path = excluded.path,
			host_header = excluded.host_header,
			public_key = excluded.public_key,
			short_id = excluded.short_id,
			uuid = excluded.uuid,
			password = excluded.password,
			cipher = excluded.cipher,
			allow_insecure = excluded.allow_insecure,
			agent_token = excluded.agent_token,
			last_check_at = excluded.last_check_at,
			last_push_at = excluded.last_push_at,
			online = excluded.online,
			online_users = excluded.online_users,
			bandwidth_used = excluded.bandwidth_used,
			bandwidth_limit = excluded.bandwidth_limit,
			enabled = excluded.enabled,
			tags_json = excluded.tags_json,
			description = excluded.description`,
		node.ID,
		node.ID,
		node.Name,
		node.Group,
		node.Region,
		node.Protocol,
		node.NodeType,
		node.ClassLabel,
		node.TrafficRate,
		node.Host,
		node.Port,
		node.ListenIP,
		node.SendIP,
		node.Security,
		node.Transport,
		node.SNI,
		node.Path,
		node.HostHeader,
		node.PublicKey,
		node.ShortID,
		node.UUID,
		node.Password,
		node.Cipher,
		node.AllowInsecure,
		node.AgentToken,
		node.LastCheckAt,
		node.LastPushAt,
		node.Online,
		node.OnlineUsers,
		node.BandwidthUsed,
		node.BandwidthLimit,
		node.Enabled,
		string(tagsJSON),
		node.Description,
	); err != nil {
		return err
	}

	if err := s.saveStateMarkerTx(ctx, tx, "nodes"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) DeleteNode(id int64) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_nodes WHERE id = `+s.placeholder(1), id); err != nil {
		return err
	}
	if err := s.saveStateMarkerTx(ctx, tx, "nodes"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) MaxNodeID() (int64, error) {
	return s.maxID("control_plane_nodes")
}

func (s *sqlStructuredStore) UpdateNodeHeartbeat(id int64, checkedAt string) error {
	return s.updateNodeStatus(
		id,
		`UPDATE control_plane_nodes
		 SET last_check_at = `+s.placeholder(1)+`, online = TRUE
		 WHERE id = `+s.placeholder(2),
		"nodes",
		checkedAt,
		id,
	)
}

func (s *sqlStructuredStore) UpdateNodeOnline(id int64, onlineUsers int, pushedAt string) error {
	return s.updateNodeStatus(
		id,
		`UPDATE control_plane_nodes
		 SET online_users = `+s.placeholder(1)+`, last_push_at = `+s.placeholder(2)+`, online = TRUE
		 WHERE id = `+s.placeholder(3),
		"nodes",
		onlineUsers,
		pushedAt,
		id,
	)
}

func (s *sqlStructuredStore) UpdateNodeBandwidth(id int64, bandwidthUsed string, pushedAt string) error {
	return s.updateNodeStatus(
		id,
		`UPDATE control_plane_nodes
		 SET bandwidth_used = `+s.placeholder(1)+`, last_push_at = `+s.placeholder(2)+`, online = TRUE
		 WHERE id = `+s.placeholder(3),
		"nodes",
		bandwidthUsed,
		pushedAt,
		id,
	)
}

func (s *sqlStructuredStore) ListSubscriptionUsers() ([]SubscriptionUserRecord, error) {
	payload, err := s.readSubscriptions()
	if err != nil {
		return nil, err
	}
	out := make([]SubscriptionUserRecord, 0, len(payload.Users))
	for _, item := range payload.Users {
		out = append(out, item)
	}
	return out, nil
}

func (s *sqlStructuredStore) QuerySubscriptionUsers(query SubscriptionUserListQuery) ([]SubscriptionUserRecord, int, error) {
	conditions := make([]string, 0)
	args := make([]any, 0)
	appendArg := func(value any) string {
		args = append(args, value)
		return s.placeholder(len(args))
	}

	if search := strings.ToLower(strings.TrimSpace(query.Search)); search != "" {
		like := "%" + search + "%"
		conditions = append(conditions,
			"(lower(email) LIKE "+appendArg(like)+" OR lower(token) LIKE "+appendArg(like)+")")
	}

	where := joinSQLConditions(conditions)
	total, err := s.countRows("control_plane_subscription_users", where, args)
	if err != nil {
		return nil, 0, err
	}

	_, pageSize, offset := normalizedPageQuery(query.PageQuery)
	querySQL := `SELECT email, token, urls_json FROM control_plane_subscription_users`
	if where != "" {
		querySQL += " WHERE " + where
	}
	querySQL += " ORDER BY email ASC"
	querySQL += " LIMIT " + s.placeholder(len(args)+1) + " OFFSET " + s.placeholder(len(args)+2)
	rows, err := s.db.Query(querySQL, append(args, pageSize, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]SubscriptionUserRecord, 0)
	for rows.Next() {
		item, err := scanSubscriptionUserRecord(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (s *sqlStructuredStore) GetSubscriptionUserByEmail(email string) (*SubscriptionUserRecord, error) {
	row := s.db.QueryRow(
		`SELECT email, token, urls_json
		 FROM control_plane_subscription_users
		 WHERE lower(email) = lower(`+s.placeholder(1)+`)`,
		strings.TrimSpace(email),
	)
	item, err := scanSubscriptionUserRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) GetSubscriptionUserByToken(token string) (*SubscriptionUserRecord, error) {
	row := s.db.QueryRow(
		`SELECT email, token, urls_json
		 FROM control_plane_subscription_users
		 WHERE token = `+s.placeholder(1),
		strings.TrimSpace(token),
	)
	item, err := scanSubscriptionUserRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) SaveSubscriptionUser(user SubscriptionUserRecord) error {
	urlsJSON, err := json.Marshal(nonNilStringMap(user.URLs))
	if err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO control_plane_subscription_users (email, token, urls_json)
		 VALUES (`+s.placeholders(3)+`)
		 ON CONFLICT(email)
		 DO UPDATE SET token = excluded.token, urls_json = excluded.urls_json`,
		user.Email,
		user.Token,
		string(urlsJSON),
	); err != nil {
		return err
	}
	if err := s.saveStateMarkerTx(ctx, tx, "subscriptions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) ListSubscriptionProfiles() ([]SubscriptionProfileRecord, error) {
	payload, err := s.readSubscriptions()
	if err != nil {
		return nil, err
	}
	return payload.Profiles, nil
}

func (s *sqlStructuredStore) QuerySubscriptionProfiles(query SubscriptionProfileListQuery) ([]SubscriptionProfileRecord, int, error) {
	conditions := make([]string, 0)
	args := make([]any, 0)
	appendArg := func(value any) string {
		args = append(args, value)
		return s.placeholder(len(args))
	}

	if clientType := strings.ToLower(strings.TrimSpace(query.ClientType)); clientType != "" && clientType != "all" {
		conditions = append(conditions, "lower(client_type) = "+appendArg(clientType))
	}
	switch strings.ToLower(strings.TrimSpace(query.Enabled)) {
	case "true", "enabled":
		conditions = append(conditions, "enabled = "+appendArg(true))
	case "false", "disabled":
		conditions = append(conditions, "enabled = "+appendArg(false))
	}
	if search := strings.ToLower(strings.TrimSpace(query.Search)); search != "" {
		like := "%" + search + "%"
		conditions = append(conditions,
			"(lower(name) LIKE "+appendArg(like)+" OR lower(description) LIKE "+appendArg(like)+" OR lower(rules_json) LIKE "+appendArg(like)+" OR lower(proxy_groups_raw) LIKE "+appendArg(like)+" OR lower(rules_raw) LIKE "+appendArg(like)+")")
	}

	where := joinSQLConditions(conditions)
	total, err := s.countRows("control_plane_subscription_profiles", where, args)
	if err != nil {
		return nil, 0, err
	}

	_, pageSize, offset := normalizedPageQuery(query.PageQuery)
	querySQL := `SELECT id, name, client_type, enabled, assigned_node_ids_json, rules_json, proxy_groups_raw, rules_raw, description
		FROM control_plane_subscription_profiles`
	if where != "" {
		querySQL += " WHERE " + where
	}
	querySQL += " ORDER BY sort_order ASC, id ASC"
	querySQL += " LIMIT " + s.placeholder(len(args)+1) + " OFFSET " + s.placeholder(len(args)+2)
	rows, err := s.db.Query(querySQL, append(args, pageSize, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]SubscriptionProfileRecord, 0)
	for rows.Next() {
		item, err := scanSubscriptionProfileRecord(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (s *sqlStructuredStore) GetSubscriptionProfileByID(id int64) (*SubscriptionProfileRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, name, client_type, enabled, assigned_node_ids_json, rules_json, proxy_groups_raw, rules_raw, description
		 FROM control_plane_subscription_profiles
		 WHERE id = `+s.placeholder(1),
		id,
	)
	item, err := scanSubscriptionProfileRecord(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *sqlStructuredStore) SaveSubscriptionProfile(profile SubscriptionProfileRecord) error {
	assignedJSON, err := json.Marshal(nonNilInt64Slice(profile.AssignedNodeIDs))
	if err != nil {
		return err
	}
	rulesJSON, err := json.Marshal(nonNilStringSlice(profile.Rules))
	if err != nil {
		return err
	}

	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO control_plane_subscription_profiles (
			id, sort_order, name, client_type, enabled, assigned_node_ids_json, rules_json, proxy_groups_raw, rules_raw, description
		) VALUES (`+s.placeholders(10)+`)
		ON CONFLICT(id)
		DO UPDATE SET
			sort_order = excluded.sort_order,
			name = excluded.name,
			client_type = excluded.client_type,
			enabled = excluded.enabled,
			assigned_node_ids_json = excluded.assigned_node_ids_json,
			rules_json = excluded.rules_json,
			proxy_groups_raw = excluded.proxy_groups_raw,
			rules_raw = excluded.rules_raw,
			description = excluded.description`,
		profile.ID,
		profile.ID,
		profile.Name,
		profile.ClientType,
		profile.Enabled,
		string(assignedJSON),
		string(rulesJSON),
		profile.ProxyGroupsRaw,
		profile.RulesRaw,
		profile.Description,
	); err != nil {
		return err
	}
	if err := s.saveStateMarkerTx(ctx, tx, "subscriptions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) DeleteSubscriptionProfile(id int64) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	if _, err := tx.ExecContext(ctx, `DELETE FROM control_plane_subscription_profiles WHERE id = `+s.placeholder(1), id); err != nil {
		return err
	}
	if err := s.saveStateMarkerTx(ctx, tx, "subscriptions"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *sqlStructuredStore) MaxSubscriptionProfileID() (int64, error) {
	return s.maxID("control_plane_subscription_profiles")
}

func (s *sqlStructuredStore) tableHasRows(table string) (bool, error) {
	row := s.db.QueryRow(`SELECT 1 FROM ` + table + ` LIMIT 1`)
	var present int
	if err := row.Scan(&present); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s *sqlStructuredStore) maxID(table string) (int64, error) {
	row := s.db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM ` + table)
	var maxID int64
	if err := row.Scan(&maxID); err != nil {
		return 0, err
	}
	return maxID, nil
}

func (s *sqlStructuredStore) countRows(table, where string, args []any) (int, error) {
	query := `SELECT COUNT(1) FROM ` + table
	if where != "" {
		query += " WHERE " + where
	}
	row := s.db.QueryRow(query, args...)
	var total int
	if err := row.Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

func normalizedPageQuery(query PageQuery) (page int, pageSize int, offset int) {
	page = query.Page
	if page <= 0 {
		page = 1
	}
	switch query.PageSize {
	case 10, 20, 50, 100, 200:
		pageSize = query.PageSize
	default:
		pageSize = 20
	}
	offset = (page - 1) * pageSize
	return page, pageSize, offset
}

func joinSQLConditions(conditions []string) string {
	if len(conditions) == 0 {
		return ""
	}
	return strings.Join(conditions, " AND ")
}

func (s *sqlStructuredStore) updateNodeStatus(id int64, query string, markerKey string, args ...any) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackTx(tx)

	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	if err := s.saveStateMarkerTx(ctx, tx, markerKey); err != nil {
		return err
	}
	return tx.Commit()
}

func scanUserRecord(scanner interface{ Scan(dest ...any) error }) (UserRecord, error) {
	var (
		item         UserRecord
		providersRaw string
		lastLoginRaw string
	)
	if err := scanner.Scan(
		&item.ID,
		&item.Email,
		&item.UserName,
		&item.Status,
		&providersRaw,
		&item.IsAdmin,
		&item.ProxyUUID,
		&item.ProxyPassword,
		&item.ProxyMethod,
		&lastLoginRaw,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserRecord{}, ErrNotFound
		}
		return UserRecord{}, err
	}
	if err := decodeJSONString(providersRaw, &item.Providers); err != nil {
		return UserRecord{}, err
	}
	lastLoginAt, err := parseStoredTime(lastLoginRaw)
	if err != nil {
		return UserRecord{}, err
	}
	item.LastLoginAt = lastLoginAt
	return item, nil
}

func scanAuthSessionRecord(scanner interface{ Scan(dest ...any) error }) (AuthSessionRecord, error) {
	var (
		item        AuthSessionRecord
		groupDNSRaw string
		authAtRaw   string
		reauthAtRaw string
		expiresRaw  string
	)
	if err := scanner.Scan(
		&item.Token,
		&item.Email,
		&item.UserName,
		&item.Provider,
		&item.OUDN,
		&groupDNSRaw,
		&authAtRaw,
		&reauthAtRaw,
		&expiresRaw,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AuthSessionRecord{}, ErrNotFound
		}
		return AuthSessionRecord{}, err
	}
	if err := decodeJSONString(groupDNSRaw, &item.GroupDNs); err != nil {
		return AuthSessionRecord{}, err
	}
	authAt, err := parseStoredTime(authAtRaw)
	if err != nil {
		return AuthSessionRecord{}, err
	}
	reauthAt, err := parseStoredTime(reauthAtRaw)
	if err != nil {
		return AuthSessionRecord{}, err
	}
	expiresAt, err := parseStoredTime(expiresRaw)
	if err != nil {
		return AuthSessionRecord{}, err
	}
	item.AuthAt = authAt
	item.ReauthAt = reauthAt
	item.ExpiresAt = expiresAt
	return item, nil
}

func scanPermissionRuleRecord(scanner interface{ Scan(dest ...any) error }) (PermissionRuleRecord, error) {
	var (
		item       PermissionRuleRecord
		targetsRaw string
	)
	if err := scanner.Scan(
		&item.ID,
		&item.SortOrder,
		&item.Name,
		&item.MatchType,
		&targetsRaw,
		&item.Policy,
		&item.Enabled,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PermissionRuleRecord{}, ErrNotFound
		}
		return PermissionRuleRecord{}, err
	}
	if err := decodeJSONString(targetsRaw, &item.Targets); err != nil {
		return PermissionRuleRecord{}, err
	}
	return item, nil
}

func scanNodeRecord(scanner interface{ Scan(dest ...any) error }) (NodeRecord, error) {
	var (
		item    NodeRecord
		tagsRaw string
	)
	if err := scanner.Scan(
		&item.ID,
		&item.Name,
		&item.Group,
		&item.Region,
		&item.Protocol,
		&item.NodeType,
		&item.ClassLabel,
		&item.TrafficRate,
		&item.Host,
		&item.Port,
		&item.ListenIP,
		&item.SendIP,
		&item.Security,
		&item.Transport,
		&item.SNI,
		&item.Path,
		&item.HostHeader,
		&item.PublicKey,
		&item.ShortID,
		&item.UUID,
		&item.Password,
		&item.Cipher,
		&item.AllowInsecure,
		&item.AgentToken,
		&item.LastCheckAt,
		&item.LastPushAt,
		&item.Online,
		&item.OnlineUsers,
		&item.BandwidthUsed,
		&item.BandwidthLimit,
		&item.Enabled,
		&tagsRaw,
		&item.Description,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return NodeRecord{}, ErrNotFound
		}
		return NodeRecord{}, err
	}
	if err := decodeJSONString(tagsRaw, &item.Tags); err != nil {
		return NodeRecord{}, err
	}
	return item, nil
}

func scanSubscriptionUserRecord(scanner interface{ Scan(dest ...any) error }) (SubscriptionUserRecord, error) {
	var (
		item    SubscriptionUserRecord
		urlsRaw string
	)
	if err := scanner.Scan(&item.Email, &item.Token, &urlsRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SubscriptionUserRecord{}, ErrNotFound
		}
		return SubscriptionUserRecord{}, err
	}
	if err := decodeJSONString(urlsRaw, &item.URLs); err != nil {
		return SubscriptionUserRecord{}, err
	}
	return item, nil
}

func scanSubscriptionProfileRecord(scanner interface{ Scan(dest ...any) error }) (SubscriptionProfileRecord, error) {
	var (
		item        SubscriptionProfileRecord
		assignedRaw string
		rulesRaw    string
	)
	if err := scanner.Scan(
		&item.ID,
		&item.Name,
		&item.ClientType,
		&item.Enabled,
		&assignedRaw,
		&rulesRaw,
		&item.ProxyGroupsRaw,
		&item.RulesRaw,
		&item.Description,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SubscriptionProfileRecord{}, ErrNotFound
		}
		return SubscriptionProfileRecord{}, err
	}
	if err := decodeJSONString(assignedRaw, &item.AssignedNodeIDs); err != nil {
		return SubscriptionProfileRecord{}, err
	}
	if err := decodeJSONString(rulesRaw, &item.Rules); err != nil {
		return SubscriptionProfileRecord{}, err
	}
	return item, nil
}

func (s *sqlStructuredStore) loadStatePayload(key string) ([]byte, error) {
	query := `SELECT payload FROM control_plane_state WHERE module_key = ` + s.placeholder(1)
	var raw []byte
	err := s.db.QueryRow(query, key).Scan(&raw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return raw, nil
}

func (s *sqlStructuredStore) saveStateMarker(key string) error {
	ctx := context.Background()
	return s.upsertStatePayload(ctx, s.db, key, structuredStateMarkerPayload())
}

func (s *sqlStructuredStore) saveStateMarkerTx(ctx context.Context, tx *sql.Tx, key string) error {
	return s.upsertStatePayload(ctx, tx, key, structuredStateMarkerPayload())
}

func (s *sqlStructuredStore) upsertStatePayload(ctx context.Context, exec sqlExecutor, key string, raw []byte) error {
	if s.dialect == sqlDialectPostgres {
		_, err := exec.ExecContext(
			ctx,
			`INSERT INTO control_plane_state (module_key, payload, updated_at)
			 VALUES (`+s.placeholder(1)+`, `+s.placeholder(2)+`::jsonb, `+s.placeholder(3)+`)
			 ON CONFLICT (module_key)
			 DO UPDATE SET payload = EXCLUDED.payload, updated_at = EXCLUDED.updated_at`,
			key,
			string(raw),
			time.Now().UTC(),
		)
		return err
	}
	_, err := exec.ExecContext(
		ctx,
		`INSERT INTO control_plane_state (module_key, payload, updated_at)
		 VALUES (`+s.placeholder(1)+`, json(`+s.placeholder(2)+`), `+s.placeholder(3)+`)
		 ON CONFLICT(module_key)
		 DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at`,
		key,
		string(raw),
		time.Now().UTC(),
	)
	return err
}

func (s *sqlStructuredStore) insertUsersQuery() string {
	return `INSERT INTO control_plane_users (
		id, sort_order, email, user_name, status, providers_json, is_admin, proxy_uuid, proxy_password, proxy_method, last_login_at
	) VALUES (` + s.placeholders(11) + `)`
}

func (s *sqlStructuredStore) insertPermissionRulesQuery() string {
	return `INSERT INTO control_plane_permission_rules (
		id, sort_order, name, match_type, targets_json, policy, enabled
	) VALUES (` + s.placeholders(7) + `)`
}

func (s *sqlStructuredStore) insertNodesQuery() string {
	return `INSERT INTO control_plane_nodes (
		id, sort_order, name, group_name, region, protocol, node_type, class_label, traffic_rate, host, port,
		listen_ip, send_ip, security, transport, sni, path, host_header, public_key, short_id, uuid, password,
		cipher, allow_insecure, agent_token, last_check_at, last_push_at, online, online_users, bandwidth_used,
		bandwidth_limit, enabled, tags_json, description
	) VALUES (` + s.placeholders(34) + `)`
}

func (s *sqlStructuredStore) insertSubscriptionUsersQuery() string {
	return `INSERT INTO control_plane_subscription_users (
		email, token, urls_json
	) VALUES (` + s.placeholders(3) + `)`
}

func (s *sqlStructuredStore) insertSubscriptionProfilesQuery() string {
	return `INSERT INTO control_plane_subscription_profiles (
		id, sort_order, name, client_type, enabled, assigned_node_ids_json, rules_json, proxy_groups_raw, rules_raw, description
	) VALUES (` + s.placeholders(10) + `)`
}

func (s *sqlStructuredStore) placeholder(index int) string {
	if s.dialect == sqlDialectPostgres {
		return fmt.Sprintf("$%d", index)
	}
	return "?"
}

func (s *sqlStructuredStore) placeholders(count int) string {
	parts := make([]string, 0, count)
	for i := 1; i <= count; i++ {
		parts = append(parts, s.placeholder(i))
	}
	return strings.Join(parts, ", ")
}

func structuredStateMarkerPayload() []byte {
	raw, err := json.Marshal(structuredStateMarker{
		Storage: structuredStateStorage,
		Version: structuredStateVersion,
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func isStructuredStateMarker(raw []byte) bool {
	var marker structuredStateMarker
	if err := json.Unmarshal(raw, &marker); err != nil {
		return false
	}
	return marker.Storage == structuredStateStorage
}

func assignJSON(target any, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

func decodeJSONValue(value any, target any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

func decodeJSONString(raw string, target any) error {
	if strings.TrimSpace(raw) == "" {
		raw = "null"
	}
	return json.Unmarshal([]byte(raw), target)
}

func formatStoredTime(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339Nano)
}

func parseStoredTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err == nil {
		return ts, nil
	}
	return time.Parse(time.RFC3339, raw)
}

func nonNilStringSlice(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

func nonNilInt64Slice(items []int64) []int64 {
	if items == nil {
		return []int64{}
	}
	return items
}

func nonNilStringMap(items map[string]string) map[string]string {
	if items == nil {
		return map[string]string{}
	}
	return items
}

func nonNilSubscriptionUsers(items map[string]storedUserSubscription) map[string]storedUserSubscription {
	if items == nil {
		return map[string]storedUserSubscription{}
	}
	return items
}

func rollbackTx(tx *sql.Tx) {
	if tx != nil {
		_ = tx.Rollback()
	}
}
