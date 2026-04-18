package audit

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"v2-plane/internal/config"
)

type sqlAuditStore struct {
	db      *sql.DB
	dialect string
}

func newSQLAuditStore(db *sql.DB, driver string) (*sqlAuditStore, error) {
	store := &sqlAuditStore{
		db:      db,
		dialect: normalizeAuditDialect(driver),
	}
	if err := store.ensureSchema(context.Background()); err != nil {
		return nil, err
	}
	return store, nil
}

func normalizeAuditDialect(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "postgres", "postgresql":
		return "postgres"
	default:
		return "sqlite"
	}
}

func (s *sqlAuditStore) ensureSchema(ctx context.Context) error {
	for _, stmt := range s.schemaStatements() {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlAuditStore) schemaStatements() []string {
	idColumn := "INTEGER PRIMARY KEY AUTOINCREMENT"
	if s.dialect == "postgres" {
		idColumn = "BIGSERIAL PRIMARY KEY"
	}
	return []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS audit_logs (
			id %s,
			time_text TEXT NOT NULL,
			event_type TEXT NOT NULL,
			result TEXT NOT NULL,
			message TEXT NOT NULL
		)`, idColumn),
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs(time_text DESC)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS audit_traffic_records (
			id %s,
			time_text TEXT NOT NULL,
			user_email TEXT NOT NULL,
			node_name TEXT NOT NULL,
			upload_mb DOUBLE PRECISION NOT NULL,
			download_mb DOUBLE PRECISION NOT NULL,
			request_count INTEGER NOT NULL,
			source_ip TEXT NOT NULL,
			location TEXT NOT NULL
		)`, idColumn),
		`CREATE INDEX IF NOT EXISTS idx_audit_traffic_time ON audit_traffic_records(time_text DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_traffic_user_time ON audit_traffic_records(user_email, time_text DESC)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS audit_traffic_counters (
			counter_key TEXT PRIMARY KEY,
			node_name TEXT NOT NULL,
			user_email TEXT NOT NULL,
			upload_mb DOUBLE PRECISION NOT NULL,
			download_mb DOUBLE PRECISION NOT NULL,
			updated_at TEXT NOT NULL
		)`),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS audit_online_sessions (
			id %s,
			time_text TEXT NOT NULL,
			user_email TEXT NOT NULL,
			node_name TEXT NOT NULL,
			source_ip TEXT NOT NULL,
			last_seen_at TEXT NOT NULL,
			location TEXT NOT NULL
		)`, idColumn),
		`CREATE INDEX IF NOT EXISTS idx_audit_online_time ON audit_online_sessions(time_text DESC)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS audit_node_events (
			id %s,
			time_text TEXT NOT NULL,
			node_name TEXT NOT NULL,
			level TEXT NOT NULL,
			event_type TEXT NOT NULL,
			message TEXT NOT NULL,
			detail TEXT NOT NULL
		)`, idColumn),
		`CREATE INDEX IF NOT EXISTS idx_audit_node_events_time ON audit_node_events(time_text DESC)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS audit_access_records (
			id %s,
			time_text TEXT NOT NULL,
			user_email TEXT NOT NULL,
			node_name TEXT NOT NULL,
			source_ip TEXT NOT NULL,
			target TEXT NOT NULL,
			target_host TEXT NOT NULL,
			target_ip TEXT NOT NULL,
			target_port TEXT NOT NULL,
			network TEXT NOT NULL,
			status TEXT NOT NULL,
			detour TEXT NOT NULL
		)`, idColumn),
		`CREATE INDEX IF NOT EXISTS idx_audit_access_time ON audit_access_records(time_text DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_access_user_time ON audit_access_records(user_email, time_text DESC)`,
	}
}

func (s *sqlAuditStore) ApplyRetention(cfg config.AuditConfig, now time.Time) error {
	rules := []struct {
		table string
		days  int
	}{
		{table: "audit_logs", days: cfg.LogRetentionDays},
		{table: "audit_traffic_records", days: cfg.TrafficRetentionDays},
		{table: "audit_online_sessions", days: cfg.OnlineSessionRetentionDays},
		{table: "audit_node_events", days: cfg.NodeEventRetentionDays},
		{table: "audit_access_records", days: cfg.AccessRetentionDays},
	}

	for _, rule := range rules {
		if rule.days <= 0 {
			continue
		}
		cutoff := formatAuditTime(now.AddDate(0, 0, -rule.days))
		query := fmt.Sprintf("DELETE FROM %s WHERE time_text < %s", rule.table, s.placeholder(1))
		if _, err := s.db.ExecContext(context.Background(), query, cutoff); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlAuditStore) bootstrapFromService(service *Service) error {
	ctx := context.Background()
	if err := s.bootstrapLogs(ctx, service.logs); err != nil {
		return err
	}
	if err := s.bootstrapTraffic(ctx, service.traffic); err != nil {
		return err
	}
	if err := s.bootstrapTrafficCounters(ctx, service.trafficTotals); err != nil {
		return err
	}
	if err := s.bootstrapOnlineSessions(ctx, service.onlineIPs); err != nil {
		return err
	}
	if err := s.bootstrapNodeEvents(ctx, service.nodeAudit); err != nil {
		return err
	}
	if err := s.bootstrapAccessRecords(ctx, service.accessRecords); err != nil {
		return err
	}
	return nil
}

func (s *sqlAuditStore) bootstrapLogs(ctx context.Context, rows []Log) error {
	empty, err := s.tableEmpty(ctx, "audit_logs")
	if err != nil || !empty {
		return err
	}
	for _, row := range rows {
		if err := s.appendLog(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlAuditStore) bootstrapTraffic(ctx context.Context, rows []TrafficRecord) error {
	empty, err := s.tableEmpty(ctx, "audit_traffic_records")
	if err != nil || !empty {
		return err
	}
	return s.AppendTrafficBatch(rows)
}

func (s *sqlAuditStore) bootstrapTrafficCounters(ctx context.Context, counters map[string]TrafficCounterSnapshot) error {
	empty, err := s.tableEmpty(ctx, "audit_traffic_counters")
	if err != nil || !empty {
		return err
	}
	if len(counters) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollbackOnError(tx)
	for key, counter := range counters {
		nodeName, email := splitTrafficCounterKey(key)
		if err := s.upsertTrafficCounter(ctx, tx, key, nodeName, email, counter); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *sqlAuditStore) bootstrapOnlineSessions(ctx context.Context, rows []OnlineSession) error {
	empty, err := s.tableEmpty(ctx, "audit_online_sessions")
	if err != nil || !empty {
		return err
	}
	return s.AppendOnlineSessions(rows)
}

func (s *sqlAuditStore) bootstrapNodeEvents(ctx context.Context, rows []NodeAuditEvent) error {
	empty, err := s.tableEmpty(ctx, "audit_node_events")
	if err != nil || !empty {
		return err
	}
	return s.AppendNodeAuditEvents(rows)
}

func (s *sqlAuditStore) bootstrapAccessRecords(ctx context.Context, rows []AccessRecord) error {
	empty, err := s.tableEmpty(ctx, "audit_access_records")
	if err != nil || !empty {
		return err
	}
	return s.AppendAccessRecords(rows)
}

func (s *sqlAuditStore) tableEmpty(ctx context.Context, table string) (bool, error) {
	row := s.db.QueryRowContext(ctx, fmt.Sprintf("SELECT COUNT(1) FROM %s", table))
	var count int
	if err := row.Scan(&count); err != nil {
		return false, err
	}
	return count == 0, nil
}

func (s *sqlAuditStore) ListLogs() ([]Log, error) {
	query := `SELECT time_text, event_type, result, message FROM audit_logs ORDER BY time_text DESC, id DESC`
	rows, err := s.db.QueryContext(context.Background(), query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Log, 0)
	for rows.Next() {
		var row Log
		if err := rows.Scan(&row.Time, &row.EventType, &row.Result, &row.Message); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *sqlAuditStore) RecentLogsForUser(email string, limit int) ([]Log, error) {
	query := `SELECT time_text, event_type, result, message FROM audit_logs`
	args := make([]any, 0, 2)
	if trimmed := strings.ToLower(strings.TrimSpace(email)); trimmed != "" {
		query += " WHERE lower(message) LIKE " + s.placeholder(len(args)+1)
		args = append(args, "%"+trimmed+"%")
	}
	query += " ORDER BY time_text DESC, id DESC"
	if limit > 0 {
		query += " LIMIT " + s.placeholder(len(args)+1)
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Log, 0)
	for rows.Next() {
		var row Log
		if err := rows.Scan(&row.Time, &row.EventType, &row.Result, &row.Message); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *sqlAuditStore) AppendLog(eventType, result, message string) error {
	return s.appendLog(context.Background(), Log{
		Time:      timeNowString(),
		EventType: eventType,
		Result:    result,
		Message:   message,
	})
}

func (s *sqlAuditStore) appendLog(ctx context.Context, row Log) error {
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO audit_logs (time_text, event_type, result, message) VALUES (`+
			s.placeholder(1)+`, `+s.placeholder(2)+`, `+s.placeholder(3)+`, `+s.placeholder(4)+`)`,
		row.Time,
		row.EventType,
		row.Result,
		row.Message,
	)
	return err
}

func (s *sqlAuditStore) AppendTrafficBatch(records []TrafficRecord) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer rollbackOnError(tx)
	for _, row := range records {
		if err := s.insertTrafficRecord(context.Background(), tx, row); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *sqlAuditStore) AppendCumulativeTrafficBatch(records []TrafficRecord) ([]TrafficRecord, float64, error) {
	if len(records) == 0 {
		return nil, 0, nil
	}
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer rollbackOnError(tx)

	deltas := make([]TrafficRecord, 0, len(records))
	var totalMB float64
	for _, row := range records {
		key := trafficCounterKey(row.NodeName, row.UserEmail)
		previous, ok, err := s.loadTrafficCounter(ctx, tx, key)
		if err != nil {
			return nil, 0, err
		}

		deltaUpload := row.UploadMB
		deltaDownload := row.DownloadMB
		if ok {
			deltaUpload = row.UploadMB - previous.UploadMB
			deltaDownload = row.DownloadMB - previous.DownloadMB
			if deltaUpload < 0 {
				deltaUpload = row.UploadMB
			}
			if deltaDownload < 0 {
				deltaDownload = row.DownloadMB
			}
		}

		if err := s.upsertTrafficCounter(ctx, tx, key, row.NodeName, row.UserEmail, TrafficCounterSnapshot{
			UploadMB:   row.UploadMB,
			DownloadMB: row.DownloadMB,
		}); err != nil {
			return nil, 0, err
		}

		if deltaUpload == 0 && deltaDownload == 0 {
			continue
		}

		deltaRow := row
		deltaRow.UploadMB = deltaUpload
		deltaRow.DownloadMB = deltaDownload
		if err := s.insertTrafficRecord(ctx, tx, deltaRow); err != nil {
			return nil, 0, err
		}
		deltas = append(deltas, deltaRow)
		totalMB += deltaUpload + deltaDownload
	}

	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return deltas, totalMB, nil
}

func (s *sqlAuditStore) insertTrafficRecord(ctx context.Context, exec sqlExecutor, row TrafficRecord) error {
	_, err := exec.ExecContext(
		ctx,
		`INSERT INTO audit_traffic_records (time_text, user_email, node_name, upload_mb, download_mb, request_count, source_ip, location) VALUES (`+
			s.placeholder(1)+`, `+s.placeholder(2)+`, `+s.placeholder(3)+`, `+s.placeholder(4)+`, `+s.placeholder(5)+`, `+s.placeholder(6)+`, `+s.placeholder(7)+`, `+s.placeholder(8)+`)`,
		row.Time,
		row.UserEmail,
		row.NodeName,
		row.UploadMB,
		row.DownloadMB,
		row.RequestCount,
		row.SourceIP,
		row.Location,
	)
	return err
}

func (s *sqlAuditStore) loadTrafficCounter(ctx context.Context, exec sqlQueryExecutor, key string) (TrafficCounterSnapshot, bool, error) {
	query := `SELECT upload_mb, download_mb FROM audit_traffic_counters WHERE counter_key = ` + s.placeholder(1)
	var snapshot TrafficCounterSnapshot
	err := exec.QueryRowContext(ctx, query, key).Scan(&snapshot.UploadMB, &snapshot.DownloadMB)
	if err == sql.ErrNoRows {
		return TrafficCounterSnapshot{}, false, nil
	}
	if err != nil {
		return TrafficCounterSnapshot{}, false, err
	}
	return snapshot, true, nil
}

func (s *sqlAuditStore) upsertTrafficCounter(ctx context.Context, exec sqlExecutor, key, nodeName, userEmail string, counter TrafficCounterSnapshot) error {
	query := `INSERT INTO audit_traffic_counters (counter_key, node_name, user_email, upload_mb, download_mb, updated_at) VALUES (` +
		s.placeholder(1) + `, ` + s.placeholder(2) + `, ` + s.placeholder(3) + `, ` + s.placeholder(4) + `, ` + s.placeholder(5) + `, ` + s.placeholder(6) + `) ` +
		s.upsertTrafficCounterClause()
	_, err := exec.ExecContext(ctx, query, key, nodeName, userEmail, counter.UploadMB, counter.DownloadMB, timeNowString())
	return err
}

func (s *sqlAuditStore) upsertTrafficCounterClause() string {
	if s.dialect == "postgres" {
		return `ON CONFLICT (counter_key) DO UPDATE SET node_name = EXCLUDED.node_name, user_email = EXCLUDED.user_email, upload_mb = EXCLUDED.upload_mb, download_mb = EXCLUDED.download_mb, updated_at = EXCLUDED.updated_at`
	}
	return `ON CONFLICT(counter_key) DO UPDATE SET node_name = excluded.node_name, user_email = excluded.user_email, upload_mb = excluded.upload_mb, download_mb = excluded.download_mb, updated_at = excluded.updated_at`
}

func (s *sqlAuditStore) AppendOnlineSessions(rows []OnlineSession) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer rollbackOnError(tx)
	for _, row := range rows {
		if err := s.insertOnlineSession(context.Background(), tx, row); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *sqlAuditStore) insertOnlineSession(ctx context.Context, exec sqlExecutor, row OnlineSession) error {
	_, err := exec.ExecContext(
		ctx,
		`INSERT INTO audit_online_sessions (time_text, user_email, node_name, source_ip, last_seen_at, location) VALUES (`+
			s.placeholder(1)+`, `+s.placeholder(2)+`, `+s.placeholder(3)+`, `+s.placeholder(4)+`, `+s.placeholder(5)+`, `+s.placeholder(6)+`)`,
		row.Time, row.UserEmail, row.NodeName, row.SourceIP, row.LastSeenAt, row.Location,
	)
	return err
}

func (s *sqlAuditStore) AppendNodeAuditEvents(rows []NodeAuditEvent) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer rollbackOnError(tx)
	for _, row := range rows {
		if err := s.insertNodeEvent(context.Background(), tx, row); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *sqlAuditStore) insertNodeEvent(ctx context.Context, exec sqlExecutor, row NodeAuditEvent) error {
	_, err := exec.ExecContext(
		ctx,
		`INSERT INTO audit_node_events (time_text, node_name, level, event_type, message, detail) VALUES (`+
			s.placeholder(1)+`, `+s.placeholder(2)+`, `+s.placeholder(3)+`, `+s.placeholder(4)+`, `+s.placeholder(5)+`, `+s.placeholder(6)+`)`,
		row.Time, row.NodeName, row.Level, row.EventType, row.Message, row.Detail,
	)
	return err
}

func (s *sqlAuditStore) AppendAccessRecords(rows []AccessRecord) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer rollbackOnError(tx)
	for _, row := range rows {
		normalizeAccessRecord(&row)
		if err := s.insertAccessRecord(context.Background(), tx, row); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *sqlAuditStore) insertAccessRecord(ctx context.Context, exec sqlExecutor, row AccessRecord) error {
	_, err := exec.ExecContext(
		ctx,
		`INSERT INTO audit_access_records (time_text, user_email, node_name, source_ip, target, target_host, target_ip, target_port, network, status, detour) VALUES (`+
			s.placeholder(1)+`, `+s.placeholder(2)+`, `+s.placeholder(3)+`, `+s.placeholder(4)+`, `+s.placeholder(5)+`, `+s.placeholder(6)+`, `+s.placeholder(7)+`, `+s.placeholder(8)+`, `+s.placeholder(9)+`, `+s.placeholder(10)+`, `+s.placeholder(11)+`)`,
		row.Time, row.UserEmail, row.NodeName, row.SourceIP, row.Target, row.TargetHost, row.TargetIP, row.TargetPort, row.Network, row.Status, row.Detour,
	)
	return err
}

func (s *sqlAuditStore) RecentOnlineSessions(limit int) ([]OnlineSession, error) {
	query := `SELECT time_text, user_email, node_name, source_ip, last_seen_at, location FROM audit_online_sessions ORDER BY time_text DESC, id DESC`
	args := []any{}
	if limit > 0 {
		query += " LIMIT " + s.placeholder(1)
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OnlineSession, 0)
	for rows.Next() {
		var row OnlineSession
		if err := rows.Scan(&row.Time, &row.UserEmail, &row.NodeName, &row.SourceIP, &row.LastSeenAt, &row.Location); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *sqlAuditStore) RecentNodeAudit(limit int) ([]NodeAuditEvent, error) {
	query := `SELECT time_text, node_name, level, event_type, message, detail FROM audit_node_events ORDER BY time_text DESC, id DESC`
	args := []any{}
	if limit > 0 {
		query += " LIMIT " + s.placeholder(1)
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NodeAuditEvent, 0)
	for rows.Next() {
		var row NodeAuditEvent
		if err := rows.Scan(&row.Time, &row.NodeName, &row.Level, &row.EventType, &row.Message, &row.Detail); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *sqlAuditStore) TrafficRecords(email string, start, end time.Time, limit int) ([]TrafficRecord, error) {
	query := `SELECT time_text, user_email, node_name, upload_mb, download_mb, request_count, source_ip, location FROM audit_traffic_records`
	clauses := make([]string, 0, 3)
	args := make([]any, 0, 4)
	if trimmed := strings.ToLower(strings.TrimSpace(email)); trimmed != "" {
		clauses = append(clauses, "lower(user_email) = "+s.placeholder(len(args)+1))
		args = append(args, trimmed)
	}
	if !start.IsZero() {
		clauses = append(clauses, "time_text >= "+s.placeholder(len(args)+1))
		args = append(args, formatAuditTime(start))
	}
	if !end.IsZero() {
		clauses = append(clauses, "time_text < "+s.placeholder(len(args)+1))
		args = append(args, formatAuditTime(end))
	}
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY time_text DESC, id DESC"
	if limit > 0 {
		query += " LIMIT " + s.placeholder(len(args)+1)
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TrafficRecord, 0)
	for rows.Next() {
		var row TrafficRecord
		if err := rows.Scan(&row.Time, &row.UserEmail, &row.NodeName, &row.UploadMB, &row.DownloadMB, &row.RequestCount, &row.SourceIP, &row.Location); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func (s *sqlAuditStore) AccessRecords(email string, start, end time.Time, targetKind string, limit int) ([]AccessRecord, error) {
	query := `SELECT time_text, user_email, node_name, source_ip, target, target_host, target_ip, target_port, network, status, detour FROM audit_access_records`
	clauses := make([]string, 0, 3)
	args := make([]any, 0, 4)
	if trimmed := strings.ToLower(strings.TrimSpace(email)); trimmed != "" {
		clauses = append(clauses, "lower(user_email) = "+s.placeholder(len(args)+1))
		args = append(args, trimmed)
	}
	if !start.IsZero() {
		clauses = append(clauses, "time_text >= "+s.placeholder(len(args)+1))
		args = append(args, formatAuditTime(start))
	}
	if !end.IsZero() {
		clauses = append(clauses, "time_text < "+s.placeholder(len(args)+1))
		args = append(args, formatAuditTime(end))
	}
	if len(clauses) > 0 {
		query += " WHERE " + strings.Join(clauses, " AND ")
	}
	query += " ORDER BY time_text DESC, id DESC"
	rows, err := s.db.QueryContext(context.Background(), query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AccessRecord, 0)
	for rows.Next() {
		var row AccessRecord
		if err := rows.Scan(&row.Time, &row.UserEmail, &row.NodeName, &row.SourceIP, &row.Target, &row.TargetHost, &row.TargetIP, &row.TargetPort, &row.Network, &row.Status, &row.Detour); err != nil {
			return nil, err
		}
		normalizeAccessRecord(&row)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return filterAccessRecords(out, email, start, end, targetKind, limit), nil
}

func (s *sqlAuditStore) placeholder(index int) string {
	if s.dialect == "postgres" {
		return fmt.Sprintf("$%d", index)
	}
	return "?"
}

func splitTrafficCounterKey(key string) (string, string) {
	parts := strings.SplitN(key, "|", 2)
	if len(parts) != 2 {
		return key, ""
	}
	return parts[0], parts[1]
}

func formatAuditTime(value time.Time) string {
	return value.Format("2006-01-02 15:04:05")
}

func timeNowString() string {
	return formatAuditTime(time.Now())
}

func rollbackOnError(tx *sql.Tx) {
	_ = tx.Rollback()
}

type sqlExecutor interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

type sqlQueryExecutor interface {
	sqlExecutor
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}
