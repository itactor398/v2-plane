package audit

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"v2-plane/internal/config"

	_ "modernc.org/sqlite"
)

func TestTrafficRecordsFilterByUserAndTime(t *testing.T) {
	svc := &Service{
		traffic: []TrafficRecord{
			{Time: "2026-04-17 09:00:00", UserEmail: "alice@company.com", NodeName: "Node-A", UploadMB: 10, DownloadMB: 20, RequestCount: 30},
			{Time: "2026-04-16 12:00:00", UserEmail: "admin@local", NodeName: "Node-B", UploadMB: 5, DownloadMB: 10, RequestCount: 12},
			{Time: "2026-04-15 08:00:00", UserEmail: "alice@company.com", NodeName: "Node-C", UploadMB: 3, DownloadMB: 7, RequestCount: 9},
		},
		accessRecords: []AccessRecord{
			{Time: "2026-04-17 09:05:00", UserEmail: "alice@company.com", TargetHost: "chat.openai.com", NodeName: "Node-A"},
			{Time: "2026-04-17 09:06:00", UserEmail: "alice@company.com", TargetHost: "docs.example.com", NodeName: "Node-A"},
			{Time: "2026-04-17 09:07:00", UserEmail: "alice@company.com", TargetHost: "chat.openai.com", NodeName: "Node-A"},
			{Time: "2026-04-17 09:08:00", UserEmail: "alice@company.com", TargetIP: "8.8.8.8", Target: "udp:8.8.8.8:53", NodeName: "Node-A"},
			{Time: "2026-04-16 12:05:00", UserEmail: "admin@local", TargetHost: "intra.example.com", NodeName: "Node-B"},
		},
	}

	start := time.Date(2026, 4, 16, 0, 0, 0, 0, time.Local)
	end := time.Date(2026, 4, 18, 0, 0, 0, 0, time.Local)

	traffic := svc.TrafficRecords("alice@company.com", start, end, 0)
	if len(traffic) != 1 {
		t.Fatalf("expected 1 filtered traffic record, got %d", len(traffic))
	}
	if traffic[0].NodeName != "Node-A" {
		t.Fatalf("expected newest alice record from Node-A, got %s", traffic[0].NodeName)
	}

	access := svc.AccessRecords("alice@company.com", start, end, "", 0)
	if len(access) != 4 {
		t.Fatalf("expected 4 filtered access records, got %d", len(access))
	}
	domainOnly := svc.AccessRecords("alice@company.com", start, end, "domain", 0)
	if len(domainOnly) != 3 {
		t.Fatalf("expected 3 domain access records, got %d", len(domainOnly))
	}
	ipOnly := svc.AccessRecords("alice@company.com", start, end, "ip", 0)
	if len(ipOnly) != 1 {
		t.Fatalf("expected 1 ip access record, got %d", len(ipOnly))
	}
	if ipOnly[0].TargetIP != "8.8.8.8" {
		t.Fatalf("expected ip-only filter to keep 8.8.8.8, got %+v", ipOnly[0])
	}

	summary := svc.UserActivity("alice@company.com", start, end)
	if summary.UploadMB != 10 || summary.DownloadMB != 20 {
		t.Fatalf("unexpected upload/download summary: %+v", summary)
	}
	if summary.TotalMB != 30 {
		t.Fatalf("expected total 30 MB, got %.0f", summary.TotalMB)
	}
	if summary.RequestCount != 30 {
		t.Fatalf("expected 30 requests, got %d", summary.RequestCount)
	}
	if summary.ActiveNodes != 1 {
		t.Fatalf("expected 1 active node, got %d", summary.ActiveNodes)
	}
	if summary.AccessRecords != 4 {
		t.Fatalf("expected 4 access records, got %d", summary.AccessRecords)
	}
	if summary.TargetHosts != 3 {
		t.Fatalf("expected 3 unique targets, got %d", summary.TargetHosts)
	}
}

func TestAppendCumulativeTrafficBatchUsesDelta(t *testing.T) {
	svc := &Service{
		trafficTotals: map[string]TrafficCounterSnapshot{},
	}

	first, total := svc.AppendCumulativeTrafficBatch([]TrafficRecord{{
		Time:       "2026-04-17 10:00:00",
		UserEmail:  "alice@company.com",
		NodeName:   "Node-A",
		UploadMB:   10,
		DownloadMB: 20,
	}})
	if len(first) != 1 || total != 30 {
		t.Fatalf("expected first cumulative report to append 30 MB, got rows=%d total=%.0f", len(first), total)
	}

	second, total := svc.AppendCumulativeTrafficBatch([]TrafficRecord{{
		Time:       "2026-04-17 10:05:00",
		UserEmail:  "alice@company.com",
		NodeName:   "Node-A",
		UploadMB:   10,
		DownloadMB: 20,
	}})
	if len(second) != 0 || total != 0 {
		t.Fatalf("expected repeated cumulative report to append no delta, got rows=%d total=%.0f", len(second), total)
	}

	third, total := svc.AppendCumulativeTrafficBatch([]TrafficRecord{{
		Time:       "2026-04-17 10:10:00",
		UserEmail:  "alice@company.com",
		NodeName:   "Node-A",
		UploadMB:   18,
		DownloadMB: 29,
	}})
	if len(third) != 1 {
		t.Fatalf("expected increased cumulative report to append one row, got %d", len(third))
	}
	if third[0].UploadMB != 8 || third[0].DownloadMB != 9 || total != 17 {
		t.Fatalf("unexpected delta for increased cumulative report: %+v total=%.0f", third[0], total)
	}

	reset, total := svc.AppendCumulativeTrafficBatch([]TrafficRecord{{
		Time:       "2026-04-17 10:15:00",
		UserEmail:  "alice@company.com",
		NodeName:   "Node-A",
		UploadMB:   3,
		DownloadMB: 4,
	}})
	if len(reset) != 1 {
		t.Fatalf("expected reset cumulative report to append one row, got %d", len(reset))
	}
	if reset[0].UploadMB != 3 || reset[0].DownloadMB != 4 || total != 7 {
		t.Fatalf("unexpected delta for reset cumulative report: %+v total=%.0f", reset[0], total)
	}
}

func TestStructuredAuditServicePersistsRecordsAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "control-plane.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	svc, err := NewServiceWithDB(db, "sqlite", config.Default().Audit, true)
	if err != nil {
		t.Fatalf("new structured audit service: %v", err)
	}

	logCountBefore := len(svc.List())
	trafficCountBefore := len(svc.RecentTraffic(0))
	accessCountBefore := len(svc.RecentAccessRecords(0))

	svc.Append("settings.save", "success", "admin@local saved audit settings")
	_, totalMB := svc.AppendCumulativeTrafficBatch([]TrafficRecord{{
		Time:         "2026-04-18 12:00:00",
		UserEmail:    "alice@company.com",
		NodeName:     "Node-Z",
		UploadMB:     10,
		DownloadMB:   15,
		RequestCount: 1,
		SourceIP:     "1.1.1.1",
		Location:     "Tokyo",
	}})
	if totalMB != 25 {
		t.Fatalf("expected 25 MB total, got %.0f", totalMB)
	}
	svc.AppendAccessRecords([]AccessRecord{{
		Time:       "2026-04-18 12:01:00",
		UserEmail:  "alice@company.com",
		NodeName:   "Node-Z",
		SourceIP:   "1.1.1.1",
		Target:     "tcp:chat.openai.com:443",
		TargetHost: "chat.openai.com",
		TargetPort: "443",
		Network:    "tcp",
		Status:     "accepted",
		Detour:     "direct",
	}})

	restarted, err := NewServiceWithDB(db, "sqlite", config.Default().Audit, true)
	if err != nil {
		t.Fatalf("restart structured audit service: %v", err)
	}

	if got := len(restarted.List()); got != logCountBefore+1 {
		t.Fatalf("expected %d logs after restart, got %d", logCountBefore+1, got)
	}
	if got := len(restarted.RecentTraffic(0)); got != trafficCountBefore+1 {
		t.Fatalf("expected %d traffic rows after restart, got %d", trafficCountBefore+1, got)
	}
	if got := len(restarted.RecentAccessRecords(0)); got != accessCountBefore+1 {
		t.Fatalf("expected %d access rows after restart, got %d", accessCountBefore+1, got)
	}
}

func TestStructuredAuditServiceRetentionDeletesExpiredRows(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "control-plane.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	cfg := config.Default().Audit
	cfg.LogRetentionDays = 30
	cfg.TrafficRetentionDays = 7
	cfg.OnlineSessionRetentionDays = 3
	cfg.NodeEventRetentionDays = 14
	cfg.AccessRetentionDays = 2

	svc, err := NewServiceWithDB(db, "sqlite", cfg, true)
	if err != nil {
		t.Fatalf("new structured audit service: %v", err)
	}

	now := time.Now()
	oldLog := formatAuditTime(now.AddDate(0, 0, -45))
	oldTraffic := formatAuditTime(now.AddDate(0, 0, -10))
	oldSession := formatAuditTime(now.AddDate(0, 0, -5))
	oldNodeEvent := formatAuditTime(now.AddDate(0, 0, -20))
	oldAccess := formatAuditTime(now.AddDate(0, 0, -4))

	_, err = db.ExecContext(context.Background(), `INSERT INTO audit_logs (time_text, event_type, result, message) VALUES (?, ?, ?, ?)`, oldLog, "settings.save", "success", "old log")
	if err != nil {
		t.Fatalf("seed old log: %v", err)
	}
	_, err = db.ExecContext(context.Background(), `INSERT INTO audit_traffic_records (time_text, user_email, node_name, upload_mb, download_mb, request_count, source_ip, location) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, oldTraffic, "alice@company.com", "Node-Old", 1, 2, 1, "1.1.1.1", "Tokyo")
	if err != nil {
		t.Fatalf("seed old traffic: %v", err)
	}
	_, err = db.ExecContext(context.Background(), `INSERT INTO audit_online_sessions (time_text, user_email, node_name, source_ip, last_seen_at, location) VALUES (?, ?, ?, ?, ?, ?)`, oldSession, "alice@company.com", "Node-Old", "1.1.1.1", oldSession, "Tokyo")
	if err != nil {
		t.Fatalf("seed old session: %v", err)
	}
	_, err = db.ExecContext(context.Background(), `INSERT INTO audit_node_events (time_text, node_name, level, event_type, message, detail) VALUES (?, ?, ?, ?, ?, ?)`, oldNodeEvent, "Node-Old", "info", "runtime.reload", "old event", "detail")
	if err != nil {
		t.Fatalf("seed old node event: %v", err)
	}
	_, err = db.ExecContext(context.Background(), `INSERT INTO audit_access_records (time_text, user_email, node_name, source_ip, target, target_host, target_ip, target_port, network, status, detour) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, oldAccess, "alice@company.com", "Node-Old", "1.1.1.1", "tcp:old.example.com:443", "old.example.com", "", "443", "tcp", "accepted", "direct")
	if err != nil {
		t.Fatalf("seed old access: %v", err)
	}

	svc.UpdateConfig(cfg)

	if logs := svc.List(); containsAuditLogMessage(logs, "old log") {
		t.Fatalf("expected old management log to be deleted, got %+v", logs)
	}
	if traffic := svc.RecentTraffic(0); containsTrafficNode(traffic, "Node-Old") {
		t.Fatalf("expected old traffic record to be deleted, got %+v", traffic)
	}
	if sessions := svc.RecentOnlineSessions(0); containsOnlineSessionNode(sessions, "Node-Old") {
		t.Fatalf("expected old online session to be deleted, got %+v", sessions)
	}
	if events := svc.RecentNodeAudit(0); containsNodeEventNode(events, "Node-Old") {
		t.Fatalf("expected old node event to be deleted, got %+v", events)
	}
	if access := svc.RecentAccessRecords(0); containsAccessNode(access, "Node-Old") {
		t.Fatalf("expected old access record to be deleted, got %+v", access)
	}
}

func containsAuditLogMessage(rows []Log, message string) bool {
	for _, row := range rows {
		if row.Message == message {
			return true
		}
	}
	return false
}

func containsTrafficNode(rows []TrafficRecord, nodeName string) bool {
	for _, row := range rows {
		if row.NodeName == nodeName {
			return true
		}
	}
	return false
}

func containsOnlineSessionNode(rows []OnlineSession, nodeName string) bool {
	for _, row := range rows {
		if row.NodeName == nodeName {
			return true
		}
	}
	return false
}

func containsNodeEventNode(rows []NodeAuditEvent, nodeName string) bool {
	for _, row := range rows {
		if row.NodeName == nodeName {
			return true
		}
	}
	return false
}

func containsAccessNode(rows []AccessRecord, nodeName string) bool {
	for _, row := range rows {
		if row.NodeName == nodeName {
			return true
		}
	}
	return false
}
