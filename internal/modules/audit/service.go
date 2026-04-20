package audit

import (
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"v2-plane/internal/config"
)

type Log struct {
	Time      string
	EventType string
	Result    string
	Message   string
}

type TrafficRecord struct {
	Time         string  `json:"time"`
	UserEmail    string  `json:"user_email"`
	NodeName     string  `json:"node_name"`
	UploadMB     float64 `json:"upload_mb"`
	DownloadMB   float64 `json:"download_mb"`
	RequestCount int     `json:"request_count"`
	SourceIP     string  `json:"source_ip"`
	Location     string  `json:"location"`
}

type TrafficSummary struct {
	TodayMB      float64
	HistoryMB    float64
	TotalMB      float64
	ActiveNodes  int
	RequestCount int
}

type Overview struct {
	TodayMB      float64
	HistoryMB    float64
	TotalMB      float64
	ActiveUsers  int
	ActiveNodes  int
	RequestCount int
}

type UserActivitySummary struct {
	UploadMB      float64
	DownloadMB    float64
	TotalMB       float64
	RequestCount  int
	ActiveNodes   int
	AccessRecords int
	TargetHosts   int
}

type TrafficSummaryRow struct {
	NodeName     string
	TotalMB      float64
	RequestCount int
	ActiveUsers  int
}

type OnlineSession struct {
	Time       string `json:"time"`
	UserEmail  string `json:"user_email"`
	NodeName   string `json:"node_name"`
	SourceIP   string `json:"source_ip"`
	LastSeenAt string `json:"last_seen_at"`
	Location   string `json:"location"`
}

type NodeAuditEvent struct {
	Time      string `json:"time"`
	NodeName  string `json:"node_name"`
	Level     string `json:"level"`
	EventType string `json:"event_type"`
	Message   string `json:"message"`
	Detail    string `json:"detail"`
}

type AccessRecord struct {
	Time       string `json:"time"`
	UserEmail  string `json:"user_email"`
	NodeName   string `json:"node_name"`
	SourceIP   string `json:"source_ip"`
	Target     string `json:"target"`
	TargetHost string `json:"target_host"`
	TargetIP   string `json:"target_ip"`
	TargetPort string `json:"target_port"`
	Network    string `json:"network"`
	Status     string `json:"status"`
	Detour     string `json:"detour"`
}

type TrafficCounterSnapshot struct {
	UploadMB   float64 `json:"upload_mb"`
	DownloadMB float64 `json:"download_mb"`
}

type Service struct {
	mu            sync.RWMutex
	cfg           config.AuditConfig
	lastRetention time.Time
	structured    *sqlAuditStore
	logs          []Log
	traffic       []TrafficRecord
	trafficTotals map[string]TrafficCounterSnapshot
	onlineIPs     []OnlineSession
	nodeAudit     []NodeAuditEvent
	accessRecords []AccessRecord
}

func NewService() *Service {
	return newService(config.Default().Audit, true)
}

func newService(cfg config.AuditConfig, seedDemo bool) *Service {
	now := time.Now()
	logs := []Log{}
	traffic := []TrafficRecord{}
	onlineIPs := []OnlineSession{}
	nodeAudit := []NodeAuditEvent{}
	accessRecords := []AccessRecord{}
	if seedDemo {
		logs = []Log{
			{Time: now.Format("2006-01-02 15:04:05"), EventType: "auth.login", Result: "success", Message: "alice@example.com login success"},
			{Time: now.Add(-30 * time.Minute).Format("2006-01-02 15:04:05"), EventType: "permission.rule.create", Result: "success", Message: "admin@local created permission rule Example Access Group"},
			{Time: now.Add(-2 * time.Hour).Format("2006-01-02 15:04:05"), EventType: "subscription.profile.update", Result: "success", Message: "admin@local updated subscription profile 2"},
		}
		traffic = []TrafficRecord{
			{Time: now.Add(-25 * time.Minute).Format("2006-01-02 15:04:05"), UserEmail: "alice@example.com", NodeName: "Tokyo Edge 01", UploadMB: 120, DownloadMB: 860, RequestCount: 1240, SourceIP: "10.0.1.25", Location: "Tokyo"},
			{Time: now.Add(-2 * time.Hour).Format("2006-01-02 15:04:05"), UserEmail: "admin@local", NodeName: "Frankfurt Edge 02", UploadMB: 45, DownloadMB: 210, RequestCount: 320, SourceIP: "10.0.0.8", Location: "Frankfurt"},
			{Time: now.Add(-5 * time.Hour).Format("2006-01-02 15:04:05"), UserEmail: "alice@example.com", NodeName: "Frankfurt Edge 02", UploadMB: 88, DownloadMB: 402, RequestCount: 780, SourceIP: "10.0.1.25", Location: "Frankfurt"},
			{Time: now.Add(-27 * time.Hour).Format("2006-01-02 15:04:05"), UserEmail: "admin@local", NodeName: "Tokyo Edge 01", UploadMB: 33, DownloadMB: 160, RequestCount: 210, SourceIP: "10.0.0.8", Location: "Tokyo"},
		}
		onlineIPs = []OnlineSession{
			{Time: now.Add(-10 * time.Minute).Format("2006-01-02 15:04:05"), UserEmail: "alice@example.com", NodeName: "Tokyo Edge 01", SourceIP: "10.0.1.25", LastSeenAt: now.Add(-2 * time.Minute).Format("2006-01-02 15:04:05"), Location: "Tokyo"},
		}
		nodeAudit = []NodeAuditEvent{
			{Time: now.Add(-1 * time.Minute).Format("2006-01-02 15:04:05"), NodeName: "Tokyo Edge 01", Level: "info", EventType: "runtime.reload", Message: "xray config reloaded", Detail: "sync once completed"},
		}
		accessRecords = []AccessRecord{
			{Time: now.Add(-4 * time.Minute).Format("2006-01-02 15:04:05"), UserEmail: "alice@example.com", NodeName: "Tokyo Edge 01", SourceIP: "10.0.1.25", Target: "tcp:chat.openai.com:443", TargetHost: "chat.openai.com", TargetPort: "443", Network: "tcp", Status: "accepted", Detour: "inbound-main >> direct"},
			{Time: now.Add(-9 * time.Minute).Format("2006-01-02 15:04:05"), UserEmail: "alice@example.com", NodeName: "Frankfurt Edge 02", SourceIP: "10.0.1.25", Target: "udp:8.8.8.8:53", TargetIP: "8.8.8.8", TargetPort: "53", Network: "udp", Status: "accepted", Detour: "inbound-main >> direct"},
		}
	}
	s := &Service{
		cfg:           cfg,
		trafficTotals: map[string]TrafficCounterSnapshot{},
		logs:          logs,
		traffic:       traffic,
		onlineIPs:     onlineIPs,
		nodeAudit:     nodeAudit,
		accessRecords: accessRecords,
	}
	return s
}

func NewServiceWithDB(db *sql.DB, driver string, cfg config.AuditConfig, seedDemo bool) (*Service, error) {
	service := newService(cfg, seedDemo)
	if db == nil {
		return service, nil
	}
	structured, err := newSQLAuditStore(db, driver)
	if err != nil {
		return nil, err
	}
	if err := structured.bootstrapFromService(service); err != nil {
		return nil, err
	}
	service.structured = structured
	if err := service.applyRetentionNow(cfg); err != nil {
		return nil, err
	}
	return service, nil
}

func (s *Service) UpdateConfig(cfg config.AuditConfig) {
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
	if s.structured != nil {
		_ = s.applyRetentionNow(cfg)
	}
}

func (s *Service) List() []Log {
	if s.structured != nil {
		items, err := s.structured.ListLogs()
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Log, len(s.logs))
	copy(out, s.logs)
	return out
}

func (s *Service) RecentLogsForUser(email string, limit int) []Log {
	if s.structured != nil {
		items, err := s.structured.RecentLogsForUser(email, limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Log, 0, limit)
	email = strings.ToLower(strings.TrimSpace(email))
	for _, row := range s.logs {
		if email != "" && !strings.Contains(strings.ToLower(row.Message), email) {
			continue
		}
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (s *Service) Append(eventType, result, message string) {
	if s.structured != nil {
		if err := s.structured.AppendLog(eventType, result, message); err == nil {
			s.maybeApplyRetention()
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append([]Log{{
		Time:      time.Now().Format("2006-01-02 15:04:05"),
		EventType: eventType,
		Result:    result,
		Message:   message,
	}}, s.logs...)
}

func (s *Service) AppendTrafficBatch(records []TrafficRecord) {
	if s.structured != nil {
		if err := s.structured.AppendTrafficBatch(records); err == nil {
			s.maybeApplyRetention()
		}
		return
	}
	if len(records) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.traffic = append(records, s.traffic...)
}

func (s *Service) AppendCumulativeTrafficBatch(records []TrafficRecord) ([]TrafficRecord, float64) {
	if s.structured != nil {
		deltas, total, err := s.structured.AppendCumulativeTrafficBatch(records)
		if err == nil {
			s.maybeApplyRetention()
			return deltas, total
		}
		return nil, 0
	}
	if len(records) == 0 {
		return nil, 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	deltas := make([]TrafficRecord, 0, len(records))
	var totalMB float64
	for _, row := range records {
		key := trafficCounterKey(row.NodeName, row.UserEmail)
		previous, ok := s.trafficTotals[key]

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

		s.trafficTotals[key] = TrafficCounterSnapshot{
			UploadMB:   row.UploadMB,
			DownloadMB: row.DownloadMB,
		}

		if deltaUpload == 0 && deltaDownload == 0 {
			continue
		}

		row.UploadMB = deltaUpload
		row.DownloadMB = deltaDownload
		deltas = append(deltas, row)
		totalMB += deltaUpload + deltaDownload
	}

	if len(deltas) > 0 {
		s.traffic = append(deltas, s.traffic...)
	}
	return deltas, totalMB
}

func (s *Service) AppendOnlineEvent(nodeName string, onlineUsers int) {
	s.Append("node.online", "success", fmt.Sprintf("%s reported %d online users", nodeName, onlineUsers))
}

func (s *Service) AppendOnlineSessions(sessions []OnlineSession) {
	if s.structured != nil {
		if err := s.structured.AppendOnlineSessions(sessions); err == nil {
			s.maybeApplyRetention()
		}
		return
	}
	if len(sessions) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onlineIPs = append(sessions, s.onlineIPs...)
}

func (s *Service) AppendNodeAuditEvents(events []NodeAuditEvent) {
	if s.structured != nil {
		if err := s.structured.AppendNodeAuditEvents(events); err == nil {
			s.maybeApplyRetention()
		}
		return
	}
	if len(events) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodeAudit = append(events, s.nodeAudit...)
}

func (s *Service) AppendAccessRecords(records []AccessRecord) {
	if s.structured != nil {
		if err := s.structured.AppendAccessRecords(records); err == nil {
			s.maybeApplyRetention()
		}
		return
	}
	if len(records) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range records {
		normalizeAccessRecord(&records[i])
	}
	s.accessRecords = append(records, s.accessRecords...)
}

func (s *Service) RecentOnlineSessions(limit int) []OnlineSession {
	if s.structured != nil {
		items, err := s.structured.RecentOnlineSessions(limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.onlineIPs) {
		limit = len(s.onlineIPs)
	}
	out := make([]OnlineSession, limit)
	copy(out, s.onlineIPs[:limit])
	return out
}

func (s *Service) RecentNodeAudit(limit int) []NodeAuditEvent {
	if s.structured != nil {
		items, err := s.structured.RecentNodeAudit(limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.nodeAudit) {
		limit = len(s.nodeAudit)
	}
	out := make([]NodeAuditEvent, limit)
	copy(out, s.nodeAudit[:limit])
	return out
}

func (s *Service) RecentAccessRecords(limit int) []AccessRecord {
	if s.structured != nil {
		items, err := s.structured.AccessRecords("", time.Time{}, time.Time{}, "", limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return filterAccessRecords(s.accessRecords, "", time.Time{}, time.Time{}, "", limit)
}

func (s *Service) RecentTraffic(limit int) []TrafficRecord {
	if s.structured != nil {
		items, err := s.structured.TrafficRecords("", time.Time{}, time.Time{}, limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return filterTrafficRecords(s.traffic, "", time.Time{}, time.Time{}, limit)
}

func (s *Service) RecentTrafficByUser(email string, limit int) []TrafficRecord {
	if s.structured != nil {
		items, err := s.structured.TrafficRecords(email, time.Time{}, time.Time{}, limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return filterTrafficRecords(s.traffic, email, time.Time{}, time.Time{}, limit)
}

func (s *Service) SummaryForUser(email string) TrafficSummary {
	if s.structured != nil {
		rows, err := s.structured.TrafficRecords(email, time.Time{}, time.Time{}, 0)
		if err == nil {
			return summarizeTraffic(rows)
		}
	}
	return summarizeTraffic(s.RecentTrafficByUser(email, 0))
}

func (s *Service) TrafficRecords(email string, start, end time.Time, limit int) []TrafficRecord {
	if s.structured != nil {
		items, err := s.structured.TrafficRecords(email, start, end, limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return filterTrafficRecords(s.traffic, email, start, end, limit)
}

func (s *Service) AccessRecords(email string, start, end time.Time, targetKind string, limit int) []AccessRecord {
	if s.structured != nil {
		items, err := s.structured.AccessRecords(email, start, end, targetKind, limit)
		if err == nil {
			return items
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return filterAccessRecords(s.accessRecords, email, start, end, targetKind, limit)
}

func (s *Service) UserActivity(email string, start, end time.Time) UserActivitySummary {
	if s.structured != nil {
		trafficRows, trafficErr := s.structured.TrafficRecords(email, start, end, 0)
		accessRows, accessErr := s.structured.AccessRecords(email, start, end, "", 0)
		if trafficErr == nil && accessErr == nil {
			return summarizeUserActivity(trafficRows, accessRows)
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	trafficRows := filterTrafficRecords(s.traffic, email, start, end, 0)
	accessRows := filterAccessRecords(s.accessRecords, email, start, end, "", 0)
	return summarizeUserActivity(trafficRows, accessRows)
}

func (s *Service) Overview() Overview {
	if s.structured != nil {
		rows, err := s.structured.TrafficRecords("", time.Time{}, time.Time{}, 0)
		if err == nil {
			return summarizeOverview(rows)
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return summarizeOverview(s.traffic)
}

func (s *Service) NodeTraffic(limit int) []TrafficSummaryRow {
	if s.structured != nil {
		rows, err := s.structured.TrafficRecords("", time.Time{}, time.Time{}, 0)
		if err == nil {
			return summarizeNodeTraffic(rows, limit)
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return summarizeNodeTraffic(s.traffic, limit)
}

func summarizeUserActivity(trafficRows []TrafficRecord, accessRows []AccessRecord) UserActivitySummary {
	summary := UserActivitySummary{
		AccessRecords: len(accessRows),
	}
	activeNodes := map[string]struct{}{}
	for _, row := range trafficRows {
		summary.UploadMB += row.UploadMB
		summary.DownloadMB += row.DownloadMB
		summary.TotalMB += row.UploadMB + row.DownloadMB
		summary.RequestCount += row.RequestCount
		activeNodes[row.NodeName] = struct{}{}
	}
	summary.ActiveNodes = len(activeNodes)

	targetHosts := map[string]struct{}{}
	for _, row := range accessRows {
		target := accessSummaryTarget(row)
		if target != "" {
			targetHosts[target] = struct{}{}
		}
	}
	summary.TargetHosts = len(targetHosts)
	return summary
}

func summarizeOverview(rows []TrafficRecord) Overview {
	summary := summarizeTraffic(rows)
	users := map[string]struct{}{}
	for _, row := range rows {
		users[row.UserEmail] = struct{}{}
	}
	return Overview{
		TodayMB:      summary.TodayMB,
		HistoryMB:    summary.HistoryMB,
		TotalMB:      summary.TotalMB,
		ActiveUsers:  len(users),
		ActiveNodes:  summary.ActiveNodes,
		RequestCount: summary.RequestCount,
	}
}

func summarizeNodeTraffic(rows []TrafficRecord, limit int) []TrafficSummaryRow {
	type aggregate struct {
		TotalMB      float64
		RequestCount int
		Users        map[string]struct{}
	}
	agg := map[string]*aggregate{}
	for _, row := range rows {
		entry := agg[row.NodeName]
		if entry == nil {
			entry = &aggregate{Users: map[string]struct{}{}}
			agg[row.NodeName] = entry
		}
		entry.TotalMB += row.UploadMB + row.DownloadMB
		entry.RequestCount += row.RequestCount
		entry.Users[row.UserEmail] = struct{}{}
	}
	out := make([]TrafficSummaryRow, 0, len(agg))
	for node, item := range agg {
		out = append(out, TrafficSummaryRow{
			NodeName:     node,
			TotalMB:      item.TotalMB,
			RequestCount: item.RequestCount,
			ActiveUsers:  len(item.Users),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TotalMB > out[j].TotalMB })
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out
}

func (s *Service) maybeApplyRetention() {
	s.mu.Lock()
	cfg := s.cfg
	last := s.lastRetention
	now := time.Now()
	if !last.IsZero() && now.Sub(last) < time.Hour {
		s.mu.Unlock()
		return
	}
	s.lastRetention = now
	s.mu.Unlock()

	if err := s.structured.ApplyRetention(cfg, now); err != nil {
		s.mu.Lock()
		s.lastRetention = last
		s.mu.Unlock()
	}
}

func (s *Service) applyRetentionNow(cfg config.AuditConfig) error {
	if s.structured == nil {
		return nil
	}
	now := time.Now()
	if err := s.structured.ApplyRetention(cfg, now); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastRetention = now
	s.cfg = cfg
	s.mu.Unlock()
	return nil
}

func summarizeTraffic(rows []TrafficRecord) TrafficSummary {
	now := time.Now()
	nodes := map[string]struct{}{}
	summary := TrafficSummary{}
	for _, row := range rows {
		total := row.UploadMB + row.DownloadMB
		summary.TotalMB += total
		summary.RequestCount += row.RequestCount
		nodes[row.NodeName] = struct{}{}
		parsed, err := time.Parse("2006-01-02 15:04:05", row.Time)
		if err != nil {
			summary.HistoryMB += total
			continue
		}
		if sameDay(parsed, now) {
			summary.TodayMB += total
		} else {
			summary.HistoryMB += total
		}
	}
	summary.ActiveNodes = len(nodes)
	return summary
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

func accessSummaryTarget(row AccessRecord) string {
	if value := strings.TrimSpace(row.TargetHost); value != "" {
		return value
	}
	if value := strings.TrimSpace(row.TargetIP); value != "" {
		return value
	}
	normalized := row
	normalizeAccessRecord(&normalized)
	if value := strings.TrimSpace(normalized.TargetHost); value != "" {
		return value
	}
	return strings.TrimSpace(normalized.TargetIP)
}

func filterTrafficRecords(rows []TrafficRecord, email string, start, end time.Time, limit int) []TrafficRecord {
	email = strings.ToLower(strings.TrimSpace(email))
	out := make([]TrafficRecord, 0, len(rows))
	for _, row := range rows {
		if !matchesAuditRecord(row.UserEmail, row.Time, email, start, end) {
			continue
		}
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func filterAccessRecords(rows []AccessRecord, email string, start, end time.Time, targetKind string, limit int) []AccessRecord {
	email = strings.ToLower(strings.TrimSpace(email))
	targetKind = strings.ToLower(strings.TrimSpace(targetKind))
	out := make([]AccessRecord, 0, len(rows))
	for _, row := range rows {
		if !matchesAuditRecord(row.UserEmail, row.Time, email, start, end) {
			continue
		}
		if !matchesAccessTargetKind(row, targetKind) {
			continue
		}
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func matchesAuditRecord(recordEmail, recordTime, targetEmail string, start, end time.Time) bool {
	if targetEmail != "" && !strings.EqualFold(recordEmail, targetEmail) {
		return false
	}
	if start.IsZero() && end.IsZero() {
		return true
	}
	parsed, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(recordTime), time.Local)
	if err != nil {
		return false
	}
	if !start.IsZero() && parsed.Before(start) {
		return false
	}
	if !end.IsZero() && !parsed.Before(end) {
		return false
	}
	return true
}

func normalizeAccessRecord(record *AccessRecord) {
	record.Target = strings.TrimSpace(record.Target)
	record.TargetHost = strings.TrimSpace(record.TargetHost)
	record.TargetIP = strings.TrimSpace(record.TargetIP)
	record.TargetPort = strings.TrimSpace(record.TargetPort)
	record.Network = strings.TrimSpace(record.Network)

	if record.TargetHost != "" && record.TargetIP == "" {
		if host, ip := splitStoredTargetHost(record.TargetHost); ip != "" {
			record.TargetHost = host
			record.TargetIP = ip
		}
	}
	if record.TargetHost == "" || record.TargetIP == "" || record.TargetPort == "" || record.Network == "" {
		host, ip, port, network := parseStoredTarget(record.Target)
		if record.TargetHost == "" {
			record.TargetHost = host
		}
		if record.TargetIP == "" {
			record.TargetIP = ip
		}
		if record.TargetPort == "" {
			record.TargetPort = port
		}
		if record.Network == "" {
			record.Network = network
		}
	}
}

func matchesAccessTargetKind(row AccessRecord, targetKind string) bool {
	normalized := row
	normalizeAccessRecord(&normalized)
	switch targetKind {
	case "", "all":
		return true
	case "domain":
		return strings.TrimSpace(normalized.TargetHost) != ""
	case "ip":
		return strings.TrimSpace(normalized.TargetIP) != "" && strings.TrimSpace(normalized.TargetHost) == ""
	default:
		return true
	}
}

func splitStoredTargetHost(value string) (host string, ip string) {
	value = strings.Trim(strings.TrimSpace(value), "[]")
	if value == "" {
		return "", ""
	}
	if parsed := net.ParseIP(value); parsed != nil {
		return "", value
	}
	return value, ""
}

func parseStoredTarget(raw string) (host, ip, port, network string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", ""
	}
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
		host, ip = splitStoredTargetHost(parsed.Hostname())
		return host, ip, parsed.Port(), strings.TrimSpace(parsed.Scheme)
	}
	if idx := strings.Index(raw, ":"); idx > 0 {
		prefix := strings.ToLower(raw[:idx])
		switch prefix {
		case "tcp", "udp", "unix":
			network = prefix
			raw = raw[idx+1:]
		}
	}
	hostValue, port, err := net.SplitHostPort(raw)
	if err == nil {
		host, ip = splitStoredTargetHost(strings.Trim(hostValue, "[]"))
		return host, ip, port, network
	}
	host, ip = splitStoredTargetHost(raw)
	return host, ip, "", network
}

func trafficCounterKey(nodeName, email string) string {
	return strings.ToLower(strings.TrimSpace(nodeName)) + "|" + strings.ToLower(strings.TrimSpace(email))
}
