package audit

import (
	"sort"
	"strings"
	"sync"
	"time"

	"v2-plane/internal/storage"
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

type TrafficSummaryRow struct {
	NodeName     string
	TotalMB      float64
	RequestCount int
	ActiveUsers  int
}

type Service struct {
	mu      sync.RWMutex
	store   storage.Store
	logs    []Log
	traffic []TrafficRecord
}

func NewService(store storage.Store) *Service {
	now := time.Now()
	s := &Service{
		store: store,
		logs: []Log{
			{Time: now.Format("2006-01-02 15:04:05"), EventType: "auth.login", Result: "success", Message: "alice@company.com login success"},
			{Time: now.Add(-30 * time.Minute).Format("2006-01-02 15:04:05"), EventType: "permission.rule.create", Result: "success", Message: "admin@local created permission rule 产研登录组"},
			{Time: now.Add(-2 * time.Hour).Format("2006-01-02 15:04:05"), EventType: "subscription.profile.update", Result: "success", Message: "admin@local updated subscription profile 2"},
		},
		traffic: []TrafficRecord{
			{Time: now.Add(-25 * time.Minute).Format("2006-01-02 15:04:05"), UserEmail: "alice@company.com", NodeName: "上海 IEPL 01", UploadMB: 120, DownloadMB: 860, RequestCount: 1240, SourceIP: "10.0.1.25", Location: "Shanghai"},
			{Time: now.Add(-2 * time.Hour).Format("2006-01-02 15:04:05"), UserEmail: "admin@local", NodeName: "香港 BGP 02", UploadMB: 45, DownloadMB: 210, RequestCount: 320, SourceIP: "10.0.0.8", Location: "Hong Kong"},
			{Time: now.Add(-5 * time.Hour).Format("2006-01-02 15:04:05"), UserEmail: "alice@company.com", NodeName: "香港 BGP 02", UploadMB: 88, DownloadMB: 402, RequestCount: 780, SourceIP: "10.0.1.25", Location: "Hong Kong"},
			{Time: now.Add(-27 * time.Hour).Format("2006-01-02 15:04:05"), UserEmail: "admin@local", NodeName: "上海 IEPL 01", UploadMB: 33, DownloadMB: 160, RequestCount: 210, SourceIP: "10.0.0.8", Location: "Shanghai"},
		},
	}
	_ = s.load()
	return s
}

func (s *Service) List() []Log {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Log, len(s.logs))
	copy(out, s.logs)
	return out
}

func (s *Service) RecentLogsForUser(email string, limit int) []Log {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append([]Log{{
		Time:      time.Now().Format("2006-01-02 15:04:05"),
		EventType: eventType,
		Result:    result,
		Message:   message,
	}}, s.logs...)
	_ = s.saveLocked()
}

func (s *Service) RecentTraffic(limit int) []TrafficRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > len(s.traffic) {
		limit = len(s.traffic)
	}
	out := make([]TrafficRecord, limit)
	copy(out, s.traffic[:limit])
	return out
}

func (s *Service) RecentTrafficByUser(email string, limit int) []TrafficRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	email = strings.ToLower(strings.TrimSpace(email))
	out := make([]TrafficRecord, 0, limit)
	for _, row := range s.traffic {
		if email != "" && !strings.EqualFold(row.UserEmail, email) {
			continue
		}
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (s *Service) SummaryForUser(email string) TrafficSummary {
	return summarizeTraffic(s.RecentTrafficByUser(email, 0))
}

func (s *Service) Overview() Overview {
	s.mu.RLock()
	defer s.mu.RUnlock()
	summary := summarizeTraffic(s.traffic)
	users := map[string]struct{}{}
	for _, row := range s.traffic {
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

func (s *Service) NodeTraffic(limit int) []TrafficSummaryRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	type aggregate struct {
		TotalMB      float64
		RequestCount int
		Users        map[string]struct{}
	}
	agg := map[string]*aggregate{}
	for _, row := range s.traffic {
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

func (s *Service) load() error {
	if s.store == nil {
		return nil
	}
	if err := s.store.Load("audit_logs", &s.logs); err != nil && err != storage.ErrNotFound {
		return err
	}
	if err := s.store.Load("traffic_records", &s.traffic); err != nil && err != storage.ErrNotFound {
		return err
	}
	return nil
}

func (s *Service) saveLocked() error {
	if s.store == nil {
		return nil
	}
	if err := s.store.Save("audit_logs", s.logs); err != nil {
		return err
	}
	return s.store.Save("traffic_records", s.traffic)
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
