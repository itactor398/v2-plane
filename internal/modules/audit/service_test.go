package audit

import (
	"testing"
	"time"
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
