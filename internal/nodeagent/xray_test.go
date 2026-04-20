package nodeagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	statscmd "github.com/xtls/xray-core/app/stats/command"
)

func TestBuildXrayConfigForVMessRealityNode(t *testing.T) {
	cfg := Config{
		AccessLogPath:       "/var/log/xray/access.log",
		ErrorLogPath:        "/var/log/xray/error.log",
		AccessAuditEnabled:  true,
		TrafficAuditEnabled: true,
		LogLevel:            "info",
		TLSCertFile:         "/etc/ssl/cert.pem",
		TLSKeyFile:          "/etc/ssl/key.pem",
		RealityPrivateKey:   "private-key-demo",
		RealityDest:         "www.cloudflare.com:443",
		RealityServerNames:  []string{"ingress.example.com"},
	}
	node := NodeConfig{
		Protocol:      "vmess",
		Server:        "tokyo-01.edge.example.com",
		Port:          443,
		ListenIP:      "0.0.0.0",
		Security:      "reality",
		Transport:     "tcp",
		SNI:           "ingress.example.com",
		ShortID:       "abcd1234",
		PublicKey:     "public-key-demo",
		AllowInsecure: false,
	}
	users := []NodeUser{
		{Email: "alice@example.com", UUID: "uuid-alice"},
	}

	raw, err := BuildXrayConfig(cfg, node, users)
	if err != nil {
		t.Fatalf("expected xray config build to succeed, got %v", err)
	}
	if !strings.Contains(string(raw), "uuid-alice") {
		t.Fatalf("expected config to contain user UUID, got %s", string(raw))
	}
	if !strings.Contains(string(raw), "/var/log/xray/access.log") {
		t.Fatalf("expected config to contain access log path, got %s", string(raw))
	}
	if !strings.Contains(string(raw), "/var/log/xray/error.log") {
		t.Fatalf("expected config to contain error log path, got %s", string(raw))
	}
	if !strings.Contains(string(raw), "\"tag\": \"api\"") || !strings.Contains(string(raw), "\"protocol\": \"dokodemo-door\"") {
		t.Fatalf("expected config to contain api inbound, got %s", string(raw))
	}
	if !strings.Contains(string(raw), "private-key-demo") {
		t.Fatalf("expected config to contain local reality private key, got %s", string(raw))
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("expected valid json, got %v", err)
	}
}

func TestBuildXrayConfigOmitsAccessLogWhenAccessAuditDisabled(t *testing.T) {
	cfg := Config{
		AccessLogPath:       "/var/log/xray/access.log",
		ErrorLogPath:        "/var/log/xray/error.log",
		AccessAuditEnabled:  false,
		TrafficAuditEnabled: true,
		LogLevel:            "info",
	}
	node := NodeConfig{
		Protocol: "shadowsocks",
		Server:   "tokyo-01.edge.example.com",
		Port:     443,
		ListenIP: "0.0.0.0",
	}

	raw, err := BuildXrayConfig(cfg, node, []NodeUser{{Email: "alice@example.com", Password: "secret"}})
	if err != nil {
		t.Fatalf("expected xray config build to succeed, got %v", err)
	}
	if strings.Contains(string(raw), "/var/log/xray/access.log") {
		t.Fatalf("expected config to omit access log path when audit disabled, got %s", string(raw))
	}
	if !strings.Contains(string(raw), "/var/log/xray/error.log") {
		t.Fatalf("expected config to keep error log path, got %s", string(raw))
	}
}

func TestBuildXrayConfigRejectsTLSNodeWithoutLocalCerts(t *testing.T) {
	_, err := BuildXrayConfig(Config{}, NodeConfig{
		Protocol:  "trojan",
		Server:    "frankfurt-02.edge.example.com",
		Port:      443,
		ListenIP:  "0.0.0.0",
		Security:  "tls",
		Transport: "ws",
	}, []NodeUser{{Email: "alice@example.com", Password: "secret"}})
	if err == nil {
		t.Fatal("expected tls node without local certs to fail")
	}
}

func TestValidateRuntimeRejectsMissingBinary(t *testing.T) {
	agent, err := New(Config{
		APIBaseURL: "http://127.0.0.1:9090",
		NodeToken:  "token",
		XrayBinary: filepath.Join(t.TempDir(), "missing-xray"),
	})
	if err != nil {
		t.Fatalf("unexpected agent init error: %v", err)
	}
	if err := agent.ValidateRuntime(); err == nil {
		t.Fatal("expected missing xray binary to fail validation")
	}
}

func TestStopRuntimeRequiresPIDFile(t *testing.T) {
	agent, err := New(Config{
		APIBaseURL: "http://127.0.0.1:9090",
		NodeToken:  "token",
		PIDPath:    filepath.Join(t.TempDir(), "xray.pid"),
	})
	if err != nil {
		t.Fatalf("unexpected agent init error: %v", err)
	}
	if err := agent.StopRuntime(); err == nil {
		t.Fatal("expected stop without pid file to fail")
	}
}

func TestWriteOutputCreatesFile(t *testing.T) {
	outputPath := filepath.Join(t.TempDir(), "node-agent", "xray.json")
	agent, err := New(Config{
		APIBaseURL: "http://127.0.0.1:9090",
		NodeToken:  "token",
		OutputPath: outputPath,
	})
	if err != nil {
		t.Fatalf("unexpected agent init error: %v", err)
	}
	if _, err := agent.writeOutput([]byte(`{"ok":true}`)); err != nil {
		t.Fatalf("expected output write to succeed, got %v", err)
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("expected output file to exist, got %v", err)
	}
	if string(data) != `{"ok":true}` {
		t.Fatalf("unexpected output content: %s", string(data))
	}
}

func TestStatsClientCollectFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.json")
	err := os.WriteFile(path, []byte(`{"online_users":12,"records":[{"user_email":"alice@example.com","upload_mb":12,"download_mb":34,"source_ip":"1.1.1.1","location":"Tokyo"}],"online_sessions":[{"user_email":"alice@example.com","source_ip":"1.1.1.1","last_seen_at":"2026-04-17 20:00:00","location":"Tokyo"}]}`), 0o644)
	if err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	client := NewStatsClient("file://" + path)
	stats, err := client.Collect(context.Background())
	if err != nil {
		t.Fatalf("collect stats: %v", err)
	}
	if stats.OnlineUsers != 12 {
		t.Fatalf("unexpected online users: %d", stats.OnlineUsers)
	}
	if len(stats.TrafficRecords) != 1 || stats.TrafficRecords[0].UserEmail != "alice@example.com" {
		t.Fatalf("unexpected records: %+v", stats.TrafficRecords)
	}
	if len(stats.OnlineSessions) != 1 || stats.OnlineSessions[0].SourceIP != "1.1.1.1" {
		t.Fatalf("unexpected online sessions: %+v", stats.OnlineSessions)
	}
}

func TestAggregateXrayStats(t *testing.T) {
	statsResp := &statscmd.QueryStatsResponse{
		Stat: []*statscmd.Stat{
			{Name: "user>>>alice@example.com>>>traffic>>>uplink", Value: 1048576},
			{Name: "user>>>alice@example.com>>>traffic>>>downlink", Value: 2097152},
			{Name: "user>>>bob@example.com>>>traffic>>>uplink", Value: 524288},
		},
	}
	records := aggregateXrayStats(statsResp, []string{"alice@example.com"})
	if len(records) != 2 {
		t.Fatalf("expected 2 aggregated records, got %+v", records)
	}
	var aliceFound bool
	for _, record := range records {
		if record.UserEmail == "alice@example.com" {
			aliceFound = true
			if record.UploadMB != 1 || record.DownloadMB != 2 {
				t.Fatalf("unexpected alice record: %+v", record)
			}
		}
	}
	if !aliceFound {
		t.Fatal("expected alice record to exist")
	}
}

func TestOnlineStatName(t *testing.T) {
	name := onlineStatName("alice@example.com")
	if name != "user>>>alice@example.com>>>online" {
		t.Fatalf("unexpected online stat name: %s", name)
	}
}

func TestAccessLogCollectorCollect(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	cursorPath := filepath.Join(dir, "access.cursor")
	content := "" +
		"2026/04/17 20:01:02.000001 from 1.1.1.1:52344 accepted tcp:chat.openai.com:443 [inbound-main >> direct] email: alice@example.com\n" +
		"2026/04/17 20:01:03.000001 from 1.1.1.1:52345 accepted tcp:github.com:443 [inbound-main >> direct] email: alice@example.com\n" +
		"2026/04/17 20:01:04.000001 from 1.1.1.1:52346 accepted udp:8.8.8.8:53 [inbound-main >> direct] email: alice@example.com\n"
	if err := os.WriteFile(logPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write log fixture: %v", err)
	}

	collector := AccessLogCollector{Path: logPath, CursorPath: cursorPath}
	records, err := collector.Collect()
	if err != nil {
		t.Fatalf("collect access log: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("expected 3 access records, got %+v", records)
	}
	if records[0].TargetHost != "chat.openai.com" || records[0].TargetPort != "443" {
		t.Fatalf("unexpected first access record: %+v", records[0])
	}
	if records[0].TargetIP != "" {
		t.Fatalf("expected domain target to keep empty target ip, got %+v", records[0])
	}
	if records[2].TargetIP != "8.8.8.8" || records[2].TargetHost != "" || records[2].TargetPort != "53" {
		t.Fatalf("unexpected ip access record: %+v", records[2])
	}

	records, err = collector.Collect()
	if err != nil {
		t.Fatalf("collect access log second pass: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("expected cursor to suppress duplicates, got %+v", records)
	}
}
