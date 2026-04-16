package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type TrafficPushRecord struct {
	UserEmail  string  `json:"user_email"`
	UploadMB   float64 `json:"upload_mb"`
	DownloadMB float64 `json:"download_mb"`
	SourceIP   string  `json:"source_ip"`
	Location   string  `json:"location"`
}

type RuntimeStats struct {
	TrafficRecords []TrafficPushRecord
	OnlineUsers    int
	OnlineSessions []OnlineSessionPush
}

type StatsClient struct {
	address string
}

func NewStatsClient(address string) *StatsClient {
	return &StatsClient{address: strings.TrimSpace(address)}
}

func (s *StatsClient) Collect(ctx context.Context) (*RuntimeStats, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	if strings.HasPrefix(s.address, "file://") {
		return s.collectFromFile(strings.TrimPrefix(s.address, "file://"))
	}
	return s.collectFromXrayAPI(ctx)
}

func (s *StatsClient) collectFromFile(path string) (*RuntimeStats, error) {
	type payload struct {
		OnlineUsers    int                 `json:"online_users"`
		Records        []TrafficPushRecord `json:"records"`
		OnlineSessions []OnlineSessionPush `json:"online_sessions"`
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &RuntimeStats{}, nil
		}
		return nil, err
	}
	var parsed payload
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	return &RuntimeStats{
		TrafficRecords: parsed.Records,
		OnlineUsers:    parsed.OnlineUsers,
		OnlineSessions: parsed.OnlineSessions,
	}, nil
}

func (s *StatsClient) collectFromXrayAPI(ctx context.Context) (*RuntimeStats, error) {
	conn, err := grpc.DialContext(ctx, s.address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	client := statscmd.NewStatsServiceClient(conn)

	statsResp, err := client.QueryStats(ctx, &statscmd.QueryStatsRequest{
		Pattern: "user>>>",
		Reset_:  false,
	})
	if err != nil {
		return nil, err
	}

	onlineResp, err := client.GetAllOnlineUsers(ctx, &statscmd.GetAllOnlineUsersRequest{})
	if err != nil {
		return nil, err
	}

	return &RuntimeStats{
		TrafficRecords: aggregateXrayStats(statsResp, onlineResp.GetUsers()),
		OnlineUsers:    len(onlineResp.GetUsers()),
		OnlineSessions: collectOnlineSessions(ctx, client, onlineResp.GetUsers()),
	}, nil
}

func aggregateXrayStats(statsResp *statscmd.QueryStatsResponse, onlineUsers []string) []TrafficPushRecord {
	type aggregate struct {
		UploadMB   float64
		DownloadMB float64
		Online     bool
	}
	buckets := map[string]*aggregate{}
	for _, email := range onlineUsers {
		entry := buckets[email]
		if entry == nil {
			entry = &aggregate{}
			buckets[email] = entry
		}
		entry.Online = true
	}

	for _, stat := range statsResp.GetStat() {
		email, direction, ok := parseStatName(stat.GetName())
		if !ok {
			continue
		}
		entry := buckets[email]
		if entry == nil {
			entry = &aggregate{}
			buckets[email] = entry
		}
		mb := float64(stat.GetValue()) / 1024.0 / 1024.0
		if direction == "uplink" {
			entry.UploadMB = mb
		} else {
			entry.DownloadMB = mb
		}
	}

	records := make([]TrafficPushRecord, 0, len(buckets))
	for email, entry := range buckets {
		if entry.UploadMB == 0 && entry.DownloadMB == 0 && !entry.Online {
			continue
		}
		records = append(records, TrafficPushRecord{
			UserEmail:  email,
			UploadMB:   entry.UploadMB,
			DownloadMB: entry.DownloadMB,
			SourceIP:   "",
			Location:   "",
		})
	}
	return records
}

func collectOnlineSessions(ctx context.Context, client statscmd.StatsServiceClient, users []string) []OnlineSessionPush {
	sessions := make([]OnlineSessionPush, 0)
	for _, email := range users {
		name := "user>>>" + email + ">>>online"
		resp, err := client.GetStatsOnlineIpList(ctx, &statscmd.GetStatsRequest{
			Name:   name,
			Reset_: false,
		})
		if err != nil {
			continue
		}
		for ip, ts := range resp.GetIps() {
			sessions = append(sessions, OnlineSessionPush{
				UserEmail:  email,
				SourceIP:   ip,
				LastSeenAt: time.Unix(ts, 0).Format("2006-01-02 15:04:05"),
				Location:   "",
			})
		}
	}
	return sessions
}

func parseStatName(name string) (email, direction string, ok bool) {
	parts := strings.Split(name, ">>>")
	if len(parts) != 4 {
		return "", "", false
	}
	if parts[0] != "user" || parts[2] != "traffic" {
		return "", "", false
	}
	if parts[3] != "uplink" && parts[3] != "downlink" {
		return "", "", false
	}
	return parts[1], parts[3], true
}

func onlineStatName(email string) string {
	return fmt.Sprintf("user>>>%s>>>online", email)
}
