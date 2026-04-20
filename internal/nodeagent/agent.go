package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	defaultSyncInterval  = 60 * time.Second
	defaultRetryInterval = 10 * time.Second
)

type Config struct {
	APIBaseURL          string
	NodeToken           string
	OutputPath          string
	PIDPath             string
	AccessLogPath       string
	AccessCursorPath    string
	ErrorLogPath        string
	LogLevel            string
	XrayBinary          string
	XrayAPIAddress      string
	TLSCertFile         string
	TLSKeyFile          string
	RealityPrivateKey   string
	RealityDest         string
	RealityServerNames  []string
	TrafficAuditEnabled bool
	AccessAuditEnabled  bool
	SyncInterval        time.Duration
}

type Agent struct {
	cfg     Config
	client  *http.Client
	runSync func(context.Context) error
	logf    func(string, ...any)
}

type AuditEventPush struct {
	Level     string `json:"level"`
	EventType string `json:"event_type"`
	Message   string `json:"message"`
	Detail    string `json:"detail"`
}

type OnlineSessionPush struct {
	UserEmail  string `json:"user_email"`
	SourceIP   string `json:"source_ip"`
	LastSeenAt string `json:"last_seen_at"`
	Location   string `json:"location"`
}

type NodeConfigResponse struct {
	Node       NodeConfig `json:"node"`
	BaseConfig struct {
		PullIntervalSeconds int  `json:"pull_interval_seconds"`
		PushIntervalSeconds int  `json:"push_interval_seconds"`
		TrafficAuditEnabled bool `json:"traffic_audit_enabled"`
		AccessAuditEnabled  bool `json:"access_audit_enabled"`
	} `json:"base_config"`
}

type NodeConfig struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	NodeType       string   `json:"node_type"`
	Protocol       string   `json:"protocol"`
	Group          string   `json:"group"`
	Region         string   `json:"region"`
	TrafficRate    string   `json:"traffic_rate"`
	Server         string   `json:"server"`
	Port           int      `json:"port"`
	ListenIP       string   `json:"listen_ip"`
	SendIP         string   `json:"send_ip"`
	Security       string   `json:"security"`
	Transport      string   `json:"transport"`
	SNI            string   `json:"sni"`
	Path           string   `json:"path"`
	HostHeader     string   `json:"host_header"`
	PublicKey      string   `json:"public_key"`
	ShortID        string   `json:"short_id"`
	UUID           string   `json:"uuid"`
	Password       string   `json:"password"`
	Cipher         string   `json:"cipher"`
	AllowInsecure  bool     `json:"allow_insecure"`
	BandwidthLimit string   `json:"bandwidth_limit"`
	Tags           []string `json:"tags"`
	Description    string   `json:"description"`
}

type NodeUsersResponse struct {
	NodeID int64      `json:"node_id"`
	Users  []NodeUser `json:"users"`
}

type NodeUser struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	UUID        string `json:"uuid"`
	Password    string `json:"password"`
	Method      string `json:"method"`
	Rate        string `json:"rate"`
	NodeGroup   string `json:"node_group"`
	ClassLabel  string `json:"class_label"`
	IsAdmin     bool   `json:"is_admin"`
	LastLoginAt string `json:"last_login_at"`
}

func New(cfg Config) (*Agent, error) {
	cfg.APIBaseURL = strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	cfg.NodeToken = strings.TrimSpace(cfg.NodeToken)
	if cfg.APIBaseURL == "" {
		return nil, fmt.Errorf("api base url is required")
	}
	if cfg.NodeToken == "" {
		return nil, fmt.Errorf("node token is required")
	}
	if cfg.OutputPath == "" {
		cfg.OutputPath = "./data/node-agent/xray.json"
	}
	if cfg.PIDPath == "" {
		cfg.PIDPath = "./data/node-agent/xray.pid"
	}
	if cfg.AccessLogPath == "" {
		cfg.AccessLogPath = filepath.Join(filepath.Dir(cfg.OutputPath), "access.log")
	}
	if cfg.AccessCursorPath == "" {
		cfg.AccessCursorPath = filepath.Join(filepath.Dir(cfg.OutputPath), "access.cursor")
	}
	if cfg.ErrorLogPath == "" {
		cfg.ErrorLogPath = filepath.Join(filepath.Dir(cfg.OutputPath), "error.log")
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.XrayBinary == "" {
		cfg.XrayBinary = "xray"
	}
	if cfg.XrayAPIAddress == "" {
		cfg.XrayAPIAddress = "127.0.0.1:10085"
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = defaultSyncInterval
	}
	if !cfg.TrafficAuditEnabled {
		cfg.TrafficAuditEnabled = true
	}
	if !cfg.AccessAuditEnabled {
		cfg.AccessAuditEnabled = true
	}
	agent := &Agent{
		cfg: cfg,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
	agent.runSync = agent.SyncOnce
	agent.logf = log.Printf
	return agent, nil
}

func (a *Agent) SyncOnce(ctx context.Context) error {
	nodeCfg, err := a.FetchConfig(ctx)
	if err != nil {
		return err
	}
	users, err := a.FetchUsers(ctx)
	if err != nil {
		return err
	}
	rendered, err := BuildXrayConfig(a.cfg, nodeCfg.Node, users.Users)
	if err != nil {
		return err
	}
	changed, err := a.writeOutput(rendered)
	if err != nil {
		return err
	}
	if err := a.ValidateRuntime(); err != nil {
		return err
	}
	action, err := a.EnsureRuntime(changed)
	if err != nil {
		return err
	}
	if err := a.SendHeartbeat(ctx); err != nil {
		return err
	}
	if action != "" {
		_ = a.ReportAuditEvents(ctx, []AuditEventPush{{
			Level:     "info",
			EventType: "runtime." + action,
			Message:   "xray runtime " + action,
			Detail:    "node-agent sync completed",
		}})
	}
	return a.ReportRuntimeStats(ctx)
}

func (a *Agent) Run(ctx context.Context) error {
	for {
		err := a.runSync(ctx)
		if ctx.Err() != nil {
			return nil
		}

		delay := a.syncInterval()
		if err != nil {
			delay = a.retryInterval()
			if a.logf != nil {
				a.logf("node-agent sync failed: %v; retrying in %s", err, delay)
			}
		}
		if err := waitForNextSync(ctx, delay); err != nil {
			return nil
		}
	}
}

func (a *Agent) syncInterval() time.Duration {
	if a == nil || a.cfg.SyncInterval <= 0 {
		return defaultSyncInterval
	}
	return a.cfg.SyncInterval
}

func (a *Agent) retryInterval() time.Duration {
	interval := a.syncInterval()
	if interval > defaultRetryInterval {
		return defaultRetryInterval
	}
	return interval
}

func waitForNextSync(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (a *Agent) FetchConfig(ctx context.Context) (*NodeConfigResponse, error) {
	var response NodeConfigResponse
	if err := a.getJSON(ctx, "/api/node/config", &response); err != nil {
		return nil, err
	}
	if response.BaseConfig.PullIntervalSeconds > 0 {
		a.cfg.SyncInterval = time.Duration(response.BaseConfig.PullIntervalSeconds) * time.Second
	}
	a.cfg.TrafficAuditEnabled = response.BaseConfig.TrafficAuditEnabled
	a.cfg.AccessAuditEnabled = response.BaseConfig.AccessAuditEnabled
	return &response, nil
}

func (a *Agent) FetchUsers(ctx context.Context) (*NodeUsersResponse, error) {
	var response NodeUsersResponse
	if err := a.getJSON(ctx, "/api/node/users", &response); err != nil {
		return nil, err
	}
	return &response, nil
}

func (a *Agent) SendHeartbeat(ctx context.Context) error {
	return a.postJSON(ctx, "/api/node/heartbeat", map[string]any{"ts": time.Now().Unix()}, nil)
}

func (a *Agent) ReportOnline(ctx context.Context, onlineUsers int) error {
	return a.postJSON(ctx, "/api/node/online", map[string]any{"online_users": onlineUsers}, nil)
}

func (a *Agent) ReportTraffic(ctx context.Context, records any) error {
	return a.postJSON(ctx, "/api/node/traffic", records, nil)
}

func (a *Agent) ReportOnlineIPs(ctx context.Context, sessions []OnlineSessionPush) error {
	return a.postJSON(ctx, "/api/node/online-ips", map[string]any{"sessions": sessions}, nil)
}

func (a *Agent) ReportAuditEvents(ctx context.Context, events []AuditEventPush) error {
	return a.postJSON(ctx, "/api/node/audit", map[string]any{"events": events}, nil)
}

func (a *Agent) ReportAccessRecords(ctx context.Context, records []AccessRecordPush) error {
	return a.postJSON(ctx, "/api/node/access", map[string]any{"records": records}, nil)
}

func (a *Agent) ReportRuntimeStats(ctx context.Context) error {
	statsClient := NewStatsClient(a.cfg.XrayAPIAddress)
	stats, err := statsClient.Collect(ctx)
	statsReady := err == nil
	if statsReady {
		if a.cfg.TrafficAuditEnabled && len(stats.TrafficRecords) > 0 {
			payload := map[string]any{
				"records": stats.TrafficRecords,
			}
			if err := a.ReportTraffic(ctx, payload); err != nil {
				return err
			}
		}
		if len(stats.OnlineSessions) > 0 {
			if err := a.ReportOnlineIPs(ctx, stats.OnlineSessions); err != nil {
				return err
			}
		}
	}
	if a.cfg.AccessAuditEnabled {
		accessRecords, err := (&AccessLogCollector{
			Path:       a.cfg.AccessLogPath,
			CursorPath: a.cfg.AccessCursorPath,
		}).Collect()
		if err == nil && len(accessRecords) > 0 {
			if err := a.ReportAccessRecords(ctx, accessRecords); err != nil {
				return err
			}
		}
	}
	if statsReady {
		return a.ReportOnline(ctx, stats.OnlineUsers)
	}
	return nil
}

func (a *Agent) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.APIBaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.NodeToken)
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("request %s failed: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (a *Agent) postJSON(ctx context.Context, path string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.APIBaseURL+path, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.NodeToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("request %s failed: %s", path, resp.Status)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

func (a *Agent) writeOutput(content []byte) (bool, error) {
	if existing, err := os.ReadFile(a.cfg.OutputPath); err == nil && string(existing) == string(content) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(a.cfg.OutputPath), 0o755); err != nil {
		return false, err
	}
	tmp := a.cfg.OutputPath + ".tmp"
	if err := os.WriteFile(tmp, content, 0o644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, a.cfg.OutputPath); err != nil {
		return false, err
	}
	return true, nil
}

func (a *Agent) ValidateRuntime() error {
	if err := a.ensureRuntimePaths(); err != nil {
		return err
	}
	if _, err := exec.LookPath(a.cfg.XrayBinary); err != nil {
		return fmt.Errorf("xray binary not found: %s", a.cfg.XrayBinary)
	}
	return nil
}

func (a *Agent) ensureRuntimePaths() error {
	dirs := []string{
		filepath.Dir(a.cfg.OutputPath),
		filepath.Dir(a.cfg.PIDPath),
	}
	if strings.TrimSpace(a.cfg.AccessCursorPath) != "" {
		dirs = append(dirs, filepath.Dir(a.cfg.AccessCursorPath))
	}
	if strings.TrimSpace(a.cfg.AccessLogPath) != "" {
		dirs = append(dirs, filepath.Dir(a.cfg.AccessLogPath))
	}
	if strings.TrimSpace(a.cfg.ErrorLogPath) != "" {
		dirs = append(dirs, filepath.Dir(a.cfg.ErrorLogPath))
	}

	seen := make(map[string]struct{}, len(dirs))
	for _, dir := range dirs {
		dir = strings.TrimSpace(dir)
		if dir == "" || dir == "." {
			continue
		}
		if _, ok := seen[dir]; ok {
			continue
		}
		seen[dir] = struct{}{}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) EnsureRuntime(configChanged bool) (string, error) {
	pid, err := a.readPID()
	if err == nil && pid > 0 && runtimeAlive(pid) {
		if !configChanged {
			return "", nil
		}
		if err := a.StopRuntime(); err != nil {
			return "", err
		}
		if err := a.StartRuntime(); err != nil {
			return "", err
		}
		return "restart", nil
	}
	_ = os.Remove(a.cfg.PIDPath)
	if err := a.StartRuntime(); err != nil {
		return "", err
	}
	return "start", nil
}

func (a *Agent) StartRuntime() error {
	if err := os.MkdirAll(filepath.Dir(a.cfg.PIDPath), 0o755); err != nil {
		return err
	}
	cmd := exec.Command(a.cfg.XrayBinary, "run", "-config", a.cfg.OutputPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := os.WriteFile(a.cfg.PIDPath, []byte(fmt.Sprintf("%d", cmd.Process.Pid)), 0o644); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func (a *Agent) StopRuntime() error {
	pid, err := a.readPID()
	if err != nil {
		return err
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := process.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	for i := 0; i < 30; i++ {
		if !runtimeAlive(pid) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = os.Remove(a.cfg.PIDPath)
	return nil
}

func (a *Agent) readPID() (int, error) {
	raw, err := os.ReadFile(a.cfg.PIDPath)
	if err != nil {
		return 0, err
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return 0, fmt.Errorf("empty pid file")
	}
	var pid int
	_, err = fmt.Sscanf(value, "%d", &pid)
	if err != nil {
		return 0, err
	}
	return pid, nil
}

func runtimeAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}
