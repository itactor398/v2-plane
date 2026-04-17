package nodeagent

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type AccessRecordPush struct {
	UserEmail  string `json:"user_email"`
	SourceIP   string `json:"source_ip"`
	Target     string `json:"target"`
	TargetHost string `json:"target_host"`
	TargetIP   string `json:"target_ip"`
	TargetPort string `json:"target_port"`
	Network    string `json:"network"`
	Status     string `json:"status"`
	Detour     string `json:"detour"`
	OccurredAt string `json:"occurred_at"`
}

type AccessLogCollector struct {
	Path       string
	CursorPath string
}

func (c *AccessLogCollector) Collect() ([]AccessRecordPush, error) {
	if strings.TrimSpace(c.Path) == "" {
		return nil, nil
	}
	file, err := os.Open(c.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()

	offset, err := c.readCursor()
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if offset > info.Size() {
		offset = 0
	}
	if _, err := file.Seek(offset, 0); err != nil {
		return nil, err
	}

	reader := bufio.NewReader(file)
	records := make([]AccessRecordPush, 0)
	current := offset
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			current += int64(len(line))
			if record, ok := parseAccessLogLine(strings.TrimSpace(line)); ok {
				records = append(records, record)
			}
		}
		if err != nil {
			break
		}
	}
	if err := c.writeCursor(current); err != nil {
		return nil, err
	}
	return records, nil
}

func (c *AccessLogCollector) readCursor() (int64, error) {
	if strings.TrimSpace(c.CursorPath) == "" {
		return 0, nil
	}
	raw, err := os.ReadFile(c.CursorPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	value := strings.TrimSpace(string(raw))
	if value == "" {
		return 0, nil
	}
	offset, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, nil
	}
	return offset, nil
}

func (c *AccessLogCollector) writeCursor(offset int64) error {
	if strings.TrimSpace(c.CursorPath) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(c.CursorPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(c.CursorPath, []byte(fmt.Sprintf("%d", offset)), 0o644)
}

func parseAccessLogLine(line string) (AccessRecordPush, bool) {
	if line == "" {
		return AccessRecordPush{}, false
	}
	ts, body, ok := splitAccessTimestamp(line)
	if !ok || !strings.HasPrefix(body, "from ") {
		return AccessRecordPush{}, false
	}
	body = strings.TrimPrefix(body, "from ")

	email := ""
	if idx := strings.LastIndex(body, " email: "); idx >= 0 {
		email = strings.TrimSpace(body[idx+8:])
		body = strings.TrimSpace(body[:idx])
	}

	parts := strings.SplitN(body, " ", 3)
	if len(parts) < 3 {
		return AccessRecordPush{}, false
	}
	source := strings.TrimSpace(parts[0])
	status := strings.TrimSpace(parts[1])
	rest := strings.TrimSpace(parts[2])
	if status != "accepted" && status != "rejected" {
		return AccessRecordPush{}, false
	}

	target := rest
	detour := ""
	if idx := strings.Index(rest, " ["); idx >= 0 {
		target = strings.TrimSpace(rest[:idx])
		tail := strings.TrimSpace(rest[idx+1:])
		if strings.HasPrefix(tail, "[") {
			if end := strings.Index(tail, "]"); end > 1 {
				detour = strings.TrimSpace(tail[1:end])
			}
		}
	}

	targetHost, targetIP, targetPort, network := parseTarget(target)
	return AccessRecordPush{
		UserEmail:  email,
		SourceIP:   parseSourceIP(source),
		Target:     target,
		TargetHost: targetHost,
		TargetIP:   targetIP,
		TargetPort: targetPort,
		Network:    network,
		Status:     status,
		Detour:     detour,
		OccurredAt: ts,
	}, true
}

func splitAccessTimestamp(line string) (string, string, bool) {
	const prefixLen = len("2006/01/02 15:04:05.000000")
	if len(line) <= prefixLen || line[prefixLen] != ' ' {
		return "", "", false
	}
	return line[:prefixLen], strings.TrimSpace(line[prefixLen+1:]), true
}

func parseSourceIP(source string) string {
	source = strings.TrimSpace(source)
	if source == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(source)
	if err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(source, "[]")
}

func parseTarget(target string) (host, ip, port, network string) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", "", ""
	}
	if parsed, err := url.Parse(target); err == nil && parsed.Host != "" {
		host, ip = splitTargetHost(parsed.Hostname())
		port = parsed.Port()
		network = strings.ToLower(parsed.Scheme)
		return host, ip, port, network
	}
	if idx := strings.Index(target, ":"); idx > 0 {
		prefix := strings.ToLower(target[:idx])
		switch prefix {
		case "tcp", "udp", "unix":
			network = prefix
			target = target[idx+1:]
		}
	}
	hostValue, port, err := net.SplitHostPort(target)
	if err == nil {
		host, ip = splitTargetHost(strings.Trim(hostValue, "[]"))
		return host, ip, port, network
	}
	host, ip = splitTargetHost(target)
	return host, ip, "", network
}

func splitTargetHost(value string) (host string, ip string) {
	value = strings.Trim(strings.TrimSpace(value), "[]")
	if value == "" {
		return "", ""
	}
	if parsed := net.ParseIP(value); parsed != nil {
		return "", value
	}
	return value, ""
}
