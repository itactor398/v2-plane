package nodes

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"v2-plane/internal/config"
	"v2-plane/internal/storage"
)

const defaultAgentTokenLength = 64

type Node struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Group          string   `json:"group"`
	Region         string   `json:"region"`
	Protocol       string   `json:"protocol"`
	NodeType       string   `json:"node_type"`
	ClassLabel     string   `json:"class_label"`
	TrafficRate    string   `json:"traffic_rate"`
	Host           string   `json:"host"`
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
	AgentToken     string   `json:"agent_token"`
	LastCheckAt    string   `json:"last_check_at"`
	LastPushAt     string   `json:"last_push_at"`
	Online         bool     `json:"online"`
	OnlineUsers    int      `json:"online_users"`
	BandwidthUsed  string   `json:"bandwidth_used"`
	BandwidthLimit string   `json:"bandwidth_limit"`
	Enabled        bool     `json:"enabled"`
	Tags           []string `json:"tags"`
	Description    string   `json:"description"`
}

type Input struct {
	Name           string
	Group          string
	Region         string
	Protocol       string
	NodeType       string
	ClassLabel     string
	TrafficRate    string
	Host           string
	Port           int
	ListenIP       string
	SendIP         string
	Security       string
	Transport      string
	SNI            string
	Path           string
	HostHeader     string
	PublicKey      string
	ShortID        string
	UUID           string
	Password       string
	Cipher         string
	AllowInsecure  bool
	AgentToken     string
	BandwidthLimit string
	Tags           string
	Description    string
	Enabled        bool
}

type Service struct {
	mu     sync.RWMutex
	store  storage.Store
	nextID int64
	nodes  []Node
}

func NewService(store storage.Store, authCfg ...config.AuthConfig) *Service {
	useDemoDefaults := true
	if len(authCfg) > 0 {
		useDemoDefaults = authCfg[0].DemoDirectoryEnabled
	}
	nodes := []Node{}
	nextID := int64(1)
	if useDemoDefaults {
		nodes = []Node{
			{
				ID:             1,
				Name:           "上海 IEPL 01",
				Group:          "核心",
				Region:         "上海",
				Protocol:       "vmess",
				NodeType:       "xray",
				ClassLabel:     "Lv.1",
				TrafficRate:    "1.0",
				Host:           "sh-01.edge.company.com",
				Port:           443,
				ListenIP:       "0.0.0.0",
				SendIP:         "0.0.0.0",
				Security:       "reality",
				Transport:      "tcp",
				SNI:            "gateway.company.com",
				PublicKey:      "R8kP5m9hK2v4t7fQ1xY9a2bC6dE3gH8jL0mN4pQ7rT",
				ShortID:        "a1b2c3d4",
				UUID:           "9b2cbdb1-6d6a-4f77-b6cc-2f8879360c01",
				AllowInsecure:  false,
				AgentToken:     randomToken(defaultAgentTokenLength),
				LastCheckAt:    time.Now().Add(-20 * time.Second).Format(time.RFC3339),
				LastPushAt:     time.Now().Add(-45 * time.Second).Format(time.RFC3339),
				Online:         true,
				OnlineUsers:    128,
				BandwidthUsed:  "1.2 TB",
				BandwidthLimit: "10 TB",
				Enabled:        true,
				Tags:           []string{"IEPL", "低延迟", "IPv4"},
				Description:    "主力跨境节点，适合常规办公和开发访问。",
			},
			{
				ID:             2,
				Name:           "香港 BGP 02",
				Group:          "核心",
				Region:         "香港",
				Protocol:       "trojan",
				NodeType:       "xray",
				ClassLabel:     "Lv.1",
				TrafficRate:    "1.2",
				Host:           "hk-02.edge.company.com",
				Port:           443,
				ListenIP:       "0.0.0.0",
				SendIP:         "0.0.0.0",
				Security:       "tls",
				Transport:      "ws",
				SNI:            "cdn.company.com",
				Path:           "/trojan",
				HostHeader:     "cdn.company.com",
				Password:       "trojan-demo-password",
				AllowInsecure:  false,
				AgentToken:     randomToken(defaultAgentTokenLength),
				LastCheckAt:    time.Now().Add(-35 * time.Second).Format(time.RFC3339),
				LastPushAt:     time.Now().Add(-1 * time.Minute).Format(time.RFC3339),
				Online:         true,
				OnlineUsers:    86,
				BandwidthUsed:  "860 GB",
				BandwidthLimit: "8 TB",
				Enabled:        true,
				Tags:           []string{"BGP", "多入口", "IPv4/IPv6"},
				Description:    "适合作为香港出口备用节点。",
			},
			{
				ID:             3,
				Name:           "新加坡 Anycast 01",
				Group:          "实验",
				Region:         "新加坡",
				Protocol:       "hysteria2",
				NodeType:       "xray",
				ClassLabel:     "Lv.2",
				TrafficRate:    "1.5",
				Host:           "sg-anycast.edge.company.com",
				Port:           8443,
				ListenIP:       "0.0.0.0",
				SendIP:         "0.0.0.0",
				Security:       "tls",
				Transport:      "quic",
				SNI:            "anycast.company.com",
				Password:       "hy2-demo-password",
				AllowInsecure:  false,
				AgentToken:     randomToken(defaultAgentTokenLength),
				LastCheckAt:    "",
				LastPushAt:     "",
				Online:         false,
				OnlineUsers:    0,
				BandwidthUsed:  "320 GB",
				BandwidthLimit: "5 TB",
				Enabled:        true,
				Tags:           []string{"Anycast", "实验", "高带宽"},
				Description:    "实验线路，当前离线，用于高吞吐场景测试。",
			},
		}
		nextID = 4
	}
	s := &Service{
		store:  store,
		nextID: nextID,
		nodes:  nodes,
	}
	_ = s.load()
	return s
}

func (s *Service) List() []Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Node, len(s.nodes))
	copy(out, s.nodes)
	return out
}

func (s *Service) Enabled() []Node {
	nodes := s.List()
	out := make([]Node, 0, len(nodes))
	for _, node := range nodes {
		if node.Enabled {
			out = append(out, node)
		}
	}
	return out
}

func (s *Service) ByID(id int64) *Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, node := range s.nodes {
		if node.ID == id {
			copyNode := node
			return &copyNode
		}
	}
	return nil
}

func (s *Service) ByAgentToken(token string) *Node {
	s.mu.RLock()
	defer s.mu.RUnlock()
	token = strings.TrimSpace(token)
	for _, node := range s.nodes {
		if node.AgentToken == token {
			copyNode := node
			return &copyNode
		}
	}
	return nil
}

func (s *Service) Stats() (total, online, enabled, onlineUsers int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, node := range s.nodes {
		total++
		if node.Enabled {
			enabled++
		}
		if node.Online {
			online++
		}
		onlineUsers += node.OnlineUsers
	}
	return
}

func (s *Service) Create(input Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	node, err := buildNode(s.nextID, input)
	if err != nil {
		return err
	}
	s.nextID++
	s.nodes = append(s.nodes, node)
	return s.saveLocked()
}

func (s *Service) Update(id int64, input Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.nodes {
		if s.nodes[i].ID != id {
			continue
		}
		node, err := buildNode(id, input)
		if err != nil {
			return err
		}
		node.AgentToken = keepOrDefault(input.AgentToken, s.nodes[i].AgentToken, randomToken(defaultAgentTokenLength))
		node.Online = s.nodes[i].Online
		node.OnlineUsers = s.nodes[i].OnlineUsers
		node.BandwidthUsed = s.nodes[i].BandwidthUsed
		node.LastCheckAt = s.nodes[i].LastCheckAt
		node.LastPushAt = s.nodes[i].LastPushAt
		s.nodes[i] = node
		return s.saveLocked()
	}
	return fmt.Errorf("节点不存在")
}

func (s *Service) RegenerateAgentToken(id int64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID != id {
			continue
		}
		s.nodes[i].AgentToken = randomToken(defaultAgentTokenLength)
		if err := s.saveLocked(); err != nil {
			return "", err
		}
		return s.nodes[i].AgentToken, nil
	}
	return "", fmt.Errorf("节点不存在")
}

func (s *Service) Delete(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID != id {
			continue
		}
		s.nodes = append(s.nodes[:i], s.nodes[i+1:]...)
		return s.saveLocked()
	}
	return fmt.Errorf("节点不存在")
}

func (s *Service) load() error {
	if s.store == nil {
		return nil
	}
	if err := s.store.Load("nodes", &s.nodes); err != nil {
		if err == storage.ErrNotFound {
			return nil
		}
		return err
	}
	for _, node := range s.nodes {
		if node.ID >= s.nextID {
			s.nextID = node.ID + 1
		}
	}
	changed := false
	for i := range s.nodes {
		if strings.TrimSpace(s.nodes[i].NodeType) == "" {
			s.nodes[i].NodeType = "xray"
			changed = true
		}
		if strings.TrimSpace(s.nodes[i].AgentToken) == "" {
			s.nodes[i].AgentToken = randomToken(defaultAgentTokenLength)
			changed = true
		}
		if strings.TrimSpace(s.nodes[i].ListenIP) == "" {
			s.nodes[i].ListenIP = "0.0.0.0"
			changed = true
		}
		if strings.TrimSpace(s.nodes[i].SendIP) == "" {
			s.nodes[i].SendIP = "0.0.0.0"
			changed = true
		}
		if strings.EqualFold(strings.TrimSpace(s.nodes[i].Protocol), "vless") {
			s.nodes[i].Protocol = "vmess"
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
	return nil
}

func (s *Service) saveLocked() error {
	if s.store == nil {
		return nil
	}
	return s.store.Save("nodes", s.nodes)
}

func buildNode(id int64, input Input) (Node, error) {
	name := strings.TrimSpace(input.Name)
	host := strings.TrimSpace(input.Host)
	if name == "" {
		return Node{}, fmt.Errorf("节点名称不能为空")
	}
	if host == "" {
		return Node{}, fmt.Errorf("服务器地址不能为空")
	}
	if input.Port <= 0 || input.Port > 65535 {
		return Node{}, fmt.Errorf("端口必须在 1-65535 之间")
	}
	protocol := strings.ToLower(strings.TrimSpace(input.Protocol))
	if protocol == "" {
		protocol = "vmess"
	}
	security := strings.ToLower(strings.TrimSpace(input.Security))
	if security == "" {
		security = "none"
	}
	transport := strings.ToLower(strings.TrimSpace(input.Transport))
	if transport == "" {
		transport = "tcp"
	}
	nodeType := strings.ToLower(strings.TrimSpace(input.NodeType))
	if nodeType == "" {
		nodeType = "xray"
	}
	return Node{
		ID:             id,
		Name:           name,
		Group:          strings.TrimSpace(input.Group),
		Region:         strings.TrimSpace(input.Region),
		Protocol:       protocol,
		NodeType:       nodeType,
		ClassLabel:     strings.TrimSpace(input.ClassLabel),
		TrafficRate:    nonEmpty(strings.TrimSpace(input.TrafficRate), "1.0"),
		Host:           host,
		Port:           input.Port,
		ListenIP:       nonEmpty(strings.TrimSpace(input.ListenIP), "0.0.0.0"),
		SendIP:         nonEmpty(strings.TrimSpace(input.SendIP), "0.0.0.0"),
		Security:       security,
		Transport:      transport,
		SNI:            strings.TrimSpace(input.SNI),
		Path:           strings.TrimSpace(input.Path),
		HostHeader:     strings.TrimSpace(input.HostHeader),
		PublicKey:      strings.TrimSpace(input.PublicKey),
		ShortID:        strings.TrimSpace(input.ShortID),
		UUID:           nonEmpty(strings.TrimSpace(input.UUID), uuid.NewString()),
		Password:       strings.TrimSpace(input.Password),
		Cipher:         strings.TrimSpace(input.Cipher),
		AllowInsecure:  input.AllowInsecure,
		AgentToken:     nonEmpty(strings.TrimSpace(input.AgentToken), randomToken(defaultAgentTokenLength)),
		Online:         false,
		OnlineUsers:    0,
		BandwidthUsed:  "0 GB",
		BandwidthLimit: nonEmpty(strings.TrimSpace(input.BandwidthLimit), "0"),
		Enabled:        input.Enabled,
		Tags:           splitTags(input.Tags),
		Description:    strings.TrimSpace(input.Description),
	}, nil
}

func splitTags(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ';' || r == '；' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func nonEmpty(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func ParsePort(raw string) (int, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, nil
	}
	return strconv.Atoi(value)
}

func keepOrDefault(value, current, fallback string) string {
	value = strings.TrimSpace(value)
	if value != "" {
		return value
	}
	current = strings.TrimSpace(current)
	if current != "" {
		return current
	}
	return fallback
}

func randomToken(length int) string {
	buf := make([]byte, (length/2)+1)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)[:length]
}

func (s *Service) UpdateHeartbeat(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID != id {
			continue
		}
		s.nodes[i].LastCheckAt = time.Now().Format(time.RFC3339)
		s.nodes[i].Online = true
		return s.saveLocked()
	}
	return fmt.Errorf("节点不存在")
}

func (s *Service) UpdateOnline(id int64, onlineUsers int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID != id {
			continue
		}
		s.nodes[i].OnlineUsers = onlineUsers
		s.nodes[i].LastPushAt = time.Now().Format(time.RFC3339)
		s.nodes[i].Online = true
		return s.saveLocked()
	}
	return fmt.Errorf("节点不存在")
}

func (s *Service) AddBandwidthUsage(id int64, additional string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.nodes {
		if s.nodes[i].ID != id {
			continue
		}
		s.nodes[i].BandwidthUsed = additional
		s.nodes[i].LastPushAt = time.Now().Format(time.RFC3339)
		s.nodes[i].Online = true
		return s.saveLocked()
	}
	return fmt.Errorf("节点不存在")
}
