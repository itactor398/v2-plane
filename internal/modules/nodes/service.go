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
	mu       sync.RWMutex
	store    storage.Store
	nextID   int64
	nodes    []Node
	rowStore storage.NodeRowStore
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
				Name:           "Tokyo Edge 01",
				Group:          "Core",
				Region:         "Tokyo",
				Protocol:       "vmess",
				NodeType:       "xray",
				ClassLabel:     "Lv.1",
				TrafficRate:    "1.0",
				Host:           "tokyo-01.edge.example.com",
				Port:           443,
				ListenIP:       "0.0.0.0",
				SendIP:         "0.0.0.0",
				Security:       "reality",
				Transport:      "tcp",
				SNI:            "ingress.example.com",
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
				Tags:           []string{"demo", "low-latency", "ipv4"},
				Description:    "Primary demo node for general connectivity testing.",
			},
			{
				ID:             2,
				Name:           "Frankfurt Edge 02",
				Group:          "Core",
				Region:         "Frankfurt",
				Protocol:       "trojan",
				NodeType:       "xray",
				ClassLabel:     "Lv.1",
				TrafficRate:    "1.2",
				Host:           "frankfurt-02.edge.example.com",
				Port:           443,
				ListenIP:       "0.0.0.0",
				SendIP:         "0.0.0.0",
				Security:       "tls",
				Transport:      "ws",
				SNI:            "ws.example.com",
				Path:           "/trojan",
				HostHeader:     "ws.example.com",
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
				Tags:           []string{"demo", "multi-path", "ipv4-ipv6"},
				Description:    "Secondary demo node for WebSocket and TLS coverage.",
			},
			{
				ID:             3,
				Name:           "Singapore Edge 03",
				Group:          "Lab",
				Region:         "Singapore",
				Protocol:       "hysteria2",
				NodeType:       "xray",
				ClassLabel:     "Lv.2",
				TrafficRate:    "1.5",
				Host:           "singapore-03.edge.example.com",
				Port:           8443,
				ListenIP:       "0.0.0.0",
				SendIP:         "0.0.0.0",
				Security:       "tls",
				Transport:      "quic",
				SNI:            "anycast.example.com",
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
				Tags:           []string{"demo", "anycast", "high-bandwidth"},
				Description:    "Offline demo node for high-throughput testing.",
			},
		}
		nextID = 4
	}
	s := &Service{
		store:  store,
		nextID: nextID,
		nodes:  nodes,
	}
	if rowStore, ok := store.(storage.NodeRowStore); ok {
		s.rowStore = rowStore
	}
	_ = s.load()
	return s
}

func (s *Service) List() []Node {
	if s.rowStore != nil {
		if nodes, ok := s.listFromRowStore(); ok {
			return nodes
		}
	}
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
	if s.rowStore != nil {
		if node, ok := s.byIDFromRowStore(id); ok {
			return node
		}
	}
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
	if s.rowStore != nil {
		if node, ok := s.byAgentTokenFromRowStore(token); ok {
			return node
		}
	}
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
	for _, node := range s.List() {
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

func (s *Service) Query(query storage.NodeListQuery) ([]Node, int) {
	if s.rowStore != nil {
		items, total, err := s.rowStore.QueryNodes(query)
		if err == nil {
			nodes := fromStorageNodes(items)
			s.mu.Lock()
			s.nodes = nodes
			s.mu.Unlock()
			return nodes, total
		}
	}

	items := s.List()
	filtered := make([]Node, 0, len(items))
	search := strings.ToLower(strings.TrimSpace(query.Search))
	protocol := strings.ToLower(strings.TrimSpace(query.Protocol))
	enabled := strings.ToLower(strings.TrimSpace(query.Enabled))
	online := strings.ToLower(strings.TrimSpace(query.Online))
	for _, node := range items {
		if protocol != "" && protocol != "all" && strings.ToLower(node.Protocol) != protocol {
			continue
		}
		if enabled == "true" || enabled == "enabled" {
			if !node.Enabled {
				continue
			}
		} else if enabled == "false" || enabled == "disabled" {
			if node.Enabled {
				continue
			}
		}
		if online == "true" || online == "online" {
			if !node.Online {
				continue
			}
		} else if online == "false" || online == "offline" {
			if node.Online {
				continue
			}
		}
		if search != "" {
			haystack := strings.ToLower(strings.TrimSpace(node.Name + " " + node.Host + " " + node.Region + " " + strings.Join(node.Tags, " ") + " " + node.Description))
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		filtered = append(filtered, node)
	}
	total := len(filtered)
	page, pageSize := normalizeNodePage(query.Page, query.PageSize)
	start := (page - 1) * pageSize
	if start >= total {
		return nil, total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return filtered[start:end], total
}

func (s *Service) Create(input Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	node, err := buildNode(s.nextID, input)
	if err != nil {
		return err
	}
	if s.rowStore != nil {
		if err := s.rowStore.SaveNode(toStorageNode(node)); err == nil {
			s.nextID++
			s.upsertCacheLocked(node)
			return nil
		}
	}
	s.nextID++
	s.nodes = append(s.nodes, node)
	return s.saveLocked()
}

func (s *Service) Update(id int64, input Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.rowStore != nil {
		if err := s.updateRowLocked(id, input); err == nil {
			return nil
		}
	}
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
	if s.rowStore != nil {
		if token, err, ok := s.regenerateTokenRowLocked(id); ok {
			return token, err
		}
	}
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
	if s.rowStore != nil {
		if err, ok := s.deleteRowLocked(id); ok {
			return err
		}
	}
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
	if s.rowStore != nil {
		return s.loadFromRowStore()
	}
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
	if s.rowStore != nil {
		if err, ok := s.updateHeartbeatRowLocked(id); ok {
			return err
		}
	}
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
	if s.rowStore != nil {
		if err, ok := s.updateOnlineRowLocked(id, onlineUsers); ok {
			return err
		}
	}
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
	if s.rowStore != nil {
		if err, ok := s.updateBandwidthRowLocked(id, additional); ok {
			return err
		}
	}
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

func normalizeNodePage(page, pageSize int) (int, int) {
	if page <= 0 {
		page = 1
	}
	switch pageSize {
	case 10, 20, 50, 100, 200:
	default:
		pageSize = 20
	}
	return page, pageSize
}

func (s *Service) loadFromRowStore() error {
	items, err := s.rowStore.ListNodes()
	if err != nil {
		return err
	}
	if len(items) == 0 && len(s.nodes) > 0 {
		for i := range s.nodes {
			if strings.TrimSpace(s.nodes[i].NodeType) == "" {
				s.nodes[i].NodeType = "xray"
			}
			if strings.TrimSpace(s.nodes[i].AgentToken) == "" {
				s.nodes[i].AgentToken = randomToken(defaultAgentTokenLength)
			}
			if strings.TrimSpace(s.nodes[i].ListenIP) == "" {
				s.nodes[i].ListenIP = "0.0.0.0"
			}
			if strings.TrimSpace(s.nodes[i].SendIP) == "" {
				s.nodes[i].SendIP = "0.0.0.0"
			}
			if err := s.rowStore.SaveNode(toStorageNode(s.nodes[i])); err != nil {
				return err
			}
		}
		items, err = s.rowStore.ListNodes()
		if err != nil {
			return err
		}
	}
	nodes := fromStorageNodes(items)
	s.nodes = nodes
	for _, node := range nodes {
		if node.ID >= s.nextID {
			s.nextID = node.ID + 1
		}
	}
	return nil
}

func (s *Service) listFromRowStore() ([]Node, bool) {
	items, err := s.rowStore.ListNodes()
	if err != nil {
		return nil, false
	}
	nodes := fromStorageNodes(items)
	s.mu.Lock()
	s.nodes = nodes
	s.mu.Unlock()
	return nodes, true
}

func (s *Service) byIDFromRowStore(id int64) (*Node, bool) {
	item, err := s.rowStore.GetNodeByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return nil, true
		}
		return nil, false
	}
	node := fromStorageNode(*item)
	s.mu.Lock()
	s.upsertCacheLocked(node)
	s.mu.Unlock()
	return &node, true
}

func (s *Service) byAgentTokenFromRowStore(token string) (*Node, bool) {
	item, err := s.rowStore.GetNodeByAgentToken(strings.TrimSpace(token))
	if err != nil {
		if err == storage.ErrNotFound {
			return nil, true
		}
		return nil, false
	}
	node := fromStorageNode(*item)
	s.mu.Lock()
	s.upsertCacheLocked(node)
	s.mu.Unlock()
	return &node, true
}

func (s *Service) updateRowLocked(id int64, input Input) error {
	item, err := s.rowStore.GetNodeByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("节点不存在")
		}
		return err
	}
	current := fromStorageNode(*item)
	node, err := buildNode(id, input)
	if err != nil {
		return err
	}
	node.AgentToken = keepOrDefault(input.AgentToken, current.AgentToken, randomToken(defaultAgentTokenLength))
	node.Online = current.Online
	node.OnlineUsers = current.OnlineUsers
	node.BandwidthUsed = current.BandwidthUsed
	node.LastCheckAt = current.LastCheckAt
	node.LastPushAt = current.LastPushAt
	if err := s.rowStore.SaveNode(toStorageNode(node)); err != nil {
		return err
	}
	s.upsertCacheLocked(node)
	return nil
}

func (s *Service) regenerateTokenRowLocked(id int64) (string, error, bool) {
	item, err := s.rowStore.GetNodeByID(id)
	if err != nil {
		if err == storage.ErrNotFound {
			return "", fmt.Errorf("节点不存在"), true
		}
		return "", nil, false
	}
	node := fromStorageNode(*item)
	node.AgentToken = randomToken(defaultAgentTokenLength)
	if err := s.rowStore.SaveNode(toStorageNode(node)); err != nil {
		return "", nil, false
	}
	s.upsertCacheLocked(node)
	return node.AgentToken, nil, true
}

func (s *Service) deleteRowLocked(id int64) (error, bool) {
	if err := s.rowStore.DeleteNode(id); err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("节点不存在"), true
		}
		return nil, false
	}
	s.removeFromCacheLocked(id)
	return nil, true
}

func (s *Service) updateHeartbeatRowLocked(id int64) (error, bool) {
	checkedAt := time.Now().Format(time.RFC3339)
	if err := s.rowStore.UpdateNodeHeartbeat(id, checkedAt); err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("节点不存在"), true
		}
		return nil, false
	}
	if node := s.findCacheByIDLocked(id); node != nil {
		node.LastCheckAt = checkedAt
		node.Online = true
	}
	return nil, true
}

func (s *Service) updateOnlineRowLocked(id int64, onlineUsers int) (error, bool) {
	pushedAt := time.Now().Format(time.RFC3339)
	if err := s.rowStore.UpdateNodeOnline(id, onlineUsers, pushedAt); err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("节点不存在"), true
		}
		return nil, false
	}
	if node := s.findCacheByIDLocked(id); node != nil {
		node.OnlineUsers = onlineUsers
		node.LastPushAt = pushedAt
		node.Online = true
	}
	return nil, true
}

func (s *Service) updateBandwidthRowLocked(id int64, bandwidthUsed string) (error, bool) {
	pushedAt := time.Now().Format(time.RFC3339)
	if err := s.rowStore.UpdateNodeBandwidth(id, bandwidthUsed, pushedAt); err != nil {
		if err == storage.ErrNotFound {
			return fmt.Errorf("节点不存在"), true
		}
		return nil, false
	}
	if node := s.findCacheByIDLocked(id); node != nil {
		node.BandwidthUsed = bandwidthUsed
		node.LastPushAt = pushedAt
		node.Online = true
	}
	return nil, true
}

func (s *Service) findCacheByIDLocked(id int64) *Node {
	for i := range s.nodes {
		if s.nodes[i].ID == id {
			return &s.nodes[i]
		}
	}
	return nil
}

func (s *Service) upsertCacheLocked(node Node) {
	for i := range s.nodes {
		if s.nodes[i].ID == node.ID {
			s.nodes[i] = node
			return
		}
	}
	s.nodes = append(s.nodes, node)
}

func (s *Service) removeFromCacheLocked(id int64) {
	for i := range s.nodes {
		if s.nodes[i].ID == id {
			s.nodes = append(s.nodes[:i], s.nodes[i+1:]...)
			return
		}
	}
}

func toStorageNode(node Node) storage.NodeRecord {
	return storage.NodeRecord{
		ID:             node.ID,
		Name:           node.Name,
		Group:          node.Group,
		Region:         node.Region,
		Protocol:       node.Protocol,
		NodeType:       node.NodeType,
		ClassLabel:     node.ClassLabel,
		TrafficRate:    node.TrafficRate,
		Host:           node.Host,
		Port:           node.Port,
		ListenIP:       node.ListenIP,
		SendIP:         node.SendIP,
		Security:       node.Security,
		Transport:      node.Transport,
		SNI:            node.SNI,
		Path:           node.Path,
		HostHeader:     node.HostHeader,
		PublicKey:      node.PublicKey,
		ShortID:        node.ShortID,
		UUID:           node.UUID,
		Password:       node.Password,
		Cipher:         node.Cipher,
		AllowInsecure:  node.AllowInsecure,
		AgentToken:     node.AgentToken,
		LastCheckAt:    node.LastCheckAt,
		LastPushAt:     node.LastPushAt,
		Online:         node.Online,
		OnlineUsers:    node.OnlineUsers,
		BandwidthUsed:  node.BandwidthUsed,
		BandwidthLimit: node.BandwidthLimit,
		Enabled:        node.Enabled,
		Tags:           append([]string(nil), node.Tags...),
		Description:    node.Description,
	}
}

func fromStorageNodes(items []storage.NodeRecord) []Node {
	out := make([]Node, 0, len(items))
	for _, item := range items {
		out = append(out, fromStorageNode(item))
	}
	return out
}

func fromStorageNode(item storage.NodeRecord) Node {
	return Node{
		ID:             item.ID,
		Name:           item.Name,
		Group:          item.Group,
		Region:         item.Region,
		Protocol:       item.Protocol,
		NodeType:       item.NodeType,
		ClassLabel:     item.ClassLabel,
		TrafficRate:    item.TrafficRate,
		Host:           item.Host,
		Port:           item.Port,
		ListenIP:       item.ListenIP,
		SendIP:         item.SendIP,
		Security:       item.Security,
		Transport:      item.Transport,
		SNI:            item.SNI,
		Path:           item.Path,
		HostHeader:     item.HostHeader,
		PublicKey:      item.PublicKey,
		ShortID:        item.ShortID,
		UUID:           item.UUID,
		Password:       item.Password,
		Cipher:         item.Cipher,
		AllowInsecure:  item.AllowInsecure,
		AgentToken:     item.AgentToken,
		LastCheckAt:    item.LastCheckAt,
		LastPushAt:     item.LastPushAt,
		Online:         item.Online,
		OnlineUsers:    item.OnlineUsers,
		BandwidthUsed:  item.BandwidthUsed,
		BandwidthLimit: item.BandwidthLimit,
		Enabled:        item.Enabled,
		Tags:           append([]string(nil), item.Tags...),
		Description:    item.Description,
	}
}
