package storage

import "time"

type PageQuery struct {
	Search   string
	Page     int
	PageSize int
}

type UserListQuery struct {
	PageQuery
	Status   string
	Provider string
	Role     string
}

type NodeListQuery struct {
	PageQuery
	Protocol string
	Enabled  string
	Online   string
}

type SubscriptionProfileListQuery struct {
	PageQuery
	ClientType string
	Enabled    string
}

type SubscriptionUserListQuery struct {
	PageQuery
}

type PermissionRuleListQuery struct {
	PageQuery
	MatchType string
	Policy    string
	Enabled   string
}

type UserRecord struct {
	ID            int64     `json:"ID"`
	Email         string    `json:"Email"`
	UserName      string    `json:"UserName"`
	Status        string    `json:"Status"`
	Providers     []string  `json:"Providers"`
	IsAdmin       bool      `json:"IsAdmin"`
	ProxyUUID     string    `json:"ProxyUUID"`
	ProxyPassword string    `json:"ProxyPassword"`
	ProxyMethod   string    `json:"ProxyMethod"`
	LastLoginAt   time.Time `json:"LastLoginAt"`
}

type NodeRecord struct {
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

type SubscriptionUserRecord struct {
	Email string            `json:"email"`
	Token string            `json:"token"`
	URLs  map[string]string `json:"urls"`
}

type SubscriptionProfileRecord struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	ClientType      string   `json:"client_type"`
	Enabled         bool     `json:"enabled"`
	AssignedNodeIDs []int64  `json:"assigned_node_ids"`
	Rules           []string `json:"rules"`
	ProxyGroupsRaw  string   `json:"proxy_groups_raw"`
	RulesRaw        string   `json:"rules_raw"`
	Description     string   `json:"description"`
}

type PermissionRuleRecord struct {
	ID        int64    `json:"ID"`
	SortOrder int      `json:"-"`
	Name      string   `json:"Name"`
	MatchType string   `json:"MatchType"`
	Targets   []string `json:"Targets"`
	Policy    string   `json:"Policy"`
	Enabled   bool     `json:"Enabled"`
}

type AuthSessionRecord struct {
	Token     string    `json:"token"`
	Email     string    `json:"email"`
	UserName  string    `json:"user_name"`
	Provider  string    `json:"provider"`
	OUDN      string    `json:"ou_dn"`
	GroupDNs  []string  `json:"group_dns"`
	AuthAt    time.Time `json:"auth_at"`
	ReauthAt  time.Time `json:"reauth_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type UserRowStore interface {
	ListUsers() ([]UserRecord, error)
	QueryUsers(query UserListQuery) ([]UserRecord, int, error)
	GetUserByEmail(email string) (*UserRecord, error)
	GetUserByID(id int64) (*UserRecord, error)
	SaveUser(user UserRecord) error
	DeleteUser(id int64) error
	MaxUserID() (int64, error)
}

type PermissionRowStore interface {
	ListPermissionRules() ([]PermissionRuleRecord, error)
	QueryPermissionRules(query PermissionRuleListQuery) ([]PermissionRuleRecord, int, error)
	GetPermissionRuleByID(id int64) (*PermissionRuleRecord, error)
	SavePermissionRule(rule PermissionRuleRecord) error
	DeletePermissionRule(id int64) error
	ReorderPermissionRules(ids []int64) error
	MaxPermissionRuleID() (int64, error)
}

type SessionRowStore interface {
	ListAuthSessions() ([]AuthSessionRecord, error)
	SaveAuthSession(session AuthSessionRecord) error
	DeleteAuthSession(token string) error
}

type NodeRowStore interface {
	ListNodes() ([]NodeRecord, error)
	QueryNodes(query NodeListQuery) ([]NodeRecord, int, error)
	GetNodeByID(id int64) (*NodeRecord, error)
	GetNodeByAgentToken(token string) (*NodeRecord, error)
	SaveNode(node NodeRecord) error
	DeleteNode(id int64) error
	MaxNodeID() (int64, error)
	UpdateNodeHeartbeat(id int64, checkedAt string) error
	UpdateNodeOnline(id int64, onlineUsers int, pushedAt string) error
	UpdateNodeBandwidth(id int64, bandwidthUsed string, pushedAt string) error
}

type SubscriptionRowStore interface {
	ListSubscriptionUsers() ([]SubscriptionUserRecord, error)
	QuerySubscriptionUsers(query SubscriptionUserListQuery) ([]SubscriptionUserRecord, int, error)
	GetSubscriptionUserByEmail(email string) (*SubscriptionUserRecord, error)
	GetSubscriptionUserByToken(token string) (*SubscriptionUserRecord, error)
	SaveSubscriptionUser(user SubscriptionUserRecord) error
	ListSubscriptionProfiles() ([]SubscriptionProfileRecord, error)
	QuerySubscriptionProfiles(query SubscriptionProfileListQuery) ([]SubscriptionProfileRecord, int, error)
	GetSubscriptionProfileByID(id int64) (*SubscriptionProfileRecord, error)
	SaveSubscriptionProfile(profile SubscriptionProfileRecord) error
	DeleteSubscriptionProfile(id int64) error
	MaxSubscriptionProfileID() (int64, error)
}
