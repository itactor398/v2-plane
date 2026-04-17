package nodeagent

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

func BuildXrayConfig(agentCfg Config, node NodeConfig, users []NodeUser) ([]byte, error) {
	inbound, err := buildInbound(agentCfg, node, users)
	if err != nil {
		return nil, err
	}
	apiInbound, err := buildAPIInbound(agentCfg.XrayAPIAddress)
	if err != nil {
		return nil, err
	}
	config := map[string]any{
		"log": buildLogConfig(agentCfg),
		"api": map[string]any{
			"tag":      "api",
			"services": []string{"StatsService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
		},
		"inbounds": []any{inbound, apiInbound},
		"outbounds": []map[string]any{
			{"protocol": "freedom", "tag": "direct"},
			{"protocol": "blackhole", "tag": "blocked"},
		},
		"routing": map[string]any{
			"rules": []map[string]any{
				{
					"type":        "field",
					"inboundTag":  []string{"api"},
					"outboundTag": "api",
				},
				{
					"type":        "field",
					"inboundTag":  []string{"inbound-main"},
					"outboundTag": "direct",
				},
			},
		},
	}
	return json.MarshalIndent(config, "", "  ")
}

func buildLogConfig(agentCfg Config) map[string]any {
	out := map[string]any{
		"loglevel": agentCfg.LogLevel,
		"error":    agentCfg.ErrorLogPath,
	}
	if agentCfg.AccessAuditEnabled {
		out["access"] = agentCfg.AccessLogPath
	}
	return out
}

func buildAPIInbound(address string) (map[string]any, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		address = "127.0.0.1:10085"
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid xray api address: %w", err)
	}
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	return map[string]any{
		"tag":      "api",
		"listen":   host,
		"port":     port,
		"protocol": "dokodemo-door",
		"settings": map[string]any{
			"address": "127.0.0.1",
		},
	}, nil
}

func buildInbound(agentCfg Config, node NodeConfig, users []NodeUser) (map[string]any, error) {
	switch node.Protocol {
	case "vmess":
		return buildVMessInbound(agentCfg, node, users)
	case "trojan":
		return buildTrojanInbound(agentCfg, node, users)
	case "shadowsocks":
		return buildShadowsocksInbound(node, users)
	default:
		return nil, fmt.Errorf("unsupported xray node protocol: %s", node.Protocol)
	}
}

func buildVMessInbound(agentCfg Config, node NodeConfig, users []NodeUser) (map[string]any, error) {
	clients := make([]map[string]any, 0, len(users))
	for _, user := range users {
		clients = append(clients, map[string]any{
			"id":      user.UUID,
			"email":   user.Email,
			"alterId": 0,
			"level":   0,
		})
	}
	inbound := map[string]any{
		"tag":      "inbound-main",
		"listen":   nonEmptyLocal(node.ListenIP, "0.0.0.0"),
		"port":     node.Port,
		"protocol": "vmess",
		"settings": map[string]any{
			"clients": clients,
		},
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls"},
		},
	}
	stream, err := buildStreamSettings(agentCfg, node)
	if err != nil {
		return nil, err
	}
	if len(stream) > 0 {
		inbound["streamSettings"] = stream
	}
	return inbound, nil
}

func buildTrojanInbound(agentCfg Config, node NodeConfig, users []NodeUser) (map[string]any, error) {
	clients := make([]map[string]any, 0, len(users))
	for _, user := range users {
		clients = append(clients, map[string]any{
			"password": user.Password,
			"email":    user.Email,
			"level":    0,
		})
	}
	inbound := map[string]any{
		"tag":      "inbound-main",
		"listen":   nonEmptyLocal(node.ListenIP, "0.0.0.0"),
		"port":     node.Port,
		"protocol": "trojan",
		"settings": map[string]any{
			"clients": clients,
		},
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls"},
		},
	}
	stream, err := buildStreamSettings(agentCfg, node)
	if err != nil {
		return nil, err
	}
	if len(stream) > 0 {
		inbound["streamSettings"] = stream
	}
	return inbound, nil
}

func buildShadowsocksInbound(node NodeConfig, users []NodeUser) (map[string]any, error) {
	clients := make([]map[string]any, 0, len(users))
	for _, user := range users {
		clients = append(clients, map[string]any{
			"email":    user.Email,
			"password": user.Password,
			"method":   nonEmptyLocal(user.Method, "chacha20-ietf-poly1305"),
			"level":    0,
		})
	}
	return map[string]any{
		"tag":      "inbound-main",
		"listen":   nonEmptyLocal(node.ListenIP, "0.0.0.0"),
		"port":     node.Port,
		"protocol": "shadowsocks",
		"settings": map[string]any{
			"network": "tcp,udp",
			"clients": clients,
		},
	}, nil
}

func buildStreamSettings(agentCfg Config, node NodeConfig) (map[string]any, error) {
	stream := map[string]any{
		"network":  nonEmptyLocal(node.Transport, "tcp"),
		"security": nonEmptyLocal(node.Security, "none"),
	}

	switch node.Security {
	case "tls":
		if strings.TrimSpace(agentCfg.TLSCertFile) == "" || strings.TrimSpace(agentCfg.TLSKeyFile) == "" {
			return nil, fmt.Errorf("tls 节点缺少本地证书路径配置")
		}
		stream["tlsSettings"] = map[string]any{
			"certificates": []map[string]any{
				{
					"certificateFile": agentCfg.TLSCertFile,
					"keyFile":         agentCfg.TLSKeyFile,
				},
			},
		}
	case "reality":
		if strings.TrimSpace(agentCfg.RealityPrivateKey) == "" || strings.TrimSpace(agentCfg.RealityDest) == "" {
			return nil, fmt.Errorf("reality 节点缺少本地私钥或 dest 配置")
		}
		serverNames := agentCfg.RealityServerNames
		if len(serverNames) == 0 && strings.TrimSpace(node.SNI) != "" {
			serverNames = []string{node.SNI}
		}
		stream["realitySettings"] = map[string]any{
			"show":        false,
			"dest":        agentCfg.RealityDest,
			"xver":        0,
			"privateKey":  agentCfg.RealityPrivateKey,
			"shortIds":    []string{node.ShortID},
			"serverNames": serverNames,
		}
	}

	switch node.Transport {
	case "ws":
		stream["wsSettings"] = map[string]any{
			"path": node.Path,
			"headers": map[string]any{
				"Host": nonEmptyLocal(node.HostHeader, node.SNI),
			},
		}
	case "grpc":
		stream["grpcSettings"] = map[string]any{
			"serviceName": node.Path,
		}
	}

	return stream, nil
}

func nonEmptyLocal(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return value
}
