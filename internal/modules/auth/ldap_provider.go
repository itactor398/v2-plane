package auth

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"v2-plane/internal/config"
)

func TestLDAPConnectivity(cfg config.AuthConfig) error {
	if !cfg.LDAPConfigured() {
		return fmt.Errorf("LDAP 配置不完整")
	}
	conn, err := dialLDAP(cfg.LDAP)
	if err != nil {
		return err
	}
	defer conn.Close()

	return conn.Bind(cfg.LDAP.BindDN, cfg.LDAP.BindPassword)
}

func authenticateLDAP(cfg config.AuthConfig, username, password string) (Subject, error) {
	if !cfg.LDAPConfigured() {
		return Subject{}, fmt.Errorf("LDAP 配置不完整")
	}
	conn, err := dialLDAP(cfg.LDAP)
	if err != nil {
		return Subject{}, fmt.Errorf("LDAP 连接失败")
	}
	defer conn.Close()

	if err := conn.Bind(cfg.LDAP.BindDN, cfg.LDAP.BindPassword); err != nil {
		return Subject{}, fmt.Errorf("LDAP 服务账号认证失败")
	}

	entry, err := searchLDAPUser(conn, cfg.LDAP, username)
	if err != nil {
		return Subject{}, err
	}
	if err := conn.Bind(entry.DN, password); err != nil {
		return Subject{}, fmt.Errorf("账号或密码错误")
	}
	return ldapEntrySubject(cfg.LDAP, entry, username)
}

func authenticateLDAPByEmail(cfg config.AuthConfig, email, password string) (Subject, error) {
	if !cfg.LDAPConfigured() {
		return Subject{}, fmt.Errorf("LDAP 配置不完整")
	}
	conn, err := dialLDAP(cfg.LDAP)
	if err != nil {
		return Subject{}, fmt.Errorf("LDAP 连接失败")
	}
	defer conn.Close()

	if err := conn.Bind(cfg.LDAP.BindDN, cfg.LDAP.BindPassword); err != nil {
		return Subject{}, fmt.Errorf("LDAP 服务账号认证失败")
	}

	entry, err := searchLDAPUserByEmail(conn, cfg.LDAP, email)
	if err != nil {
		return Subject{}, err
	}
	if err := conn.Bind(entry.DN, password); err != nil {
		return Subject{}, fmt.Errorf("账号或密码错误")
	}
	return ldapEntrySubject(cfg.LDAP, entry, email)
}

func dialLDAP(cfg config.LDAPConfig) (*ldap.Conn, error) {
	rawURL, tlsConfig, err := ldapConnectionConfig(cfg)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	opts := []ldap.DialOpt{ldap.DialWithDialer(dialer)}
	if strings.HasPrefix(rawURL, "ldaps://") {
		opts = append(opts, ldap.DialWithTLSConfig(tlsConfig))
	}

	conn, err := ldap.DialURL(rawURL, opts...)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(rawURL, "ldap://") && cfg.StartTLS {
		if err := conn.StartTLS(tlsConfig); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	conn.SetTimeout(5 * time.Second)
	return conn, nil
}

func ldapConnectionConfig(cfg config.LDAPConfig) (string, *tls.Config, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return "", nil, fmt.Errorf("LDAP 地址不能为空")
	}

	if !strings.Contains(host, "://") {
		if _, port, err := net.SplitHostPort(host); err == nil && port == "636" {
			host = "ldaps://" + host
		} else {
			host = "ldap://" + host
		}
	}

	parsed, err := url.Parse(host)
	if err != nil {
		return "", nil, err
	}
	serverName := parsed.Hostname()
	if serverName == "" {
		return "", nil, fmt.Errorf("LDAP 地址不能为空")
	}

	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
	return parsed.String(), tlsConfig, nil
}

func searchLDAPUser(conn *ldap.Conn, cfg config.LDAPConfig, username string) (*ldap.Entry, error) {
	filter := buildLDAPUserFilter(cfg, username)
	attrs := []string{
		strings.TrimSpace(cfg.EmailField),
		strings.TrimSpace(cfg.UserNameField),
		strings.TrimSpace(cfg.GroupField),
		"cn",
	}
	attrs = compactStrings(attrs)
	request := ldap.NewSearchRequest(
		cfg.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		5,
		false,
		filter,
		attrs,
		nil,
	)
	result, err := conn.Search(request)
	if err != nil {
		return nil, fmt.Errorf("LDAP 查询失败")
	}
	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("账号不存在")
	}
	if len(result.Entries) > 1 {
		return nil, fmt.Errorf("LDAP 返回了多条同名账号")
	}
	return result.Entries[0], nil
}

func searchLDAPUserByEmail(conn *ldap.Conn, cfg config.LDAPConfig, email string) (*ldap.Entry, error) {
	emailField := strings.TrimSpace(cfg.EmailField)
	if emailField == "" {
		emailField = "mail"
	}
	request := ldap.NewSearchRequest(
		cfg.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		5,
		false,
		fmt.Sprintf("(%s=%s)", emailField, ldap.EscapeFilter(strings.TrimSpace(email))),
		compactStrings([]string{
			emailField,
			strings.TrimSpace(cfg.UserNameField),
			strings.TrimSpace(cfg.GroupField),
			"cn",
		}),
		nil,
	)
	result, err := conn.Search(request)
	if err != nil {
		return nil, fmt.Errorf("LDAP 查询失败")
	}
	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("账号不存在")
	}
	if len(result.Entries) > 1 {
		return nil, fmt.Errorf("LDAP 返回了多条同名账号")
	}
	return result.Entries[0], nil
}

func buildLDAPUserFilter(cfg config.LDAPConfig, username string) string {
	loginField := strings.TrimSpace(cfg.LoginField)
	if loginField == "" {
		loginField = "sAMAccountName"
	}
	escapedUsername := ldap.EscapeFilter(strings.TrimSpace(username))
	filter := strings.TrimSpace(cfg.UserFilter)
	if filter == "" {
		return fmt.Sprintf("(%s=%s)", loginField, escapedUsername)
	}
	filter = strings.ReplaceAll(filter, "{login_field}", ldap.EscapeFilter(loginField))
	filter = strings.ReplaceAll(filter, "{login}", escapedUsername)
	return filter
}

func ldapEntrySubject(cfg config.LDAPConfig, entry *ldap.Entry, username string) (Subject, error) {
	emailField := strings.TrimSpace(cfg.EmailField)
	if emailField == "" {
		emailField = "mail"
	}
	userNameField := strings.TrimSpace(cfg.UserNameField)
	if userNameField == "" {
		userNameField = "displayName"
	}
	groupField := strings.TrimSpace(cfg.GroupField)
	if groupField == "" {
		groupField = "memberOf"
	}

	email := strings.TrimSpace(entry.GetAttributeValue(emailField))
	if email == "" && strings.Contains(username, "@") {
		email = strings.TrimSpace(username)
	}
	if email == "" {
		return Subject{}, fmt.Errorf("LDAP 账号缺少邮箱属性")
	}

	userName := strings.TrimSpace(entry.GetAttributeValue(userNameField))
	if userName == "" {
		userName = strings.TrimSpace(entry.GetAttributeValue("cn"))
	}
	if userName == "" {
		userName = strings.SplitN(email, "@", 2)[0]
	}

	return Subject{
		Email:    strings.ToLower(email),
		UserName: userName,
		OUDN:     deriveOUDN(entry.DN),
		GroupDNs: compactStrings(entry.GetAttributeValues(groupField)),
	}, nil
}

func deriveOUDN(dn string) string {
	parts := strings.Split(strings.TrimSpace(dn), ",")
	if len(parts) <= 1 {
		return ""
	}
	return strings.Join(parts[1:], ",")
}

func compactStrings(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		out = append(out, item)
	}
	return out
}
