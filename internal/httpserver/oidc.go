package httpserver

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"

	coreosoidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"v2-plane/internal/config"
	"v2-plane/internal/modules/auth"
)

func oidcAuthRedirectURL(ctx context.Context, cfg config.AuthConfig, state, nonce string) (string, error) {
	oauthConfig, _, err := oidcClients(ctx, cfg)
	if err != nil {
		return "", err
	}
	return oauthConfig.AuthCodeURL(state, coreosoidc.Nonce(nonce)), nil
}

func exchangeOIDCCode(ctx context.Context, cfg config.AuthConfig, code, nonce string) (auth.Subject, error) {
	oauthConfig, provider, err := oidcClients(ctx, cfg)
	if err != nil {
		return auth.Subject{}, err
	}

	ctx = oidcContext(ctx, cfg)
	token, err := oauthConfig.Exchange(ctx, code)
	if err != nil {
		return auth.Subject{}, fmt.Errorf("OIDC 授权码交换失败")
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		return auth.Subject{}, fmt.Errorf("OIDC 响应缺少 id_token")
	}

	verifier := provider.Verifier(&coreosoidc.Config{ClientID: cfg.OIDC.ClientID})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return auth.Subject{}, fmt.Errorf("OIDC id_token 校验失败")
	}
	if strings.TrimSpace(nonce) == "" || idToken.Nonce != nonce {
		return auth.Subject{}, fmt.Errorf("OIDC nonce 校验失败")
	}

	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return auth.Subject{}, fmt.Errorf("OIDC claims 解析失败")
	}
	return oidcClaimsSubject(cfg, claims)
}

func oidcClients(ctx context.Context, cfg config.AuthConfig) (*oauth2.Config, *coreosoidc.Provider, error) {
	ctx = oidcContext(ctx, cfg)
	provider, err := coreosoidc.NewProvider(ctx, cfg.OIDC.Issuer)
	if err != nil {
		return nil, nil, err
	}
	return &oauth2.Config{
		ClientID:     cfg.OIDC.ClientID,
		ClientSecret: cfg.OIDC.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  cfg.OIDC.RedirectURI,
		Scopes:       oidcScopes(cfg),
	}, provider, nil
}

func oidcContext(ctx context.Context, cfg config.AuthConfig) context.Context {
	if !cfg.OIDC.InsecureSkipVerify {
		return ctx
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
			},
		},
	}
	return context.WithValue(ctx, oauth2.HTTPClient, client)
}

func oidcScopes(cfg config.AuthConfig) []string {
	scopes := append([]string(nil), cfg.OIDC.Scopes...)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	if !containsString(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	return scopes
}

func oidcClaimsSubject(cfg config.AuthConfig, claims map[string]any) (auth.Subject, error) {
	emailClaim := strings.TrimSpace(cfg.OIDC.EmailClaim)
	if emailClaim == "" {
		emailClaim = "email"
	}
	email := claimString(claims, emailClaim)
	if email == "" {
		return auth.Subject{}, fmt.Errorf("OIDC claims 缺少邮箱字段")
	}

	userNameClaim := strings.TrimSpace(cfg.OIDC.UserNameClaim)
	if userNameClaim == "" {
		userNameClaim = "preferred_username"
	}
	userName := claimString(claims, userNameClaim)
	if userName == "" {
		userName = claimString(claims, "name")
	}
	if userName == "" {
		userName = strings.SplitN(email, "@", 2)[0]
	}

	groupsClaim := strings.TrimSpace(cfg.OIDC.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = "groups"
	}

	return auth.Subject{
		Email:    strings.ToLower(email),
		UserName: userName,
		GroupDNs: claimStringSlice(claims, groupsClaim),
	}, nil
}

func claimString(claims map[string]any, key string) string {
	if key == "" {
		return ""
	}
	value, ok := claims[key]
	if !ok {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	default:
		return ""
	}
}

func claimStringSlice(claims map[string]any, key string) []string {
	if key == "" {
		return nil
	}
	value, ok := claims[key]
	if !ok {
		return nil
	}
	switch typed := value.(type) {
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
				out = append(out, strings.TrimSpace(text))
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if strings.TrimSpace(item) != "" {
				out = append(out, strings.TrimSpace(item))
			}
		}
		return out
	case string:
		if strings.TrimSpace(typed) == "" {
			return nil
		}
		return []string{strings.TrimSpace(typed)}
	default:
		return nil
	}
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
