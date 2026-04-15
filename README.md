# Enterprise Control Plane

`enterprise-control-plane` is the new self-owned Go control plane.

Its long-term goal is:

- own enterprise authentication and identity
- own local user lifecycle and permission control
- own subscription generation and policy delivery
- own auditing and node control
- continue to reuse open-source node runtimes such as `Xray`, `sing-box`, and `hysteria`

It is **not** intended to reimplement proxy runtimes themselves.

## Relation To Existing Projects

This workspace currently keeps two projects:

- `/opt/v2/sspanel-auth-bridge`
  - existing bridge / prototype project
  - kept as-is for reference and UI source
- `/opt/v2/enterprise-control-plane`
  - new formal project
  - current main line for future development

## Current Implemented State

This project is no longer an empty scaffold.

Current demo-capable modules:

- `auth`
  - LDAP login demo
  - OIDC / SSO login demo
  - local session issuing
- `users`
  - local user list
  - archive / restore / hard delete
  - JSON persistence
- `permissions`
  - LDAP tree demo
  - permission rules
  - match types:
    - OU
    - group
    - user
  - policies:
    - admin
    - allow
    - deny
  - JSON persistence
- `subscriptions`
  - user subscription token
  - multi-client subscription address generation
  - client profile templates
  - JSON persistence
- `audit`
  - simple audit log list
  - JSON persistence

## Current Storage Mode

Current development storage is file-based JSON.

Data files are created under:

- `./data/users.json`
- `./data/permissions.json`
- `./data/subscriptions.json`
- `./data/audit_logs.json`

This is intentional for the current stage so that:

- features can be iterated quickly
- behavior and UI can be confirmed before moving to MySQL / ClickHouse

## Current Demo Routes

Login and user entry:

- `/login`
- `/login/ldap`
- `/login/sso/enterprise`
- `/callback/enterprise`
- `/user`
- `/logout`

Admin routes:

- `/admin/dashboard`
- `/admin/users`
- `/admin/permissions`
- `/admin/nodes`
- `/admin/subscriptions`
- `/admin/audit`
- `/admin/settings`
- `/admin/logs`

Subscription output:

- `/sub/{token}`
- `/sub/{token}/clash`
- `/sub/{token}/singbox`
- `/sub/{token}/v2ray`

## Run

```bash
source /opt/v2/.tooling/env.sh
cd /opt/v2/enterprise-control-plane
go run ./cmd/server
```

Default listen address:

- `0.0.0.0:9090`

## Build

```bash
source /opt/v2/.tooling/env.sh
cd /opt/v2/enterprise-control-plane
go build -o bin/enterprise-control-plane ./cmd/server
```

## Current UI Policy

The UI direction is already aligned and should not be reinvented per page.

Rules:

- continue to reuse the approved UI structure from the bridge prototype
- do not redesign pages from scratch without confirmation
- future pages should prefer mature open-source page structures and interactions
- do not add marketing-style copy or decorative layout noise

## Next Functional Priorities

Near-term priorities remain:

1. `users` from JSON to database persistence
2. `permissions` from JSON to database persistence
3. real LDAP integration
4. real OIDC integration
5. subscription management beyond address generation
6. node management
7. richer audit statistics
