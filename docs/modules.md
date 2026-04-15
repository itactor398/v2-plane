# Modules

## 1. Auth

Responsibilities:

- LDAP login
- OIDC / SSO login
- session issuance
- identity binding by email
- future:
  - real LDAP validation
  - real OIDC callback exchange

Current status:

- runnable demo flow exists

## 2. Users

Responsibilities:

- local user records
- archived user records
- lifecycle operations
- archive / restore / hard delete

Current status:

- implemented with JSON persistence

## 3. Permissions

Responsibilities:

- rules based on OU
- rules based on group
- rules based on individual user
- policies:
  - admin
  - allow
  - deny
- default deny when no rule matches

Current status:

- implemented with JSON persistence

## 4. Subscriptions

Responsibilities:

- user subscription address
- multi-client subscription output
- administrator-defined rule packs
- strategy merge before delivery

Current status:

- first version exists:
  - token generation
  - multiple client URLs
  - client profile templates

## 5. Nodes

Responsibilities:

- node registration
- node grouping
- runtime configuration delivery
- health and sync

Current status:

- placeholder only

## 6. Audit

Responsibilities:

- traffic statistics
- request statistics
- destination domain statistics
- destination IP statistics
- management audit logs

Current status:

- simple audit log list exists
- advanced statistics not started yet
