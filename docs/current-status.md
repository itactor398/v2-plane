# Current Status

## Date

Current checkpoint: `2026-04-16`

## What Exists Now

The new control plane already has:

- a runnable Go server
- login page
- admin page shell with fixed left navigation
- local session demo flow
- user list page
- permission control page
- subscription page
- settings page
- logs page

## What Is Still Demo-Level

These parts still use simplified logic:

- LDAP authentication
- OIDC / SSO callback handling
- LDAP directory data
- node management
- audit statistics

## What Is Already Stateful

The following are already persisted to local JSON files:

- users
- permission rules
- subscriptions
- audit logs

## Confirmed Product Rules

### Login

- account/password login via LDAP
- SSO login via internal OIDC
- account binding by email

### User lifecycle

- default management action: archive
- privileged action: hard delete
- archived users release reusable identifiers

### Permission control

Match types:

- OU
- group
- user

Policies:

- admin
- allow login
- deny login

Default policy:

- deny if no rule matches

### Subscriptions

Users should be able to:

- get their own subscription address
- receive multiple client formats

Administrators should be able to:

- define client profiles
- define subscription rule packs

### Audit

Planned target:

- traffic statistics
- request statistics
- destination domain statistics
- destination IP statistics

## Immediate Next Step

The next development step should continue from:

- stable UI
- current JSON persistence

and move towards:

- real persistence
- real LDAP / OIDC
- real subscription delivery policy
