# Security Policy

## Reporting a Vulnerability

Please do not open a public issue for suspected security vulnerabilities.

If you believe you have found a security problem in `v2-plane`, contact the
project maintainers through a private channel available on the repository host
or another pre-agreed private contact method.

When reporting, include:

- A short description of the issue
- Affected component or endpoint
- Reproduction steps or a proof of concept
- Impact assessment
- Any suggested mitigation if available

## Scope

Security-sensitive areas in this repository include:

- Authentication and session handling
- LDAP / OIDC integration
- Local admin recovery and password handling
- Secret storage and configuration encryption
- Node registration and `AgentToken` handling
- Subscription generation and node-facing APIs

## Handling Guidelines

- Do not include real credentials, private keys, production tokens, or customer
  data in reports.
- Use sanitized configuration and demo data when sharing reproduction steps.
- If a report depends on a third-party dependency issue, include the upstream
  advisory when possible.

## Supported Versions

This project is still evolving. Security fixes are handled on a best-effort
basis for the latest mainline code unless maintainers document a narrower
support policy in the future.
