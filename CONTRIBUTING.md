# Contributing

## Development Setup

Build the control plane and node agent:

```bash
cd /opt/v2/v2-plane
make build build-nodeagent
```

Run tests:

```bash
cd /opt/v2/v2-plane
make test
```

Run the local demo:

```bash
cd /opt/v2/v2-plane
export V2_PLANE_LOCAL_ADMIN_PASSWORD='ChangeMe-Admin'
bash demo/run.sh
```

## Contribution Guidelines

- Keep changes scoped. Separate refactors from behavior changes when practical.
- Update docs when user-facing behavior, config, or deployment steps change.
- Prefer example domains, example credentials, and demo-safe data in tests and
  sample configuration.
- Do not commit real secrets, production hostnames, private certificates, or
  customer data.
- Prefer environment variables for passwords, tokens, and client secrets.
- If you add demo defaults, keep them obviously synthetic and safe for public
  distribution.

## Code Style

- Follow existing Go formatting and project structure.
- Keep comments short and only where they add real value.
- Add or update tests when changing persistence, auth flows, subscription
  rendering, or node-agent behavior.

## Pull Requests

When opening a change, include:

- What changed
- Why it changed
- How it was tested
- Any config, migration, or rollout impact

If your change affects security-sensitive behavior, call that out explicitly in
the PR description.
