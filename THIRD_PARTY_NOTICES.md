# Third-Party Notices

This repository is published under the MIT License for the code authored in this project.

At the same time, this project interoperates with, references, or draws product and ecosystem inspiration from a number of third-party projects. Their names, trademarks, licenses, and source code remain the property of their respective authors and communities.

This document clarifies those relationships at a high level.

## Scope

Unless explicitly stated otherwise:

- This repository does **not** claim ownership of third-party project names, brands, logos, screenshots, or documentation.
- Compatibility with a third-party runtime or client format does **not** imply endorsement, affiliation, or official relationship.
- References to external projects in documentation or UI are generally used to describe compatibility targets, runtime dependencies, client formats, or product inspiration.
- If a third-party source file, template, or code fragment is copied into this repository in the future, the corresponding copyright and license notice should be preserved and this file should be updated.

## Referenced / Integrated Projects

### Xray-core

- Project: Xray-core
- Upstream: https://github.com/XTLS/Xray-core
- Role in this repository:
  - Go dependency
  - Runtime integration target for `node-agent`
  - Source of gRPC stats API compatibility and Xray runtime behavior assumptions
- Current repository usage:
  - Imported as a Go module dependency
  - Not vendored into this repository as a copied source tree
- Upstream license:
  - MPL-2.0

### sing-box

- Project: sing-box
- Upstream: https://github.com/SagerNet/sing-box
- Role in this repository:
  - Compatible subscription output target
  - Reference for outbound schema and client configuration structure
- Current repository usage:
  - Compatibility / ecosystem reference
  - Not included as a copied source tree in this repository
- Upstream license:
  - GPL-3.0-or-later
- Additional note:
  - Upstream project naming and branding should not be used in a way that implies official association.

### hysteria

- Project: hysteria
- Upstream: https://github.com/apernet/hysteria
- Role in this repository:
  - Runtime / protocol ecosystem reference
  - Compatible node protocol target
- Current repository usage:
  - Compatibility / ecosystem reference
  - Not included as a copied source tree in this repository
- Upstream license:
  - MIT

### Xboard

- Project: Xboard
- Upstream: https://github.com/cedar2025/Xboard
- Role in this repository:
  - Product and panel interaction inspiration
  - Subscription template and client compatibility reference
- Current repository usage:
  - Product / UX inspiration
  - No upstream source tree is included in this repository
- Upstream license:
  - MIT

### SSPanel-UIM

- Project: SSPanel-UIM
- Upstream: https://github.com/Anankke/SSPanel-UIM
- Role in this repository:
  - Product information architecture inspiration
  - User / subscription / node / audit panel interaction reference
- Current repository usage:
  - Product / UX inspiration
  - No upstream source tree is included in this repository
- Upstream license:
  - MIT

## Client / Format Compatibility References

The project may reference third-party client names or formats such as:

- Clash Meta / Mihomo
- sing-box
- v2rayN / v2rayNG

These references are used to describe compatibility targets or subscription output formats. They do not indicate that this repository is an official client distribution or affiliated project.

## Branding and Naming

The following should be treated as third-party brands or project identifiers:

- Xray
- sing-box
- hysteria
- Xboard
- SSPanel / SSPanel-UIM
- Clash Meta / Mihomo
- v2rayN / v2rayNG

This repository should avoid presenting itself as an official fork, endorsed edition, or affiliated release of those projects unless explicit permission has been obtained.

## Future Updates

If future changes introduce any of the following into this repository:

- copied upstream source files
- copied templates or front-end assets
- copied configuration generators
- embedded third-party icons, logos, or screenshots

then this file should be updated to record:

- the exact upstream project
- the applicable license
- the files affected
- any attribution text that must be preserved

## Feedback

If you believe any third-party code, template, asset, attribution, or license notice in this repository is missing, inaccurate, or potentially infringing, please report it. The intention of this project is to learn, experiment, and build in good faith, and any confirmed issue should be corrected promptly.
