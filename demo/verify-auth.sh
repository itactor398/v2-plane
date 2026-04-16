#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

source /opt/v2/.tooling/env.sh
cd "$ROOT_DIR"

go test ./internal/httpserver ./internal/modules/auth ./internal/modules/permissions ./internal/storage
