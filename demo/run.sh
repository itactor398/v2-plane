#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG_PATH="$ROOT_DIR/demo/control-plane.sqlite.yaml"

mkdir -p "$ROOT_DIR/demo/data"

source /opt/v2/.tooling/env.sh
cd "$ROOT_DIR"
export V2_PLANE_CONFIG="$CONFIG_PATH"

go run ./cmd/server
