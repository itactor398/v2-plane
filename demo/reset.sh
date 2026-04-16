#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DB_PATH="$ROOT_DIR/demo/data/control-plane.db"

rm -f "$DB_PATH"
echo "removed $DB_PATH"
