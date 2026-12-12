#!/usr/bin/env bash
# Assemble a minimal docker build context for the demo into $1 (default ./_ctx).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/agentstack48/deploy/_ctx}"
rm -rf "$OUT"; mkdir -p "$OUT"
cp "$ROOT/pyproject.toml" "$ROOT/README.md" "$ROOT/LICENSE" "$OUT/"
rsync -a --exclude __pycache__ --exclude 'ui/' --exclude 'demo/' "$ROOT/app" "$OUT/"
rsync -a --exclude __pycache__ --exclude 'results/outbox' --exclude 'deploy/_ctx' --exclude 'video' --exclude 'slides' "$ROOT/agentstack48" "$OUT/"
cp "$ROOT/agentstack48/deploy/Dockerfile" "$OUT/Dockerfile"
echo "$OUT"
