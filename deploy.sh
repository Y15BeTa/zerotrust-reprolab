#!/usr/bin/env bash
set -euo pipefail

SPRITE_NAME="${1:-zerotrust-inbox}"
FLY_BIN="${FLY_BIN:-$HOME/.fly/bin/flyctl}"

echo "==> Packaging project files..."
TMP_TAR="$(mktemp /tmp/hackmas_deploy_XXXXXX.tar.gz)"
trap 'rm -f "$TMP_TAR"' EXIT

tar -czf "$TMP_TAR" \
  --exclude='.git' \
  --exclude='.venv' \
  --exclude='__pycache__' \
  --exclude='.DS_Store' \
  requirements.txt app

echo "==> Uploading archive to Sprite '$SPRITE_NAME'..."
"$FLY_BIN" sprites exec -s "$SPRITE_NAME" -- mkdir -p /home/sprite/app /home/sprite/app/data
"$FLY_BIN" sprites file cp "$TMP_TAR" "$SPRITE_NAME:/tmp/app_bundle.tar.gz" 2>/dev/null || \
  "$FLY_BIN" sprites exec -s "$SPRITE_NAME" -- bash -lc 'cat > /tmp/app_bundle.tar.gz' < "$TMP_TAR"

echo "==> Extracting and installing Python dependencies inside Sprite..."
"$FLY_BIN" sprites exec -s "$SPRITE_NAME" -- bash -lc '
set -euo pipefail
cd /home/sprite/app
tar -xzf /tmp/app_bundle.tar.gz
rm -f /tmp/app_bundle.tar.gz
if [ ! -d .venv ]; then
  uv venv .venv
fi
uv pip install --python .venv/bin/python -r requirements.txt
'

echo "==> Registering and restarting persistent HTTP service on port 8080..."
"$FLY_BIN" sprites services register -s "$SPRITE_NAME" http \
  --port 8080 \
  --cwd /home/sprite/app \
  --restart always \
  --description "ZeroTrust Inbox Agent Web UI & API" \
  -- /home/sprite/app/.venv/bin/uvicorn app.server:app --host 0.0.0.0 --port 8080
"$FLY_BIN" sprites services restart -s "$SPRITE_NAME" http

echo "==> Exposing public URL for hackathon demo..."
"$FLY_BIN" sprites config update -s "$SPRITE_NAME" --url-auth public

echo "==> Done! Live Sprite URL:"
"$FLY_BIN" sprites url -s "$SPRITE_NAME"
