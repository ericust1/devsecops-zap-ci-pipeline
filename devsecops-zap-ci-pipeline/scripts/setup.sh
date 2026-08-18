#!/usr/bin/env bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")"/.. && pwd)"

echo "[1/5] Creating virtual environment..."
python3 -m venv "${PROJECT_ROOT}/venv"
source "${PROJECT_ROOT}/venv/bin/activate"

echo "[2/5] Installing Python dependencies..."
pip install --upgrade pip -q
pip install -r "${PROJECT_ROOT}/requirements.txt" -q

echo "[3/5] Creating reports directory..."
mkdir -p "${PROJECT_ROOT}/reports"

echo "[4/5] Pulling Docker images..."
docker pull owasp/zap2docker-stable:2.14.0
docker pull bkimminich/juice-shop:latest

echo "[5/5] Starting lab environment..."
docker compose -f "${PROJECT_ROOT}/lab/docker-compose.yml" up -d

echo ""
echo "Setup complete. ZAP API: http://localhost:8080"
echo "Juice Shop target: http://localhost:3000"
echo "Activate venv: source ${PROJECT_ROOT}/venv/bin/activate"
