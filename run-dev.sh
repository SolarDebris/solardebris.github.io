#!/bin/bash
set -euo pipefail

cd /app/backend
gunicorn --reload -w 2 -b 0.0.0.0:5000 blog:app &
backend_pid=$!

cleanup() {
  kill "$backend_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

cd /app/frontend
exec npm run dev
