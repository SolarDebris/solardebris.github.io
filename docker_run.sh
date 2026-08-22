#!/bin/bash
set -euo pipefail

project_dir=$(cd "$(dirname "$0")" && pwd)

docker build -f "$project_dir/Dockerfile.dev" -t solardebris-website-dev "$project_dir"
docker run --rm -it \
  -p 3000:3000 \
  -p 5000:5000 \
  -v "$project_dir:/app" \
  -v solardebris_node_modules:/app/frontend/node_modules \
  solardebris-website-dev
