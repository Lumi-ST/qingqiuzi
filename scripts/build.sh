#!/bin/bash
# Build the agent image.
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${1:-tsec-agent:latest}"
docker build -f docker/Dockerfile -t "$TAG" .
echo
echo "image size:"
docker images "$TAG"
echo
echo "export for submission:"
echo "  docker save $TAG | gzip > agent.tar.gz   (must be <= 3GB)"