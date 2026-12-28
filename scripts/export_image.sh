#!/bin/bash
# Export + gzip the image for platform submission (<= 3GB).
set -euo pipefail
cd "$(dirname "$0")/.."
TAG="${1:-tsec-agent:latest}"
OUT="${2:-agent.tar.gz}"

echo "exporting $TAG -> $OUT ..."
docker save "$TAG" | gzip > "$OUT"
SIZE=$(du -h "$OUT" | cut -f1)
echo "done: $OUT ($SIZE)"

# 3GB guard
BYTES=$(stat -c %s "$OUT" 2>/dev/null || stat -f %z "$OUT")
LIMIT=$((3 * 1024 * 1024 * 1024))
if [ "$BYTES" -gt "$LIMIT" ]; then
    echo "WARNING: $OUT exceeds the 3GB platform limit — slim the image!"
    exit 1
fi
echo "OK: within the 3GB limit."