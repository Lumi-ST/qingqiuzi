#!/usr/bin/env bash
# 只构建/导出腾讯平台版。与渗透版完全解耦——改了腾讯版不必重建渗透版。
cd "$(dirname "$0")/.." || exit 1
docker build -f docker/Dockerfile -t tsec-agent:latest -t qingqiuzi:latest . || exit 1
bash scripts/export_image.sh tsec-agent:latest tencent.tar.gz || exit 1
gzip -t tencent.tar.gz && echo "GZIP OK" || exit 1
ls -la tencent.tar.gz