#!/bin/bash
# Run the offline test suite (mock platform, stub LLM — no credentials needed).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m unittest discover -s tests -v "$@"