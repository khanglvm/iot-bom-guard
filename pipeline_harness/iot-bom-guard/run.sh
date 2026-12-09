#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
echo "[IoTBOMGuard] Stage 1: Generating / verifying 12-device IoT benchmark corpus..."
python3 "$REPO_ROOT/1_analysis_object/iot-bom-guard/generate_benchmark.py"
echo "[IoTBOMGuard] Stage 2-4: Running evidence extraction, unified cross-BOM verification, and baseline benchmark..."
python3 "$REPO_ROOT/3_security_analysis/iot-bom-guard/evaluate.py"
echo "[IoTBOMGuard] Outputs written to: $REPO_ROOT/4_analysis_output/iot-bom-guard/"
