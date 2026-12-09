# IoTBOMGuard - Pipeline Harness

Unified SBOM, CBOM, and AI-BOM verification for IoT firmware, Matter SDK artifacts, and Edge-AI devices.

## Flow

| Stage | What happens |
|---|---|
| `1_analysis_object/iot-bom-guard/` | Generates/hosts the 12-device IoT benchmark corpus (CycloneDX 1.6 and SPDX 3.0) with real OpenSSL X.509/Matter certificates, TFLite `TFL3` binaries, ONNX models, and `ground_truth.json`. |
| `2_preprocess/iot-bom-guard/` | Extracts software versions, cryptographic primitives, X.509 certificates, key leaks, and embedded AI model metadata independently of declared BOM files. |
| `3_security_analysis/iot-bom-guard/` | Normalizes BOMs, enforces 15 formal rules across SBOM/CBOM/AI-BOM/Cross-BOM domains, runs single-domain baselines, and executes the adversarial static-boundary suite. |
| `4_analysis_output/iot-bom-guard/` | Emits `benchmark_results.json`, `findings_sarif.json` (SARIF 2.1.0), and `adversarial_and_real_eval.json`. |

## Running

```bash
./pipeline_harness/iot-bom-guard/run.sh
```
