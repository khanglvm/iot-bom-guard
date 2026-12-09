# IoTBOMGuard

Unified SBOM, CBOM, and AI-BOM verification framework for IoT firmware, Matter SDK builds, and Edge-AI devices. Built for Track 2 of the NSF SafeIoT Center Hackathon and structured to drop directly into [`systemsecurity-uiuc/safeiot-supply-chain-pipeline`](https://github.com/systemsecurity-uiuc/safeiot-supply-chain-pipeline).

## Why IoTBOMGuard

Existing IoT supply-chain tools check one Bill of Materials at a time. An SBOM tool misses shadow cryptography and undocumented TinyML models; a CBOM scanner misses missing crypto libraries in the SBOM; an AI-BOM validator cannot tell whether a biometric camera model sends telemetry over cleartext HTTP.

IoTBOMGuard extracts software, cryptographic, certificate, key-leak, and embedded ML model evidence directly from device artifacts, normalizes CycloneDX 1.6 and SPDX 3.0 manifests into one graph, and enforces 15 verification rules across four domains:

- **SBOM (`S1`-`S4`)**: Missing components, version drift, phantom entries, and known IoT CVEs (`mbedtls`, `openssl`, `wolfssl`, `busybox`, `dropbear`, `mosquitto`, `curl`, `zlib`, `lwip`, `freertos`).
- **CBOM (`C1`-`C4`)**: Undeclared shadow crypto, deprecated algorithms and protocols (`MD5`, `SHA-1`, `RC4`, `3DES`, `DES`, `AES-ECB`, `RSA-1024`, `TLS 1.0/1.1`, cleartext `http://`/`mqtt://`), hardcoded private keys or invalid X.509/Matter DAC certificates, and missing NIST IR 8547 / OMB M-23-02 post-quantum migration metadata.
- **AI-BOM (`A1`-`A3`)**: Shadow on-device models (`.tflite`, `.onnx`, `.gguf`, `.safetensors`, and C weight arrays containing `TFL3` magic bytes), SHA-256/format/quantization integrity drift, and missing EU AI Act Annex IV provenance or privacy disclosures.
- **Cross-BOM Invariants (`X1`-`X4`)**:
  - `X1_AI_RUNTIME_ORPHAN`: Embedded AI model with no inference runtime (`tflite-micro`, `onnxruntime`, `cmsis-nn`) declared in the SBOM.
  - `X2_CRYPTO_LIB_ORPHAN`: CBOM primitives with no backing cryptographic library (`mbedtls`, `openssl`, `wolfssl`, `tinycrypt`) in the SBOM.
  - `X3_SENSITIVE_AI_WEAK_CRYPTO`: Biometric, voice, vision, or medical Edge-AI paired with weak/cleartext transport or missing AEAD/TLS >= 1.2 encryption.
  - `X4_BOM_FORMAT_SCHEMA_GAP`: Missing NTIA/CycloneDX/SPDX minimum elements (supplier, timestamp, serial/ID, dependency graph).

## SafeIoT 4-Stage Pipeline Layout

```
iot-bom-guard/
├── 1_analysis_object/iot-bom-guard/   # 12-device benchmark generator, samples, ground_truth.json
├── 2_preprocess/iot-bom-guard/        # Multi-domain firmware, X.509, and TFLite/ONNX/C-array extractor
├── 3_security_analysis/iot-bom-guard/ # Taxonomy, CycloneDX/SPDX verifier, baselines, adversarial stress suite
├── 4_analysis_output/iot-bom-guard/   # benchmark_results.json, findings_sarif.json (SARIF 2.1.0), real eval
├── pipeline_harness/iot-bom-guard/    # Single-command SafeIoT CI/CD entry point (run.sh)
├── tests/                             # Unit & integration test suite
└── paper/                             # Double-column ACM scientific paper (PDF) & 4m49s pitch video (MP4)
```

## Submission Artifacts

- **Scientific Paper (ACM Double-Column PDF)**: [`paper/iot_bom_guard_acm.pdf`](paper/iot_bom_guard_acm.pdf) (5-page main body plus references and artifact appendix)
- **Pitch Video (1080p, 4m 49s, official SafeIoT slides template)**: [`paper/iot_bom_guard_pitch.mp4`](paper/iot_bom_guard_pitch.mp4)

## Quick Start & Reproducibility

Requires Python 3.9+ and `openssl` (standard on Linux and macOS). Zero external Python packages are required.

```bash
# Run the full 4-stage SafeIoT pipeline and 12-device baseline benchmark
./pipeline_harness/iot-bom-guard/run.sh

# Run adversarial static-boundary stress tests and real upstream evaluations
python3 3_security_analysis/iot-bom-guard/adversarial_eval.py

# Run the automated test suite
python3 -m unittest discover -s tests -v
```

To verify a single custom device artifact and BOM:

```bash
python3 -c '
import json, sys
sys.path.insert(0, "3_security_analysis/iot-bom-guard")
from verifier import verify_device
rep = verify_device("path/to/unpacked_firmware", "path/to/bom.json")
print(json.dumps(rep.to_dict(), indent=2))
'
```

## Empirical Benchmark Summary (12 IoT Devices, 48 Ground-Truth Rule Instances)

| Method | TP | FP | FN | Precision | Recall | F1 | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline: SBOM-Only | 13 | 0 | 35 | 1.000 | 0.271 | 0.426 | 0.000 | 0.729 |
| Baseline: CBOM-Only | 19 | 0 | 29 | 1.000 | 0.396 | 0.567 | 0.000 | 0.604 |
| Baseline: AI-BOM-Only | 6 | 0 | 42 | 1.000 | 0.125 | 0.222 | 0.000 | 0.875 |
| Baseline: Siloed Union | 38 | 0 | 10 | 1.000 | 0.792 | 0.884 | 0.000 | 0.208 |
| **IoTBOMGuard (Unified)** | **48** | **0** | **0** | **1.000** | **1.000** | **1.000** | **0.000** | **0.000** |

- **Clean Controls**: 3/3 clean devices (Matter 1.4 lock, Zephyr PQC sensor, privacy-compliant Edge-AI hub) produced **0 false positives**.
- **Runtime**: 33.4 ms total across all 12 devices (**2.78 ms/device**).
- **Real Upstream Artifacts**: Tested live against `project-chip/connectedhomeip` development attestation assets (detected `ECDSA-P256` PAA certs, NIST FIPS 204 `ML-DSA-44` keys, and embedded development private keys) and `tensorflow/tflite-micro` models (`keyword_scrambled_8bit.tflite`, `person_detect_vela.tflite`, `person_detect.tflite`, `keyword_scrambled.tflite`).
- **Adversarial Static-Boundary Stress Suite**: 2/4 (50.0%) recall; catches renamed C-array `TFL3` payloads and `.cfg` key leaks while transparently documenting static blind spots on stripped ELF binaries and XOR-obfuscated payloads.

## Extending IoTBOMGuard

- **Add a new IoT device**: Drop unpacked firmware files and `bom.json` (CycloneDX 1.6 or SPDX 3.0) into `1_analysis_object/iot-bom-guard/samples/<device_name>/` and append its expected rules to `ground_truth.json`.
- **Add a new rule**: Register a `RuleSpec` in `3_security_analysis/iot-bom-guard/taxonomy.py` and implement its check in `verifier.py`. SARIF 2.1.0 output picks it up automatically.
- **Add a new BOM format**: Extend `normalize_bom()` in `verifier.py` to populate `NormalizedBOM`.

## License

MIT License. See [LICENSE](LICENSE).
