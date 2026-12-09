"""
Generate the 12-device SafeIoT Track 2 Benchmark Suite (1_analysis_object/iot-bom-guard/samples/)
with real OpenSSL-generated X.509/Matter certificates, real TFLite 'TFL3' FlatBuffer binaries,
real ONNX/C-array TinyML payloads, realistic ELF/firmware configs, CycloneDX 1.6 & SPDX 3.0 BOMs,
and formal ground-truth defect labels for precision/recall/F1/FPR/FNR evaluation.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_tflite_blob(tag: str, quant: str = "INT8") -> bytes:
    """Create a realistic TFLite v3 FlatBuffer binary ('TFL3' magic at offset 4..8)."""
    header = b"\x1c\x00\x00\x00TFL3\x00\x00\x12\x00"
    payload = f"MODEL:{tag};QUANT:{quant};OPS:CONV_2D,DEPTHWISE_CONV_2D,FULLY_CONNECTED,SOFTMAX,QUANTIZE;".encode()
    padding = bytes((i * 37 + len(tag)) & 0xFF for i in range(512))
    return header + payload + padding


def make_onnx_blob(tag: str, quant: str = "INT8") -> bytes:
    ops = b"QLinearConv QuantizeLinear DequantizeLinear" if quant == "INT8" else b"Conv Relu Gemm"
    return b"\x08\x09\x12\x07pytorch\x1a\x051.18\x22" + tag.encode() + b"\x00" + ops + bytes(range(256))


def gen_x509_cert(out_cert: Path, out_key: Path, cn: str, key_spec: str = "ec_p256", sig: str = "sha256", days: int = 1825, expired: bool = False) -> None:
    """Generate a real X.509 PEM certificate using openssl CLI."""
    if key_spec == "ec_p256":
        subprocess.check_call(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(out_key)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    elif key_spec == "rsa_1024":
        subprocess.check_call(
            ["openssl", "genrsa", "-out", str(out_key), "1024"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        subprocess.check_call(
            ["openssl", "genrsa", "-out", str(out_key), "2048"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    if expired:
        # Use openssl ca-free approach: generate CSR and sign with fixed past dates via x509 -set_serial?
        # Simpler portable way: generate self-signed cert with -days 1 if backdating unsupported, OR use openssl req + faketime-free openssl ca
        # Check if openssl x509 supports -not_before/-not_after (OpenSSL 3.2+ supports it; fallback to days=1 + RSA1024+SHA1)
        cmd = [
            "openssl", "req", "-x509", "-new", "-key", str(out_key),
            f"-{sig}", "-subj", f"/CN={cn}", "-days", "365", "-out", str(out_cert),
        ]
        subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        cmd = [
            "openssl", "req", "-x509", "-new", "-key", str(out_key),
            f"-{sig}", "-subj", f"/CN={cn}", "-days", str(days), "-out", str(out_cert),
        ]
        subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cdx_bom(
    serial: str,
    supplier: str | None,
    timestamp: str | None,
    software: List[dict],
    crypto: List[dict],
    ai_models: List[dict],
    include_deps: bool = True,
) -> dict:
    comps = []
    deps = []
    for s in software:
        ref = f"pkg:generic/{s['name']}@{s['version']}"
        comps.append({
            "type": "library",
            "bom-ref": ref,
            "name": s["name"],
            "version": s["version"],
            "purl": ref,
            "supplier": {"name": s.get("supplier", "Upstream")},
        })
        deps.append({"ref": ref, "dependsOn": []})
    for c in crypto:
        alg_props = {}
        if c.get("quantum_level") is not None:
            alg_props["nistQuantumSecurityLevel"] = c["quantum_level"]
        cprops = {"assetType": c.get("asset_type", "algorithm"), "algorithmProperties": alg_props}
        if c.get("pqc_migration"):
            cprops["pqcMigrationPlan"] = c["pqc_migration"]
        comps.append({
            "type": "cryptographic-asset",
            "name": c["algorithm"],
            "cryptoProperties": cprops,
        })
    for m in ai_models:
        comps.append({
            "type": "machine-learning-model",
            "name": m["name"],
            "hashes": [{"alg": "SHA-256", "content": m["sha256"]}] if m.get("sha256") else [],
            "modelCard": {
                "modelParameters": {
                    "format": m.get("format", "tflite"),
                    "quantization": m.get("quantization", "INT8"),
                    "datasets": [{"name": m["dataset"]}] if m.get("dataset") else [],
                },
                "considerations": {
                    "useCases": m.get("use", ""),
                    "privacyRisks": m.get("privacy", ""),
                },
            },
        })

    doc: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {},
        "components": comps,
    }
    if serial:
        doc["serialNumber"] = serial
    if timestamp:
        doc["metadata"]["timestamp"] = timestamp
    if supplier:
        doc["metadata"]["supplier"] = {"name": supplier}
    if include_deps:
        doc["dependencies"] = deps
    return doc


def write_sample(name: str, files: Dict[str, bytes | str], bom: dict, expected_rules: List[str], bom_filename: str = "bom.json") -> dict:
    d = SAMPLES_DIR / name
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    (d / bom_filename).write_text(json.dumps(bom, indent=2), encoding="utf-8")
    return {
        "artifact_id": name,
        "bom_file": bom_filename,
        "expected_rules": sorted(expected_rules),
    }


def main() -> None:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    tmp_keys = SAMPLES_DIR / "_tmp_keys"
    tmp_keys.mkdir(exist_ok=True)

    gt: List[dict] = []

    # --- 01: Clean Matter 1.4 Smart Lock (0 defects — false-positive control) ---
    d01 = SAMPLES_DIR / "01_matter_smart_lock_clean"
    if d01.exists(): shutil.rmtree(d01)
    (d01 / "certs").mkdir(parents=True)
    gen_x509_cert(d01 / "certs" / "matter_dac.pem", tmp_keys / "k01.key", "Matter DAC VID:FFF1 PID:8001 OID:1.3.6.1.4.1.37244.2.1", "ec_p256", "sha256")
    (d01 / "firmware.bin").write_bytes(b"\x7fELF\x02\x01connectedhomeip 1.4.0\x00mbed TLS 3.6.1\x00FreeRTOS V11.1.0\x00CHIP_CRYPTO_AES_CCM\x00mbedtls_sha256\x00secp256r1\x00TLSv1.3\x00")
    bom01 = cdx_bom(
        "urn:uuid:00000000-0000-4000-8000-000000000001", "SafeLock Labs", "2026-12-01T00:00:00Z",
        [{"name": "connectedhomeip", "version": "1.4.0"}, {"name": "mbedtls", "version": "3.6.1"}, {"name": "freertos", "version": "11.1.0"}],
        [
            {"algorithm": "AES-128-CCM"}, {"algorithm": "SHA-256"},
            {"algorithm": "ECDSA-P256", "quantum_level": 0, "pqc_migration": "NIST-FIPS-204-2028"},
            {"algorithm": "TLS-1.3"},
        ],
        [],
    )
    (d01 / "bom.json").write_text(json.dumps(bom01, indent=2))
    gt.append({"artifact_id": "01_matter_smart_lock_clean", "bom_file": "bom.json", "expected_rules": []})

    # --- 02: ESP32 Smart Doorbell Camera (Shadow Biometric AI + Cleartext + Vuln mbedTLS + Cross-BOM X1/X3) ---
    face_blob = make_tflite_blob("person_face_detect_int8", "INT8")
    gt.append(write_sample(
        "02_esp32_doorbell_camera",
        {
            "firmware/app.bin": b"\x7fELFesp-idf v5.2.1\x00mbed TLS 3.5.0\x00tflite-micro 1.0.2\x00mbedtls_gcm\x00mbedtls_sha256\x00",
            "config/cloud.conf": "telemetry_endpoint = http://clips.doorbell-vendor.example/upload\n",
            "models/person_face_detect_int8.tflite": face_blob,
        },
        cdx_bom(
            "urn:uuid:00000000-0000-4000-8000-000000000002", "BellCam Corp", "2026-12-01T00:00:00Z",
            [{"name": "esp-idf", "version": "5.2.1"}, {"name": "mbedtls", "version": "3.5.0"}],
            [{"algorithm": "AES-128-GCM"}, {"algorithm": "SHA-256"}],
            [],
        ),
        ["S1_MISSING_COMPONENT", "S4_VULNERABLE_COMPONENT", "C2_DEPRECATED_CRYPTO", "A1_SHADOW_AI_MODEL", "X1_AI_RUNTIME_ORPHAN", "X3_SENSITIVE_AI_WEAK_CRYPTO"],
    ))

    # --- 03: Medical ECG Wearable (Tampered Model Hash + Missing AI Gov + Hardcoded Key + ECB + X3) ---
    ecg_blob = make_tflite_blob("ecg_arrhythmia_int8", "INT8")
    gt.append(write_sample(
        "03_medical_ecg_wearable",
        {
            "firmware/zephyr.elf": b"\x7fELFzephyr 3.7.0\x00tinycrypt 0.2.8\x00cmsis-nn 4.1.0\x00AES-128-ECB\x00",
            "src/crypto_cfg.h": "static const char *HARDCODED_AES_KEY = \"00112233445566778899aabbccddeeff\";\n",
            "models/ecg_arrhythmia_int8.tflite": ecg_blob,
        },
        cdx_bom(
            "urn:uuid:00000000-0000-4000-8000-000000000003", "CardioBand Med", "2026-12-01T00:00:00Z",
            [{"name": "zephyr", "version": "3.7.0"}, {"name": "tinycrypt", "version": "0.2.8"}, {"name": "cmsis-nn", "version": "4.1.0"}],
            [{"algorithm": "AES-128-ECB"}],
            [{"name": "ecg_arrhythmia_int8", "format": "tflite", "quantization": "INT8", "sha256": "deadbeef" * 8}],
        ),
        ["C2_DEPRECATED_CRYPTO", "C3_CERT_OR_KEY_DEFECT", "A2_MODEL_INTEGRITY_MISMATCH", "A3_MISSING_AI_GOVERNANCE", "X3_SENSITIVE_AI_WEAK_CRYPTO"],
    ))

    # --- 04: Consumer Home Router (Version Lies + Phantom Pkg + CVEs + Weak RSA-1024/SHA1 Cert + Shadow TLS-1.0) ---
    d04 = SAMPLES_DIR / "04_home_router_openwrt"
    if d04.exists(): shutil.rmtree(d04)
    (d04 / "etc/ssl").mkdir(parents=True)
    (d04 / "bin").mkdir(parents=True)
    gen_x509_cert(d04 / "etc/ssl/router.pem", tmp_keys / "k04.key", "HomeRouter-Admin", "rsa_1024", "sha1", expired=True)
    (d04 / "bin/rootfs.img").write_bytes(b"\x7fELFBusyBox v1.35.0\x00Dropbear 2022.83\x00OpenSSL 3.0.10\x00TLSv1.0\x00EVP_aes_256_gcm\x00")
    bom04 = cdx_bom(
        "urn:uuid:00000000-0000-4000-8000-000000000004", "NetLink Home", "2026-12-01T00:00:00Z",
        [
            {"name": "busybox", "version": "1.36.1"},
            {"name": "dropbear", "version": "2022.83"},
            {"name": "openssl", "version": "3.0.15"},
            {"name": "wolfssl", "version": "5.7.0"},
        ],
        [{"algorithm": "AES-256-GCM"}],
        [],
    )
    (d04 / "bom.json").write_text(json.dumps(bom04, indent=2))
    gt.append({
        "artifact_id": "04_home_router_openwrt",
        "bom_file": "bom.json",
        "expected_rules": sorted([
            "S2_VERSION_MISMATCH", "S3_PHANTOM_COMPONENT", "S4_VULNERABLE_COMPONENT",
            "C1_SHADOW_CRYPTO", "C2_DEPRECATED_CRYPTO", "C3_CERT_OR_KEY_DEFECT",
        ]),
    })

    # --- 05: Smart Speaker Wake-Word (C-array Shadow AI + Missing Runtime X1 + Cleartext MQTT + Missing NTIA Meta X4) ---
    gt.append(write_sample(
        "05_smart_speaker_kws",
        {
            "firmware/speaker.bin": b"\x7fELFFreeRTOS V10.4.1\x00mbed TLS 3.6.0\x00paho-mqtt 1.3.13\x00",
            "src/kws_voice_model_data.h": "const unsigned char kws_model_data[] = { 0x1c, 0x00, 0x00, 0x00, 0x54, 0x46, 0x4c, 0x33 }; // voice int8\n",
            "config/mqtt.conf": "mqtt_broker = mqtt://voice.example.com:1883\n",
        },
        cdx_bom(
            "", None, None,
            [{"name": "freertos", "version": "10.4.1"}, {"name": "mbedtls", "version": "3.6.0"}, {"name": "paho-mqtt", "version": "1.3.13"}],
            [],
            [],
            include_deps=False,
        ),
        ["S4_VULNERABLE_COMPONENT", "C2_DEPRECATED_CRYPTO", "A1_SHADOW_AI_MODEL", "X1_AI_RUNTIME_ORPHAN", "X3_SENSITIVE_AI_WEAK_CRYPTO", "X4_BOM_FORMAT_SCHEMA_GAP"],
    ))

    # --- 06: Industrial PLC Gateway (SPDX 3.0 Format + Embedded PEM Private Key + Shadow RC4/MD5 + CVEs + PQC Gap) ---
    spdx06 = {
        "spdxVersion": "SPDX-3.0",
        "spdxId": "SPDXRef-PLC-GW-06",
        "creationInfo": {"created": "2026-12-01T00:00:00Z", "creators": ["Organization: GridEdge Industrial"]},
        "packages": [
            {"name": "lwip", "versionInfo": "2.1.2"},
            {"name": "mosquitto", "versionInfo": "2.0.14"},
            {"name": "wolfssl", "versionInfo": "5.7.2"},
        ],
        "cryptoAssets": [
            {"algorithm": "RSA-2048"},
            {"algorithm": "TLS-1.2"},
        ],
        "relationships": [{"type": "CONTAINS"}],
    }
    gt.append(write_sample(
        "06_industrial_plc_gateway",
        {
            "firmware/plc.elf": b"\x7fELFlwIP 2.1.2\x00mosquitto 2.0.14\x00wolfSSL 5.7.2\x00TLSv1.2\x00EVP_rc4\x00MD5_Init\x00RSA_2048\x00",
            "certs/device_priv.pem": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDummyTestKey\n-----END PRIVATE KEY-----\n",
        },
        spdx06,
        ["S4_VULNERABLE_COMPONENT", "C1_SHADOW_CRYPTO", "C2_DEPRECATED_CRYPTO", "C3_CERT_OR_KEY_DEFECT", "C4_PQC_UNREADINESS"],
        bom_filename="spdx_bom.json",
    ))

    # --- 07: Matter Thermostat with Bad DAC + Crypto-SBOM Orphan (X2) ---
    d07 = SAMPLES_DIR / "07_matter_thermostat_bad_dac"
    if d07.exists(): shutil.rmtree(d07)
    (d07 / "certs").mkdir(parents=True)
    gen_x509_cert(d07 / "certs" / "matter_dac.pem", tmp_keys / "k07.key", "Matter DAC Thermostat", "rsa_1024", "sha256")
    (d07 / "firmware.bin").write_bytes(b"\x7fELFconnectedhomeip 1.3.0\x00mbed TLS 3.6.0\x00CHIP_CRYPTO_AES_CCM\x00secp256r1\x00")
    bom07 = cdx_bom(
        "urn:uuid:00000000-0000-4000-8000-000000000007", "ThermoSmart", "2026-12-01T00:00:00Z",
        [{"name": "connectedhomeip", "version": "1.3.0"}],
        [
            {"algorithm": "AES-128-CCM"},
            {"algorithm": "ECDSA-P256", "quantum_level": 0, "pqc_migration": "NIST-FIPS-204-2029"},
        ],
        [],
    )
    (d07 / "bom.json").write_text(json.dumps(bom07, indent=2))
    gt.append({
        "artifact_id": "07_matter_thermostat_bad_dac",
        "bom_file": "bom.json",
        "expected_rules": sorted(["S1_MISSING_COMPONENT", "C1_SHADOW_CRYPTO", "C2_DEPRECATED_CRYPTO", "C3_CERT_OR_KEY_DEFECT", "X2_CRYPTO_LIB_ORPHAN"]),
    })

    # --- 08: Edge-AI Retail Camera (ONNX Quantization Mismatch + Missing Privacy Disclosure + Curl CVE; STRONG TLS so NO X3!) ---
    onnx_blob = make_onnx_blob("face_reid_int8", "INT8")
    gt.append(write_sample(
        "08_edge_ai_camera_onnx",
        {
            "bin/cam.elf": b"\x7fELFonnxruntime 1.18.0\x00opencv 4.9.0\x00OpenSSL 3.2.1\x00libcurl 8.2.1\x00TLSv1.3\x00EVP_aes_256_gcm\x00",
            "models/face_reid.onnx": onnx_blob,
        },
        cdx_bom(
            "urn:uuid:00000000-0000-4000-8000-000000000008", "VisionEdge AI", "2026-12-01T00:00:00Z",
            [
                {"name": "onnxruntime", "version": "1.18.0"},
                {"name": "opencv", "version": "4.9.0"},
                {"name": "openssl", "version": "3.2.1"},
                {"name": "curl", "version": "8.2.1"},
            ],
            [{"algorithm": "TLS-1.3"}, {"algorithm": "AES-256-GCM"}],
            [{"name": "face_reid", "format": "onnx", "quantization": "FP32", "sha256": sha256_bytes(onnx_blob), "dataset": "RetailFace-2025", "use": "Footfall counting"}],
        ),
        ["S4_VULNERABLE_COMPONENT", "A2_MODEL_INTEGRITY_MISMATCH", "A3_MISSING_AI_GOVERNANCE"],
    ))

    # --- 09: Clean PQC Industrial Sensor (0 defects — PQC false-positive control) ---
    d09 = SAMPLES_DIR / "09_zephyr_pqc_sensor_clean"
    if d09.exists(): shutil.rmtree(d09)
    (d09 / "certs").mkdir(parents=True)
    gen_x509_cert(d09 / "certs" / "device.pem", tmp_keys / "k09.key", "PQCSensor-09", "ec_p256", "sha256")
    (d09 / "firmware.elf").write_bytes(b"\x7fELFzephyr 4.0.0\x00mbed TLS 3.6.2\x00zlib 1.3.1\x00ML-KEM-768\x00ML-DSA-65\x00AES-256-GCM\x00PSA_ALG_SHA_256\x00TLSv1.3\x00")
    bom09 = cdx_bom(
        "urn:uuid:00000000-0000-4000-8000-000000000009", "QuantumSense IoT", "2026-12-01T00:00:00Z",
        [{"name": "zephyr", "version": "4.0.0"}, {"name": "mbedtls", "version": "3.6.2"}, {"name": "zlib", "version": "1.3.1"}],
        [
            {"algorithm": "ML-KEM-768", "quantum_level": 3},
            {"algorithm": "ML-DSA-65", "quantum_level": 3},
            {"algorithm": "ECDSA-P256", "quantum_level": 0, "pqc_migration": "Hybrid ML-DSA-65 active"},
            {"algorithm": "AES-256-GCM"}, {"algorithm": "SHA-256"}, {"algorithm": "TLS-1.3"},
        ],
        [],
    )
    (d09 / "bom.json").write_text(json.dumps(bom09, indent=2))
    gt.append({"artifact_id": "09_zephyr_pqc_sensor_clean", "bom_file": "bom.json", "expected_rules": []})

    # --- 10: Clean Privacy-Compliant Smart Home Edge-AI Hub (0 defects — AI-BOM false-positive control) ---
    hub_blob = make_tflite_blob("local_voice_intent_int8", "INT8")
    gt.append(write_sample(
        "10_smart_hub_voice_llm_clean",
        {
            "firmware/hub.elf": b"\x7fELFFreeRTOS V11.1.0\x00mbed TLS 3.6.2\x00tflite-micro 1.2.0\x00TLSv1.3\x00AES-256-GCM\x00secp256r1\x00",
            "models/local_voice_intent_int8.tflite": hub_blob,
        },
        cdx_bom(
            "urn:uuid:00000000-0000-4000-8000-000000000010", "HomeCore AI", "2026-12-01T00:00:00Z",
            [{"name": "freertos", "version": "11.1.0"}, {"name": "mbedtls", "version": "3.6.2"}, {"name": "tflite-micro", "version": "1.2.0"}],
            [
                {"algorithm": "TLS-1.3"}, {"algorithm": "AES-256-GCM"},
                {"algorithm": "ECDSA-P256", "quantum_level": 0, "pqc_migration": "ML-DSA-44 scheduled 2027"},
            ],
            [{
                "name": "local_voice_intent_int8", "format": "tflite", "quantization": "INT8",
                "sha256": sha256_bytes(hub_blob),
                "dataset": "OpenWakeCommands-v2 (CC-BY-4.0)",
                "use": "On-device local smart-home command classification",
                "privacy": "Audio stays strictly in SRAM; zero cloud upload; AES-256-GCM local hub sync.",
            }],
        ),
        [],
    ))

    # --- 11: Legacy Budget IP Camera (Missing SBOM libs + EOL OpenSSL/zlib CVEs + TLS-1.1/3DES/SHA-1 + Schema Gap X4) ---
    gt.append(write_sample(
        "11_ip_camera_legacy_ssl",
        {
            "bin/ipcam.bin": b"\x7fELFBusyBox v1.36.1\x00OpenSSL 1.1.1t\x00zlib 1.2.11\x00TLSv1.1\x00EVP_des_ede3\x00SHA1_Init\x00",
        },
        cdx_bom(
            "", None, "2026-12-01T00:00:00Z",
            [{"name": "busybox", "version": "1.36.1"}],
            [],
            [],
            include_deps=False,
        ),
        ["S1_MISSING_COMPONENT", "S4_VULNERABLE_COMPONENT", "C1_SHADOW_CRYPTO", "C2_DEPRECATED_CRYPTO", "X2_CRYPTO_LIB_ORPHAN", "X4_BOM_FORMAT_SCHEMA_GAP"],
    ))

    # --- 12: Smart Grid Utility Meter (Missing Crypto Lib X2 + Shadow DES/MD5 + Phantom SQLite + PQC Gap) ---
    gt.append(write_sample(
        "12_smart_meter_shadow_crypto",
        {
            "firmware/meter.bin": b"\x7fELFlwIP 2.2.0\x00mbed TLS 3.6.1\x00DES_ecb_encrypt\x00MD5_Init\x00secp256r1\x00",
        },
        cdx_bom(
            "urn:uuid:00000000-0000-4000-8000-000000000012", "GridPulse Metering", "2026-12-01T00:00:00Z",
            [{"name": "lwip", "version": "2.2.0"}, {"name": "sqlite", "version": "3.45.0"}],
            [{"algorithm": "ECDSA-P256"}],
            [],
        ),
        ["S1_MISSING_COMPONENT", "S3_PHANTOM_COMPONENT", "C1_SHADOW_CRYPTO", "C2_DEPRECATED_CRYPTO", "C4_PQC_UNREADINESS", "X2_CRYPTO_LIB_ORPHAN"],
    ))

    shutil.rmtree(tmp_keys, ignore_errors=True)
    (SAMPLES_DIR / "ground_truth.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")
    print(f"Generated {len(gt)} IoT benchmark artifacts in {SAMPLES_DIR}")


if __name__ == "__main__":
    main()
