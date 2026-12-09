"""
IoTBOMGuard Stage 2 — Multi-Domain IoT Evidence Extractor
Extracts grounded software (SBOM), cryptographic (CBOM), and AI/TinyML (AI-BOM)
evidence directly from IoT firmware directories, ELF/binary images, C/C++ SDKs,
certificates, configs, and embedded model files (.tflite, .onnx, .gguf, .safetensors, C arrays).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# Signature patterns for software components in firmware binaries, headers, configs, and manifests
SW_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("mbedtls", re.compile(r"mbed\s*tls[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("openssl", re.compile(r"openssl[\s/_-]*v?(\d+\.\d+\.\d+[a-z]?)", re.I)),
    ("wolfssl", re.compile(r"wolfssl[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("tinycrypt", re.compile(r"tinycrypt[\s/_-]*v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("busybox", re.compile(r"busybox[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("lwip", re.compile(r"lwip[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("freertos", re.compile(r"freertos[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("zephyr", re.compile(r"zephyr[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("esp-idf", re.compile(r"esp-idf[\s/_-]*v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("connectedhomeip", re.compile(r"(?:connectedhomeip|matter[-_\s]sdk)[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("tflite-micro", re.compile(r"(?:tflite[-_\s]?micro|tensorflow[-_\s]?lite[-_\s]?micro)[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("cmsis-nn", re.compile(r"cmsis[-_\s]?nn[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("onnxruntime", re.compile(r"onnxruntime[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("dropbear", re.compile(r"dropbear[\s/_-]*v?(\d{4}\.\d+)", re.I)),
    ("mosquitto", re.compile(r"mosquitto[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("paho-mqtt", re.compile(r"paho[-_\s]?mqtt[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("curl", re.compile(r"libcurl[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("zlib", re.compile(r"zlib[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("cjson", re.compile(r"cjson[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("sqlite", re.compile(r"sqlite[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
    ("opencv", re.compile(r"opencv[\s/_-]*v?(\d+\.\d+\.\d+)", re.I)),
]

# Cryptographic primitive / protocol signatures
CRYPTO_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    ("MD5", "hash", re.compile(r"\b(?:MD5_Init|EVP_md5|mbedtls_md5|md5WithRSAEncryption|HASH_MD5|hashlib\.md5)\b")),
    ("SHA-1", "hash", re.compile(r"\b(?:SHA1_Init|EVP_sha1|mbedtls_sha1|sha1WithRSAEncryption|HASH_SHA1)\b")),
    ("SHA-256", "hash", re.compile(r"\b(?:SHA256_Init|EVP_sha256|mbedtls_sha256|ecdsa-with-SHA256|sha256WithRSAEncryption|PSA_ALG_SHA_256)\b")),
    ("SHA-384", "hash", re.compile(r"\b(?:SHA384_Init|EVP_sha384|mbedtls_sha384|PSA_ALG_SHA_384)\b")),
    ("RC4", "cipher", re.compile(r"\b(?:RC4_set_key|EVP_rc4|MBEDTLS_ARC4|TLS_RSA_WITH_RC4|CIPHER_RC4)\b")),
    ("3DES", "cipher", re.compile(r"\b(?:DES_ede3|EVP_des_ede3|mbedtls_des3|3DES-CBC|TLS_RSA_WITH_3DES)\b")),
    ("DES", "cipher", re.compile(r"\b(?:DES_ecb_encrypt|EVP_des_cbc|mbedtls_des_crypt_ecb)\b")),
    ("AES-128-ECB", "cipher", re.compile(r"\b(?:AES_ecb_encrypt|EVP_aes_128_ecb|MBEDTLS_AES_ECB|AES-128-ECB|MODE_ECB)\b")),
    ("AES-128-CCM", "aead", re.compile(r"\b(?:AES-128-CCM|mbedtls_ccm|PSA_ALG_CCM|CHIP_CRYPTO_AES_CCM)\b")),
    ("AES-128-GCM", "aead", re.compile(r"\b(?:AES-128-GCM|EVP_aes_128_gcm|mbedtls_gcm|PSA_ALG_GCM)\b")),
    ("AES-256-GCM", "aead", re.compile(r"\b(?:AES-256-GCM|EVP_aes_256_gcm|AES_256_GCM)\b")),
    ("ChaCha20-Poly1305", "aead", re.compile(r"\b(?:ChaCha20-Poly1305|EVP_chacha20_poly1305|mbedtls_chachapoly)\b", re.I)),
    ("ECDSA-P256", "signature", re.compile(r"\b(?:ECDSA[-_]?P256|secp256r1|prime256v1|MBEDTLS_ECP_DP_SECP256R1|NID_X9_62_prime256v1)\b")),
    ("Ed25519", "signature", re.compile(r"\b(?:Ed25519|EVP_PKEY_ED25519|ed25519_sign)\b")),
    ("RSA-1024", "asymmetric", re.compile(r"\b(?:RSA[-_]?1024|rsa_bits\s*=\s*1024|KEY_SIZE_1024)\b")),
    ("RSA-2048", "asymmetric", re.compile(r"\b(?:RSA[-_]?2048|rsa_bits\s*=\s*2048|KEY_SIZE_2048)\b")),
    ("ML-KEM-512", "pqc-kem", re.compile(r"\b(?:ML-KEM-512|KYBER512|FIPS_203_ML_KEM_512)\b", re.I)),
    ("ML-KEM-768", "pqc-kem", re.compile(r"\b(?:ML-KEM-768|KYBER768|FIPS_203_ML_KEM_768)\b", re.I)),
    ("ML-KEM-1024", "pqc-kem", re.compile(r"\b(?:ML-KEM-1024|KYBER1024|FIPS_203_ML_KEM_1024)\b", re.I)),
    ("ML-DSA-44", "pqc-sig", re.compile(r"\b(?:ML-DSA-44|DILITHIUM2|FIPS_204_ML_DSA_44)\b", re.I)),
    ("ML-DSA-65", "pqc-sig", re.compile(r"\b(?:ML-DSA-65|DILITHIUM3|FIPS_204_ML_DSA_65)\b", re.I)),
    ("ML-DSA-87", "pqc-sig", re.compile(r"\b(?:ML-DSA-87|DILITHIUM5|FIPS_204_ML_DSA_87)\b", re.I)),
    ("SLH-DSA-SHA2-128s", "pqc-sig", re.compile(r"\b(?:SLH-DSA-SHA2-128s|SPHINCS\+-SHA2-128s)\b", re.I)),
    ("TLS-1.0", "protocol", re.compile(r"\b(?:TLSv1\.0|TLS_1_0|MBEDTLS_SSL_MINOR_VERSION_1|min_tls\s*=\s*1\.0)\b")),
    ("TLS-1.1", "protocol", re.compile(r"\b(?:TLSv1\.1|TLS_1_1|MBEDTLS_SSL_MINOR_VERSION_2|min_tls\s*=\s*1\.1)\b")),
    ("TLS-1.2", "protocol", re.compile(r"\b(?:TLSv1\.2|TLS_1_2|MBEDTLS_SSL_MINOR_VERSION_3|min_tls\s*=\s*1\.2)\b")),
    ("TLS-1.3", "protocol", re.compile(r"\b(?:TLSv1\.3|TLS_1_3|MBEDTLS_SSL_VERSION_TLS1_3|min_tls\s*=\s*1\.3)\b")),
    ("HTTP-CLEARTEXT", "protocol", re.compile(r"\b(?:telemetry_endpoint|upload_url|api_endpoint|mqtt_broker)\s*[:=]\s*['\"]?(?:http|mqtt)://(?!localhost|127\.0\.0\.1)", re.I)),
]

PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
HARDCODED_SECRET_RE = re.compile(
    r"(?:HARDCODED_AES_KEY|STATIC_KEY|DEVICE_PRIVKEY|PSK_SECRET|STATIC_IV)\s*[:=]\s*['\"{]?(?:0x)?[0-9a-fA-F]{16,}",
    re.I,
)
SENSITIVE_MODALITY_RE = re.compile(
    r"(?:face|facial|biometric|voice|wakeword|keyword|kws|speech|ecg|heart|arrhythmia|medical|patient|camera|person_detect|doorbell)",
    re.I,
)
TFLITE_OPS = [
    b"CONV_2D", b"DEPTHWISE_CONV_2D", b"FULLY_CONNECTED", b"SOFTMAX",
    b"MAX_POOL_2D", b"AVERAGE_POOL_2D", b"RESHAPE", b"QUANTIZE", b"DEQUANTIZE", b"MFCC",
]


@dataclass
class SoftwareEvidence:
    name: str
    version: str
    source_file: str
    method: str  # manifest | binary_string | header | build_config


@dataclass
class CryptoEvidence:
    algorithm: str
    category: str
    source_file: str
    detail: str = ""


@dataclass
class CertEvidence:
    source_file: str
    subject: str
    issuer: str
    key_algorithm: str
    key_bits: int
    sig_algorithm: str
    not_after: str
    expired: bool
    is_matter_dac: bool


@dataclass
class KeyLeakEvidence:
    source_file: str
    kind: str  # pem_private_key | hardcoded_key_or_iv
    snippet: str


@dataclass
class AiModelEvidence:
    name: str
    format: str      # tflite | onnx | gguf | safetensors | c_weight_array
    source_file: str
    sha256: str
    size_bytes: int
    quantization: str
    operators: List[str] = field(default_factory=list)
    privacy_sensitive: bool = False
    modality_hints: List[str] = field(default_factory=list)


@dataclass
class ExtractedInventory:
    artifact_id: str
    artifact_dir: str
    files_scanned: int
    software: List[SoftwareEvidence] = field(default_factory=list)
    crypto: List[CryptoEvidence] = field(default_factory=list)
    certificates: List[CertEvidence] = field(default_factory=list)
    key_leaks: List[KeyLeakEvidence] = field(default_factory=list)
    ai_models: List[AiModelEvidence] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_x509_pem(path: Path) -> Optional[CertEvidence]:
    """Parse X.509 PEM/DER certificate using openssl CLI (standard on Linux/macOS)."""
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(path), "-noout", "-subject", "-issuer", "-enddate", "-text"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
    except Exception:
        return None

    subj = re.search(r"subject=(.+)", out)
    iss = re.search(r"issuer=(.+)", out)
    end = re.search(r"notAfter=(.+)", out)
    sig = re.search(r"Signature Algorithm:\s*([^\s\n]+)", out)
    pub_alg = re.search(r"Public Key Algorithm:\s*([^\s\n]+)", out)
    bits_m = re.search(r"(?:Public-Key|RSA Public-Key):\s*\((\d+)\s*bit\)", out)
    curve_m = re.search(r"(?:ASN1 OID|NIST CURVE):\s*([^\s\n]+)", out)

    key_alg = pub_alg.group(1) if pub_alg else "unknown"
    if curve_m:
        key_alg = f"{key_alg}({curve_m.group(1)})"
    key_bits = int(bits_m.group(1)) if bits_m else 0
    not_after_s = end.group(1).strip() if end else ""

    expired = False
    if not_after_s:
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
            try:
                dt = datetime.strptime(not_after_s, fmt).replace(tzinfo=timezone.utc)
                expired = dt < datetime.now(timezone.utc)
                break
            except ValueError:
                continue

    # Matter DAC OIDs live under Connectivity Standards Alliance enterprise arc 1.3.6.1.4.1.37244
    is_matter = ("37244" in out) or ("Matter" in out) or ("DAC" in path.name.upper())

    return CertEvidence(
        source_file=path.name,
        subject=subj.group(1).strip() if subj else "",
        issuer=iss.group(1).strip() if iss else "",
        key_algorithm=key_alg,
        key_bits=key_bits,
        sig_algorithm=sig.group(1).strip() if sig else "unknown",
        not_after=not_after_s,
        expired=expired,
        is_matter_dac=is_matter,
    )


def _inspect_model_file(path: Path, rel: str) -> Optional[AiModelEvidence]:
    raw = path.read_bytes()
    digest = sha256_bytes(raw)
    ext = path.suffix.lower()
    lower_name = path.name.lower()
    hints = sorted(set(m.group(0).lower() for m in SENSITIVE_MODALITY_RE.finditer(rel + " " + raw[:4096].decode("latin-1", "ignore"))))
    sensitive = len(hints) > 0

    if ext == ".tflite":
        is_tfl3 = len(raw) >= 8 and raw[4:8] == b"TFL3"
        ops = [op.decode() for op in TFLITE_OPS if op in raw]
        # Real TFLite FlatBuffers embed 'quant'/'int8'/'uint8'/'8bit' in tensor names/filename/subgraphs
        raw_lc = raw.lower()
        if any(tok in lower_name for tok in ("int8", "8bit", "uint8", "quant")) or any(
            tok in raw_lc for tok in (b"int8", b"uint8", b"quantize", b"quant/", b"tfl.quantize", b"ethos-u")
        ):
            quant = "INT8"
        elif b"float16" in raw_lc or "fp16" in lower_name:
            quant = "FP16"
        else:
            quant = "FP32"
        if is_tfl3 or len(raw) > 16:
            return AiModelEvidence(
                name=path.stem,
                format="tflite",
                source_file=rel,
                sha256=digest,
                size_bytes=len(raw),
                quantization=quant,
                operators=ops,
                privacy_sensitive=sensitive,
                modality_hints=hints,
            )
    elif ext == ".onnx":
        quant = "INT8" if (b"QLinearConv" in raw or b"QuantizeLinear" in raw or "int8" in lower_name) else "FP32"
        return AiModelEvidence(
            name=path.stem,
            format="onnx",
            source_file=rel,
            sha256=digest,
            size_bytes=len(raw),
            quantization=quant,
            operators=[],
            privacy_sensitive=sensitive,
            modality_hints=hints,
        )
    elif ext == ".gguf" and raw[:4] == b"GGUF":
        quant = "Q4_K_M" if "q4" in lower_name else ("Q8_0" if "q8" in lower_name else "QUANTIZED")
        return AiModelEvidence(
            name=path.stem,
            format="gguf",
            source_file=rel,
            sha256=digest,
            size_bytes=len(raw),
            quantization=quant,
            privacy_sensitive=sensitive,
            modality_hints=hints,
        )
    elif ext == ".safetensors" and len(raw) >= 8:
        hdr_len = struct.unpack("<Q", raw[:8])[0]
        quant = "FP16"
        if hdr_len < len(raw) and hdr_len < 1_000_000:
            hdr_txt = raw[8:8 + hdr_len].decode("utf-8", "ignore")
            if "I8" in hdr_txt or "INT8" in hdr_txt:
                quant = "INT8"
            elif "F32" in hdr_txt:
                quant = "FP32"
        return AiModelEvidence(
            name=path.stem,
            format="safetensors",
            source_file=rel,
            sha256=digest,
            size_bytes=len(raw),
            quantization=quant,
            privacy_sensitive=sensitive,
            modality_hints=hints,
        )
    return None


def _scan_manifest_json(path: Path, rel: str, sw_out: List[SoftwareEvidence]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return
    if not isinstance(data, dict):
        return
    # package.json or custom firmware dependency manifest
    for sec in ("dependencies", "devDependencies", "components"):
        deps = data.get(sec)
        if isinstance(deps, dict):
            for k, v in deps.items():
                if isinstance(v, str):
                    ver = v.lstrip("^~>=<v ")
                    sw_out.append(SoftwareEvidence(name=k.lower(), version=ver, source_file=rel, method="manifest"))
        elif isinstance(deps, list):
            for item in deps:
                if isinstance(item, dict) and item.get("name"):
                    sw_out.append(
                        SoftwareEvidence(
                            name=str(item["name"]).lower(),
                            version=str(item.get("version", "")).lstrip("v"),
                            source_file=rel,
                            method="manifest",
                        )
                    )


def extract_artifact(artifact_dir: str | Path, artifact_id: Optional[str] = None) -> ExtractedInventory:
    """
    Walk an unpacked IoT device firmware/SDK directory (excluding declared BOM files)
    and extract grounded software, cryptographic, certificate, key-leak, and AI model evidence.
    """
    root = Path(artifact_dir)
    aid = artifact_id or root.name
    inv = ExtractedInventory(artifact_id=aid, artifact_dir=str(root), files_scanned=0)

    seen_sw: set[Tuple[str, str]] = set()
    seen_crypto: set[Tuple[str, str]] = set()

    for dirpath, _, filenames in os.walk(root):
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(root))
            lower = fname.lower()

            # Skip declared BOM documents themselves so evidence extraction is strictly independent!
            if any(tok in lower for tok in ("bom.json", "sbom", "cbom", "aibom", "ai-bom", "mlbom", "ground_truth")):
                continue

            inv.files_scanned += 1
            ext = fpath.suffix.lower()

            # 1. AI model binary files
            if ext in (".tflite", ".onnx", ".gguf", ".safetensors"):
                me = _inspect_model_file(fpath, rel)
                if me:
                    inv.ai_models.append(me)
                continue

            # 2. Certificates & PEM/DER files
            if ext in (".pem", ".crt", ".cer", ".der"):
                raw_bytes_cert = fpath.read_bytes()
                raw_txt = raw_bytes_cert.decode("latin-1", errors="ignore")
                if PRIVATE_KEY_RE.search(raw_txt):
                    inv.key_leaks.append(
                        KeyLeakEvidence(source_file=rel, kind="pem_private_key", snippet="PEM PRIVATE KEY embedded in artifact")
                    )
                # Detect NIST FIPS 204 ML-DSA-44/65/87 OIDs in DER/PEM keys or filenames (e.g., Matter PAA ML-DSA-44)
                pqc_oid_hits = [
                    ("ML-DSA-44", b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11"),
                    ("ML-DSA-65", b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12"),
                    ("ML-DSA-87", b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13"),
                ]
                for pqc_name, oid_bytes in pqc_oid_hits:
                    if (oid_bytes in raw_bytes_cert or pqc_name.lower() in lower) and (pqc_name, rel) not in seen_crypto:
                        seen_crypto.add((pqc_name, rel))
                        inv.crypto.append(CryptoEvidence(pqc_name, "pqc-sig", rel, "NIST FIPS 204 key/cert asset"))
                if "BEGIN CERTIFICATE" in raw_txt or ext == ".der":
                    ce = _parse_x509_pem(fpath)
                    if ce:
                        ce.source_file = rel
                        inv.certificates.append(ce)
                        # Also register crypto primitives observed in certificate
                        if "sha1" in ce.sig_algorithm.lower():
                            seen_crypto.add(("SHA-1", rel))
                            inv.crypto.append(CryptoEvidence("SHA-1", "hash", rel, f"cert sig={ce.sig_algorithm}"))
                        if "md5" in ce.sig_algorithm.lower():
                            seen_crypto.add(("MD5", rel))
                            inv.crypto.append(CryptoEvidence("MD5", "hash", rel, f"cert sig={ce.sig_algorithm}"))
                        if "rsa" in ce.key_algorithm.lower() and ce.key_bits and ce.key_bits < 2048:
                            seen_crypto.add(("RSA-1024", rel))
                            inv.crypto.append(CryptoEvidence("RSA-1024", "asymmetric", rel, f"cert key={ce.key_bits}-bit RSA"))
                        elif "prime256v1" in ce.key_algorithm or "secp256r1" in ce.key_algorithm:
                            if ("ECDSA-P256", rel) not in seen_crypto:
                                seen_crypto.add(("ECDSA-P256", rel))
                                inv.crypto.append(CryptoEvidence("ECDSA-P256", "signature", rel, f"cert curve={ce.key_algorithm}"))
                continue

            # 3. Manifest JSON files (package.json, firmware_manifest.json)
            if fname in ("package.json", "firmware_manifest.json"):
                _scan_manifest_json(fpath, rel, inv.software)

            # 4. Binary / ELF / source / config scanning
            raw_bytes = fpath.read_bytes()
            text = raw_bytes.decode("latin-1", errors="ignore")
            is_binary = ext in (".bin", ".elf", ".so", ".a", ".img", ".fw") or b"\x7fELF" in raw_bytes[:4]
            method = "binary_string" if is_binary else ("build_config" if ext in (".yml", ".yaml", ".conf", ".cmake", ".toml") else "header")

            # Software version extraction
            for sw_name, pat in SW_PATTERNS:
                for m in pat.finditer(text):
                    ver = m.group(1)
                    key = (sw_name, ver)
                    if key not in seen_sw:
                        seen_sw.add(key)
                        inv.software.append(SoftwareEvidence(name=sw_name, version=ver, source_file=rel, method=method))

            # C-array embedded TinyML weight detection (e.g., const unsigned char g_model_data[] = { 0x1c, 0x00, 0x00, 0x00, 0x54, 0x46, 0x4c, 0x33 ... })
            if ext in (".c", ".h", ".cc", ".cpp") and (
                re.search(r"0x54\s*,\s*0x46\s*,\s*0x4c\s*,\s*0x33", text, re.I)
                or re.search(r"\b(?:g_model|tflite_model|nn_weights|kws_model)_data\s*\[\s*\]", text)
            ):
                hints = sorted(set(m.group(0).lower() for m in SENSITIVE_MODALITY_RE.finditer(rel + " " + text[:4096])))
                inv.ai_models.append(
                    AiModelEvidence(
                        name=fpath.stem,
                        format="c_weight_array",
                        source_file=rel,
                        sha256=sha256_bytes(raw_bytes),
                        size_bytes=len(raw_bytes),
                        quantization="INT8" if "int8" in text.lower() else "UNKNOWN",
                        privacy_sensitive=len(hints) > 0,
                        modality_hints=hints,
                    )
                )

            # Cryptographic primitive extraction
            for alg, cat, pat in CRYPTO_PATTERNS:
                if pat.search(text):
                    key = (alg, rel)
                    if key not in seen_crypto:
                        seen_crypto.add(key)
                        inv.crypto.append(CryptoEvidence(algorithm=alg, category=cat, source_file=rel))

            # Hardcoded keys / PEM private keys in source/config
            if PRIVATE_KEY_RE.search(text):
                inv.key_leaks.append(KeyLeakEvidence(source_file=rel, kind="pem_private_key", snippet="Embedded PEM private key"))
            m_sec = HARDCODED_SECRET_RE.search(text)
            if m_sec:
                inv.key_leaks.append(KeyLeakEvidence(source_file=rel, kind="hardcoded_key_or_iv", snippet=m_sec.group(0)[:64]))

    return inv


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python3 extractor.py <artifact_dir>")
        sys.exit(1)
    inv = extract_artifact(sys.argv[1])
    print(json.dumps(inv.to_dict(), indent=2))
