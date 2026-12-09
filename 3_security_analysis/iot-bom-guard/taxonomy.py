"""
IoTBOMGuard — Formal Unified IoT Supply-Chain Verification Taxonomy
Maps SBOM, CBOM, AI-BOM, and Cross-BOM consistency defects to regulatory
mandates (NTIA, EO 14028, EU CRA, FDA 524B, OMB M-23-02, NIST IR 8547,
NIST SP 800-131A, EU AI Act Annex IV, Matter 1.4).
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Dict


@dataclass(frozen=True)
class RuleSpec:
    code: str
    domain: str            # SBOM | CBOM | AI-BOM | CROSS-BOM
    title: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW
    automation: str        # AUTOMATED | HYBRID_MANUAL | UNVERIFIABLE_STATIC
    mandates: List[str]
    description: str


TAXONOMY: Dict[str, RuleSpec] = {
    # --- SBOM Verification (Software Bill of Materials) ---
    "S1_MISSING_COMPONENT": RuleSpec(
        code="S1_MISSING_COMPONENT",
        domain="SBOM",
        title="Missing software component in SBOM",
        severity="HIGH",
        automation="AUTOMATED",
        mandates=["NTIA-MinElem", "EO-14028", "EU-CRA-AnnexI", "FDA-524B"],
        description="A software package, static library, or runtime extracted from firmware/source/build evidence is absent from the declared SBOM.",
    ),
    "S2_VERSION_MISMATCH": RuleSpec(
        code="S2_VERSION_MISMATCH",
        domain="SBOM",
        title="Incorrect software component version",
        severity="HIGH",
        automation="AUTOMATED",
        mandates=["NTIA-MinElem", "EU-CRA-AnnexI", "NIST-SSDF"],
        description="The declared SBOM version diverges from version strings, headers, or lockfiles extracted from the IoT artifact.",
    ),
    "S3_PHANTOM_COMPONENT": RuleSpec(
        code="S3_PHANTOM_COMPONENT",
        domain="SBOM",
        title="Phantom or unsubstantiated SBOM entry",
        severity="MEDIUM",
        automation="HYBRID_MANUAL",
        mandates=["NTIA-MinElem", "OMB-M-22-18"],
        description="A component declared in the SBOM has zero supporting binary, header, manifest, or build evidence in the artifact.",
    ),
    "S4_VULNERABLE_COMPONENT": RuleSpec(
        code="S4_VULNERABLE_COMPONENT",
        domain="SBOM",
        title="Known vulnerable IoT dependency (CVE)",
        severity="CRITICAL",
        automation="AUTOMATED",
        mandates=["EU-CRA-AnnexI", "FDA-524B", "NIST-SSDF"],
        description="An extracted or declared component version matches a known high/critical vulnerability affecting IoT devices.",
    ),

    # --- CBOM Verification (Cryptographic Bill of Materials) ---
    "C1_SHADOW_CRYPTO": RuleSpec(
        code="C1_SHADOW_CRYPTO",
        domain="CBOM",
        title="Undeclared cryptographic primitive or asset (Shadow Crypto)",
        severity="HIGH",
        automation="AUTOMATED",
        mandates=["OMB-M-23-02", "NSM-10", "NIST-IR-8547", "CycloneDX-1.6-CBOM"],
        description="A cryptographic algorithm, TLS protocol, or X.509 certificate present in the device artifact is omitted from the declared CBOM.",
    ),
    "C2_DEPRECATED_CRYPTO": RuleSpec(
        code="C2_DEPRECATED_CRYPTO",
        domain="CBOM",
        title="Deprecated or weak cryptographic primitive/protocol",
        severity="CRITICAL",
        automation="AUTOMATED",
        mandates=["NIST-SP-800-131A", "EU-CRA-AnnexI", "Matter-1.4-Sec"],
        description="Artifact or CBOM uses deprecated/broken primitives (MD5, SHA-1 signing, RC4, 3DES, DES, AES-ECB, RSA<2048, TLS<1.2, static IV).",
    ),
    "C3_CERT_OR_KEY_DEFECT": RuleSpec(
        code="C3_CERT_OR_KEY_DEFECT",
        domain="CBOM",
        title="Hardcoded private key or non-compliant X.509/Matter certificate",
        severity="CRITICAL",
        automation="AUTOMATED",
        mandates=["Matter-1.4-DAC", "EU-CRA-AnnexI", "FDA-524B"],
        description="Device firmware/config embeds a hardcoded private key, expired/weak certificate, or Matter DAC violating P-256/key-size rules.",
    ),
    "C4_PQC_UNREADINESS": RuleSpec(
        code="C4_PQC_UNREADINESS",
        domain="CBOM",
        title="Missing post-quantum migration readiness metadata",
        severity="MEDIUM",
        automation="AUTOMATED",
        mandates=["OMB-M-23-02", "NSM-10", "NIST-IR-8547"],
        description="Long-lived IoT public-key crypto (RSA/ECDSA/ECDH) lacks quantum-security level or FIPS 203/204/205 migration metadata in CBOM.",
    ),

    # --- AI-BOM Verification (AI / TinyML Bill of Materials) ---
    "A1_SHADOW_AI_MODEL": RuleSpec(
        code="A1_SHADOW_AI_MODEL",
        domain="AI-BOM",
        title="Undocumented on-device AI/ML model (Shadow AI)",
        severity="HIGH",
        automation="AUTOMATED",
        mandates=["EU-AI-Act-AnnexIV", "CycloneDX-1.6-MLBOM", "SPDX-3.0-AI"],
        description="An embedded model artifact (.tflite, .onnx, .gguf, .safetensors, or C weight array) exists in firmware without an AI-BOM entry.",
    ),
    "A2_MODEL_INTEGRITY_MISMATCH": RuleSpec(
        code="A2_MODEL_INTEGRITY_MISMATCH",
        domain="AI-BOM",
        title="AI model hash, format, or quantization discrepancy",
        severity="HIGH",
        automation="AUTOMATED",
        mandates=["EU-AI-Act-AnnexIV", "CycloneDX-1.6-MLBOM"],
        description="Declared AI-BOM SHA-256 digest, model format, or quantization/architecture metadata conflicts with the extracted model binary.",
    ),
    "A3_MISSING_AI_GOVERNANCE": RuleSpec(
        code="A3_MISSING_AI_GOVERNANCE",
        domain="AI-BOM",
        title="Incomplete AI-BOM provenance, dataset, or privacy disclosure",
        severity="MEDIUM",
        automation="HYBRID_MANUAL",
        mandates=["EU-AI-Act-AnnexIV", "SPDX-3.0-AI"],
        description="Declared on-device AI model lacks required training dataset provenance, intended use, or biometric/sensor privacy metadata.",
    ),

    # --- CROSS-BOM Consistency Invariants (Novel Unified Verification) ---
    "X1_AI_RUNTIME_ORPHAN": RuleSpec(
        code="X1_AI_RUNTIME_ORPHAN",
        domain="CROSS-BOM",
        title="Cross-BOM mismatch: AI model without declared inference runtime in SBOM",
        severity="HIGH",
        automation="AUTOMATED",
        mandates=["EU-CRA-AnnexI", "EU-AI-Act-AnnexIV", "SafeIoT-CrossBOM"],
        description="An embedded AI model (AI-BOM/firmware) requires an inference runtime (e.g., tflite-micro, onnxruntime, cmsis-nn) missing from SBOM.",
    ),
    "X2_CRYPTO_LIB_ORPHAN": RuleSpec(
        code="X2_CRYPTO_LIB_ORPHAN",
        domain="CROSS-BOM",
        title="Cross-BOM mismatch: CBOM primitive without backing crypto library in SBOM",
        severity="HIGH",
        automation="AUTOMATED",
        mandates=["OMB-M-23-02", "EU-CRA-AnnexI", "SafeIoT-CrossBOM"],
        description="A declared CBOM algorithm/protocol has no verified backing cryptographic library (mbedtls, openssl, wolfssl, tinycrypt) in SBOM.",
    ),
    "X3_SENSITIVE_AI_WEAK_CRYPTO": RuleSpec(
        code="X3_SENSITIVE_AI_WEAK_CRYPTO",
        domain="CROSS-BOM",
        title="Cross-BOM risk: Privacy-sensitive Edge-AI paired with weak/absent encryption",
        severity="CRITICAL",
        automation="AUTOMATED",
        mandates=["EU-AI-Act-AnnexIV", "EU-CRA-AnnexI", "FDA-524B", "SafeIoT-CrossBOM"],
        description="An on-device vision/voice/biometric/medical AI model operates alongside deprecated/cleartext transport or missing at-rest encryption.",
    ),
    "X4_BOM_FORMAT_SCHEMA_GAP": RuleSpec(
        code="X4_BOM_FORMAT_SCHEMA_GAP",
        domain="CROSS-BOM",
        title="NTIA/CycloneDX/SPDX minimum-element compliance gap",
        severity="MEDIUM",
        automation="AUTOMATED",
        mandates=["NTIA-MinElem", "CycloneDX-1.6", "SPDX-3.0"],
        description="Declared BOM omits mandatory structural metadata (supplier, timestamp, serialNumber, PURL/CPE, or dependency graph).",
    ),
}


def export_taxonomy() -> List[dict]:
    return [asdict(v) for v in TAXONOMY.values()]
