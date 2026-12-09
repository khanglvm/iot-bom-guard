"""
IoTBOMGuard Stage 3 — Unified SBOM, CBOM, AI-BOM & Cross-BOM Verification Engine.
Normalizes CycloneDX 1.6 and SPDX 3.0 BOM documents, cross-checks declared claims
against Stage 2 extracted device evidence, enforces Cross-BOM consistency invariants,
and emits structured JSON + SARIF 2.1.0 reports with explicit automation triage.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "2_preprocess" / "iot-bom-guard"))

from taxonomy import TAXONOMY
from extractor import ExtractedInventory, extract_artifact


# Known high-impact IoT vulnerabilities (curated real NVD/OSV entries for offline deterministic verification)
IOT_CVE_DB: Dict[str, List[Tuple[str, str, str]]] = {
    # package -> [(max_vulnerable_version_inclusive, cve_id, summary)]
    "mbedtls": [
        ("3.5.1", "CVE-2024-28960", "mbedTLS heap buffer over-read / timing oracle before 3.5.2"),
        ("2.28.6", "CVE-2024-23775", "mbedTLS legacy 2.28 branch vulnerability before 2.28.7"),
    ],
    "openssl": [
        ("3.0.13", "CVE-2024-5535", "OpenSSL SSL_select_next_proto buffer over-read"),
        ("1.1.1w", "CVE-2023-5678", "OpenSSL 1.1.1 EOL branch vulnerable to excessive DH key-check DoS"),
    ],
    "wolfssl": [
        ("5.6.6", "CVE-2024-5288", "wolfSSL TLS handshake signature verification flaw"),
    ],
    "busybox": [
        ("1.36.0", "CVE-2022-48174", "BusyBox ash shell arbitrary code execution via stack overflow"),
    ],
    "dropbear": [
        ("2022.83", "CVE-2023-48795", "Dropbear SSH Terrapin prefix truncation attack before 2024.84"),
    ],
    "mosquitto": [
        ("2.0.15", "CVE-2023-28366", "Eclipse Mosquitto memory leak DoS via QoS 2 PUBLISH"),
    ],
    "curl": [
        ("8.3.0", "CVE-2023-38545", "libcurl SOCKS5 heap-based buffer overflow"),
    ],
    "zlib": [
        ("1.2.12", "CVE-2022-37434", "zlib inflateGetHeader heap buffer overflow"),
    ],
    "lwip": [
        ("2.1.2", "CVE-2020-22283", "lwIP ICMPv6 packet buffer overflow"),
    ],
    "freertos": [
        ("10.4.2", "CVE-2021-31572", "FreeRTOS kernel integer overflow in stream buffer allocation"),
    ],
}

DEPRECATED_ALGS = {"MD5", "SHA-1", "RC4", "3DES", "DES", "AES-128-ECB", "RSA-1024", "TLS-1.0", "TLS-1.1", "HTTP-CLEARTEXT"}
QUANTUM_VULNERABLE_ALGS = {"RSA-1024", "RSA-2048", "RSA-3072", "RSA-4096", "ECDSA-P256", "ECDSA-P384", "ECDH-P256", "Ed25519"}
PQC_ALGS = {"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s"}

CRYPTO_LIBRARIES = {"mbedtls", "openssl", "wolfssl", "tinycrypt", "libsodium", "boringssl", "bearssl"}
AI_RUNTIMES = {"tflite-micro", "tensorflow-lite-micro", "cmsis-nn", "onnxruntime", "ncnn", "opencv", "pytorch-mobile", "llama.cpp"}


def _ver_tuple(v: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", v or "0")]
    return tuple(nums) if nums else (0,)


def _is_ver_lte(v: str, max_v: str) -> bool:
    if not v:
        return False
    a, b = _ver_tuple(v), _ver_tuple(max_v)
    L = max(len(a), len(b))
    a = a + (0,) * (L - len(a))
    b = b + (0,) * (L - len(b))
    return a <= b


@dataclass
class DeclaredSoftware:
    name: str
    version: str
    purl: str = ""
    supplier: str = ""


@dataclass
class DeclaredCrypto:
    algorithm: str
    asset_type: str = "algorithm"
    quantum_level: Optional[int] = None
    pqc_migration: str = ""


@dataclass
class DeclaredAiModel:
    name: str
    format: str
    sha256: str = ""
    quantization: str = ""
    dataset_provenance: str = ""
    intended_use: str = ""
    privacy_disclosure: str = ""


@dataclass
class NormalizedBOM:
    bom_format: str
    spec_version: str
    serial_number: str
    timestamp: str
    supplier: str
    has_dependencies_graph: bool
    software: List[DeclaredSoftware] = field(default_factory=list)
    crypto: List[DeclaredCrypto] = field(default_factory=list)
    ai_models: List[DeclaredAiModel] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    domain: str
    severity: str
    automation: str
    subject: str
    message: str
    evidence: str
    mandates: List[str] = field(default_factory=list)


@dataclass
class VerificationReport:
    artifact_id: str
    bom_format: str
    files_scanned: int
    counts: Dict[str, int]
    findings: List[Finding]
    triage_summary: Dict[str, int]
    unverifiable_notes: List[str]

    def to_dict(self) -> dict:
        return {
            "artifact_id": self.artifact_id,
            "bom_format": self.bom_format,
            "files_scanned": self.files_scanned,
            "counts": self.counts,
            "triage_summary": self.triage_summary,
            "unverifiable_notes": self.unverifiable_notes,
            "findings": [asdict(f) for f in self.findings],
        }


def normalize_bom(bom_path: str | Path) -> NormalizedBOM:
    """Normalize CycloneDX 1.5/1.6 or SPDX 3.0 JSON into a unified SBOM/CBOM/AI-BOM structure."""
    data = json.loads(Path(bom_path).read_text(encoding="utf-8"))
    bom_fmt = data.get("bomFormat") or ("SPDX" if "spdxVersion" in data or "@context" in data else "UNKNOWN")
    spec_ver = str(data.get("specVersion") or data.get("spdxVersion") or "")
    meta = data.get("metadata") or {}
    supplier = ""
    if isinstance(meta.get("supplier"), dict):
        supplier = str(meta["supplier"].get("name", ""))
    elif isinstance(meta.get("manufacture"), dict):
        supplier = str(meta["manufacture"].get("name", ""))
    elif isinstance(data.get("creationInfo"), dict):
        creators = data["creationInfo"].get("creators") or []
        supplier = ", ".join(creators) if isinstance(creators, list) else str(creators)

    nb = NormalizedBOM(
        bom_format=bom_fmt,
        spec_version=spec_ver,
        serial_number=str(data.get("serialNumber") or data.get("spdxId") or ""),
        timestamp=str(meta.get("timestamp") or (data.get("creationInfo") or {}).get("created") or ""),
        supplier=supplier,
        has_dependencies_graph=bool(data.get("dependencies") or data.get("relationships")),
    )

    # CycloneDX 1.5/1.6 components
    for comp in data.get("components", []):
        ctype = str(comp.get("type", "library")).lower()
        name = str(comp.get("name", "")).strip()
        if ctype == "cryptographic-asset":
            cprops = comp.get("cryptoProperties") or {}
            alg_props = cprops.get("algorithmProperties") or {}
            q_lvl = alg_props.get("nistQuantumSecurityLevel")
            pqc_mig = str(cprops.get("pqcMigrationPlan") or comp.get("pqcMigration") or "")
            nb.crypto.append(
                DeclaredCrypto(
                    algorithm=name.upper().replace("_", "-"),
                    asset_type=str(cprops.get("assetType", "algorithm")),
                    quantum_level=int(q_lvl) if q_lvl is not None else None,
                    pqc_migration=pqc_mig,
                )
            )
        elif ctype == "machine-learning-model":
            mc = comp.get("modelCard") or {}
            mparams = mc.get("modelParameters") or {}
            gov = mc.get("considerations") or {}
            hashes = comp.get("hashes") or []
            sha = ""
            for h in hashes:
                if str(h.get("alg", "")).upper() in ("SHA-256", "SHA256"):
                    sha = str(h.get("content", "")).lower()
            datasets = mparams.get("datasets") or []
            ds_str = ", ".join(str(d.get("ref") or d.get("name") or d) if isinstance(d, dict) else str(d) for d in datasets)
            nb.ai_models.append(
                DeclaredAiModel(
                    name=name.lower(),
                    format=str(mparams.get("format") or comp.get("format") or "").lower(),
                    sha256=sha,
                    quantization=str(mparams.get("quantization") or "").upper(),
                    dataset_provenance=ds_str,
                    intended_use=str(gov.get("useCases") or ""),
                    privacy_disclosure=str(gov.get("privacyRisks") or gov.get("ethicalConsiderations") or ""),
                )
            )
        else:
            supp = ""
            if isinstance(comp.get("supplier"), dict):
                supp = str(comp["supplier"].get("name", ""))
            nb.software.append(
                DeclaredSoftware(
                    name=name.lower(),
                    version=str(comp.get("version", "")).lstrip("v"),
                    purl=str(comp.get("purl", "")),
                    supplier=supp,
                )
            )

    # SPDX 3.0 packages / crypto / AI elements
    for pkg in data.get("packages", []):
        nb.software.append(
            DeclaredSoftware(
                name=str(pkg.get("name", "")).lower(),
                version=str(pkg.get("versionInfo", "")).lstrip("v"),
                purl=str(pkg.get("purl", "")),
                supplier=str(pkg.get("supplier", "")),
            )
        )
    for ca in data.get("cryptoAssets", []):
        nb.crypto.append(
            DeclaredCrypto(
                algorithm=str(ca.get("algorithm", "")).upper().replace("_", "-"),
                asset_type=str(ca.get("assetType", "algorithm")),
                quantum_level=ca.get("nistQuantumSecurityLevel"),
                pqc_migration=str(ca.get("pqcMigrationPlan", "")),
            )
        )
    for am in data.get("aiModels", []):
        nb.ai_models.append(
            DeclaredAiModel(
                name=str(am.get("name", "")).lower(),
                format=str(am.get("format", "")).lower(),
                sha256=str(am.get("sha256", "")).lower(),
                quantization=str(am.get("quantization", "")).upper(),
                dataset_provenance=str(am.get("datasetProvenance", "")),
                intended_use=str(am.get("intendedUse", "")),
                privacy_disclosure=str(am.get("privacyDisclosure", "")),
            )
        )

    return nb


def _add_finding(findings: List[Finding], rule_id: str, subject: str, message: str, evidence: str) -> None:
    spec = TAXONOMY[rule_id]
    findings.append(
        Finding(
            rule_id=spec.code,
            domain=spec.domain,
            severity=spec.severity,
            automation=spec.automation,
            subject=subject,
            message=message,
            evidence=evidence,
            mandates=list(spec.mandates),
        )
    )


def _norm_alg(a: str) -> str:
    s = a.upper().replace("_", "-").strip()
    aliases = {
        "SHA1": "SHA-1",
        "SHA256": "SHA-256",
        "SHA384": "SHA-384",
        "TLS1.0": "TLS-1.0",
        "TLSV1.0": "TLS-1.0",
        "TLS1.1": "TLS-1.1",
        "TLSV1.1": "TLS-1.1",
        "TLS1.2": "TLS-1.2",
        "TLSV1.2": "TLS-1.2",
        "TLS1.3": "TLS-1.3",
        "TLSV1.3": "TLS-1.3",
        "SECP256R1": "ECDSA-P256",
        "PRIME256V1": "ECDSA-P256",
        "CHACHA20-POLY1305": "ChaCha20-Poly1305",
        "ED25519": "Ed25519",
    }
    return aliases.get(s, s)


def verify_device(artifact_dir: str | Path, bom_path: str | Path, artifact_id: Optional[str] = None) -> VerificationReport:
    inv = extract_artifact(artifact_dir, artifact_id=artifact_id)
    bom = normalize_bom(bom_path)
    findings: List[Finding] = []

    # =========================================================================
    # 1. SBOM VERIFICATION (S1 - S4)
    # =========================================================================
    decl_sw: Dict[str, DeclaredSoftware] = {s.name: s for s in bom.software}
    ev_sw: Dict[str, List] = {}
    for s in inv.software:
        ev_sw.setdefault(s.name, []).append(s)

    # S1: Missing software component & S2: Version mismatch
    for sw_name, ev_list in sorted(ev_sw.items()):
        ev_ver = ev_list[0].version
        ev_src = ", ".join(sorted(set(f"{e.source_file}({e.method})" for e in ev_list)))
        if sw_name not in decl_sw:
            _add_finding(
                findings,
                "S1_MISSING_COMPONENT",
                sw_name,
                f"Component '{sw_name}' (v{ev_ver}) extracted from device artifact is absent from declared SBOM.",
                ev_src,
            )
        else:
            d_ver = decl_sw[sw_name].version
            if ev_ver and d_ver and ev_ver != d_ver:
                _add_finding(
                    findings,
                    "S2_VERSION_MISMATCH",
                    sw_name,
                    f"SBOM declares '{sw_name}' v{d_ver}, but device artifact contains v{ev_ver}.",
                    ev_src,
                )

    # S3: Phantom component in SBOM with zero supporting evidence
    for sw_name, d in sorted(decl_sw.items()):
        if sw_name not in ev_sw:
            _add_finding(
                findings,
                "S3_PHANTOM_COMPONENT",
                sw_name,
                f"SBOM declares '{sw_name}' v{d.version}, but zero supporting evidence was found in the firmware/SDK.",
                f"declared_purl={d.purl or 'none'}",
            )

    # S4: Known vulnerable IoT dependency (check extracted version first, else declared)
    all_sw_versions: Dict[str, Tuple[str, str]] = {}
    for sw_name, d in decl_sw.items():
        all_sw_versions[sw_name] = (d.version, "declared_sbom")
    for sw_name, ev_list in ev_sw.items():
        if ev_list[0].version:
            all_sw_versions[sw_name] = (ev_list[0].version, ev_list[0].source_file)

    for sw_name, (ver, src) in sorted(all_sw_versions.items()):
        if sw_name in IOT_CVE_DB and ver:
            for max_vuln, cve_id, desc in IOT_CVE_DB[sw_name]:
                # Keep major branch alignment for OpenSSL 1.1.1 vs 3.0.x
                if sw_name == "openssl" and max_vuln.startswith("1.") and not ver.startswith("1."):
                    continue
                if sw_name == "mbedtls" and max_vuln.startswith("2.") and not ver.startswith("2."):
                    continue
                if _is_ver_lte(ver, max_vuln):
                    _add_finding(
                        findings,
                        "S4_VULNERABLE_COMPONENT",
                        f"{sw_name}@{ver}",
                        f"{cve_id}: {desc} (observed v{ver} <= {max_vuln}).",
                        src,
                    )
                    break

    # =========================================================================
    # 2. CBOM VERIFICATION (C1 - C4)
    # =========================================================================
    decl_crypto_map: Dict[str, DeclaredCrypto] = {_norm_alg(c.algorithm): c for c in bom.crypto}
    ev_crypto_map: Dict[str, List] = {}
    for c in inv.crypto:
        ev_crypto_map.setdefault(_norm_alg(c.algorithm), []).append(c)

    # C1: Shadow Crypto (in artifact, missing from CBOM)
    for alg, ev_list in sorted(ev_crypto_map.items()):
        if alg == "HTTP-CLEARTEXT":
            continue
        if alg not in decl_crypto_map:
            _add_finding(
                findings,
                "C1_SHADOW_CRYPTO",
                alg,
                f"Cryptographic primitive/protocol '{alg}' extracted from device is undeclared in CBOM.",
                ", ".join(sorted(set(e.source_file for e in ev_list))),
            )

    # C2: Deprecated or weak cryptographic primitive/protocol
    seen_dep: set[str] = set()
    for alg in sorted(set(ev_crypto_map.keys()) | set(decl_crypto_map.keys())):
        if alg in DEPRECATED_ALGS and alg not in seen_dep:
            seen_dep.add(alg)
            src = ", ".join(sorted(set(e.source_file for e in ev_crypto_map.get(alg, [])))) or "declared_cbom"
            _add_finding(
                findings,
                "C2_DEPRECATED_CRYPTO",
                alg,
                f"Deprecated or insecure cryptographic primitive/protocol '{alg}' violates NIST SP 800-131A / EU CRA.",
                src,
            )

    # C3: Hardcoded private keys / non-compliant X.509 or Matter DAC certificates
    for kl in inv.key_leaks:
        _add_finding(
            findings,
            "C3_CERT_OR_KEY_DEFECT",
            kl.source_file,
            f"Hardcoded cryptographic secret ({kl.kind}) embedded in device artifact.",
            kl.snippet,
        )
    for cert in inv.certificates:
        cert_issues = []
        if cert.expired:
            cert_issues.append(f"expired ({cert.not_after})")
        if "rsa" in cert.key_algorithm.lower() and cert.key_bits and cert.key_bits < 2048:
            cert_issues.append(f"weak RSA key ({cert.key_bits} bits < 2048)")
        if "sha1" in cert.sig_algorithm.lower() or "md5" in cert.sig_algorithm.lower():
            cert_issues.append(f"deprecated signature algorithm ({cert.sig_algorithm})")
        if cert.is_matter_dac and ("256" not in cert.key_algorithm and "P-256" not in cert.key_algorithm and "prime256v1" not in cert.key_algorithm and "secp256r1" not in cert.key_algorithm):
            cert_issues.append(f"Matter DAC must use ECDSA P-256, found {cert.key_algorithm}")
        if cert_issues:
            _add_finding(
                findings,
                "C3_CERT_OR_KEY_DEFECT",
                cert.source_file,
                f"Non-compliant X.509 certificate '{cert.source_file}': {'; '.join(cert_issues)}.",
                f"subject={cert.subject}; key={cert.key_algorithm}({cert.key_bits}b); sig={cert.sig_algorithm}",
            )

    # C4: Post-quantum readiness metadata check (OMB M-23-02 / NIST IR 8547)
    has_pqc = any(a in PQC_ALGS for a in (set(ev_crypto_map.keys()) | set(decl_crypto_map.keys())))
    for alg, dc in sorted(decl_crypto_map.items()):
        if alg in QUANTUM_VULNERABLE_ALGS and not has_pqc and dc.quantum_level is None and not dc.pqc_migration:
            _add_finding(
                findings,
                "C4_PQC_UNREADINESS",
                alg,
                f"Quantum-vulnerable asymmetric primitive '{alg}' lacks nistQuantumSecurityLevel and pqcMigrationPlan in CBOM.",
                "declared_cbom",
            )

    # =========================================================================
    # 3. AI-BOM VERIFICATION (A1 - A3)
    # =========================================================================
    decl_ai: Dict[str, DeclaredAiModel] = {m.name: m for m in bom.ai_models}

    for em in inv.ai_models:
        em_key = em.name.lower()
        dm = decl_ai.get(em_key)
        if not dm:
            # Try matching by SHA-256 in case filename differed
            dm = next((x for x in bom.ai_models if x.sha256 and x.sha256 == em.sha256), None)
        if not dm:
            _add_finding(
                findings,
                "A1_SHADOW_AI_MODEL",
                em.source_file,
                f"Embedded {em.format} model '{em.name}' ({em.size_bytes} B, quant={em.quantization}) is absent from AI-BOM.",
                f"sha256={em.sha256[:16]}...; modality={em.modality_hints or ['generic']}",
            )
        else:
            mismatches = []
            if dm.sha256 and dm.sha256 != em.sha256:
                mismatches.append(f"SHA-256 mismatch (declared {dm.sha256[:12]} vs actual {em.sha256[:12]})")
            if dm.format and dm.format != em.format:
                mismatches.append(f"format mismatch (declared {dm.format} vs actual {em.format})")
            if dm.quantization and em.quantization != "UNKNOWN" and dm.quantization != em.quantization:
                mismatches.append(f"quantization mismatch (declared {dm.quantization} vs actual {em.quantization})")
            if mismatches:
                _add_finding(
                    findings,
                    "A2_MODEL_INTEGRITY_MISMATCH",
                    em.name,
                    f"AI-BOM metadata for '{em.name}' conflicts with extracted model binary: {'; '.join(mismatches)}.",
                    em.source_file,
                )

    for dm in bom.ai_models:
        missing_gov = []
        if not dm.dataset_provenance:
            missing_gov.append("training dataset provenance")
        if not dm.intended_use:
            missing_gov.append("intended use")
        if not dm.privacy_disclosure:
            missing_gov.append("privacy/ethical risk disclosure")
        if missing_gov:
            _add_finding(
                findings,
                "A3_MISSING_AI_GOVERNANCE",
                dm.name,
                f"AI-BOM entry '{dm.name}' omits EU AI Act Annex IV governance fields: {', '.join(missing_gov)}.",
                "declared_aibom",
            )

    # =========================================================================
    # 4. CROSS-BOM CONSISTENCY INVARIANTS (X1 - X4 — Novel Unified Verification)
    # =========================================================================
    declared_sw_names = set(decl_sw.keys())

    # X1: AI model present (in AI-BOM or firmware) requires an inference runtime in SBOM
    has_any_ai = bool(inv.ai_models or bom.ai_models)
    has_decl_ai_runtime = bool(declared_sw_names & AI_RUNTIMES)
    if has_any_ai and not has_decl_ai_runtime:
        model_names = sorted(set([m.name for m in inv.ai_models] + [m.name for m in bom.ai_models]))
        _add_finding(
            findings,
            "X1_AI_RUNTIME_ORPHAN",
            ", ".join(model_names),
            f"Cross-BOM violation: Device embeds AI model(s) ({', '.join(model_names)}) but SBOM declares zero ML inference runtimes.",
            f"declared_sbom_pkgs={sorted(declared_sw_names)}",
        )

    # X2: CBOM cryptographic primitives require a backing crypto library in SBOM
    has_non_trivial_crypto = bool((set(decl_crypto_map.keys()) | set(ev_crypto_map.keys())) - {"HTTP-CLEARTEXT"})
    has_decl_crypto_lib = bool(declared_sw_names & CRYPTO_LIBRARIES)
    if has_non_trivial_crypto and not has_decl_crypto_lib:
        _add_finding(
            findings,
            "X2_CRYPTO_LIB_ORPHAN",
            "cbom-sbom-link",
            "Cross-BOM violation: CBOM/device uses cryptographic primitives, but SBOM declares zero cryptographic libraries (e.g., mbedtls/openssl/wolfssl).",
            f"crypto={sorted(set(decl_crypto_map.keys()) | set(ev_crypto_map.keys()))[:6]}",
        )

    # X3: Privacy-sensitive Edge-AI paired with weak/cleartext transport or deprecated crypto
    sensitive_models = [m for m in inv.ai_models if m.privacy_sensitive]
    has_weak_transport = bool(set(ev_crypto_map.keys()) & {"HTTP-CLEARTEXT", "TLS-1.0", "TLS-1.1", "RC4", "DES", "3DES", "AES-128-ECB"})
    has_strong_transport = bool(set(ev_crypto_map.keys()) & {"TLS-1.2", "TLS-1.3", "AES-128-GCM", "AES-256-GCM", "AES-128-CCM", "ChaCha20-Poly1305"})
    if sensitive_models and (has_weak_transport or not has_strong_transport):
        sm_desc = ", ".join(f"{m.name}({','.join(m.modality_hints)})" for m in sensitive_models)
        reason = "paired with weak/cleartext transport" if has_weak_transport else "lacks verified TLS >= 1.2 or AEAD encryption"
        _add_finding(
            findings,
            "X3_SENSITIVE_AI_WEAK_CRYPTO",
            sm_desc,
            f"Cross-BOM privacy risk: Sensitive Edge-AI model(s) [{sm_desc}] {reason}.",
            f"observed_crypto={sorted(ev_crypto_map.keys())}",
        )

    # X4: NTIA / CycloneDX / SPDX minimum-element compliance gap
    missing_meta = []
    if not bom.supplier:
        missing_meta.append("supplier")
    if not bom.timestamp:
        missing_meta.append("timestamp")
    if not bom.serial_number:
        missing_meta.append("serialNumber/spdxId")
    if not bom.has_dependencies_graph and len(bom.software) > 0:
        missing_meta.append("dependency_relationships")
    if missing_meta:
        _add_finding(
            findings,
            "X4_BOM_FORMAT_SCHEMA_GAP",
            bom.bom_format,
            f"BOM fails NTIA/CycloneDX/SPDX minimum-element metadata requirements: missing {', '.join(missing_meta)}.",
            str(Path(bom_path).name),
        )

    triage = {"AUTOMATED": 0, "HYBRID_MANUAL": 0, "UNVERIFIABLE_STATIC": 0}
    counts = {"SBOM": 0, "CBOM": 0, "AI-BOM": 0, "CROSS-BOM": 0, "TOTAL": len(findings)}
    for f in findings:
        counts[f.domain] = counts.get(f.domain, 0) + 1
        triage[f.automation] = triage.get(f.automation, 0) + 1

    unverifiable_notes = [
        "Hardware root-of-trust key storage (TEE/Secure Element fuses) cannot be verified purely from static firmware images.",
        "Dynamically fetched cloud AI weights or runtime OTA models outside the firmware image require live network telemetry.",
        "Training data licensing legality and consent records declared in AI-BOM require organizational audit beyond static hashing.",
    ]

    return VerificationReport(
        artifact_id=inv.artifact_id,
        bom_format=f"{bom.bom_format} {bom.spec_version}".strip(),
        files_scanned=inv.files_scanned,
        counts=counts,
        findings=findings,
        triage_summary=triage,
        unverifiable_notes=unverifiable_notes,
    )


def export_sarif(reports: List[VerificationReport]) -> dict:
    """Convert verification reports to SARIF 2.1.0 for GitHub Code Scanning / SafeIoT CI/CD."""
    rules_arr = []
    for spec in TAXONOMY.values():
        rules_arr.append({
            "id": spec.code,
            "name": spec.code,
            "shortDescription": {"text": spec.title},
            "fullDescription": {"text": spec.description},
            "properties": {
                "domain": spec.domain,
                "severity": spec.severity,
                "automation": spec.automation,
                "mandates": spec.mandates,
            },
        })

    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    results = []
    for rep in reports:
        for f in rep.findings:
            results.append({
                "ruleId": f.rule_id,
                "level": sev_map.get(f.severity, "warning"),
                "message": {"text": f"[{rep.artifact_id}] {f.message} (evidence: {f.evidence})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"{rep.artifact_id}/{f.subject}"}
                        }
                    }
                ],
                "properties": {
                    "artifact_id": rep.artifact_id,
                    "domain": f.domain,
                    "automation": f.automation,
                    "mandates": f.mandates,
                },
            })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "IoTBOMGuard",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/khanglvm/iot-bom-guard",
                        "rules": rules_arr,
                    }
                },
                "results": results,
            }
        ],
    }
