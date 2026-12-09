"""Comprehensive test suite for IoTBOMGuard (SafeIoT Track 2)."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "3_security_analysis" / "iot-bom-guard"))
sys.path.insert(0, str(REPO_ROOT / "2_preprocess" / "iot-bom-guard"))

from evaluate import run_benchmark
from adversarial_eval import run_adversarial_stress
from taxonomy import TAXONOMY
from verifier import verify_device, normalize_bom


class TestIoTBOMGuard(unittest.TestCase):
    def test_taxonomy_has_all_four_domains(self) -> None:
        domains = {r.domain for r in TAXONOMY.values()}
        self.assertEqual(domains, {"SBOM", "CBOM", "AI-BOM", "CROSS-BOM"})
        self.assertEqual(len(TAXONOMY), 15)

    def test_full_12_device_benchmark_and_baselines(self) -> None:
        res = run_benchmark()
        self.assertEqual(res["devices_evaluated"], 12)
        self.assertEqual(res["clean_controls"], 3)
        self.assertEqual(res["clean_control_false_positives"], 0)
        uni = res["baselines"]["IoTBOMGuard_Unified"]
        silo = res["baselines"]["Baseline_Siloed_Union"]
        self.assertEqual(uni["precision"], 1.0)
        self.assertEqual(uni["recall"], 1.0)
        self.assertEqual(uni["f1"], 1.0)
        self.assertEqual(uni["fpr"], 0.0)
        self.assertGreater(uni["recall"], silo["recall"])
        self.assertGreater(uni["f1"], silo["f1"])

    def test_sarif_210_output_valid(self) -> None:
        sarif_path = REPO_ROOT / "4_analysis_output" / "iot-bom-guard" / "findings_sarif.json"
        self.assertTrue(sarif_path.exists())
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 15)
        self.assertGreater(len(sarif["runs"][0]["results"]), 50)

    def test_spdx30_normalization_supported(self) -> None:
        spdx_path = REPO_ROOT / "1_analysis_object" / "iot-bom-guard" / "samples" / "06_industrial_plc_gateway" / "spdx_bom.json"
        nb = normalize_bom(spdx_path)
        self.assertEqual(nb.bom_format, "SPDX")
        self.assertGreaterEqual(len(nb.software), 3)
        self.assertGreaterEqual(len(nb.crypto), 2)

    def test_cross_bom_invariants_caught_on_doorbell_and_thermostat(self) -> None:
        s02 = REPO_ROOT / "1_analysis_object" / "iot-bom-guard" / "samples" / "02_esp32_doorbell_camera"
        r02 = verify_device(s02, s02 / "bom.json")
        r02_ids = {f.rule_id for f in r02.findings}
        self.assertIn("X1_AI_RUNTIME_ORPHAN", r02_ids)
        self.assertIn("X3_SENSITIVE_AI_WEAK_CRYPTO", r02_ids)
        self.assertIn("A1_SHADOW_AI_MODEL", r02_ids)

        s07 = REPO_ROOT / "1_analysis_object" / "iot-bom-guard" / "samples" / "07_matter_thermostat_bad_dac"
        r07 = verify_device(s07, s07 / "bom.json")
        r07_ids = {f.rule_id for f in r07.findings}
        self.assertIn("X2_CRYPTO_LIB_ORPHAN", r07_ids)
        self.assertIn("C3_CERT_OR_KEY_DEFECT", r07_ids)

    def test_adversarial_stress_boundary_honesty(self) -> None:
        adv = run_adversarial_stress()
        self.assertEqual(len(adv["adversarial_cases"]), 4)
        self.assertEqual(adv["adversarial_recall"], 0.5)


if __name__ == "__main__":
    unittest.main()
