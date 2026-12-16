#!/usr/bin/env python3
"""Deterministic CI contract tests for tls-pq-probe (zero external network dependency)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import compare_external_100  # noqa: E402
import probe_server  # noqa: E402
import tls_pq_probe  # noqa: E402


class TestTlsPqProbe(unittest.TestCase):
    def test_normalize_host(self):
        self.assertEqual(tls_pq_probe.normalize_host("https://example.com/path"), ("example.com", 443))
        self.assertEqual(tls_pq_probe.normalize_host("sub.example.com:8443"), ("sub.example.com", 8443))
        self.assertEqual(tls_pq_probe.normalize_host("example.org"), ("example.org", 443))

    def test_load_domains_file_json_and_text(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            j1 = tdp / "obj.json"
            j1.write_text(json.dumps({"domains": ["example.com", "example.org"]}), encoding="utf-8")
            self.assertEqual(tls_pq_probe.load_domains_file(j1), ["example.com", "example.org"])
            t1 = tdp / "list.txt"
            t1.write_text("# comment\nexample.net\n\nexample.edu\n", encoding="utf-8")
            self.assertEqual(tls_pq_probe.load_domains_file(t1), ["example.net", "example.edu"])

    def test_probe_server_blocks_ssrf_targets(self):
        for bad in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "localhost", "metadata.internal", "bad host!"):
            ok, reason, _, _ = probe_server.validate_public_target(bad)
            self.assertFalse(ok, f"Expected SSRF rejection for {bad}, got ok ({reason})")

    def test_classify_kex_pqc_vs_classical(self):
        self.assertEqual(tls_pq_probe.classify_kex("X25519MLKEM768"), "버팀")
        self.assertEqual(tls_pq_probe.classify_kex("SecP256r1MLKEM768"), "버팀")
        self.assertEqual(tls_pq_probe.classify_kex("X25519"), "깨짐")
        self.assertEqual(tls_pq_probe.classify_kex("prime256v1"), "깨짐")
        self.assertEqual(tls_pq_probe.classify_kex(""), "모름")

    def test_classify_cert_alg(self):
        self.assertEqual(tls_pq_probe.classify_cert_alg("ML-DSA-65"), "버팀")
        self.assertEqual(tls_pq_probe.classify_cert_alg("SLH-DSA-SHA2-128f"), "버팀")
        self.assertEqual(tls_pq_probe.classify_cert_alg("id-ecPublicKey"), "깨짐")
        self.assertEqual(tls_pq_probe.classify_cert_alg("rsaEncryption"), "깨짐")

    def test_render_markdown_table(self):
        rows = [
            {
                "host": "example.invalid",
                "protocol": "TLSv1.3",
                "negotiated_group": "X25519MLKEM768",
                "hybrid_pq_kex": True,
                "leaf_pubkey": "EC-P256",
                "leaf_sigalg": "ecdsa_secp256r1_sha256",
                "chain": [{"subject": "leaf"}],
                "kex_verdict": "버팀",
                "cert_chain_verdict": "깨짐",
            }
        ]
        md = tls_pq_probe.render_markdown_table(rows)
        self.assertIn("example.invalid", md)
        self.assertIn("X25519MLKEM768", md)
        self.assertIn("지원", md)

    def test_compare_external_target_assembly_and_pk_norm(self):
        self.assertEqual(compare_external_100._norm_pk_family("EC-P256"), "ECDSA")
        self.assertEqual(compare_external_100._norm_pk_family("rsaEncryption"), "RSA")
        self.assertEqual(compare_external_100._norm_pk_family("Ed25519"), "ED25519")
        custom_none, all_default = compare_external_100.build_target_hosts(None)
        self.assertEqual(custom_none, [])
        self.assertEqual(len(all_default), len(compare_external_100.EXTERNAL_PUBLIC_HOSTS))
        with tempfile.TemporaryDirectory() as td:
            df = Path(td) / "extra.json"
            df.write_text(json.dumps({"domains": ["example.com", "cloudflare.com"]}), encoding="utf-8")
            custom, combined = compare_external_100.build_target_hosts(df)
            self.assertEqual(custom, ["example.com", "cloudflare.com"])
            self.assertEqual(combined[0], "example.com")
            self.assertEqual(len(combined), len(all_default) + 1)

    def test_go_oracle_compiles(self):
        res = subprocess.run(
            ["go", "build", "-o", "/tmp/tls_oracle_ci_test", "."],
            cwd=ROOT / "oracle_go",
            text=True,
            capture_output=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
