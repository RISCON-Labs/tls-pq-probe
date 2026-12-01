#!/usr/bin/env python3
"""tls-pq-probe: Post-Quantum TLS Hybrid Key Exchange & Certificate Chain Inspector."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlparse

OPENSSL_BIN = "/opt/homebrew/bin/openssl" if os.path.exists("/opt/homebrew/bin/openssl") else (shutil.which("openssl") or "openssl")

PQ_HYBRID_GROUPS = frozenset({
    "X25519MLKEM768",
    "SECP256R1MLKEM768",
    "SECP384R1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
})


def load_domains_file(path: Path) -> list[str]:
    """Load target hostnames from a JSON list, JSON {'domains': [...]}, or newline-separated text file."""
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw[0] in "[{":
        doc = json.loads(raw)
        items = doc["domains"] if isinstance(doc, dict) else doc
        if not isinstance(items, list):
            raise ValueError("Domains JSON must be a list or an object with a 'domains' list")
        return [str(x).strip() for x in items if isinstance(x, str) and x.strip()]
    return [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def normalize_host(target: str) -> tuple[str, int]:
    t = target.strip()
    if "://" in t:
        u = urlparse(t)
        host = u.hostname or t
        port = u.port or 443
        return host.lower(), port
    if ":" in t:
        h, p = t.rsplit(":", 1)
        if p.isdigit():
            return h.lower(), int(p)
    return t.lower(), 443


def classify_kex(group_name: str) -> str:
    if not group_name or group_name == "UNKNOWN":
        return "모름"
    if group_name.upper().replace("-", "") in PQ_HYBRID_GROUPS or "MLKEM" in group_name.upper():
        return "버팀"
    return "깨짐"


def classify_cert_alg(alg_str: str) -> str:
    u = alg_str.upper()
    if "ML-DSA" in u or "SLH-DSA" in u:
        return "버팀"
    if any(k in u for k in ("RSA", "ECDSA", "EC", "PRIME256V1", "SECP", "ED25519", "ED448", "DSA")):
        return "깨짐"
    return "모름"


def probe_host(target: str, timeout_s: float = 8.0) -> dict:
    host, port = normalize_host(target)
    try:
        proc = subprocess.run(
            [
                OPENSSL_BIN,
                "s_client",
                "-connect",
                f"{host}:{port}",
                "-servername",
                host,
                "-groups",
                "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384",
            ],
            input="",
            text=True,
            capture_output=True,
            timeout=timeout_s,
        )
        out = proc.stdout
    except Exception as exc:
        return {
            "host": host,
            "port": port,
            "reachable": False,
            "error": type(exc).__name__,
            "protocol": "UNKNOWN",
            "cipher": "UNKNOWN",
            "negotiated_group": "UNKNOWN",
            "hybrid_pq_kex": False,
            "kex_verdict": "모름",
            "leaf_pubkey": "UNKNOWN",
            "leaf_sigalg": "UNKNOWN",
            "cert_chain_verdict": "모름",
            "chain": [],
        }

    if "BEGIN CERTIFICATE" not in out:
        return {
            "host": host,
            "port": port,
            "reachable": False,
            "error": "no_certificate",
            "protocol": "UNKNOWN",
            "cipher": "UNKNOWN",
            "negotiated_group": "UNKNOWN",
            "hybrid_pq_kex": False,
            "kex_verdict": "모름",
            "leaf_pubkey": "UNKNOWN",
            "leaf_sigalg": "UNKNOWN",
            "cert_chain_verdict": "모름",
            "chain": [],
        }

    m_proto = re.search(r"Protocol\s*:\s*([A-Za-z0-9._-]+)", out)
    if not m_proto:
        m_proto = re.search(r"New,\s*(TLSv[0-9.]+),", out)
    proto = m_proto.group(1) if m_proto else "TLS"

    m_cip = re.search(r"Cipher is\s+([A-Za-z0-9_-]+)", out)
    cipher = m_cip.group(1) if m_cip else "UNKNOWN"

    m_grp = re.search(r"Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)", out)
    if m_grp:
        neg_group = m_grp.group(1)
    else:
        m_tmp = re.search(r"(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_-]+)(?:,\s*([A-Za-z0-9_-]+))?", out)
        if m_tmp:
            t1 = m_tmp.group(1)
            t2 = m_tmp.group(2) if (m_tmp.lastindex and m_tmp.lastindex >= 2) else None
            neg_group = t2 if (t2 and not t2.isdigit()) else t1
        else:
            neg_group = "UNKNOWN"

    kex_verdict = classify_kex(neg_group)
    hybrid_ok = (kex_verdict == "버팀")

    chain = []
    for m_ch in re.finditer(
        r"^\s*(\d+)\s+s:([^\n]+)\n\s+i:([^\n]+)\n\s+a:PKEY:\s*([^;]+);\s*sigalg:\s*([A-Za-z0-9_-]+)\n\s+v:NotBefore:\s*([^;]+);\s*NotAfter:\s*([^\n]+)",
        out,
        re.M,
    ):
        depth_s, subj, iss, pkey_desc, sigalg, nb, na = m_ch.groups()
        pk_clean = pkey_desc.strip()
        v_pk = classify_cert_alg(pk_clean)
        v_sig = classify_cert_alg(sigalg.strip())
        verdict = "버팀" if (v_pk == "버팀" and v_sig == "버팀") else ("깨짐" if "깨짐" in (v_pk, v_sig) else "모름")
        chain.append({
            "depth": int(depth_s),
            "subject": subj.strip(),
            "issuer": iss.strip(),
            "public_key": pk_clean,
            "signature_algorithm": sigalg.strip(),
            "not_before": nb.strip(),
            "not_after": na.strip(),
            "verdict": verdict,
        })

    leaf_pk = chain[0]["public_key"] if chain else "UNKNOWN"
    leaf_sig = chain[0]["signature_algorithm"] if chain else "UNKNOWN"
    chain_verdict = "깨짐" if any(c["verdict"] == "깨짐" for c in chain) else ("버팀" if (chain and all(c["verdict"] == "버팀" for c in chain)) else "모름")

    return {
        "host": host,
        "port": port,
        "reachable": True,
        "protocol": proto,
        "cipher": cipher,
        "negotiated_group": neg_group,
        "hybrid_pq_kex": hybrid_ok,
        "kex_verdict": kex_verdict,
        "leaf_pubkey": leaf_pk,
        "leaf_sigalg": leaf_sig,
        "cert_chain_verdict": chain_verdict,
        "chain": chain,
    }


def render_markdown_table(rows: list[dict]) -> str:
    lines = [
        "| 주소 | TLS 버전 | 키 교환 그룹 | 혼합 KEX | 리프 공개키 | 인증서 서명 | 사슬 수 | KEX 판정 | 인증서 판정 |",
        "|---|---|---|---|---|---|---:|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['host']}` | `{r['protocol']}` | `{r['negotiated_group']}` | "
            f"{'지원' if r['hybrid_pq_kex'] else '미지원'} | `{r['leaf_pubkey']}` | `{r['leaf_sigalg']}` | "
            f"{len(r['chain'])} | {r['kex_verdict']} | {r['cert_chain_verdict']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Inspect TLS Post-Quantum Hybrid Key Exchange and Certificate Chain.")
    ap.add_argument("targets", nargs="*", help="Hostnames or URLs to inspect")
    ap.add_argument("--domains-file", help="Path to JSON or newline-delimited domains file (see domains.example.json)")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--json-out", help="Write JSON results to file")
    ap.add_argument("--md-out", help="Write Markdown table to file")
    args = ap.parse_args(argv)

    targets = list(args.targets)
    if args.domains_file:
        for h in load_domains_file(Path(args.domains_file)):
            if h not in targets:
                targets.append(h)

    if not targets:
        ap.error("Provide at least one target or --domains-file")

    results_map: dict[int, dict] = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(probe_host, t): i for i, t in enumerate(targets)}
        for fut in as_completed(futs):
            results_map[futs[fut]] = fut.result()

    rows = [results_map[i] for i in range(len(targets))]
    if args.json_out:
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        p = Path(args.md_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_markdown_table(rows), encoding="utf-8")

    if len(rows) == 1 and not args.json_out:
        print(json.dumps(rows[0], ensure_ascii=False, indent=2))
    else:
        pq_cnt = sum(1 for r in rows if r["hybrid_pq_kex"])
        reach_cnt = sum(1 for r in rows if r["reachable"])
        print(json.dumps({
            "probed": len(rows),
            "reachable": reach_cnt,
            "hybrid_pq_kex_supported": pq_cnt,
            "classical_only_kex": reach_cnt - pq_cnt,
        }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
