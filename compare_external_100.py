#!/usr/bin/env python3
"""Compare tls-pq-probe against independent Go crypto/tls stack across >=105 live domains."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tls_pq_probe import RISCON_LIVE_HOSTS, probe_host, render_markdown_table

# 82 well-known public HTTPS endpoints (combined with 28 RISCON endpoints = 110 targets)
EXTERNAL_PUBLIC_HOSTS: tuple[str, ...] = (
    "cloudflare.com", "www.cloudflare.com", "pq.cloudflareresearch.com", "1.1.1.1",
    "blog.cloudflare.com", "developers.cloudflare.com", "radar.cloudflare.com", "workers.cloudflare.com",
    "pages.cloudflare.com", "dash.cloudflare.com", "cdnjs.com", "npmjs.com",
    "registry.npmjs.org", "yarnpkg.com", "discord.com", "medium.com",
    "canva.com", "figma.com", "notion.so", "linear.app",
    "vercel.com", "nextjs.org", "supabase.com", "render.com",
    "fly.io", "railway.app", "digitalocean.com", "linode.com",
    "google.com", "www.google.com", "cloud.google.com", "developers.google.com",
    "ai.google.dev", "firebase.google.com", "golang.org", "pkg.go.dev",
    "chromium.org", "youtube.com", "gmail.com", "gstatic.com",
    "github.com", "api.github.com", "raw.githubusercontent.com", "docs.github.com",
    "gist.github.com", "microsoft.com", "azure.microsoft.com", "learn.microsoft.com",
    "visualstudio.com", "apple.com", "developer.apple.com", "aws.amazon.com",
    "docs.aws.amazon.com", "mozilla.org", "developer.mozilla.org", "addons.mozilla.org",
    "rust-lang.org", "crates.io", "docs.rs", "python.org",
    "pypi.org", "docs.python.org", "nodejs.org", "openjs.org",
    "ietf.org", "datatracker.ietf.org", "www.rfc-editor.org", "w3.org",
    "csrc.nist.gov", "www.nist.gov", "wikipedia.org", "en.wikipedia.org",
    "ko.wikipedia.org", "wikimedia.org", "archive.org", "arxiv.org",
    "openai.com", "anthropic.com", "huggingface.co", "stripe.com",
    "letsencrypt.org", "crt.sh",
)


def _norm_pk_family(s: str) -> str:
    u = s.upper()
    if "EC" in u or "PRIME256" in u or "SECP" in u:
        return "ECDSA"
    if "RSA" in u:
        return "RSA"
    if "ED25519" in u:
        return "ED25519"
    return u


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: compare_external_100.py <go_oracle_bin> <out_dir>", file=sys.stderr)
        return 1
    go_oracle_bin = Path(sys.argv[1])
    out_dir = Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    all_hosts = list(RISCON_LIVE_HOSTS) + [h for h in EXTERNAL_PUBLIC_HOSTS if h not in RISCON_LIVE_HOSTS]

    # 1. Probe with tls-pq-probe
    from concurrent.futures import ThreadPoolExecutor, as_completed
    ours_by_host: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = {pool.submit(probe_host, h): h for h in all_hosts}
        for fut in as_completed(futs):
            ours_by_host[futs[fut]] = fut.result()

    riscon_rows = [ours_by_host[h] for h in RISCON_LIVE_HOSTS]
    (out_dir / "riscon_28_results.json").write_text(json.dumps(riscon_rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out_dir / "riscon_28_table.md").write_text(render_markdown_table(riscon_rows), encoding="utf-8")

    # Also embed snapshot JS for local preview site
    snap_js = Path(__file__).resolve().parent / "site" / "riscon-snapshot.js"
    snap_js.write_text("window.RISCON_TLS_SNAPSHOT = " + json.dumps(riscon_rows, ensure_ascii=False) + ";\n", encoding="utf-8")

    # 2. Probe with independent Go crypto/tls oracle
    go_raw = subprocess.check_output([str(go_oracle_bin), *all_hosts], text=True)
    go_list = json.loads(go_raw)
    go_by_host = {r["host"]: r for r in go_list}

    both_reachable = 0
    hybrid_pq_agree = 0
    leaf_pk_agree = 0
    discrepancies = []

    for h in all_hosts:
        o = ours_by_host[h]
        g = go_by_host[h]
        if not (o["reachable"] and g["reachable"]):
            continue
        both_reachable += 1
        pq_same = (bool(o["hybrid_pq_kex"]) == bool(g["hybrid_pq"]))
        pk_same = (_norm_pk_family(o["leaf_pubkey"]) == _norm_pk_family(g["leaf_pubkey_alg"]))
        if pq_same:
            hybrid_pq_agree += 1
        if pk_same:
            leaf_pk_agree += 1
        if not (pq_same and pk_same):
            discrepancies.append({
                "host": h,
                "ours_group": o["negotiated_group"],
                "go_curve": g["negotiated_curve"],
                "ours_pk": o["leaf_pubkey"],
                "go_pk": g["leaf_pubkey_alg"],
            })

    summary = {
        "total_targets": len(all_hosts),
        "riscon_targets": len(RISCON_LIVE_HOSTS),
        "riscon_reachable": sum(1 for r in riscon_rows if r["reachable"]),
        "riscon_hybrid_pq_kex_count": sum(1 for r in riscon_rows if r["hybrid_pq_kex"]),
        "riscon_classical_only_hosts": [r["host"] for r in riscon_rows if r["reachable"] and not r["hybrid_pq_kex"]],
        "both_tools_reachable_count": both_reachable,
        "hybrid_pq_support_agreement_count": hybrid_pq_agree,
        "hybrid_pq_support_agreement_rate": round(hybrid_pq_agree / max(1, both_reachable), 6),
        "leaf_pubkey_family_agreement_count": leaf_pk_agree,
        "leaf_pubkey_family_agreement_rate": round(leaf_pk_agree / max(1, both_reachable), 6),
        "discrepancies": discrepancies[:15],
    }
    (out_dir / "comparison_100plus_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if both_reachable >= 100 else 1


if __name__ == "__main__":
    sys.exit(main())
