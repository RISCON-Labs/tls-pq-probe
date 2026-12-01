# tls-pq-probe

TLS 1.3 혼합 키 교환([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt) `X25519MLKEM768` 등) 지원 여부와 인증서 공개키·서명 알고리즘 사슬을 점검하는 CLI, SSRF 차단 로컬 `/api/probe` 서버, 그리고 한 쪽짜리 웹 점검기다.

## 사용법
```bash
# 단일 도메인 조회
python3 -I tls_pq_probe.py cloudflare.com

# 외부 도메인 목록 파일 일괄 조회 (domains.example.json 참고)
python3 -I tls_pq_probe.py --domains-file domains.example.json --json-out report.json --md-out report.md

# 로컬 웹 UI + SSRF 차단 실시간 /api/probe 서버 실행
python3 -I probe_server.py --bind 127.0.0.1 --port 8787
```

- 외부 독립 TLS 스택(`Go crypto/tls` 네이티브 클라이언트 `oracle_go/`)과 대조하는 스크립트(`compare_external_100.py`)를 함께 포함한다.
- `probe_server.py`는 사설·루프백·링크로컬·예약 IP 대역으로 해석되는 대상의 점검을 차단한다.

## License

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE) at your option (`Copyright (c) 2026 RISCON Co., Ltd. and tls-pq-probe Contributors`). See [NOTICE](NOTICE).
