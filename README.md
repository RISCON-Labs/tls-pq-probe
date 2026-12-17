# tls-pq-probe

TLS 1.3 혼합 키 교환([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt) `X25519MLKEM768` 등) 지원 여부와 인증서 공개키·서명 알고리즘 사슬을 점검하는 CLI, SSRF 차단 로컬 `/api/probe` 서버, 정적 웹 UI(`site/`)를 담은 저장소다.

## 사용법

```bash
# 단일 도메인 조회
python3 -I tls_pq_probe.py cloudflare.com

# 외부 도메인 목록 파일 일괄 조회 (domains.example.json 참고)
python3 -I tls_pq_probe.py --domains-file domains.example.json --json-out report.json --md-out report.md

# 로컬 웹 UI(site/) + SSRF 차단 실시간 /api/probe 서버 실행
python3 -I probe_server.py --bind 127.0.0.1 --port 8787
```

- `probe_server.py`는 사설·루프백·링크로컬·예약 IP 대역으로 해석되는 대상의 점검을 차단한다.
- 취약점 제보 절차는 [SECURITY.md](SECURITY.md)에 적혀 있다.

## 외부 스택 대조

`compare_external_100.py`는 점검 결과를 `oracle_go/`에 있는 Go `crypto/tls` 클라이언트의 결과와 대조한다. 기본 대상은 공개 HTTPS 도메인 82곳이며 `--domains-file`로 대상을 추가한다(파일명의 `_100` 접미사는 기존 호환을 위해 유지했다).

```bash
(cd oracle_go && go build -o ../tls_oracle_go .)
python3 -I compare_external_100.py ./tls_oracle_go ./out
python3 -I compare_external_100.py ./tls_oracle_go ./out --domains-file domains.example.json
```

## 시험

CI와 동일한 결정론적 단위 시험(외부 네트워크 불필요, `oracle_go/` 빌드 점검 포함)은 아래 명령으로 실행한다.

```bash
python3 -I -m unittest discover -s tests -v
```

## 한계

- 단일 관측 지점에서 수행한 핸드셰이크 한 번을 기록한다. 서버가 지원하는 전체 키 교환 그룹 목록이나 CDN 지역별 차이는 보증하지 않는다.
- 인증서 체인과 협상된 TLS 그룹만 분류한다. 부채널 안전성, 키 관리, 전체 TLS 서버 설정 감사는 범위에 포함하지 않는다.

## 라이선스

[MIT License](LICENSE-MIT) 또는 [Apache License, Version 2.0](LICENSE-APACHE) 가운데 하나를 선택해 사용한다(`Copyright (c) 2026 RISCON Co., Ltd. and tls-pq-probe Contributors`). 외부 고지 사항은 [NOTICE](NOTICE)에 있다.
