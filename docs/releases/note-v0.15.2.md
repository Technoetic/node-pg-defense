# v0.15.2 — 표기 정리: 49개 컨트롤로 통일

Docs-only wording fix plus a patch version bump (0.15.1 → 0.15.2). No control-count change (49), no analyzer change, no CLI change.

## Fixed

- **README 배지**의 대체 텍스트가 `릴리스 v0.13.0`으로 남아 있던 것을 릴리스 버전(`v0.15.2`)과 일치하게 수정. 배지 SVG와 설치용 클론 브랜치도 `v0.15.2`로 올림.
- **버전** `package.json`, 루트 `plugin.json`, `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, `.claude-plugin/marketplace.json`을 `0.15.1` → `0.15.2`로 올림.
- **플러그인 설명 3곳**이 `48 defense controls`로 돼 있던 것을 `49`로 수정 (`.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, 루트 `plugin.json`).
- **마켓플레이스 파일** 바깥 설명 `46-control` / 안쪽 설명 `48`을 `49-control` / `49`로 통일 (`.claude-plugin/marketplace.json`).
- **PQC 항목 수** README 표에서 `8개` → `11개`로 수정.
- **나머지 46/48 표기** SECURITY, 스킬 문서, 스크립트 도움말, SVG 차트 등에서 정리. 표기 정리만으로 총 17개 파일 변경 (버전 올림·릴리스 노트 제외).
- **49번 컨트롤 예시 테스트** 추가 (`test/controls.test.cjs`).

## Tests

- `node --test` — 352건 중 350 통과, 1 실패, 1 스킵.
- `check-doc-parity` — 통과.
- `verify-pqc --runtime`, `--kat` — 둘 다 통과.
- 유일한 실패(A3, ML-DSA-65 loopback)는 표기 정리 전부터 있던 것으로, 이 환경의 시스템 OpenSSL 3.0.13이 ML-DSA 키 생성을 지원하지 않아서 발생 (`openssl_mldsa_keygen_failed`). Node 24.22.1 내장 OpenSSL 3.5.9에서는 `crypto.generateKeyPairSync('ml-dsa-65')`가 정상 동작하는 것을 확인. OpenSSL 3.5 이상 환경에서는 통과할 것으로 보임 (v0.15.1 릴리스 노트는 352건 0 실패로 기록).

## 아직 파일 수정만으로 안 되는 것

- **GitHub 레포 설명** `46 controls` → `49`는 GitHub 설정(About)에서 직접 바꿔야 함.
