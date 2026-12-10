# v0.16.0 (DRAFT) — PQC 통제 50–55번: CNSA 2.0·복합 ML-DSA·HPKE-ML-KEM·PQ SSH·폐기/킬스위치·SLH-DSA 전 파라미터셋

> 초안(DRAFT). v0.15.2와 함께 push하기 전, GitHub push·태그 뒤 reference-atlas 스냅샷과 레포 설명을 갱신할 것.

Minor version bump (0.15.2 → 0.16.0). 통제 49개 → 55개. 분류 10 ‘포스트퀀텀 암호(PQC) 전환과 암호 민첩성’이 39–49번(11개)에서 39–55번(17개)으로 늘었다.

## Added — 통제 50–55

- **50 · CNSA 2.0 최상위 파라미터셋과 고가치 경계** (`lib/controls.cjs`, `lib/pqc-scan.cjs`): 고가치·NSS 경계 표식(`cnsa2`·`top-secret`·`high-value`)과 `ML-KEM-768`·`ML-DSA-65` 단독 사용을 대조한다. 최상위 파라미터셋은 `ML-KEM-1024`·`ML-DSA-87`(TLS `SecP384r1MLKEM1024`). 런타임에 ML-KEM-1024 왕복(암호문 1,568 B, 암묵적 거부)·ML-DSA-87 서명·검증(서명 4,627 B, 오맥락·변조 거절)을 추가했다. 근거: NSA PP-26-4956(2027-01-01 신규 NSS 구매 의무). 파라미터 크기는 FIPS 203/204가 이미 규정한다.
- **51 · 복합 ML-DSA X.509 인증서 판정** (RFC 10073): 복합 OID(`1.3.6.1.5.5.7.6` 하위 10개 검증 OID)·`COMPSIG-MLDSA` 표식을 탐지하고 순수 ML-DSA X.509(RFC 9881)와 구분한다. 복합 서명은 EUF-CMA만 보장하므로 SUF-CMA 민감 용도에는 NOT RECOMMENDED이다. 런타임에 `compositeSignatureFamily()` 분류(복합 ≠ 순수)를 추가했다.
- **52 · HPKE-ML-KEM 애플리케이션 키 스케줄** (RFC 9180 + `draft-ietf-hpke-pq`): `kemId`·`aeadId`·`kdfId` 표식에서 `DHKEM(X25519)`(`kemId 0x0020`) 단독 사용을 경고한다. KAT를 HPKE-ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM(`kemId 0x0042`·`aeadId 0x0002`) 자체 일관성 스위트 2건으로 확대했다(공개 Wycheproof 벡터가 없는 조합이라 고정 시드 봉인·개봉·변조 태그 거절로 자체 대조). KAT 총합 36건 → 38건.
- **53 · PQ SSH 키 교환·호스트키와 약한 암호 경고** (RFC 10042): `sshd_config`·`ssh_config`의 `KexAlgorithms` 고전 전용 여부, `mlkem768x25519-sha256`·`mlkem768nistp256-sha256`·`mlkem1024nistp384-sha384`·`sntrup761x25519-sha512` 포함 여부, `WarnWeakCrypto: no`를 검사한다. `sshd_config`·`ssh_config`를 스캔 대상에 추가했고, `ssh -Q kex` 실측(`classifySshKex`·`probeSshKex`)은 정보성 증거로만 보고한다(런타임 판정에 반영하지 않음). OpenSSH 10.0 기본 PQ KEX, 10.1 비-PQ 협상 경고, 10.6 `WarnWeakCrypto` 로깅·`ssh-mldsa44-ed25519` 호스트키.
- **54 · PQC 키 폐기·재캡슐화와 고전 폴백 금지** (외부 증거): `allowClassical`·`classicalFallback`·`fallbackToClassical` 등 고전 폴백 허용 표식을 탐지한다. 44번(회전)·48번(CRL)과 달리 "폐기 후 재사용 금지"가 범위이며, 런타임에 폐기 원장 검증(`verifyRevokedKeyLedger`)을 추가했다. 새 외부 표준 인용은 없다(KMIP 3.0 근거에 사용 추가).
- **55 · SLH-DSA 전 파라미터셋과 서명 크기 한계** (FIPS 205): `slh-dsa-sha2/shake-192/256[s f]` 사용 시 서명 크기(192s 16,224 B, 256s 29,792 B, f형 최대 49,856 B)·지연·TOAST/B-tree·헤더 한계를 경고한다. 런타임에 SLH-DSA-SHA2-192s·256s 서명·검증을 추가했다.

## Changed

- **버전** `package.json`, 루트 `plugin.json`, `.claude-plugin/plugin.json`, `.codex-plugin/plugin.json`, `.claude-plugin/marketplace.json`을 `0.15.2` → `0.16.0`으로 올림. 플러그인·마켓플레이스 설명의 `49 defense controls`·`49-control`을 `55`로 통일.
- **문서** `docs/controls.md`(표 행 50–55 추가, 분류 10 11개 → 17개), `docs/pqc-verification.md`(런타임·KAT 38건, §2 바이트 표에 1024/87/192s/256s 추가, §3에 50–55 패턴 추가), `docs/references.md`(v0.16.0 절 신설: NSA PP-26-4956·RFC 10073·RFC 10042 신규, RFC 9180·`draft-ietf-hpke-pq`·FIPS 205·KMIP 3.0 사용 추가), README(55개 항목, 39–55번, KAT 38건), `skills/node-pg-defense/SKILL.md`, `SECURITY.md`, `scripts/pg-defense.cjs` 도움말, 배지·분류 차트 SVG.
- **CBOM** `standardsBaseline.ietfFinal`에 RFC 10042 추가.
- **테스트** `test/pqc-controls-50-55-v016.test.cjs` 신설(12건: 정적 패턴 양성·음성, 폐기 원장, 복합 OID 분류, `ssh -Q kex` 분류, HPKE 1024 스위트, CBOM 기준선, `sshd_config` 스캔). `test/controls.test.cjs`·`test/integrity.test.cjs`(예시 49개 → 55개), `test/entrypoints.test.cjs`·`test/pqc-v090.test.cjs`·`test/shirudo-v050.test.cjs`(통제 수 55), `test/pqc-kat-cli.test.cjs`(KAT 36 → 38, HPKE-1024 단언 추가).

## Tests

- `node --test` — 364건 중 362 통과, 1 실패, 1 스킵. (기준선 352건 + 신규 12건. 실패는 기존 A3뿐이다.)
- `check-doc-parity` — 통과 (통제 55개, 버전 0.16.0).
- `verify-pqc --runtime --kat` — 둘 다 통과. 런타임 15개 검사 전부 통과(ML-KEM-1024·ML-DSA-87·SLH-DSA 192s/256s·폐기 원장·복합 서명 계열 포함), KAT 38/38.
- 유일한 실패(A3, ML-DSA-65 loopback)는 v0.15.2부터 있던 것으로, 이 환경의 시스템 OpenSSL 3.0.13이 ML-DSA 키 생성을 지원하지 않아서 발생 (`openssl_mldsa_keygen_failed`).

## 아직 파일 수정만으로 안 되는 것

- **GitHub 레포 설명** `46 controls` → `55`는 GitHub 설정(About)에서 직접 바꿔야 함.
- **reference-atlas 스냅샷**은 v0.15.1(`7bb63f4`)에 고정돼 있다. v0.16.0 push·태그 뒤 스냅샷을 다시 고정하고, 새 인용(NSA PP-26-4956·RFC 10073·RFC 10042)에 대한 registry 항목과 기존 인용(RFC 9180·`draft-ietf-hpke-pq`·FIPS 205·KMIP 3.0)의 사용 추가를 반영해야 한다.
