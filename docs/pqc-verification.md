# 포스트퀀텀 암호(PQC) 검증과 전환 계약

`scripts/verify-pqc.cjs`는 외부 런타임 의존성 없이 Node.js 내장 `node:crypto`·`node:tls`만으로 **통제 39–69·72–73번**의 PQC 런타임 적합성, 재사용 가능한 실구현 키트(`lib/pqc-kit.cjs`), 로컬 `127.0.0.1` 루프백 TLS 1.3 하이브리드 협상, NIST ACVP 공식 JSON 테스트 벡터 대조, 그리고 프로젝트 오프라인 CBOM(기본 형식 또는 ECMA-424 CycloneDX 1.6 JSON 및 CBOM diff) 요약을 검증합니다. 외부 호스트나 운영 데이터베이스에 접속하지 않으며 비밀키·원문 소스를 출력하지 않습니다.

## 1. 검증 명령과 옵션

```sh
# 1) 런타임 FIPS 203/204/205 · SP 800-227 · 제로화 DEK 캐시 · SHA-384 머클 배치 서명 검증
node scripts/verify-pqc.cjs --runtime --json

# 2) 네이티브 PQC 미지원 런타임(Node 22 등)에서 실패(종료 코드 2)를 강제하는 CI 게이트
node scripts/verify-pqc.cjs --runtime --require-native --json

# 3) 로컬 127.0.0.1 루프백 TLS 1.3 하이브리드(X25519MLKEM768/SecP256r1MLKEM768/SecP384r1MLKEM1024),
#    고전 다운그레이드 차단, OpenSSL 3.5 ':' 대 '/' 튜플, AES-256 강제 검증
node scripts/verify-pqc.cjs --loopback-tls --json
node scripts/verify-pqc.cjs --loopback-tls --openssl "/usr/bin/openssl" --json

# 4) NIST ACVP JSON 테스트 벡터 검증 (ML-DSA sigVer / SLH-DSA sigVer pure-external / ML-KEM 역캡슐화)
node scripts/verify-pqc.cjs --acvp-prompt "prompt.json" --acvp-expected "expectedResults.json" --json

# 5) 프로젝트 오프라인 PQC CBOM(기본 또는 ECMA-424 CycloneDX 1.6) 및 이전 CBOM 대조
node scripts/verify-pqc.cjs --cbom --project "../my-service" --json
node scripts/verify-pqc.cjs --cbom --project "../my-service" --cbom-format cyclonedx-1.6 --json
node scripts/verify-pqc.cjs --cbom --project "../my-service" --cbom-diff before-cbom.json --json

# 6) 외부 정답 벡터 36건과 HPKE-ML-KEM-1024 자체 일관성 시험 2건을 실행
node scripts/verify-pqc.cjs --kat --json

# 7) 인증서 서명까지 PQC인 루프백 핸드셰이크(ML-DSA-65 인증서 + X25519MLKEM768)
node scripts/verify-pqc.cjs --pqc-cert --json

# 8) 판정 기준일 고정(오프라인 공지 기준선의 나이를 이 날짜로 계산)
node scripts/verify-pqc.cjs --runtime --kat --loopback-tls --baseline-as-of 2026-12-16 --json

# 9) 서명된 전환 성적서(attestation) 발급, 그리고 두 인벤토리 사이 대조
node scripts/verify-pqc.cjs --attest --sign-key ml-dsa-key.pem --out attestation.md --json
node scripts/verify-pqc.cjs --consistency attestation.md --json

# 10) 주장(claim) 문장의 숫자가 인벤토리에 있는지 검사
node scripts/verify-pqc.cjs --claim claim.txt --attestation attestation.md --json
```

| 옵션 | 설명 |
| --- | --- |
| `--runtime` | 현재 Node.js/OpenSSL 런타임의 `ML-KEM-768`, SP 800-227 하이브리드 컴바이너(입력 순서·도메인 분리자·길이·`pk`/`ct` MAL-BIND 바인딩, 통제 47·56)와 OTS index 원장의 재사용·역행 탐지(도구에 든 짧은 예로 시험, `otsLedgerScope: "built-in-example"`), **CTX 키 커밋 AEAD**(잘못된 키·변조 태그·변조 AAD 거절), `ML-DSA-65`, `SLH-DSA-SHA2-128s`, CNSA 2.0 최상위 파라미터셋 `ML-KEM-1024`(암호문 1,568 B)·`ML-DSA-87`(서명 4,627 B, 통제 50), `SLH-DSA-SHA2-192s`(16,224 B)·`SLH-DSA-SHA2-256s`(29,792 B, 통제 55), 폐기 키 재사용 탐지(도구에 든 짧은 예로 시험한 폐기 원장, `scope: "built-in-example"`, 통제 54), 복합 ML-DSA·RFC 9909 SLH-DSA OID 분류 및 엄격 AND·BUFF 공개키 컨텍스트 바인딩(통제 51·56), 암호화 공개 PEM 선차단(`CVE-2026-143948`, 통제 56), 백업·WAL ML-KEM 하이브리드 래핑 봉인·개봉과 변조 태그·암호문 거절(통제 57), ML-DSA-65 서명 릴리스 매니페스트 검증과 잘못된 context·변조 서명·변조 매니페스트 거절(통제 58), `ZeroizingDekCache`, SHA-384 머클 배치 서명, **`lib/pqc-kit.cjs` 실구현 자가 검증(`checks.pqcKit`: 하이브리드 KEM·HPKE-PQ·CTX 봉투 암호화·PG 18 DDL·통제 72 수신자 키쌍 일치/인증 디렉터리/시드 무결성(`control72SeedIntegrity`, 퇴화 시드 거절·시드 결정성·지문 불일치 거절)·통제 73 Hedged-only ML-DSA/결정론 거부/시드 파생 키의 Hedged 서명(`control73SeededHedging`)·RFC 9964 PQ-JWT/BFF 32 B 불투명 세션·백업 래핑)**과 OpenSSL·Node.js 2026년 12월 패치 범위(`advisoryBaselineAsOf`) 및 `operationalWarnings`를 검증합니다. 옵션을 생략하면 기본 실행됩니다. |
| `--require-native` | 네이티브 PQC API나 원시 키 형식이 없는 Node.js(24.15 미만, 예: 22.x)에서 `unsupported-runtime` 대신 종료 코드 `2`로 실패합니다(실제 검증 실패·인자 오류는 종료 코드 `1`). |
| `--loopback-tls` | 임시 ECDSA P-384 및 (OpenSSL 3.5+ CLI 지원 시) 네이티브 `ML-DSA-65` X.509(`RFC 9881`) 자체 서명 인증서로 `127.0.0.1` 루프백 TLS 1.3 서버를 열어 RFC 10024 하이브리드 3종 협상, 고전 `X25519` 단독 거절, OpenSSL 3.5 `:` 대 `/` HRR 동작, `DEFAULT` 튜플 평탄화 프로브(`CVE-2026-2673`), `TLS_AES_256_GCM_SHA384` 단독 강제, `RFC 9266` `tls-exporter` 클라이언트·서버 일치 및 `draft-ietf-uta-pqc-app` 인증서 MTU 단편화 진단을 실증합니다. `openssl` CLI가 없으면 안전하게 `skipped`를 반환합니다. |
| `--openssl <path>` | `--loopback-tls`(또는 `--pqc-cert`)에서 임시 인증서 생성에 사용할 `openssl` 실행 파일의 **절대 경로**를 명시합니다(존재하지 않거나 실행할 수 없는 경로는 오류로 중단). |
| `--acvp-prompt <file>` · `--acvp-expected <file>` | NIST ACVP JSON 문제와 기대 결과(각각 최대 16 MiB)를 대조합니다. `ML-DSA` 및 `SLH-DSA`(12개 FIPS 205 파라미터 세트 전체)는 외부 메시지를 받는 pure 서명 검증을, `ML-KEM`은 512·768·1024 역캡슐화를 지원합니다. ML-KEM 공식 벡터의 확장 개인키 `dk`와 기존 시험용 64바이트 `dkSeed`를 읽습니다. |
| `--pqc-cert` | 루프백 서버 인증서를 `openssl genpkey -algorithm ML-DSA-65`로 만들고 `X25519MLKEM768`과 함께 TLS 1.3 핸드셰이크합니다. 통과하려면 인증서 서명 알고리즘이 `ML-DSA-65`이고 **피어 인증서 공개키 유형이 ML-DSA/SLH-DSA**여야 합니다(ECDSA 인증서로의 조용한 후퇴는 실패). 결과는 `--loopback-tls`의 `pqcCertificate`에 함께 들어갑니다. 런타임이 ML-DSA 인증서를 TLS 컨텍스트에 넣지 못하면(예: Node 22) `pqc_certificate_rejected_by_tls_context`와 오류 코드로 남고, 나머지 루프백 시험은 계속합니다. |
| `--baseline-as-of <YYYY-MM-DD>` | 오프라인 보안 공지 기준선의 `asOf`(읽은 날짜)를 이 날짜로 고정합니다. "현재"는 실제 시계이며, 하루 앞선 날짜까지는 시계 차이로 봅니다(재현용). 45일(`advisoryBaselineMaxAgeDays`)을 넘겨 오래되면 `baseline_stale`로 `unresolved[]`에 남습니다. 달력에 없는 날짜(예: `2026-02-30`)는 오류로 중단합니다. |
| `--attest --sign-key <pem> --out <file>` | 측정 결과·CBOM·상태 어휘로 전환 성적서(Markdown)를 만들어 **ML-DSA 또는 SLH-DSA 키로 서명**합니다. 서명 키가 EC/RSA면 서명을 만들지 않고 실패합니다(고전 키 서명은 나중에 위조 가능). 결과 JSON의 `attestation.signatureB64`를 기록합니다. |
| `--verify <file> --signature <b64> --public-key <pem>` | 성적서와 서명을 검증합니다. 공개키가 PQC가 아니거나 본문이 1바이트라도 바뀌면 `ok: false`입니다. |
| `--consistency <file>` | 같은 성적서의 두 인벤토리(런타임 기본값 `inventory.*`와 CBOM `cbom.*`)에서 **공통 키의 값이 모두 같은지** 대조합니다. 한쪽에만 있는 키는 `onlyInInventory`/`onlyInEvidence`로 따로 보고하며 합의로 세지 않습니다. 결과를 보고하는 모드로, `ok`·`mismatched`로 판단합니다. |
| `--claim <text> --attestation <file>` | 주장 문장의 숫자가 두 인벤토리에 실제 있는지, 맨 문장(`verified` 등)에 근거 키가 붙었는지 검사합니다. 없는 숫자는 `number-not-in-inventory`로 남고 종료 코드 1입니다. |
| `--kat` | 외부 정답 벡터 36건과 자체 일관성 시험 2건을 실행합니다. `kat.bySource.externalVectors`와 `kat.bySource.selfConsistency`에 각각 전체·실행·통과 건수가 담깁니다. 전부 일치하면 종료 코드 0, 검증 실패는 1, 필요한 네이티브 연산 미지원은 2입니다. |
| `--cbom --project <dir>` | 지정한 Node.js + PostgreSQL 패키지의 소스·SQL·인프라 설정을 읽기 전용으로 스캔해 `node-pg-defense/pqc-cbom/v1` JSON 요약을 출력합니다. |
| `--cbom-format <default\|cyclonedx-1.6>` | `--cbom`과 함께 사용합니다. `cyclonedx-1.6`을 지정하면 ECMA-424 CycloneDX 1.6 표준 `cryptoProperties` JSON을 출력합니다. |
| `--cbom-diff <file>` | `--cbom`과 함께 사용합니다. 이전 CBOM JSON 파일(또는 이전 `verify-pqc --cbom --json` 출력)과 비교해 추가·제거된 알고리즘·하이브리드 그룹·KMS/HSM과 PQC 발견 건수 증감을 `cbomDiff`로 출력합니다. |
| `--json` | 기계 판독용 JSON 형식으로 결과를 출력합니다. |
| `--help` | 지원 옵션과 사용법을 출력합니다. |

### 인증서 크기와 경로 MTU (v0.30.2)

`loopbackTls.pqcCertificate.signatureBytes`는 알고리즘의 규격상 서명 바이트 수이며, `signatureSizePolicy`는 그 크기가 ML-DSA-65의 3,309 B 예산에 드는지 표시합니다. 네트워크 경로 제한이 아닙니다. 루프백의 두 독립적인 인증서 시험(`pqcCertificate`, `mlDsa65Certificate`)은 각각 생성한 인증서의 DER/PEM 바이트 수와 `fragmentationDiagnostics`를 기록합니다. `assumedTcpPayloadBytes: 1460`은 옵션 없는 IPv4/TCP의 예시 페이로드 예산입니다. `estimatedCertTcpSegments`는 DER 크기만 그 예산으로 나눈 올림 값이며, `exceedsAssumedSingleTcpPayload`는 동일 예산에 대한 비교입니다. TLS 레코드 오버헤드·인증서 체인·TCP 옵션·실제 분할이나 재전송은 측정하지 않습니다.

기존 v1 필드 `pqcCertificate.fitsPathMtu`와 `fragmentationDiagnostics.exceedsSingleMtu`는 이름이 암시하던 실제 경로 MTU 판정을 제공하지 않으므로 `null`(미확인)로 남깁니다. 소비자는 기존 불리언에 의존하지 말고 `fragmentationDiagnostics.pathMtu.status: not-measured`를 읽으십시오. 루프백의 암호 검증 통과 여부는 별도입니다. 실제 네트워크·프록시 호환성을 완료 처리하려면 해당 경로의 독립적인 측정 증거가 필요합니다.

### 시험 결과 해석

- **NIST ML-KEM 6건**. ML-KEM-512·768·1024 각각에서 정상 암호문과 암묵적 거부 암호문의 32바이트 공유 비밀을 확인합니다. 독립 CI는 고정한 `mlkem-native` 커밋을 `make acvp OPT=0`으로 빌드하고 같은 여섯 입력을 C 구현과 Node.js에 넣어 NIST 기대값까지 대조합니다. [NIST ML-KEM 사례와 원본 해시](../test/fixtures/mlkem-acvp/README.md) · [CI 교차 검증 코드](../scripts/crosscheck-mlkem.cjs)
- **C2SP/CCTV 3건과 Wycheproof ML-KEM 3건**. CCTV의 공개 중간값은 초안 키 생성에서 유래하므로 확장키를 사용한 역캡슐화만 그 자료에 근거해 검사합니다. 최종 FIPS 203의 시드 기반 공개키 생성은 Wycheproof 자료로 따로 검사합니다. [벡터 출처 및 시험 범위](../vendor/cctv-mlkem/README.md)
- **X-Wing 3건**. Internet-Draft 11 부록 C의 시드로 생성한 공개키와, 주어진 암호문에서 복원한 공유 비밀을 검증합니다. 이 시험의 범위는 초안의 키 생성과 역캡슐화입니다. TLS 그룹 협상은 별도 `--loopback-tls` 시험에서 확인합니다. [X-Wing 원본 및 검증 범위](../vendor/xwing-vectors/README.md)
- **NIST ML-DSA 6건과 Wycheproof ML-DSA 6건**. FIPS 204 `ML-DSA-44`·`65`·`87` 각각에서 정상 서명(컨텍스트 바인딩 포함)과 정형 변조 서명 음성 대조(`ModifiedSignature` 등)의 실패-폐쇄 거절을 검증합니다. 독립 CI는 고정한 `mldsa-native` 커밋을 `make acvp OPT=0`으로 빌드해 Node.js·C·NIST 3자 일치를 대조하며, 별도 Go CI 잡(`circl-reference`)이 고정한 `cloudflare/circl v1.6.5`와 Node.js 24(OpenSSL 3.5+) 간 비-OpenSSL 상호운용성(NIST ACVP `ML-DSA-65`·`ML-KEM-768` 및 양방향 실시간 서명·캡슐화)을 교차 검증합니다. [NIST ML-DSA 사례](../test/fixtures/mldsa-acvp/README.md) · [Wycheproof ML-DSA/HPKE 사례](../vendor/wycheproof-pqc/README.md) · [ML-DSA CI 교차 검증 코드](../scripts/crosscheck-mldsa.cjs) · [Go CIRCL 교차 검증 코드](../scripts/crosscheck-circl.cjs)
- **NIST SLH-DSA 4건**. FIPS 205 양대 해시 계열(`SLH-DSA-SHA2-128s`·`SLH-DSA-SHAKE-128s`)의 정상 서명 및 정형 음성 대조를 검증합니다. [NIST SLH-DSA 사례](../test/fixtures/slhdsa-acvp/README.md)
- **Wycheproof HPKE-ML-KEM-768 5건**. RFC 9180 + `draft-ietf-hpke-pq`(`ML-KEM-768` + `HKDF-SHA256` + `ChaCha20Poly1305`) 기본 모드 복호화에서 정상 복호화, FIPS 203 암묵적 거부 비밀 기반 봉인(`ImplicitRejection`), 그리고 변조된 `enc`·Poly1305 태그·AAD 음성 대조 거절을 검증합니다. [Wycheproof HPKE 사례](../vendor/wycheproof-pqc/README.md)
- **HPKE-ML-KEM-1024 + AES-256-GCM 자체 일관성 2건(통제 52)**. 이 조합의 공개 Wycheproof 벡터가 없으므로 고정 시드 키쌍의 캡슐화·역캡슐화 일치, RFC 9180 키 스케줄(`kemId 0x0042`·`kdfId 0x0001`·`aeadId 0x0002`) 봉인·개봉 왕복과 변조 태그 거절을 자체 대조로 검증합니다.

`--runtime`의 `runtime.tls`는 현재 Node.js 프로세스의 TLS 최소·최대 기본 버전과 그룹 선택 방식을 표시합니다. `runtime.advisoryBaselineAsOf`는 내장 공지 기준일(`2026-12-16`)을 기록하며, `runtime.advisories`는 내장 OpenSSL 버전을 15개 2026년 공지(`CVE-2026-2673`·`CVE-2026-34182`·`CVE-2026-88823`·`CVE-2026-35190`·`CVE-2026-120665`·`CVE-2026-84786` 및 KISA KNVD 2026-12-02 OpenSSL 공지의 `CVE-2026-95691`·`95692`·`107493`·`107494`·`107496`·`120667`[4.0/4.1만]·`121482`·`123780`[4.0/4.1만]·`124709`)와 대조합니다(기존 `runtime.advisory` 호환 필드 유지). `runtime.nodeAdvisories`는 `process.versions.node`를 2026년 12월 Node.js 패치 하한(`22.24.0`·`24.24.0`·`26.15.1`, `CVE-2026-143942`·`CVE-2026-143943`·`CVE-2026-143948`·`CVE-2026-144277`·`CVE-2026-144283`·`CVE-2026-143949` 포함)과 비교합니다. 실제 서버 설정과 공급자 백포트는 프로세스 기본값으로 확인할 수 없어 `unknown`으로 표시합니다. [OpenSSL 공지](https://openssl-library.org/news/vulnerabilities-3.5/) · [Node.js 2026-12 보안 공지](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases)

외부 ACVP 파일을 지정하면 지원하는 시험과 기대 결과가 대응해야 합니다. 누락되거나 중복된 식별자, 기대값 불일치, 지원 그룹과 건너뛴 그룹이 섞인 경우에는 CI가 성공하지 않습니다. 전체 공식 파일에는 캡슐화 등 다른 연산도 들어 있으므로 역캡슐화만 검증하려면 문제와 기대 결과에서 동일한 그룹을 선택합니다.

## 2. 표준 바이트 규격과 인프라 임계치 기준 (통제 39–69)

| 알고리즘 / 그룹 | 표준 · OID / IANA | 공개키 / KeyShare | 암호문 / 서명 | 인프라 임계치 및 실무 규칙 |
| --- | --- | ---: | ---: | --- |
| `ML-KEM-768` *(기본)* | FIPS 203 · `2.16.840.1.101.3.4.4.2` | 1,184 B | 1,088 B (ss 32 B) | `raw-seed` 64 B(Node.js 24.15 이상), PKCS#8 DER 시드 전용(`86 B`), `BYTEA STORAGE EXTERNAL` 권장 |
| `ML-DSA-65` *(기본)* | FIPS 204 · `2.16.840.1.101.3.4.3.18` | 1,952 B | 3,309 B | **PostgreSQL TOAST(~2,032 B) 및 B-tree v4(2,704 B) 초과** → `STORAGE EXTERNAL` + 코어 `sha256(col)` 생성 컬럼 인덱싱; JWT 시 4,096 B 쿠키 초과 |
| `SLH-DSA-SHA2-128s` | FIPS 205 · `2.16.840.1.101.3.4.3.20` | 32 B | 7,856 B | 서명 약 `250 ms`(~500배 지연) → 실시간 요청 경로 금지, `worker_threads`/오프라인 배치 워커 격리 |
| `ML-KEM-1024` *(CNSA 2.0 최상위, 통제 50)* | FIPS 203 · `2.16.840.1.101.3.4.4.3` | 1,568 B | 1,568 B (ss 32 B) | 고가치·NSS 경계 필수; `raw-seed` 64 B, `BYTEA STORAGE EXTERNAL` 권장 |
| `ML-DSA-87` *(CNSA 2.0 최상위, 통제 50)* | FIPS 204 · `2.16.840.1.101.3.4.3.19` | 2,592 B | 4,627 B | **PostgreSQL TOAST(~2,032 B) 및 B-tree v4(2,704 B) 초과** → `STORAGE EXTERNAL` + 코어 `sha256(col)` 생성 컬럼 인덱싱; JWT 시 4,096 B 쿠키 초과 |
| `SLH-DSA-SHA2-192s` *(통제 55)* | FIPS 205 · `2.16.840.1.101.3.4.3.22` | 48 B | 16,224 B | 서명 약 `1.1 s` → 오프라인 배치 전용, `BYTEA STORAGE EXTERNAL` + `sha256(col)` 인덱싱; 4 KB 쿠키·소형 HTTP 헤더 불가 |
| `SLH-DSA-SHA2-256s` *(통제 55)* | FIPS 205 · `2.16.840.1.101.3.4.3.24` | 64 B | 29,792 B | 서명 약 `1.0 s` → 오프라인 배치 전용, `BYTEA STORAGE EXTERNAL` + `sha256(col)` 인덱싱; 4 KB 쿠키·소형 HTTP 헤더 불가 |
| `X25519MLKEM768` | RFC 10024 · `0x11EC` (4588) | 1,216 B | 1,120 B | TLS 1.3 필수; `ssl_groups`·`ecdhCurve`에서 `KyberDraft` 대신 최종 명칭 사용 |
| `SecP256r1MLKEM768` | RFC 10024 · `0x11EB` (4587) | 1,249 B | 1,153 B | **양측 모두 FIPS 승인** 조합; FIPS 모드에서는 일반 `X25519` 제거 후 우선 검증 |
| `SecP384r1MLKEM1024` | RFC 10024 · `0x11ED` (4589) | 1,665 B | 1,665 B | 보안 등급 5(CNSA 2.0/고가치 경계) 강제 시 OpenSSL 3.5 슬래시(`/`) 튜플 적용 |

## 3. 정적 분석이 잡아내는 주요 PQC 오류 패턴 (`lib/pqc-scan.cjs`)

- **통제 39 (전송 하이브리드 TLS 1.3):** 실험적 `X25519Kyber768Draft00`·`Kyber*` 그룹, PostgreSQL 18에서 `ssl_groups`로 이름이 바뀐 `ssl_ecdh_curve`, 고전 전용 `ssl_groups`/`ecdhCurve`/`ecdh_curves`, PQC 그룹에 OpenSSL `DEFAULT` 키워드 혼용(`CVE-2026-2673` 튜플 평탄화 다운그레이드), PQC 그룹과 `< TLSv1.3` 혼용, 128비트 `TLS_AES_128_GCM_SHA256`, `node-postgres`의 `connectionString` SSL 쿼리가 `ssl: { ecdhCurve, minVersion }` 객체를 조용히 덮어쓰는 함정.
- **통제 40 (채널 바인딩·인증서·DB 프록시):** 구형 `enableChannelBinding` 옵션, `SCRAM-SHA-256-PLUS`·`RFC 5929` `tls-server-end-point`와 ML-DSA/Ed25519 서버 인증서 병용 함정(`CVE-2026-54291` 유형 → `RFC 9266` `tls-exporter` 또는 ECDSA P-384 전환기 인증서 권고), `pgbouncer.ini`의 비-`tlsv1.3` 프로토콜, `cloud-sql-proxy` `v2.15.2`/`v1.37.6` 미만 이미지.
- **통제 41 (앱 KEM·SP 800-227·제로화):** `encapsulate`/`decapsulate` 공유 비밀의 KDF 없는 직결 또는 `.fill(0)` 제로화 누락, `raw-public`/`raw-seed` 키 복원 시 `asymmetricKeyType` 대신 `type` 오용, 미확정 초안(`FN-DSA`/`Falcon`/`HQC`/`Dilithium`/`SPHINCS+`) 및 멀티테넌트 서버의 `@noble/post-quantum`·`oqs-provider`·`liboqs` 의존.
- **통제 42 (저장 봉투 암호화·AEAD 안전성·PostgreSQL 엔진):** `pgcrypto` 사용, PQC `BYTEA` 컬럼의 `STORAGE EXTERNAL` 누락, Base64 문자 저장, PQC 서명·공개키 직접 B-tree 인덱스, CBC 등 비-AEAD 암호, `aes-256-gcm`의 `setAAD()` 누락, 16바이트 미만 짧은 `authTagLength`(NIST SP 800-38D / `CVE-2026-34182` 유형), 정적/영(0) AEAD IV 리터럴, `createDecipheriv`의 `final()` 또는 `setAuthTag()` 누락, 그리고 `aes-*-gcm-siv`의 빈/다중 `setAAD()` 호출(`CVE-2026-88823`)을 점검합니다. AES-128-GCM·CCM은 인증 암호이며, 이 프로젝트의 저장 암호화 정책은 AES-256-GCM을 요구합니다.
- **통제 43 (전자서명·PQ-JWT·쿠키/헤더):** Pure `ML-DSA`/`SLH-DSA`에 해시 알고리즘 인자 전달(`null` 필수), `context` 누락 또는 255 B 초과, `ML-DSA` PQ-JWT의 쿠키 저장(4,096 B 초과), `jwtVerify`의 `algorithms` 화이트리스트 누락, Nginx `large_client_header_buffers` 16k 미만.
- **통제 44 (KMS·Vault·HSM·백업 보존):** AWS KMS ML-KEM 잘못된 파라미터명(`KeyEncapsulationAlgorithm` → `EncapsulationAlgorithm: 'ML_KEM'`, `CiphertextBlob` → `SharedSecretCiphertextBlob`), `DecapsulateCommand`의 FIPS 203 암묵적 거부(AEAD 키 확인 누락), `ScheduleKeyDeletionCommand`와 최장 백업·WAL(PITR) 보존 기간 결합.
- **통제 45 (이벤트 루프·DEK 캐시):** 메인 스레드 동기 `generateKeyPairSync('ml-kem-*'|'ml-dsa-*'|'slh-dsa-*')` 및 동기 `SLH-DSA` 서명 호출(이벤트 루프 정지 위험).
- **통제 46 (FIPS 140-3·ACVP·국내외 민첩성):** `openssl.cnf`의 `fips=yes` + `fipsmodule.cnf` 누락, FIPS 설정과 `X25519` 병존, OpenSSL `3.5.10` 보안 패치(`CVE-2026-35190`)와 CMVP `#5586`(`3.5.9`) 경계 구분, NIST IR 8547(2030/2035) 및 대한민국 국정원 초안(핵심 2031·2036 고전 단독 금지)·KpqC 4종(`SMAUG-T`·`NTRU+`·`HAETAE`·`AIMer`) 수용을 위한 알고리즘 민첩성 점검.
- **통제 50 (CNSA 2.0 최상위 파라미터셋):** 고가치·NSS 경계 표식(`cnsa2`·`top-secret`·`high-value`)과 `ML-KEM-768`·`ML-DSA-65` 단독 사용의 대조, 최상위 파라미터셋(`ML-KEM-1024`·`ML-DSA-87`, TLS `SecP384r1MLKEM1024`) 누락. NSA PP-26-4956은 2027-01-01부터 신규 NSS 구매에 CNSA 2.0을 의무화한다.
- **통제 51 (복합 ML-DSA X.509):** 복합 OID(`1.3.6.1.5.5.7.6` 하위)·`COMPSIG-MLDSA` 표식을 순수 ML-DSA(RFC 9881)와 혼동하는 판정. 복합 서명은 EUF-CMA만 보장하므로 SUF-CMA 민감 용도에는 NOT RECOMMENDED이다.
- **통제 52 (HPKE-ML-KEM 앱 사용):** `kemId`·`aeadId`·`kdfId` 표식에서 `DHKEM(X25519)`(`kemId 0x0020`) 단독 사용, `ML-KEM-768`(`0x0041`)·`ML-KEM-1024`(`0x0042`) 미지정.
- **통제 53 (PQ SSH):** `sshd_config`·`ssh_config`의 `KexAlgorithms` 고전 전용(`curve25519-sha256`·`ecdh-sha2-nistp*`·`diffie-hellman-group*`), RFC 10042 하이브리드(`mlkem768x25519-sha256` 등) 누락, `WarnWeakCrypto: no`로 비-PQ 협상 경고 끄기. 외부 증거는 `ssh -Q kex`로 확인한다(OpenSSH 10.0 기본 PQ KEX, 10.1 경고, 10.6 `WarnWeakCrypto` 로깅).
- **통제 54 (PQC 키 폐기·재캡슐화·고전 폴백 금지):** `allowClassical`·`classicalFallback`·`fallbackToClassical` 등 고전 폴백 허용 표식, 폐기된 PQ 키 재사용. 44번(회전)·48번(CRL)과 달리 "폐기 후 재사용 금지"가 범위이며, 외부 증거는 폐기 원장이다.
- **통제 55 (SLH-DSA 전 파라미터셋·크기 한계):** `slh-dsa-sha2/shake-192/256[s f]` 사용 시 서명 크기(192s 16,224 B, 256s 29,792 B, f형 최대 49,856 B)·지연·TOAST/B-tree·헤더 한계 미고려.
- **통제 56 (PQC 키·서명 바인딩, PEM DoS와 TLS 1.2 재협상 차단):** KEM 컴바이너의 공개키(`pk`)·암호문(`ct`) MAL-BIND/LEAK-BIND 바인딩(`ePrint 2023/1933`), 복합 서명(RFC 10073·10082)의 논리합(`||`) 검증 차단 및 BUFF 서명자 공개키 컨텍스트 바인딩(`ePrint 2020/1525`), `RSA_PKCS1_PADDING` 역방향 패딩 오라클(`ePrint 2026/2414`), `RFC 9846` 폐기 `minVersion: 'TLSv1'|'TLSv1.1'`, 공개 PEM 파싱 전 `Proc-Type: 4,ENCRYPTED`/`DEK-Info` 선차단(`CVE-2026-143948`), `requestCert: true` + `rejectUnauthorized: false`의 TLS 1.2 재협상 우회(`CVE-2026-143942`), 그리고 AST 200,000단계 상한 도달 시 무음 종료 대신 명시적 상한 도달 보고.
- **통제 57 (백업·WAL PQ 래핑):** `pg_basebackup`·`archive_command`·`wal-g`·`pgBackRest`·`barman` 경로의 고전 전용 래핑(`openssl enc aes-*-cbc`·`DES-EDE3`)과 ML-KEM 하이브리드 래핑 표식 부재. 래핑 알고리즘(PQ 여부)만 판정하며, 키 수명주기(회전·보존·폐기)는 44번 범위이다. 런타임은 ML-KEM-768 캡슐화에서 유도한 래핑 키로 합성 백업 DEK를 AES-256-GCM 봉인·개봉하고 변조 태그·암호문을 거절하는지 검증한다.
- **통제 58 (서명된 릴리스):** 서명 검증 없이 릴리스 아티팩트(`.tar.gz`/`.tgz`/`.zip`/`.whl`)를 내려받거나 `SHA256SUMS` 해시만 확인하는 경로. 릴리스는 ML-DSA-65/87 서명 + `SHA256SUMS` 해시 목록으로 서명하고([서명 절차](release-signing.md)) 설치 전에 둘 다 검증한다. 런타임은 ML-DSA-65 Pure 모드 매니페스트 서명·검증과 잘못된 context·변조 서명·변조 매니페스트 거절을 검증한다.
- **통제 59 (PQ QUIC·DoH·DoT·DoQ):** QUIC(HTTP/3)·DoH·DoT·DoQ 설정에 ML-KEM 하이브리드 TLS 그룹이 없고 고전 그룹만 있는 경우. `lib/pqc-scan.cjs`가 JS/TS 설정에서, `lib/js-scan.cjs`가 명시적 고전 전용 `ecdhCurve`/`groups` 목록이 있는 경우를 각각 탐지한다(RFC 9000·8484·7858·9250, RFC 10024 하이브리드 그룹). `doh`·`dot`·`doq`라는 낱말은 같은 줄이나 둘러싼 객체에 DNS·리졸버·853번 포트가 함께 있을 때만 전송 설정으로 본다.
- **통제 60 (PQ VPN·IPsec):** `ipsec.conf`·`strongswan.conf`·`swanctl.conf`와 JS/TS의 IKEv2·ESP 제안에 고전 DH/ECDH(`modp`·`ecp`·`diffie-hellman-group`)만 있고 ML-KEM 하이브리드 KEX가 없는 경우(RFC 7296). 고전 전용 제안을 남긴 터널은 HNDL 수집 대상으로 인벤토리에 기록한다.
- **통제 61 (KpqC 식별자 매핑과 HNDL 인벤토리):** KpqC 4종(`SMAUG-T`·`NTRU+`·`HAETAE`·`AIMer`)의 NIST 대응 식별자 매핑(`lib/pqc-runtime-evidence.cjs`, 네이티브 KpqC 제공자가 없어 `nativeSupport: 'unknown'`)과 장기 보존 데이터(백업·WAL 아카이브·감사 로그)의 HNDL 인벤토리. `pg-defense check` 출력에 장기 보존 대상과 PQ 보호 여부를 보고한다.
- **통제 62 (TLS 세션 재개 바인딩과 PSK 재개의 PQ 보호):** 외부 세션 캐시(`newSession`/`resumeSession`)와 멀티 SNI·클라이언트 인증서가 결합하고 바인딩 표식이 없는 구성(`CVE-2026-143947` 유형), 하이브리드 그룹 없는 PSK 재개, 재전송 제한 없는 TLS 0-RTT early data를 정적 탐지한다(`lib/pqc-scan.cjs`). 실제 재개 거절·협상 그룹은 루프백 운영 증거가 필요하다.
- **통제 63 (TLS 1.3 핸드셰이크 ML-DSA 인증):** `signature_algorithms` 협상이 고전 서명만 나열해 `cert_verify`가 무음 다운그레이드되는 구성을 정적 탐지한다. 협상 결과 자체는 캡처·루프백 증거로 확인한다.
- **통제 64 (ECH와 PQ 결합):** ECH HPKE KEM의 고전 DHKEM 단독 사용, 평문 SNI 폴백, 회전 표식 없는 정적 ECH 키를 정적 탐지한다.
- **통제 65 (PQC 구현 형식 검증 증거):** 스펙·신뢰 기반 증거 없는 형식 검증 주장과 미완성 증명 표식(`sorry`·`native_decide`·`admit`)을 정적 탐지한다. 방법론 사례(arXiv:2612.11578, symmetric-q-stability-lean)는 암호 근거가 아니다.
- **통제 66 (HQC·FN-DSA 식별자 워치리스트):** 미확정 초안 알고리즘의 운영 활성화 표식과, 워치리스트 등록 표식 없는 식별자 등장을 정적 탐지한다.
- **통제 67 (ML-KEM 역캡슐화 사이드채널·실패 오라클 증거):** 순수 JS ML-KEM 패키지, 암묵적 거부·상수 시간 비활성 플래그, 재암호화 암호문의 조기 종료 동등 비교를 정적 탐지한다. v0.25.0은 ePrint 2025/181의 3축(`ntt-blinding`·`crt-blinding`·`fault-detection`)을 CBOM `countermeasures`와 통제 41·67에 반영하고, 비네이티브 KEM 경로에 3축 증거가 없으면 default-deny로 `needs-analysis`를 보고한다. 상수 시간성 자체는 운영 증거로 확인하며, `scripts/verify-pqc.cjs`는 기능 회귀(`blindingAndFaultRegression`: 고정 시드 캡슐화·역캡슐화 일치와 `PQC_SIGN_FAULT_DETECTED` 경로)만 수행하고 **사이드채널 판정은 하지 않는다** — 측정은 dudect·CT-KAT·ct-verif 같은 외부 도구 증거로 받는다.
- **통제 68 (PQ DNSSEC 존 서명·검증 정책):** DNSSEC 검증 비활성, 고전 알고리즘만 나열한 허용 목록(ML-DSA-44·IANA 18 부재), TCP 폴백 비활성을 정적 탐지한다.
- **통제 69 (Merkle Tree Certificates·PLANTS):** inclusion proof 검증 비활성, cosigner 정책 부재, 고전 전용 standalone fallback을 정적 탐지한다. draft-ietf-plants-merkle-tree-certs는 아직 WG draft라 경고 수준이다.
- **통제 72 (ML-KEM 수신자 공개키 인증·키쌍 일치·복합 KEM·PQ-JWE):** 비인증 ML-KEM 공개키 디렉터리 주입(`CVE-2026-75525`)과 공격자 공개키 바인딩(`CVE-2026-115408`)을 막기 위해 `lib/pqc-kit.cjs`의 `verifyKeyPairConsistency`·`signKeyDirectoryEntry`·`verifyKeyDirectoryEntry`로 검증하고 테넌트 키는 확인한 항목의 공개키로 바로 감싸며(`wrapTenantDekForDirectoryEntry`, [암호 키트](pqc-kit.md)), `draft-ietf-lamps-pq-composite-kem`·`draft-ietf-tls-mlkem`·`draft-ietf-jose-hpke-pq-pqt`·`draft-ietf-jose-pq-composite-sigs`·`draft-ietf-cose-pqc-kem` 초안 상태와 `RFC 9980` OpenPGP PQC 프로필을 구분한다.
- **통제 73 (ML-DSA Hedged 서명·결함 주입·사이드채널·비밀키 제로화):** 결정론적 ML-DSA 서명의 단일 결함 주입 비밀키 복구(`ePrint 2025/904`, `CVE-2026-3503`)와 중복 힌트 수락(`CVE-2026-24850`), 거절 샘플링·분해 사이드채널(`ePrint 2025/276`·`2025/1629`·`2026/2865`, `CVE-2026-22705`), 비밀키 버퍼 제로화 누락(`CVE-2026-144703`)을 정적·런타임으로 차단한다(`lib/pqc-kit.cjs` `signPqAsync`는 Hedged 모드 강제 + `verifyAfterSign` 자가 검증). v0.25.0은 CT-KAT(`ePrint 2026/1418`)의 **9분류 등급**(`robust`·`accepted-variable-time`·`varlat-secret-risk`·`build-sensitive`·`needs-analysis`·`unavailable`·`inconclusive`·`tool-error`·`static-only`)과 **default-deny**를 적용한다: bare `dudect`/`ct-verif` 표식, PASS, 증거 부재는 `needs-analysis`로 보고하고 `robust`만 실측 통과로 인정한다. 측정 기록의 `tool`에는 `dudect`·`ct-verif`·`valgrind-memcheck`·`ct-matrix`·`asm-scan` 가운데 하나를 적는다. JS ct-matrix는 Node 버전 × `--jitless`/`--no-opt`에서 등급이 바뀌면 `build-sensitive`를 표시한다. `@noble/post-quantum`의 ACVP 재현성(arXiv:2608.13784)·자체 감사 0.6.1은 정확성 근거일 뿐 상수시간 근거가 아니다(README가 순수 JS 상수시간을 부인).
- **준비도 분리 (`readiness` / `advisoryVintage` / `operationalWarnings`):** JSON 보고서의 `readiness`는 `claimAllowed`(운영·인증서·피어·신선도 등 외부 증거까지 닫힌 전환 주장 허용)와 `descriptiveClaimAllowed`(측정된 로컬 검사만 요약 가능)를 구분하고 근거별(`measured_passed`/`measured_open`/`stated_passed`/`stated_open`/`not_observed`) 건수를 분리해 기록합니다. `advisoryVintage`는 기준일(`asOf`), 경과 일수, 신선도 상태(`fresh`/`stale`/`future`)와 오프라인 검사가 답하지 못하는 영역(`notAnswered`)을 함께 보고하며, `operationalWarnings`는 비네이티브 런타임·보안 하한 미달·오래된 기준선·루프백 PQC 인증서 저하 같은 운영 경고를 표준 코드로 모읍니다.

## 4. 전환 증거와 성적서 (defect classes, coverage, unresolved)

이 절은 "확인했다"와 "확인하지 못했다"를 분리합니다. 통과한 검사만이 결함 종류를 닫고, 실행하지 않은 검사는 그 종류를 **열린 채로** 둡니다 — 침묵은 근거가 아닙니다. `--json`의 `defectClasses`에서 `observation`은 그 결함을 확인하는 **방식**이고, 이번 실행에서 확인했는지는 `status`에 있습니다.

| 결함 종류 (`defect`) | 근거 (`evidence`) | 관측 방식 | 닫히는 조건 |
| --- | --- | --- | --- |
| `tls-key-exchange` | `loopback-tls` | 측정 | 루프백 TLS 1.3에서 하이브리드 그룹 협상 통과 |
| `certificate-signature` | `loopback-cert` | 측정 | ML-DSA-65 인증서 + 하이브리드 KEX 루프백 통과 (ECDSA 인증서로의 후퇴는 실패) |
| `stored-signature` | `kat` | 측정 | 외부 정답 36건 일치 및 자체 시험 2건 통과 |
| `runtime-state` | `runtime` | 측정 | 런타임 검사 통과 |
| `advisory-baseline` | `advisory-baseline` | 진술 | 기준선 `asOf`가 `advisoryBaselineMaxAgeDays`(45일) 이내이고 미래 날짜 아님 |
| `service-certificate` | `external-evidence` | 미관측 | 운영 서비스 인증서 체인 증적 필요 |
| `peer-policy` | `external-evidence` | 미관측 | 원격 서버·프록시가 PQC 전용 피어를 받는지 실측 필요 |
| `version-pin-freshness` | `external-evidence` | 미관측 | 고정 릴리스 집합의 신선도 증적 필요 |

- JSON 보고서의 `evidence`·`coverage`·`unresolved`·`transition.cryptoAgilityPosture`가 위 표를 그대로 담습니다. 텍스트 모드는 `unconfirmed=…`로 열린 종류를 이름으로 나열합니다.
- `status`: `pass`는 **실행한 검사가 모두 통과**했다는 뜻이지 전부 덮었다는 뜻이 아닙니다. `--attest`로 성적서를 만들 때 `coverage`가 불완전하면 `status`는 `partial`입니다.
- `unresolved[]`는 결정하지 못한 근거를 사유 코드와 함께 남깁니다(`not-run`, `unavailable`, `fail`, `not-observed`, `unconfirmed`). 결과표에서 빠진 줄은 "문제 없음"이 아니라 "보지 못함"으로 읽으십시오.
- **성적서(attestation)**: `--attest`는 두 인벤토리(런타임 `inventory.*`, 프로젝트 `cbom.*`)와 열린 결함 종류를 한 파일로 묶고, ML-DSA/SLH-DSA 키로 서명합니다. 고전 키(EC/RSA)로는 서명하지 않습니다 — 나중에 양자 공격자가 위조할 수 있기 때문입니다. `--verify`는 본문 변조·비-PQC 공개키를 거절하고, `--consistency`는 두 인벤토리에서 **양쪽에 모두 있는 사실의 값이 같은지**만 봅니다(한쪽에만 있는 사실은 합의로 세지 않고 따로 보고). `--claim`은 주장 문장의 숫자가 인벤토리에 실재하는지 검사합니다.
- **오프라인 기준선의 한계**: 공지·CVE 기준은 파일에 적힌 시점의 것입니다. 기준선을 최신으로 보려면 `lib/advisories.cjs`의 `advisoryBaselineAsOf`를 갱신한 새 판을 내야 하고, 그 전에는 `baseline_stale`로 열린 채 남습니다. `--baseline-as-of`는 재현용(읽은 날짜를 고정)이며 "현재"는 실제 시계입니다.

## 5. 한계와 책임 경계

- 정적 분석(`pg-defense.cjs check`)과 `--cbom`은 Node.js 22.16.0부터 동작합니다. 네이티브 런타임 검증(`--runtime`, `--loopback-tls`, `--acvp-prompt`)에는 Node.js 24.15 이상이 필요하고, 그보다 낮으면 `--runtime`은 `unsupported-runtime`을 반환합니다.
- `--loopback-tls`는 로컬 `127.0.0.1` 루프백 핸드셰이크를 검증하며 실제 운영 로드밸런서·WAF·PgBouncer·PostgreSQL 서버의 네트워크 미들박스(Split-ClientHello)나 FIPS 140-3 CMVP 운영환경 증적을 대체하지 않습니다.
- v0.31.0의 [일회용 PostgreSQL 18 실연결 시험](postgres-pqc-tls.md)은 별도 명령에서 같은 TLS 소켓의 실제 X25519MLKEM768, 인증서·새 핸드셰이크 및 SQL/pg_stat_ssl 증거를 대조합니다. 일반 루프백 시험 이외의 이 명령도 운영망·프록시 각 구간·FIPS 인증을 대체하지 않습니다.

## 6. v0.27.0 PQC 구현 공격·대응책 경계와 `--timing-series`

- **하이브리드 전용 (ePrint 2026/1147, FATT Chance).** `ssl_groups = MLKEM768`, `ecdhCurve: "MLKEM768"` 같은 하이브리드 접두 없는 standalone ML-KEM 그룹은 통제 39 검토 신호로 보고합니다. standalone ML-KEM은 단일 장애점이며, ML-KEM 키 교환이 깨지면 서버 `Finished` 위조·키 재사용 시 순방향 비밀 상실로 이어집니다. 하이브리드 그룹(`X25519MLKEM768`·`SecP256r1MLKEM768`·`SecP384r1MLKEM1024`)이 설정되고 `openssl s_client -groups`·`getEphemeralKeyInfo()`로 증명된 경우만 통과로 봅니다.
- **셔플링은 증거가 아니다 (ePrint 2025/1956, Shuffled Kyber CCA).** Fisher-Yates 셔플링 표식은 `BLINDING_AXIS_MARKERS` 3축(`ntt-blinding`·`crt-blinding`·`fault-detection`)과 분리된 보조 완화(`shuffling`, `shuffleOnly`, 사유 `shuffle_only`)입니다. 셔플링만 있는 비네이티브 ML-KEM은 `needs-analysis`로 남고, CBOM `countermeasures.shuffling`에 관측 여부가 기록됩니다(MLP 분류 97.11%, 평균 `10 + 354 × 3` 쿼리, 키 복구 97.98%).
- **Keccak 무결성 (ePrint 2024/1522, Mind the Faulty Keccak).** `assessBlindingCountermeasures()`에 `keccakIntegrity: impl|openssl|unknown` 하위 항목을 추가했습니다(기존 3축 계약 유지). 직접 구현 `keccakF1600`/`keccak-f[1600]`/`SHAKE128`/`SHAKE256` 루프에 `keccak-integrity`(`doubleHashCheck`·`loopCountGuard` 등) 표식이 없으면 통제 67·73 검토 신호입니다. 루프 중단 폴트는 키 생성·캡슐화·역캡슐화·서명·검증 전 단계를 무력화합니다. 네이티브 OpenSSL 경로는 구현체 소관으로 기록하되 물리적 폴트 저항을 이 도구가 보증하지 않습니다.
- **ECDSA→ML-DSA 전환 매핑 (ePrint 2025/2025).** `lib/pqc-transition-evidence.cjs`의 `IMPLEMENTATION_ATTACK_MAP`은 ECDSA 논스·스칼라 블라인딩이 ML-DSA로 그대로 이전되지 않음을 `carriedOver: false`로 표시하고, ML-DSA 서명 경로가 새로 증적화할 6항목 — (a) Hedged 난수화, (b) 거절 샘플링 타이밍 CT-KAT robust, (c) 힌트 인덱스 검증, (d) `verifyAfterSign`/폴트 검출, (e) 비밀 버퍼 제로화, (f) Keccak 무결성 — 을 `evidenceRequired`에 담습니다. 서명 알고리즘 협상 교체만으로 구현 대응책이 이전됐다고 보지 않습니다(통제 63·73).
- **`node-postgres` 옵션 경계 (버전 하한 아님).** `channel_binding`/`require_auth`는 `brianc/node-postgres#3746`이 2026-12-10 기준 미병합이므로 버전 하한으로 만들지 않고 정적 옵션 점검으로만 다룹니다(40번). `scramMaxIterations: 0`(또는 > 100000)은 `#3655`/`#3677`의 PBKDF2 반복 상한(기본 100000, pg 8.21.0 포함)을 끄거나 늘리는 검토 신호이고, 동적/비신뢰 `connectionString` + `sslcert`/`sslkey`/`sslrootcert`는 `fs.readFileSync()` 임의 파일 읽기(`#3651`)로 36·40번에 보고합니다.
- **타이밍 신호 경계 (`--timing-series`).** `pg-defense check --timing-series <file>`은 호출자가 넘긴 오프라인 JSON 시계열만 `periodicTimingSignal` 계약으로 계산합니다. 이 계약의 `confident`는 항상 `false`이고 `disclaimer`는 "statistical timing signal; not a physical side-channel proof or a compliance/suitability judgment"입니다. `verify-pqc --runtime`은 기능 회귀만 수행하며 폴트·부채널 저항을 판정하지 않습니다.

Node.js 26에만 해당하는 [CVE-2026-143945](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability)는 `runtime.nodeAdvisories.branchAdvisories`에 별도로 표시합니다. Node 공지 기준일은 2026-12-18이며 OpenSSL 기준일은 그대로입니다. `--baseline-as-of`는 호출자가 제시한 신선도 계산 날짜일 뿐 내장 공지나 패치 하한을 변경하지 않습니다.
