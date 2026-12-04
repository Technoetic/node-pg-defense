# 포스트퀀텀 암호(PQC) 검증과 전환 계약

`scripts/verify-pqc.cjs`는 외부 런타임 의존성 없이 Node.js 내장 `node:crypto`·`node:tls`만으로 **통제 39–46번**의 PQC 런타임 적합성, 로컬 `127.0.0.1` 루프백 TLS 1.3 하이브리드 협상, NIST ACVP 공식 JSON 테스트 벡터 대조, 그리고 프로젝트 오프라인 CBOM(Cryptographic Bill of Materials) 요약을 검증합니다. 외부 호스트나 운영 데이터베이스에 접속하지 않으며 비밀키·원문 소스를 출력하지 않습니다.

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

# 4) NIST ACVP JSON 테스트 벡터 검증 (ML-DSA sigVer pure-external / ML-KEM 역캡슐화)
node scripts/verify-pqc.cjs --acvp-prompt "prompt.json" --acvp-expected "expectedResults.json" --json

# 5) 프로젝트 오프라인 PQC CBOM(암호화 자재 명세서) 요약 생성
node scripts/verify-pqc.cjs --cbom --project "../my-service" --json

# 6) 동봉한 NIST·C2SP·Wycheproof·X-Wing 정답 15건을 현재 런타임에서 대조
node scripts/verify-pqc.cjs --kat --json
```

| 옵션 | 설명 |
| --- | --- |
| `--runtime` | 현재 Node.js/OpenSSL 런타임의 `ML-KEM-768`, SP 800-227 하이브리드 컴바이너, `ML-DSA-65`, `SLH-DSA-SHA2-128s`, `ZeroizingDekCache`, SHA-384 머클 배치 서명을 검증합니다. 옵션을 생략하면 기본 실행됩니다. |
| `--require-native` | 네이티브 PQC API가 없는 구버전 Node.js(예: 22.x)에서 `unsupported-runtime` 대신 종료 코드 `2`로 실패합니다(실제 검증 실패·인자 오류는 종료 코드 `1`). |
| `--loopback-tls` | 임시 ECDSA P-384 자체 서명 인증서로 `127.0.0.1` 루프백 TLS 1.3 서버를 열어 RFC 10024 하이브리드 3종 협상, 고전 `X25519` 단독 거절, OpenSSL 3.5 `:` 대 `/` HRR 동작, `TLS_AES_256_GCM_SHA384` 단독 강제를 실증합니다. `openssl` CLI가 없으면 안전하게 `skipped`를 반환합니다. |
| `--openssl <path>` | `--loopback-tls`에서 임시 인증서 생성에 사용할 `openssl` 실행 파일의 **절대 경로**를 명시합니다(존재하지 않거나 실행할 수 없는 경로는 오류로 중단). |
| `--acvp-prompt <file>` · `--acvp-expected <file>` | NIST ACVP JSON 문제와 기대 결과(각각 최대 16 MiB)를 대조합니다. ML-DSA는 외부 메시지를 받는 pure 서명 검증을, ML-KEM은 512·768·1024 역캡슐화를 지원합니다. ML-KEM 공식 벡터의 확장 개인키 `dk`와 기존 시험용 64바이트 `dkSeed`를 읽습니다. |
| `--kat` | ML-KEM 및 X-Wing 시험 15건을 출처별로 대조합니다. 전부 일치하면 종료 코드 0, 검증 실패는 1, 필요한 네이티브 연산 미지원은 2입니다. |
| `--cbom --project <dir>` | 지정한 Node.js + PostgreSQL 패키지의 소스·SQL·인프라 설정을 읽기 전용으로 스캔해 `node-pg-defense/pqc-cbom/v1` JSON 요약을 출력합니다. |
| `--json` | 기계 판독용 JSON 형식으로 결과를 출력합니다. |
| `--help` | 지원 옵션과 사용법을 출력합니다. |

### 시험 결과 해석

- **NIST 6건**. ML-KEM-512·768·1024 각각에서 정상 암호문과 암묵적 거부 암호문의 32바이트 공유 비밀을 확인합니다. 독립 CI는 고정한 `mlkem-native` 커밋을 `make acvp OPT=0`으로 빌드하고 같은 여섯 입력을 C 구현과 Node.js에 넣어 NIST 기대값까지 대조합니다. [NIST 사례와 원본 해시](../test/fixtures/mlkem-acvp/README.md) · [CI 교차 검증 코드](../scripts/crosscheck-mlkem.cjs)
- **C2SP/CCTV 3건과 Wycheproof 3건**. CCTV의 공개 중간값은 초안 키 생성에서 유래하므로 확장키를 사용한 역캡슐화만 그 자료에 근거해 검사합니다. 최종 FIPS 203의 시드 기반 공개키 생성은 Wycheproof 자료로 따로 검사합니다. [벡터 출처 및 시험 범위](../vendor/cctv-mlkem/README.md)
- **X-Wing 3건**. Internet-Draft 11 부록 C의 시드로 생성한 공개키와, 주어진 암호문에서 복원한 공유 비밀을 검증합니다. 이 시험의 범위는 초안의 키 생성과 역캡슐화입니다. TLS 그룹 협상은 별도 `--loopback-tls` 시험에서 확인합니다. [X-Wing 원본 및 검증 범위](../vendor/xwing-vectors/README.md)

`--runtime`의 `runtime.tls`는 현재 Node.js 프로세스의 TLS 최소·최대 기본 버전과 그룹 선택 방식을 표시합니다. `runtime.advisory`는 내장 OpenSSL 버전을 CVE-2026-35190 공지 범위와 비교합니다. 실제 서버의 Suite B 인증서 플래그와 공급자 백포트는 프로세스 기본값으로 확인할 수 없어 `unknown`으로 표시합니다. [OpenSSL 공지](https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-35190)

외부 ACVP 파일을 지정하면 지원하는 시험과 기대 결과가 대응해야 합니다. 누락되거나 중복된 식별자, 기대값 불일치, 지원 그룹과 건너뛴 그룹이 섞인 경우에는 CI가 성공하지 않습니다. 전체 공식 파일에는 캡슐화 등 다른 연산도 들어 있으므로 역캡슐화만 검증하려면 문제와 기대 결과에서 동일한 그룹을 선택합니다.

## 2. 표준 바이트 규격과 인프라 임계치 기준 (통제 39–46)

| 알고리즘 / 그룹 | 표준 · OID / IANA | 공개키 / KeyShare | 암호문 / 서명 | 인프라 임계치 및 실무 규칙 |
| --- | --- | ---: | ---: | --- |
| `ML-KEM-768` *(기본)* | FIPS 203 · `2.16.840.1.101.3.4.4.2` | 1,184 B | 1,088 B (ss 32 B) | `raw-seed` 64 B, Node 24.8+/26 PKCS#8 DER 시드 전용(`86 B`), `BYTEA STORAGE EXTERNAL` 권장 |
| `ML-DSA-65` *(기본)* | FIPS 204 · `2.16.840.1.101.3.4.3.18` | 1,952 B | 3,309 B | **PostgreSQL TOAST(~2,032 B) 및 B-tree v4(2,704 B) 초과** → `STORAGE EXTERNAL` + 코어 `sha256(col)` 생성 컬럼 인덱싱; JWT 시 4,096 B 쿠키 초과 |
| `SLH-DSA-SHA2-128s` | FIPS 205 · `2.16.840.1.101.3.4.3.20` | 32 B | 7,856 B | 서명 약 `250 ms`(~500배 지연) → 실시간 요청 경로 금지, `worker_threads`/오프라인 배치 워커 격리 |
| `X25519MLKEM768` | RFC 10024 · `0x11EC` (4588) | 1,216 B | 1,120 B | TLS 1.3 필수; `ssl_groups`·`ecdhCurve`에서 `KyberDraft` 대신 최종 명칭 사용 |
| `SecP256r1MLKEM768` | RFC 10024 · `0x11EB` (4587) | 1,249 B | 1,153 B | **양측 모두 FIPS 승인** 조합; FIPS 모드에서는 일반 `X25519` 제거 후 우선 검증 |
| `SecP384r1MLKEM1024` | RFC 10024 · `0x11ED` (4589) | 1,665 B | 1,665 B | 보안 등급 5(CNSA 2.0/고가치 경계) 강제 시 OpenSSL 3.5 슬래시(`/`) 튜플 적용 |

## 3. 정적 분석이 잡아내는 주요 PQC 오류 패턴 (`lib/pqc-scan.cjs`)

- **통제 39 (전송 하이브리드 TLS 1.3):** 실험적 `X25519Kyber768Draft00`·`Kyber*` 그룹, PostgreSQL 18에서 삭제된 `ssl_ecdh_curve`, 고전 전용 `ssl_groups`/`ecdhCurve`/`ecdh_curves`, PQC 그룹과 `< TLSv1.3` 혼용, 128비트 `TLS_AES_128_GCM_SHA256`, `node-postgres`의 `connectionString` SSL 쿼리가 `ssl: { ecdhCurve, minVersion }` 객체를 조용히 덮어쓰는 함정.
- **통제 40 (채널 바인딩·인증서·DB 프록시):** 구형 `enableChannelBinding` 옵션, `SCRAM-SHA-256-PLUS`와 ML-DSA/Ed25519 서버 인증서 병용 함정(`CVE-2026-54291` 유형), `pgbouncer.ini`의 비-`tlsv1.3` 프로토콜, `cloud-sql-proxy` `v2.15.2`/`v1.37.6` 미만 이미지.
- **통제 41 (앱 KEM·SP 800-227·제로화):** `encapsulate`/`decapsulate` 공유 비밀의 KDF 없는 직결 또는 `.fill(0)` 제로화 누락, `raw-public`/`raw-seed` 키 복원 시 `asymmetricKeyType` 대신 `type` 오용, 미확정 초안(`FN-DSA`/`Falcon`/`HQC`/`Dilithium`/`SPHINCS+`) 및 멀티테넌트 서버의 `@noble/post-quantum`·`oqs-provider`·`liboqs` 의존.
- **통제 42 (저장 봉투 암호화·PostgreSQL 엔진)**. `pgcrypto` 사용, PQC `BYTEA` 컬럼의 `STORAGE EXTERNAL` 누락, Base64 문자 저장, PQC 서명·공개키 직접 B-tree 인덱스, CBC 등 인증 기능이 없는 암호와 `aes-256-gcm`의 `setAAD()` 누락을 점검합니다. AES-128-GCM·CCM은 인증 암호이며, 이 프로젝트의 저장 암호화 정책은 AES-256-GCM을 요구합니다.
- **통제 43 (전자서명·PQ-JWT·쿠키/헤더):** Pure `ML-DSA`/`SLH-DSA`에 해시 알고리즘 인자 전달(`null` 필수), `context` 누락 또는 255 B 초과, `ML-DSA` PQ-JWT의 쿠키 저장(4,096 B 초과), `jwtVerify`의 `algorithms` 화이트리스트 누락, Nginx `large_client_header_buffers` 16k 미만.
- **통제 44 (KMS·Vault·HSM·백업 보존):** AWS KMS ML-KEM 잘못된 파라미터명(`KeyEncapsulationAlgorithm` → `EncapsulationAlgorithm: 'ML_KEM'`, `CiphertextBlob` → `SharedSecretCiphertextBlob`), `DecapsulateCommand`의 FIPS 203 암묵적 거부(AEAD 키 확인 누락), `ScheduleKeyDeletionCommand`와 최장 백업·WAL(PITR) 보존 기간 결합.
- **통제 45 (이벤트 루프·DEK 캐시):** 메인 스레드 동기 `generateKeyPairSync('ml-kem-*'|'ml-dsa-*'|'slh-dsa-*')` 및 동기 `SLH-DSA` 서명 호출(이벤트 루프 정지 위험).
- **통제 46 (FIPS 140-3·ACVP·국내외 민첩성):** `openssl.cnf`의 `fips=yes` + `fipsmodule.cnf` 누락, FIPS 설정과 `X25519` 병존, OpenSSL `3.5.10` 보안 패치(`CVE-2026-35190`)와 CMVP `#5586`(`3.5.9`) 경계 구분, NIST IR 8547(2030/2035) 및 대한민국 국정원 초안(핵심 2031·2036 고전 단독 금지)·KpqC 4종(`SMAUG-T`·`NTRU+`·`HAETAE`·`AIMer`) 수용을 위한 알고리즘 민첩성 점검.

## 4. 한계와 책임 경계

- Node.js 22.x 환경에서는 정적 분석(`pg-defense.cjs check`)과 `--cbom`이 완전히 동작하지만, 네이티브 런타임 검증(`--runtime`, `--loopback-tls`, `--acvp-prompt`)은 `unsupported-runtime`을 반환합니다.
- `--loopback-tls`는 로컬 `127.0.0.1` 루프백 핸드셰이크를 검증하며 실제 운영 로드밸런서·WAF·PgBouncer·PostgreSQL 서버의 네트워크 미들박스(Split-ClientHello)나 FIPS 140-3 CMVP 운영환경 증적을 대체하지 않습니다.
