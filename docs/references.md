# 공개 참고 출처 (References)

Node PG Defense `v0.16.0`의 55개 통제와 검증 절차에 사용한 공개 1차 자료를 기록한다. 동봉한 시험 데이터의 원본 커밋과 이용 조건은 각 벡터 디렉터리에 있다. [Acorn 출처와 라이선스](../vendor/README.md)

## v0.16.0 통제 50–55 근거

| 적용 범위 | 공개 출처 | 사용 맥락 |
| --- | --- | --- |
| 50 · CNSA 2.0 최상위 파라미터셋 | [NSA Post-Quantum Resource Hub — CNSA 2.0 (PP-26-4956)](https://www.nsa.gov/Cybersecurity/Quantum/) | NSA PP-26-4956은 2027-01-01부터 신규 NSS 구매에 CNSA 2.0을 의무화한다. 최상위 파라미터셋(ML-KEM-1024·ML-DSA-87) 적용 여부를 고가치 경계에서 판정한다. 파라미터 크기 자체는 FIPS 203/204가 이미 규정하므로 새 인용은 정책 의무에 한정한다 |
| 51 · 복합 ML-DSA X.509 | [IETF RFC 10073 (Composite ML-DSA for Use in X.509)](https://www.rfc-editor.org/info/rfc10073) | 복합 OID(1.3.6.1.5.5.7.6 하위, 예: MLDSA44-Ed25519 1.3.6.1.5.5.7.6.39) 식별과 순수 ML-DSA X.509(RFC 9881) 구분. 복합 서명은 EUF-CMA만 보장하므로 SUF-CMA 민감 용도에는 NOT RECOMMENDED이다 |
| 52 · HPKE-ML-KEM-1024 | [IETF RFC 9180 (HPKE)](https://www.rfc-editor.org/info/rfc9180) · [`draft-ietf-hpke-pq`](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) | 기존 인용에 사용 추가: ML-KEM-1024(`kemId 0x0042`) + HKDF-SHA256 + AES-256-GCM(`aeadId 0x0002`) 조합은 공개 Wycheproof 벡터가 없어 자체 일관성 스위트(고정 시드 봉인·개봉, 변조 태그 거절)로 검증한다(`lib/hpke-kat.cjs`) |
| 53 · PQ SSH | [IETF RFC 10042 (PQ/T Hybrid Key Exchange for SSH)](https://www.rfc-editor.org/info/rfc10042) | `mlkem768x25519-sha256`·`mlkem768nistp256-sha256`·`mlkem1024nistp384-sha384` 하이브리드 KEX와 `sntrup761x25519-sha512` 판정. OpenSSH 10.0 기본 PQ KEX, 10.1 비-PQ 협상 경고, 10.6 `WarnWeakCrypto` 로깅·`ssh-mldsa44-ed25519` 호스트키. RFC 10024(TLS 하이브리드)와는 별개 RFC이다 |
| 54 · PQC 키 폐기·킬스위치 | [OASIS KMIP Profiles v3.0 (CSD02)](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/kmip-profiles-v3.0.pdf) | 기존 인용에 사용 추가: KMIP 3.0 Quantum Safe Authentication Suite의 키 수명주기 근거를 폐기 원장(폐기 후 재사용 금지)·재캡슐화·고전 폴백 금지 판정에 쓴다. 새 외부 표준 인용은 없다 |
| 55 · SLH-DSA 전 파라미터셋 | [NIST FIPS 205 (SLH-DSA)](https://csrc.nist.gov/publications/detail/fips/205/final) | 기존 인용에 사용 추가: 192s(서명 16,224 B)·256s(29,792 B) 런타임 검증과 크기·지연·TOAST/B-tree·헤더 한계 판정. 12개 파라미터셋 전체는 ACVP로 검증한다 |

## v0.15.0 통제 49·CBOM·키 교환 증명 근거

| 적용 범위 | 공개 출처 | 사용 맥락 |
| --- | --- | --- |
| 49 · PQ 인증서 체인(공개 PKI) | [Chrome Quantum-resistant Root Program policy v1.0.0](https://googlechrome.github.io/chromerootprogram/cqrp/policy/) | 공개 PKI는 X.509 PQ 인증서 대신 Merkle Tree Certificate 경로를 계획하므로, 사설 PKI(Node↔PostgreSQL)는 ML-DSA X.509를, 공개 말단은 별도 경로를 전제로 판정한다 |
| 49 · PQC 신뢰 앵커·혼합 체인 | [draft-ietf-uta-pqc-app §6.5–§6.6 (PQC Recommendations for TLS-based Applications)](https://datatracker.ietf.org/doc/draft-ietf-uta-pqc-app/) | PQC 인증서를 고전 CA 아래 두면 경로는 고전이고, 클라이언트는 복합·PQ 전용 체인을 고전 체인보다 높게 정렬해야 한다는 판정 기준(제어 39·40의 기존 인용은 MTU 단편화·채널 바인딩에만 썼다) |
| 49 · 그룹 핀 | [RFC 10024 (PQ/T Hybrid Key Agreement for TLS 1.3)](https://www.rfc-editor.org/rfc/rfc10024.html) · [PostgreSQL 18 — ssl_groups](https://www.postgresql.org/docs/18/runtime-config-connection.html) | 명시 그룹 목록이 OpenSSL 기본을 대체하므로 PostgreSQL 18/19 기본 `X25519:prime256v1`은 하이브리드를 조용히 밀어낸다; 고전 그룹 전용 목록 탐지 |
| 49 · 그룹 증명 | [node:tls — socket.getEphemeralKeyInfo()](https://nodejs.org/api/tls.html) · [PostgreSQL — pg_stat_ssl](https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-PG-STATS-SSL-VIEW) | `pg_stat_ssl`에는 키 교환 그룹 칼럼이 없어 SQL 조회만으로 협상 그룹을 증명할 수 없다 |
| 40 · 커스텀 신원 검사 | [node:tls — checkServerIdentity](https://nodejs.org/api/tls.html#tls_tlssocket_checkserveridentity_host_cert) | 커스텀 `checkServerIdentity`가 `undefined`를 반환하면 호스트명 검증이 생략된다 |
| 41 · WebCrypto·키 형식 | [Node.js WebCrypto — encapsulate·getPublicKey·supports](https://nodejs.org/api/webcrypto.html) · [Node.js crypto — KeyObject export](https://nodejs.org/api/crypto.html) | ML-KEM 공개키는 `raw-public` export가 아니라 `subtle.getPublicKey()`로 받고, `subtle.supports()`로 런타임 지원을 먼저 확인한다 |
| 42 · AEAD nonce | [NIST SP 800-38D §8.2 (GCM IV)](https://csrc.nist.gov/pubs/sp/800/38/d/final) | GCM은 임의 길이 nonce를 받지만 96비트를 권장하므로 8·10·16바이트 리터럴 nonce를 표시 |
| 44, 54 · KMIP 3.0 | [OASIS KMIP Profiles v3.0 (CSD02)](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/kmip-profiles-v3.0.pdf) | Quantum Safe Authentication Suite는 세 하이브리드 그룹만 MUST 지원; KMIP 2.1의 "Quantum Safe"는 ML-KEM 이전(McEliece/SPHINCS-256)이다. 54번은 같은 근거를 폐기 원장·재캡슐화·고전 폴백 금지 판정에 쓴다 |
| 46 · CBOM | [CycloneDX 1.6 cryptoProperties](https://cyclonedx.org/docs/1.6/json/) | `assetType`·`primitive`(kem·combiner)·`nistQuantumSecurityLevel`(0–6)·`state`로 CBOM을 기계 대조 |
| 46 · 한국 전환 | [NCSC 양자내성암호 전환 가이드북 초안 (2026-11-16)](https://www.ncsc.go.kr/) · [KpqC 연구단](https://www.kpqc.or.kr/) | 핵심 시스템 2031년·고전 단독 금지 2036년, KpqC 4종은 표준화 중 사양이 바뀐다(AIMer AIM2→AIM3) |
| 47 · 상태 서명·에이전트 | [RFC 9802 §4 (HSS index 관리)](https://www.rfc-editor.org/rfc/rfc9802.html) · [SP 800-208 §7](https://csrc.nist.gov/pubs/sp/800/208/final) | 메모리 카운터는 SIGKILL·스냅숏 복원 후 재사용을 막지 못하므로 영속 원장이 필요; ssh-agent의 키 선택 순서가 고전 서명기로 떨어질 수 있다 |

## v0.11.0 PQC 서명·HPKE·키 커밋 AEAD·KNVD 2026 근거

| 적용 범위 | 공개 출처 | 적용 요지 |
| --- | --- | --- |
| 43, 46 · ML-DSA·SLH-DSA KAT | [NIST ACVP FIPS 204 ML-DSA sigVer](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204) · [NIST ACVP FIPS 205 SLH-DSA sigVer](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205) · [mldsa-native (`9c64c0f2`)](https://github.com/pq-code-package/mldsa-native/tree/9c64c0f20528aa0393b374c0ed4e992aadf52219) | FIPS 204 ML-DSA-44/65/87 및 FIPS 205 SLH-DSA(12개 파라미터 세트) ACVP 검증·동봉 정답 벡터(정상 + 음성 대조) 및 CI `mldsa-native` C 3자 교차 검증(`scripts/verify-pqc.cjs`, `scripts/crosscheck-mldsa.cjs`) |
| 41, 43, 52 · Wycheproof ML-DSA·HPKE | [C2SP/wycheproof (`c0cfeee0`)](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1) · [IETF RFC 9180 (HPKE)](https://www.rfc-editor.org/info/rfc9180) · [`draft-ietf-hpke-pq`](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) | ML-DSA 컨텍스트/변조 서명 음성 대조(`lib/mldsa-kat.cjs`)와 `ML-KEM-768` + `HKDF-SHA256` + `ChaCha20Poly1305` HPKE 기본 모드 복호화·암묵적 거부·태그/AAD 변조 거절 검증(`lib/hpke-kat.cjs`). 52번은 같은 출처에 `ML-KEM-1024` + `AES-256-GCM` 자체 일관성 스위트를 추가한다 |
| 42, 44 · 키 커밋 AEAD·GCM 안전성 | [Chan & Rogaway, On Committing Authenticated-Encryption (ESORICS 2022, ePrint 2022/268)](https://eprint.iacr.org/2022/268) · [Albertini et al., How to Abuse and Fix Authenticated Encryption Without Key Commitment (USENIX Security 2022, ePrint 2020/1456)](https://eprint.iacr.org/2020/1456) · [NIST SP 800-38D (GCM)](https://csrc.nist.gov/publications/detail/sp/800-38d/final) | ML-KEM 암묵적 거부 다중 키 충돌 차단을 위한 CTX 키 커밋 AEAD 런타임 검증(`ctxCommitTag`), 짧은 `authTagLength < 16`·정적 IV·`final()`/`setAuthTag()` 누락 정적 탐지(`lib/pqc-scan.cjs`, `scripts/verify-pqc.cjs`) |
| 39, 40 · PQC X.509·채널 바인딩·MTU | [IETF RFC 9266 (Channel Bindings for TLS 1.3 `tls-exporter`)](https://www.rfc-editor.org/info/rfc9266) · [`draft-ietf-uta-pqc-app`](https://datatracker.ietf.org/doc/draft-ietf-uta-pqc-app/) | 루프백 TLS 1.3의 `ML-DSA-65` X.509(`RFC 9881`) + `X25519MLKEM768` + 양측 `tls-exporter` 32 B 대조·MTU 단편화 진단 및 `RFC 5929` `tls-server-end-point` 병용 경고(`scripts/verify-pqc.cjs`, `lib/pqc-scan.cjs`) |
| 30, 39, 42, 46 · OpenSSL 2026 공지 | [OpenSSL 3.5 Vulnerabilities (`CVE-2026-2673`·`34182`·`88823`·`35190`)](https://openssl-library.org/news/vulnerabilities-3.5/) · [OpenSSL SecAdv 2026-11-10](https://openssl-library.org/news/secadv/20261110.txt) · [OpenSSL SecAdv 2026-12-01 (`CVE-2026-120665`)](https://openssl-library.org/news/secadv/20261201.txt) · [KISA KNVD OpenSSL 2026-12-02](https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6b0fcbadfb29608ce113ce04) | 5종 OpenSSL 2026 공지 버전 대조(`lib/pqc-runtime-evidence.cjs`), `DEFAULT` 튜플 평탄화 PQC 다운그레이드(`CVE-2026-2673`) 및 `AES-GCM-SIV` 빈/다중 AAD 초기화(`CVE-2026-88823`) 정적 탐지(`lib/pqc-scan.cjs`) |
| 30, 36 · Node.js·PostgreSQL 2026 KNVD | [Node.js Oct 2026 Security Releases](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases) · [Node.js Nov 2026 Security Releases](https://nodejs.org/en/blog/vulnerability/november-2026-security-releases) · [KISA KNVD Node.js 2026-11-12](https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6af58766a124d35fb9f3d21f) · [KISA KNVD PostgreSQL 2026-11-17](https://knvd.krcert.or.kr/info/vuln/notice/detail?id=6afbef23fb29608ce1131e77) | Node.js `22.23.5`/`24.22.3`/`26.13.1` 패치 하한(`lib/advisories.cjs`, `lib/pqc-runtime-evidence.cjs`), 전각·8진/16진 비정규 IPv4 및 NUL 호스트명 검증 우회(`CVE-2026-105483`/`106069`/`105482`) 정적 탐지(`lib/js-scan.cjs`) 및 PostgreSQL `CVE-2026-6460`/`116317`/`116318` 공지 기준일(`advisoryBaselineAsOf`) |

## ML-KEM 구현과 독립 검증 자료

- **이번 구현에 사용한 자료**. NIST 예제에서 ML-KEM-512·768·1024의 정상 역캡슐화와 암묵적 거부 사례를 뽑았습니다. Node.js가 원본 확장 개인키를 받을 수 있도록 RFC 9935 §6의 `expandedKey` 형식으로 인코딩합니다. 시험 식별자, 원본 해시, 이용 조건은 픽스처에 기록했습니다. [NIST 공식 벡터](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203) · [RFC 9935 §6](https://www.rfc-editor.org/rfc/rfc9935.html#section-6) · [선정한 사례](../test/fixtures/mlkem-acvp/README.md)
- **ML-KEM 교차 검증**. C2SP/CCTV의 확장키로 역캡슐화를, Wycheproof의 최종 FIPS 203 시드로 공개키 생성을 대조합니다. CI에서는 별도로 고정한 C 구현 `mlkem-native`를 빌드해 Node.js 결과를 비교합니다. [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/b88c4b206254ac543df240097e0f1fcc6a664821/ML-KEM) · [Wycheproof](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1) · [mlkem-native](https://github.com/pq-code-package/mlkem-native/tree/4455f8d4f6a128afd1d19e2e9e66993f450bde03)
- **하이브리드 KEM 연구**. X-Wing 논문은 X25519와 ML-KEM-768의 결합 방법과 보안 분석을 제공합니다. 검증기는 초안 11판의 결합 순서와 도메인 구분자를 적용해 저자가 공개한 키 생성·역캡슐화 결과와 대조합니다. [X-Wing 논문](https://eprint.iacr.org/2024/039) · [초안 11판 부록 C](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#appendix-C)
- **취약점 적용 범위**. KISA KNVD에서 CVE를 확인한 뒤 제품·영향 버전·수정 버전은 공급자 공지와 대조합니다. CVE-2026-35190은 OpenSSL의 특정 TLS 1.3 및 Suite B 설정과 관련됩니다. CVE-2026-54291의 해당 드라이버는 Java pgJDBC이며 수정판은 42.7.12입니다. [KISA KNVD](https://knvd.krcert.or.kr/info/cve) · [OpenSSL 공지](https://openssl-library.org/news/vulnerabilities-3.5/#CVE-2026-35190) · [pgJDBC 공지](https://www.postgresql.org/about/news/postgresql-jdbc-42712-security-release-3340/)

## v0.9.0 포스트퀀텀 암호(PQC) 표준·규격 및 보안 근거

| 적용 범위 | 공개 출처 | 적용 요지 |
| --- | --- | --- |
| 39–46, 50, 55 | [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/publications/detail/fips/203/final) · [FIPS 204 (ML-DSA)](https://csrc.nist.gov/publications/detail/fips/204/final) · [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/publications/detail/fips/205/final) | 확정 PQC 알고리즘 규격, 바이트 크기, Pure 모드(`null`), `context` 도메인 분리(<=255 B), 암묵적 거부 및 시드 전용 키 인코딩(`lib/pqc-scan.cjs`, `scripts/verify-pqc.cjs`). 50번은 FIPS 203/204의 최상위 파라미터셋(ML-KEM-1024·ML-DSA-87) 크기를, 55번은 FIPS 205의 192s·256s 서명 크기(16,224 B·29,792 B)를 같은 출처에서 쓴다 |
| 41, 44 | [NIST SP 800-227 (Recommendations for KEMs)](https://csrc.nist.gov/publications/detail/sp/800-227/final) | IND-CCA 보존 하이브리드 KEM 컴바이너(`ct`·`ek`·`domain_sep` 바인딩), 키 확인(AEAD) 및 중간 비밀 파기(`Buffer.fill(0)`) |
| 46 | [NIST IR 8547 Final (2026-10-27)](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) · [NIST CSWP 39 (Crypto Agility)](https://csrc.nist.gov/publications/detail/cswp/39/final) | 양자 취약 공개키 2030년 폐지 예고·2035년 금지, TLS 하이브리드 우선 전환 및 CBOM·암호 민첩성 설계 기준 |
| 39–40, 43 | [IETF RFC 9954](https://www.rfc-editor.org/info/rfc9954) · [RFC 10024](https://www.rfc-editor.org/info/rfc10024) · [RFC 9881](https://www.rfc-editor.org/info/rfc9881) · [RFC 9935](https://www.rfc-editor.org/info/rfc9935) · [RFC 9964](https://www.rfc-editor.org/info/rfc9964) · [RFC 10073](https://www.rfc-editor.org/info/rfc10073) | TLS 1.3 하이브리드 그룹(`X25519MLKEM768`·`SecP256r1MLKEM768`·`SecP384r1MLKEM1024`), ML-DSA/ML-KEM/복합 X.509 식별자 및 JOSE/COSE `AKP` PQ-JWT 규격 |
| 39, 41, 43, 45 | [Node.js Crypto API](https://nodejs.org/api/crypto.html) · [Node.js TLS API](https://nodejs.org/api/tls.html) · [v24.7.0](https://nodejs.org/en/blog/release/v24.7.0) · [v24.8.0](https://nodejs.org/en/blog/release/v24.8.0) | 네이티브 `encapsulate`/`decapsulate`, `raw-seed`/`raw-public`(`asymmetricKeyType`), `sign(null, { context })`, `ecdhCurve` 및 `socket.getEphemeralKeyInfo()` 검증 기준 |
| 39, 42, 46 | [PostgreSQL SSL Configuration (`ssl_groups`)](https://www.postgresql.org/docs/current/runtime-config-connection.html) · [pgcrypto 문서](https://www.postgresql.org/docs/current/pgcrypto.html) · [CVE-2026-2005 분석](https://www.zeroday.cloud/blog/postgresql-cve-2026-2005-deep-dive) | PostgreSQL 18/19 `ssl_groups`·`ssl_tls13_ciphers`, `pgcrypto` 배제 근거, TOAST `STORAGE EXTERNAL` 및 B-tree 2,704 B 우회 코어 `sha256(bytea)` 인덱스 |
| 40 | [pgJDBC 42.7.12 Security Release (`CVE-2026-54291`)](https://www.postgresql.org/about/news/postgresql-jdbc-42712-security-release-3340/) · [Amazon RDS for PostgreSQL PQC 발표](https://aws.amazon.com/about-aws/whats-new/2026/09/postgresql-post-quantum-tls-key-exchange/) | `SCRAM-SHA-256-PLUS` 채널 바인딩과 Ed25519/ML-DSA 서버 인증서의 호환성 함정 및 DB 프록시(PgBouncer·Cloud SQL Auth Proxy `v2.15.2+`·RDS Proxy) 양쪽 홉 점검 |
| 44 | [AWS KMS ML-KEM GA (2026-10)](https://aws.amazon.com/about-aws/whats-new/2026/10/kms-ml-kem-post-quantum/) · [Encapsulate API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Encapsulate.html) · [Decapsulate API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decapsulate.html) | 공식 파라미터(`EncapsulationAlgorithm: 'ML_KEM'`, `SharedSecretCiphertextBlob`) 및 FIPS 203 암묵적 거부(Implicit Rejection) 대응 AEAD 키 확인 |
| 46 | [OpenSSL FIPS Provider 3.5.9 (CMVP #5586)](https://openssl-corporation.org/blog/fips-provider-3-5-9-validated-post-quantum-included.html) · [CMVP #5586 Security Policy PDF](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf) · [OpenSSL 3.5 Releases](https://github.com/openssl/openssl/releases) · [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) | FIPS 140-3 검증 모듈(3.5.9 `#5586`)과 OpenSSL 3.5.10 패치 경계 구분 및 ACVP JSON 벡터 검증 하네스 |
| 46 | [국가사이버안보센터(NCSC)](https://www.ncsc.go.kr/) · [양자내성암호 전환 포털](https://www.pqcmp.kr/) · [KpqC 연구단](https://www.kpqc.or.kr/) | 대한민국 국정원·국보연 전환 가이드북 초안(핵심 시스템 2031년·2036년 고전 공개키 단독 금지) 및 KpqC 4종(`SMAUG-T`·`NTRU+`·`HAETAE`·`AIMer`) 암호 민첩성 수용 기준 |

## v0.8.0 검증 설계 근거

| 적용 범위 | 공개 출처 | 시험에 적용한 점 |
|---|---|---|
| 36 · JS·TS 비교 | [Regan 외, Continuous Memory Machines, arXiv:2610.07907v1](https://arxiv.org/abs/2610.07907v1) · [SakanaAI 평가 코드, 2bdb6a4](https://github.com/SakanaAI/continuous-memory-machines/blob/2bdb6a4d9720aa5014cdb13fc9edcea701952fc7/analysis/README.md#L41-L48) | 논문은 학습 범위 밖의 입력 길이에서도 같은 과제를 평가한다. 플러그인에서는 기존 예제와 별도로 정한 표기 변형의 결과를 나눠 보고한다. |
| 36 · 회귀 추적 | [SakanaAI, Differentiable Plastic Recurrent Neural Networks, bbd20a0](https://github.com/SakanaAI/plastic-rnns/blob/bbd20a0cefab40398e27b8118ecd2ed92d5729c0/analysis/sequential_split_mnist/evaluate_transfer_metrics.py#L225-L269) | 같은 사례를 전후에 다시 평가하는 방식을 차용해 구버전과 현 버전의 판정 변화를 예제별로 대조한다. |
| 19, 26 · 연결 풀 재사용 | [Eon Systems, How the Eon Team Produced a Virtual Embodied Fly](https://eon.systems/updates/embodied-brain-emulation) | 한 동작의 결과를 다음 관찰에 반영하는 실험 구성에서 착안했다. 한 테넌트가 커밋한 뒤 다른 테넌트가 같은 연결을 받았을 때 시작 문맥과 실제 행을 확인한다. PostgreSQL 정책의 검증 근거는 아래의 pgTAP와 합성 데이터 시험이다. |

## v0.7.0 검증 설계 근거

| 통제 | 공개 출처 | 적용 범위 |
| --- | --- | --- |
| 19, 26 | [Qapla, Mehta 외, USENIX Security 2017](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/mehta) | 사용자와 행에 따른 접근 정책이 배경이다. 합성 시험에서는 테넌트별 기대 결과를 먼저 정하고 실제 조회·쓰기 결과와 대조한다. |
| 24 | [Precise Interprocedural Dataflow Analysis via Graph Reachability, Reps 외, POPL 1995](https://doi.org/10.1145/199448.199462) | 함수 간 흐름 분석 연구를 배경으로 로컬 래퍼 한 단계의 SQL 본문·바인딩 인자 위치를 예제에서 검증한다. |
| 19, 26 | [pgTAP](https://github.com/theory/pgtap) | PostgreSQL의 테스트 계획과 단언으로 테넌트 전환 전후의 접근 결과를 확인한다. |
| 30 | [OSV-Scanner](https://github.com/google/osv-scanner) | 잠금 파일별 스캔 결과와 종료 상태를 함께 사용해 검사 완료·실패·권고 발견을 구분한다. |
| 24 | [typescript-eslint](https://github.com/typescript-eslint/typescript-eslint) | 개발용 typescript-estree의 구문 트리에서 타입 표기를 제외하고 JS·TS 예제의 동등성을 확인한다. |
| 30 | [PostgreSQL, CVE-2026-6477](https://www.postgresql.org/support/security/CVE-2026-6477/) · [KNVD 기록](https://knvd.krcert.or.kr/info/cve/detail?id=CVE-2026-6477) | 배포본에 연결된 네이티브 libpq와 대형 객체 API가 판단 대상이다. 배포판의 패치 근거를 함께 확인한다. |

## 논문 (Papers)

| 적용 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01, 04–06 | [The Essence of Command Injection Attacks in Web Applications (Su & Wassermann, POPL 2006)](https://doi.org/10.1145/1111037.1111070) | 사용자 입력이 SQL 구문 구조를 바꾸지 못하도록 본문과 값을 엄격히 분리하는 형식적 근거 |
| 23–26 | [Obfuscating Code Vulnerabilities against Static Analysis in JavaScript Code (arXiv:2604.01131)](https://arxiv.org/abs/2604.01131) | JavaScript 정적 패턴 검사 단독의 한계와 데이터 흐름·회귀·실 DB 통합 검증 병행 근거 |
| 01, 23, 31–38 | [Trojan Source: Invisible Vulnerabilities (Boucher & Anderson, USENIX Security 2023)](https://www.usenix.org/conference/usenixsecurity23/presentation/boucher) | 양방향(Bidi) 유니코드 제어 문자를 이용한 시각·논리 순서 괴리 탐지(`lib/unicode.cjs`, `test/integrity.test.cjs`) |
| 01, 23, 31–38 | [Bad Characters: Imperceptible NLP Attacks (Boucher et al., IEEE S&P 2022, arXiv:2106.09898)](https://arxiv.org/abs/2106.09898) | 불가시 `Default_Ignorable` 문자를 삽입한 키워드·패턴 우회 방어(`lib/unicode.cjs`, `lib/controls.cjs`) |
| 복구·저널 | [All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications (Pillai et al., OSDI 2014)](https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai) | `.node-pg-defense/` 백업(`.bak`) 파일 및 POSIX 부모·스테이징 디렉터리 `fsync` 순서 설계(`lib/workspace.cjs`) |
| 25–26 | [Understanding and Detecting SQL Function Bugs: Using Simple Boundary Arguments (Fu et al., EuroSys 2025)](https://doi.org/10.1145/3689031.3696064) | 빈 문자열·역슬래시·결합 유니코드·경계값 입력을 이용한 일회용 PostgreSQL 17 동치 검증(`scripts/verify-postgres.cjs`) |
| 25–26 | [Data Generation for Testing and Grading SQL Queries (XData, arXiv:1411.6704)](https://arxiv.org/abs/1411.6704) | 단일·다중 조건(`AND`) 및 경계 데이터셋 기반 SQL 의미 동치·주입 차단 대조 설계(`scripts/verify-postgres.cjs`) |
| 공급망·무결성 | [Beyond Prompt Injection: The Tool Update Gap in LLM Agent Security (Kan et al., arXiv:2611.01976)](https://arxiv.org/abs/2611.01976) | 내장 파서(`vendor/acorn.cjs`) SHA-256 고정 대조를 통한 테스트 시점(`node --test`) 도구 변조 검증(`test/integrity.test.cjs`) |
| CLI·에이전트 | [Control-Flow Integrity for Agent Skills (SkillCFI, arXiv:2611.24185)](https://arxiv.org/abs/2611.24185) | 오류·거절 응답에 결정적·내용 비노출 `nextLegalSteps` 복구 안내를 제공해 에이전트 복구력을 높이는 패턴(`scripts/pg-defense.cjs`) |
| 스킬·보안 | [Who Is Prompt-Injecting Coding Agents? Hidden AI-Directed Text on GitHub (Nakibly & Babo, arXiv:2611.28763)](https://arxiv.org/abs/2611.28763) | 대상 저장소의 주석·README·숨김 텍스트를 비신뢰 데이터로 격리하는 스킬 경계 지침(`skills/node-pg-defense/SKILL.md`) |
| 스킬·보안 | [When Skills Lie: Hidden-Comment Injection in LLM Agents (Wang et al., arXiv:2602.10498)](https://arxiv.org/abs/2602.10498) | 숨김 주석·비표시 문자를 통한 에이전트 지시 가로채기 위험과 원시 바이트 확인 지침(`skills/node-pg-defense/SKILL.md`) |
| 스킬·보안 | [Defending Against Indirect Prompt Injection Attacks With Spotlighting (Hines et al., arXiv:2403.14720)](https://arxiv.org/abs/2403.14720) | 비신뢰 저장소 데이터와 실행 지시 간 경계 분리 원칙(`skills/node-pg-defense/SKILL.md`) |
| 스킬·보안 | [The Attacker Moves Second (Nasr et al., arXiv:2510.09023)](https://arxiv.org/abs/2510.09023) | 프롬프트 지침은 위생 보조 수단이며 최종 쓰기 안전은 결정적 엔진 경계에 둔다는 한계 명시(`SECURITY.md`, `SKILL.md`) |

## 공개 프로젝트 및 표준 저장소 (Projects)

| 적용 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01–38 | [OWASP Application Security Verification Standard (ASVS)](https://github.com/OWASP/ASVS) | 데이터 검증, 매개변수화 쿼리, 전송 보안, 접근 통제, 오류 처리·감사 로그 검증 기준 |
| 01–02, 15, 36 | [node-postgres (`brianc/node-postgres`)](https://github.com/brianc/node-postgres) | `pg.Pool`·`pg.Client` 위치 매개변수 `$1` 바인딩, 트랜잭션 생명주기 및 SSL 연결 옵션. `packages/pg-connection-string/index.js`·`packages/pg/lib/connection-parameters.js`에서 연결 URI 쿼리 키·값의 대소문자 구분 비교, `ssl=0`·`ssl=no-verify`, `sslmode`·`sslcert`·`sslkey`·`sslrootcert`의 TLS 객체 대체, `sslnegotiation=direct`, 연결 문자열 병합, `PGSSLMODE`의 대소문자 구분 `switch`와 기본값 `ssl=false` 의미 대조(`lib/js-scan.cjs`, `lib/config-scan.cjs`; 코드 복사 없음) |
| 03, 30, 36–37 | [PgBouncer (`pgbouncer/pgbouncer`)](https://github.com/pgbouncer/pgbouncer) | 트랜잭션 풀링 모드 제약, TLS/SCRAM 인증 설정(`pgbouncer.ini`) 및 패치 기준 |
| 04, 06 | [Postgres.js (`porsager/postgres`)](https://github.com/porsager/postgres) | 태그 템플릿 기본 바인딩과 `sql.unsafe()` 비안전 원시 SQL 경계 식별(`lib/controls.cjs`, `lib/js-scan.cjs`) |
| 04, 06 | [Slonik (`gajus/slonik`)](https://github.com/gajus/slonik) | `sql.type` 타입 쿼리와 `sql.unsafe` 원시 SQL 경계 식별(`lib/controls.cjs`, `lib/js-scan.cjs`) |
| 04, 06 | [Kysely (`kysely-org/kysely`)](https://github.com/kysely-org/kysely) | 타입 안전 쿼리 빌더 및 `sql.raw` 원시 SQL 탈출구 경계 식별 |
| 04, 06, 10, 30 | [Drizzle ORM (`drizzle-team/drizzle-orm`)](https://github.com/drizzle-team/drizzle-orm) | `sql.raw`·`sql.identifier` 경계 및 `CVE-2026-39356` 수정 하한 대조(`lib/advisories.cjs`) |
| 04, 06, 30 | [pg-promise (`vitaly-t/pg-promise`)](https://github.com/vitaly-t/pg-promise) | `:raw`/`:value`·음수 치환(`CVE-2025-29744`) 경계 및 `11.5.5` 수정 하한 대조 |
| 06, 30 | [node-pg-format (`datalanche/node-pg-format`, archived)](https://github.com/datalanche/node-pg-format) | 2022년 아카이브된 미유지보수 패키지 주의 및 `%s` 비인용 포맷 경계 점검 |
| 16, 32 | [pgspot (`timescale/pgspot`)](https://github.com/timescale/pgspot) | `SECURITY DEFINER` 함수의 `SET search_path` 누락(`PS003`) 등 PostgreSQL SQL 정적 보안 규칙 개념 참고 |
| 16, 19, 32 | [Splinter (`supabase/splinter`)](https://github.com/supabase/splinter) | 항상 참 RLS 정책(`rls_policy_always_true`), `security_invoker` 없는 뷰(`0010`), `function_search_path_mutable`(`0011`), `extension_in_public`(`0014`) 규칙 개념 참고 |
| 22 | [SafeQL (`ts-safeql/safeql`)](https://github.com/ts-safeql/safeql) | 실제 PostgreSQL 스키마 대비 원시 SQL 열·타입 정적 검증 모델 |
| 24, 36 | [CodeQL (`github/codeql`)](https://github.com/github/codeql) | JavaScript SQL 인젝션 및 TLS 인증서 검증 비활성(`rejectUnauthorized: false`) 탐지 규칙 기준 |
| 24, 36 | [Semgrep Rules (`semgrep/semgrep-rules`)](https://github.com/semgrep/semgrep-rules) | Node.js SQL 원시 호출 및 `NODE_TLS_REJECT_UNAUTHORIZED` 탐지 패턴 기준 |
| 28 | [pgAudit (`pgaudit/pgaudit`)](https://github.com/pgaudit/pgaudit) | PostgreSQL 세션·객체 단위 감사 로그 수집 및 검토 범위 기준 |
| 복구·저널 | [ALICE (`madthanu/alice`)](https://github.com/madthanu/alice) | 중단된 파일 연산과 디렉터리 항목 내구성 순서의 개념적 참고(코드 복사·의존성 없음) |
| 25–26 | [SQLancer (`sqlancer/sqlancer`)](https://github.com/sqlancer/sqlancer) | 변환 전후 쿼리 결과 집합과 주입 차단 동치 대조 오라클 개념 참고(코드 복사·의존성 없음) |
| 검증·이식성 | [openai/math (`openai/math`)](https://github.com/openai/math) | 정확한 배포 트리 소속 검증, 벤더 파일 해시 대조 및 타 CWD 이식성 실행 시험 패턴(`test/integrity.test.cjs`) |
| 보고서·범위 | [Sourcegraph public snapshot (`sourcegraph/sourcegraph-public-snapshot`)](https://github.com/sourcegraph/sourcegraph-public-snapshot) · [Zoekt (`sourcegraph/zoekt`)](https://github.com/sourcegraph/zoekt) | “검사 후 미발견”과 “건너뜀”을 구분하는 `skipped` 사유 코드(`reasonCode`, `skippedByReason`) 구조 참고 |
| 복구·감사·CI | [Shirudo (`shirudo-dev/shirudo`, BSD-2-Clause, commit `dbdb125e`)](https://github.com/shirudo-dev/shirudo) | 크래시 안전 append-only 로그 꼬리 복구(`util/io.c` `append_line`/`last_line_end` → `lib/workspace.cjs`), 5요소 적대적 보안 감사 규약(`.agents/skills/security-audit/` → `docs/security-audit-protocol.md`, `SKILL.md`), 기계적 양방향 문서↔코드 일치 게이트(`.github/scripts/check-docs.sh` → `scripts/check-doc-parity.cjs`) 개념 참고(eBPF/커널·Java SQLi 정규식은 비채택, 코드 복사·의존성 없음) |
| CI 위생 | [rhysd/actionlint (`rhysd/actionlint`)](https://github.com/rhysd/actionlint) | CI 전용(SHA-256 검증 `v1.7.12` 바이너리) GitHub Actions 워크플로 구문·표현식 정적 검사 |
| CI 보안 | [zizmorcore/zizmor (`zizmorcore/zizmor`)](https://github.com/zizmorcore/zizmor) | CI 전용(고정 `1.32.0`) GitHub Actions 워크플로 정적 보안 감사(`zizmor --offline`) |
| 18–19 | [pgrls (`pgrls/pgrls`, MIT)](https://github.com/pgrls/pgrls) | RLS 정책의 `OR true` 분기(`SEC011`, 이 도구는 최상위 분기만 검사), `auth.uid()`·`auth.role()`·`auth.jwt()`·`current_setting(name, true)`의 `IS NULL` 분기(`SEC004`), 테이블 대상 `ALTER DEFAULT PRIVILEGES ... TO PUBLIC`(`SEC044`) 규칙 개념 참고(`lib/sql-scan.cjs`). `OR 1=1`·`OR '1'='1'`은 이 도구의 자체 확장이며, 규칙 번호만 인용하고 코드·문구는 복사하지 않음 |
| 18, 28, 36 | [dev-sec postgres-baseline (`dev-sec/postgres-baseline`, Apache-2.0)](https://github.com/dev-sec/postgres-baseline) | `postgres-12`(강한 TLS 암호군), `postgres-16`(로그 기능 활성화), `postgres-17`(PUBLIC 대상 권한 부여 금지), `postgres-18`(GRANT OPTION 부여 금지) 점검 개념 참고(`lib/config-scan.cjs`, `lib/sql-scan.cjs`; 테이블 권한 점검을 SQL 파일의 GRANT 검토 신호로 넓힌 것은 자체 확장, 코드 복사 없음) |
| 28, 35–36 | [pgdsat (`HexaCluster/pgdsat`, GPL-3.0)](https://github.com/HexaCluster/pgdsat) | 점검 번호만 인용: 2.4(서비스 파일 비밀번호), 3.1.16–3.1.18(`debug_print_parse`·`debug_print_rewritten`·`debug_print_plan`), 3.1.20·3.1.21(`log_connections`·`log_disconnections`), 6.10(약한 TLS 암호군) — `lib/config-scan.cjs` 설정 점검 범위 대조(GPL-3.0 문구·코드 복사 없음) |
| 36 | [OpenSSL `ssl/ssl_ciph.c` (`openssl/openssl`, `openssl-4.0`)](https://github.com/openssl/openssl/blob/openssl-4.0/ssl/ssl_ciph.c) | 암호 문자열 구분자 `ITEM_SEP`(`:`·`;`·`,`·공백)와 이름 비교 방식(`openssl-3.0`·`openssl-3.5`·`openssl-3.6` 분기는 `strncmp`로 대소문자 구분, `openssl-4.0` 분기는 `OPENSSL_strncasecmp`로 대소문자 무시) — `ssl_ciphers` 토큰 분해와 소문자 비교 기준(`lib/config-scan.cjs`) |
| 36 | [BuildKit Dockerfile 파서 (`moby/buildkit`, `frontend/dockerfile/parser/line_parsers.go`)](https://github.com/moby/buildkit/blob/master/frontend/dockerfile/parser/line_parsers.go) | `ENV`의 `name=value` 쌍과 첫 단어에 `=`가 없을 때의 레거시 `ENV name value` 형식(`parseNameVal`), `frontend/dockerfile/shell/lex.go`의 따옴표·역슬래시 처리 — 컨테이너 `PGSSLMODE` 값 판독 기준(`lib/config-scan.cjs`) |

## 규격 · 공식 문서 및 보안 공지 (Standards, Official Documentation & Advisories)

| 적용 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01–16 | [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | 매개변수화 쿼리, 식별자 허용 목록, 패턴 검색 및 최소 권한 방어 지침 |
| 35–37 | [OWASP Database Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html) | DB 전송 암호화, 인증 강화, 자격증명 분리 및 최소 권한 구성 기준 |
| 36 | [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) | TLS 인증서 체인·호스트명 검증 강제 및 검증 비활성 금지 기준 |
| 35 | [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | 소스·컨테이너 설정 내 하드코딩 자격증명 제거 및 시크릿 외부 주입 기준 |
| 01, 23, 31–38 | [Unicode Technical Standard #39: Unicode Security Mechanisms](https://www.unicode.org/reports/tr39/) | 위험 `Default_Ignorable` 및 양방향 제어 코드 포인트 보안 기준(`lib/unicode.cjs`) |
| 01–02 | [PostgreSQL 17 Documentation — 53.2. Message Flow](https://www.postgresql.org/docs/17/protocol-flow.html) | Extended Query 프로토콜(Parse/Bind/Execute)과 서버 측 매개변수 바인딩 |
| 16 | [PostgreSQL 17 Documentation — 41.5. Basic Statements](https://www.postgresql.org/docs/17/plpgsql-statements.html) | PL/pgSQL 동적 SQL의 `format('%I', ...)` 식별자 조합과 `EXECUTE ... USING` 값 분리 |
| 16 | [PostgreSQL 17 Documentation — CREATE FUNCTION](https://www.postgresql.org/docs/17/sql-createfunction.html) | `SECURITY DEFINER` 함수의 `SET search_path` 고정과 `PUBLIC` `EXECUTE` 회수 |
| 18–19 | [PostgreSQL 17 Documentation — 39.5. Rules and Privileges](https://www.postgresql.org/docs/17/rules-privileges.html) | 뷰 소유자 대 호출자 권한 평가 및 RLS 경계 검토 기준 |
| 19–20 | [PostgreSQL 17 Documentation — 5.9. Row Security Policies](https://www.postgresql.org/docs/17/ddl-rowsecurity.html) | RLS `USING`·`WITH CHECK` 정책, 소유자 대상 `FORCE ROW LEVEL SECURITY` 및 `BYPASSRLS` |
| 19 | [PostgreSQL 17 Documentation — 5.12. Table Partitioning](https://www.postgresql.org/docs/17/ddl-partitioning.html) | 선언적 파티션 자식 테이블(`PARTITION OF`) 직접 조회 시 부모 RLS 비대칭 검토 기준 |
| 19 | [PostgreSQL 17 Documentation — 51.11. pg_class](https://www.postgresql.org/docs/17/catalog-pg-class.html) | 테이블 재작성 규칙(`CREATE RULE`, `relhasrules`)이 RLS·조회 의미에 미치는 영향 검토 기준 |
| 19 | [PostgreSQL 17 Documentation — 51.13. pg_constraint](https://www.postgresql.org/docs/17/catalog-pg-constraint.html) | 미검증 `NOT VALID` 제약(`convalidated = false`)을 검증된 불변식으로 오인하지 않도록 하는 검토 기준 |
| 19 | [PostgreSQL 17 Documentation — CREATE VIEW](https://www.postgresql.org/docs/17/sql-createview.html) | RLS 테이블 조회 뷰의 `security_invoker = true` 옵션 적용 기준 |
| 36 | [PostgreSQL 17 Documentation — 18.9. Secure TCP/IP Connections with SSL](https://www.postgresql.org/docs/17/ssl-tcp.html) | 서버 TLS 설정(`ssl`) 및 `verify-full` 인증서·호스트명 검증 기준 |
| 36–37 | [PostgreSQL 17 Documentation — 20.1. The pg_hba.conf File](https://www.postgresql.org/docs/17/auth-pg-hba-conf.html) | `pg_hba.conf` `hostssl` 강제, `trust`/`password`/`md5` 배제 및 CIDR 제한 기준 |
| 37 | [PostgreSQL 17 Documentation — 20.5. Password Authentication](https://www.postgresql.org/docs/17/auth-password.html) | `password_encryption = scram-sha-256` 전환 및 MD5 해시 폐기 기준 |
| 38 | [PostgreSQL 17 Documentation — 47.2. Logical Decoding Concepts](https://www.postgresql.org/docs/17/logicaldecoding-explanation.html) | 논리 복제 슬롯 및 출력 플러그인 권한 경계(`REPLICATION`) |
| 30, 36 | [node-postgres Documentation — SSL](https://node-postgres.com/features/ssl) | `rejectUnauthorized` 검증과 `pg` v9 / `pg-connection-string` v3 `sslmode=verify-full` 명시 기준 |
| 06 | [Knex.js — Raw](https://knexjs.org/guide/raw.html) · [Query Builder](https://knexjs.org/guide/query-builder.html) · [`types/index.d.ts` (`knex/knex`)](https://github.com/knex/knex/blob/master/types/index.d.ts) | `raw`와 `fromRaw`·`whereRaw`·`orWhereRaw`·`andWhereRaw`·`havingRaw`·`orHavingRaw`·`joinRaw`·`groupByRaw`·`orderByRaw`의 SQL 본문·바인딩 인자, 값 `?`·식별자 `??` 위치 바인딩, 생성한 `?` 자리를 이어 붙이는 문서 예시 — 바인딩 없는 동적 본문과 검토 표식의 구분 기준(`lib/js-scan.cjs`, `lib/controls.cjs`) |
| 06 | [pg-promise API — Database](https://vitaly-t.github.io/pg-promise/Database.html) · [formatting](https://vitaly-t.github.io/pg-promise/formatting.html) | `any`·`one`·`none`·`many`·`oneOrNone`·`manyOrNone`·`multi`·`result`의 `(query, values)` 인자와 `$1`·이름 형식 변수, 식별자용 `:name`(`~`) 필터 — 동적 쿼리 본문 판정과 대안 안내(`lib/js-scan.cjs`) |
| 06 | [Sequelize v6 — Raw Queries](https://sequelize.org/docs/v6/core-concepts/raw-queries/) | `replacements`는 Sequelize가 이스케이프해 쿼리 전송 전에 SQL 본문에 넣고 bind 매개변수는 SQL 본문 밖에서 따로 DB에 보낸다는 차이(`lib/controls.cjs` 06번 적용할 일) |
| 30, 38 | [KISA KNVD (사이버 보안 취약점 정보 포털)](https://knvd.krcert.or.kr/info/cve) | PostgreSQL·PgBouncer·Node.js ORM 2025–2026 CVE 교차 확인 기준 |
| 30 | [PostgreSQL: Versioning Policy](https://www.postgresql.org/support/versioning/) | PostgreSQL 메이저·마이너 지원 주기와 배포 서버 패치 버전 대조 기준 |
| 30 | [PostgreSQL 18.7, 17.12, 16.16, 15.20, 14.25, and 19 RC 2 Released! (2026-11-12)](https://www.postgresql.org/about/news/postgresql-187-1712-1616-1520-1425-and-19-rc-2-released-3442/) | PostgreSQL 14 EOL 공지: 14.25가 14 계열의 마지막 릴리스이며 이후 보안·버그 수정이 없음 — `postgres:14` 이하 이미지의 수명 종료 표시 기준(`lib/advisories.cjs`) |
| 30 | [PostgreSQL Security Information — CVE-2024-4317](https://www.postgresql.org/support/security/CVE-2024-4317/) | 마이너 수정판 설치 뒤 클러스터 모든 DB·템플릿에 보정 SQL 실행이 필요한 사례 |
| 06, 30 | [PostgreSQL Security Information — CVE-2025-1094](https://www.postgresql.org/support/security/CVE-2025-1094/) | 유효하지 않은 UTF-8에서 인용 API 이스케이프 누락으로 인한 SQLi(17.3 패치) |
| 30, 38 | [PostgreSQL Security Information — CVE-2025-8714](https://www.postgresql.org/support/security/CVE-2025-8714/) · [CVE-2025-8715](https://www.postgresql.org/support/security/CVE-2025-8715/) · [CVE-2026-18408](https://www.postgresql.org/support/security/CVE-2026-18408/) | 비신뢰 `pg_dump`·객체명 개행·`psql \unrestrict` 우회를 통한 클라이언트 임의 코드 실행(18.6/17.11 패치) |
| 30, 38 | [PostgreSQL Security Information — CVE-2026-6471](https://www.postgresql.org/support/security/CVE-2026-6471/) | 논리 디코딩 플러그인 인가 누락으로 인한 임의 파일 `dlopen` 실행(18.6/17.11 패치) |
| 30 | [PostgreSQL Security Information — CVE-2026-15741](https://www.postgresql.org/support/security/CVE-2026-15741/) | `EXTRACT()` 식 deparse 시 SQL 인젝션(18.6/17.11 패치) |
| 19, 30 | [PostgreSQL Security Information — CVE-2026-120154](https://www.postgresql.org/support/security/CVE-2026-120154/) | `INSERT ... ON CONFLICT DO UPDATE`를 통한 RLS 정책 우회 행 읽기(18.7/17.12/16.16/15.20/14.25 패치) |
| 03, 30, 37 | [NVD — CVE-2026-107350](https://nvd.nist.gov/vuln/detail/CVE-2026-107350) | PgBouncer 1.17.0–1.26.0 SCRAM 인증 우회(1.26.1 패치) |
| 03, 30 | [PgBouncer changelog](https://www.pgbouncer.org/changelog.html) | `1.24.1`·`1.25.1`·`1.25.2`·`1.26.0`·`1.26.1`의 보안 수정 목록과 CVE별 영향 범위 — `1.26.1` 미만 이미지(두 자리 태그는 `1.26` 미만) 표시와 메시지의 CVE별 수정판 기준(`lib/advisories.cjs`) |
| 03, 30 | [NVD — CVE-2025-2291](https://nvd.nist.gov/vuln/detail/CVE-2025-2291) · [CVE-2025-12819](https://nvd.nist.gov/vuln/detail/CVE-2025-12819) · [CVE-2026-6664](https://nvd.nist.gov/vuln/detail/CVE-2026-6664) · [CVE-2026-6665](https://nvd.nist.gov/vuln/detail/CVE-2026-6665) · [CVE-2026-6666](https://nvd.nist.gov/vuln/detail/CVE-2026-6666) · [CVE-2026-6667](https://nvd.nist.gov/vuln/detail/CVE-2026-6667) | PgBouncer `auth_query`의 비밀번호 `VALID UNTIL` 미반영(1.24.1 패치), 미인증 공격자가 시작 메시지의 `search_path`로 인증 중 임의 SQL 실행(특정 설정 조합, 1.25.1 패치), SCRAM 인증 패킷 정수 오버플로·SCRAM 클라이언트 최종 메시지 스택 오버플로·`SQLSTATE` 없는 오류 응답의 NULL 참조·`KILL_CLIENT` 관리 명령 권한 검사 누락(1.25.2 패치) |
| 03, 30 | [NVD — CVE-2026-19888](https://nvd.nist.gov/vuln/detail/CVE-2026-19888) · [CVE-2026-6668](https://nvd.nist.gov/vuln/detail/CVE-2026-6668) · [CVE-2026-6669](https://nvd.nist.gov/vuln/detail/CVE-2026-6669) · [CVE-2026-107348](https://nvd.nist.gov/vuln/detail/CVE-2026-107348) · [CVE-2026-107349](https://nvd.nist.gov/vuln/detail/CVE-2026-107349) | PgBouncer SCRAM 클라이언트 최종 메시지의 nonce 누락 검사(미인증 비정상 종료)·패킷 버퍼 정수 오버플로 무한 루프·서버가 보낸 SCRAM 반복 횟수 무제한(1.26.0 패치), 패킷 버퍼 정수 오버플로 무한 루프(1.21.0–1.26.0, `max_packet_size` 2147483649 이상)·빈 시작 옵션 이름(`-c=`)으로 인한 CPU 점유(1.20.0–1.26.0, `ignore_startup_parameters` 설정 시)(1.26.1 패치) |
| 06, 30 | [NVD — CVE-2025-29744](https://nvd.nist.gov/vuln/detail/CVE-2025-29744) | `pg-promise < 11.5.5` 음수 매개변수 치환 시 `--` 주석 주입 SQL 인젝션 |
| 10, 30 | [NVD — CVE-2026-39356](https://nvd.nist.gov/vuln/detail/CVE-2026-39356) | `drizzle-orm < 0.45.2` / `< 1.0.0-beta.20` `escapeName()` SQL 식별자 인젝션 |
| 13, 30 | [NVD — CVE-2026-30951](https://nvd.nist.gov/vuln/detail/CVE-2026-30951) | `sequelize` v6 `< 6.37.8` JSON/JSONB `::` 캐스트 분할 SQL 인젝션 |
| 10, 13, 30 | [NVD — CVE-2026-34220](https://nvd.nist.gov/vuln/detail/CVE-2026-34220) · [CVE-2026-44680](https://nvd.nist.gov/vuln/detail/CVE-2026-44680) · [CVE-2026-84993](https://nvd.nist.gov/vuln/detail/CVE-2026-84993) | MikroORM/Knex 원시 조각 객체·런타임 제어 식별자·JSON 경로·`orderBy` 방향 SQL 인젝션(`6.6.16`/`7.1.7` 패치) |
| 27 | [NVD — CVE-2026-104872](https://nvd.nist.gov/vuln/detail/CVE-2026-104872) | `@opentelemetry/instrumentation-knex` 등의 DB 사용자명 트레이스 속성 노출 |
| 19 | [NVD — CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) | PostgreSQL/Supabase 앱의 RLS 정책 누락·항상 참 정책으로 인한 비인가 접근 사례 |
| 13, 30 | [GitHub Advisory — GHSA-pv5w-4p9q-p3v2 (CVE-2026-44635)](https://github.com/advisories/GHSA-pv5w-4p9q-p3v2) | `kysely >= 0.26.0, < 0.28.17` `JSONPathBuilder.key()`·`.at()` 경로 구간 메타문자 주입(PostgreSQL은 `->$`·`->>$` 참조만 해당, `0.28.17` 패치) — 13번 `->$` 표식과 패치 하한(`lib/controls.cjs`, `lib/advisories.cjs`) |
| 30 | [GitHub Advisory — GHSA-wmrf-hv6w-mr66 (CVE-2026-32763)](https://github.com/advisories/GHSA-wmrf-hv6w-mr66) · [GHSA-fr9j-6mvq-frcv (CVE-2026-33442)](https://github.com/advisories/GHSA-fr9j-6mvq-frcv) · [GHSA-8cpq-38p9-67gx (CVE-2026-33468)](https://github.com/advisories/GHSA-8cpq-38p9-67gx) | 나머지 2026년 Kysely SQL 인젝션은 MySQL·SQLite(CVE-2026-32763, PostgreSQL 영향 없음)와 MySQL(CVE-2026-33442·CVE-2026-33468)에만 해당하고 `0.28.12`·`0.28.14`에서 수정됨 — 메시지의 PostgreSQL 영향 범위 근거(`lib/advisories.cjs`) |
| 30 | [GitHub Advisory — GHSA-2rp8-mm9q-fp49 (CVE-2026-73651)](https://github.com/advisories/GHSA-2rp8-mm9q-fp49) | `typeorm < 0.3.31`·`>= 1.0.0, < 1.1.0` `migration:generate`가 PostgreSQL 열 `DEFAULT`·`COMMENT`·`CHECK`와 뷰 정의를 템플릿 리터럴로 복사해 생기는 코드 인젝션(SQL 인젝션 아님) — 패치 하한, 이 도구는 1.0.0 사전 릴리스도 표시(`lib/advisories.cjs`) |
| 06, 30 | [GitHub Advisory — GHSA-wrh9-cjv3-2hpw (CVE-2023-25813)](https://github.com/advisories/GHSA-wrh9-cjv3-2hpw) · [GHSA-f598-mfpv-gmfx (CVE-2023-22578)](https://github.com/advisories/GHSA-f598-mfpv-gmfx) · [GHSA-vqfx-gj96-3w95 (CVE-2023-22579)](https://github.com/advisories/GHSA-vqfx-gj96-3w95) | `sequelize`의 `replacements` SQL 인젝션(`< 6.19.1`), 괄호가 든 `attributes` 문자열을 그대로 SQL에 쓰는 원시 속성(`< 6.29.0`), 잘못된 `where` 값을 오류 없이 무시하는 `getWhereConditions` 폴스루(`< 6.28.1`) — v5 이하는 수정판이 없어 모두 표시하고, 06번 적용할 일의 bind 권고 근거(`lib/advisories.cjs`, `lib/controls.cjs`) |
| 30 | [GitHub Advisory — GHSA-gwhv-j974-6fxm (CVE-2026-34220)](https://github.com/advisories/GHSA-gwhv-j974-6fxm) · [GHSA-cfw5-68c4-ffqp (CVE-2026-44680)](https://github.com/advisories/GHSA-cfw5-68c4-ffqp) | 패키지별 영향 범위: `@mikro-orm/core < 6.6.10`·`>= 7.0.0-dev.0, < 7.0.6`(CVE-2026-34220), `@mikro-orm/knex <= 6.6.13`·`@mikro-orm/sql <= 7.0.13`(CVE-2026-44680) — v5 이하도 범위에 들고 `@mikro-orm/postgresql`을 나열한 공지는 없음(`lib/advisories.cjs`) |
| 31 | [PostgreSQL 17 Documentation — COPY](https://www.postgresql.org/docs/17/sql-copy.html) | `COPY ... PROGRAM` 및 서버 파일 경로 접근 제한과 `FROM STDIN` 대안 |
| 32 | [PostgreSQL 17 Documentation — F.11. dblink](https://www.postgresql.org/docs/17/dblink.html) | 서버 밖 외부 DB 연결 확장, `dblink_connect_u` 및 `PUBLIC` 사용자 매핑 위험 통제 |
| 17, 33 | [PostgreSQL 17 Documentation — 21.2. Role Attributes](https://www.postgresql.org/docs/17/role-attributes.html) | `SUPERUSER`·`BYPASSRLS`·`CREATEROLE`·`REPLICATION`·`VALID UNTIL` 역할 속성 점검 |
| 18, 33 | [PostgreSQL 17 Documentation — 21.5. Predefined Roles](https://www.postgresql.org/docs/17/predefined-roles.html) | `pg_read/write_server_files`·`pg_execute_server_program`·`pg_read/write_all_data` 권한 범위 |
| 34 | [PostgreSQL 17 Documentation — ALTER SYSTEM](https://www.postgresql.org/docs/17/sql-altersystem.html) | `ALTER SYSTEM` 및 `GRANT ... ON PARAMETER` 매개변수 권한 위임 제한 |
| 35 | [PostgreSQL 17 Documentation — CREATE ROLE](https://www.postgresql.org/docs/17/sql-createrole.html) | 비밀번호 리터럴은 평문으로 서버에 전송되고 클라이언트 명령 기록·서버 로그에 남을 수 있으며, 이미 MD5·SCRAM으로 암호화한 문자열은 그대로 저장된다는 설명 — `CREATE`·`ALTER ROLE/USER ... PASSWORD` 리터럴과 검증자 표시 기준(`lib/sql-scan.cjs`) |
| 18 | [PostgreSQL 17 Documentation — GRANT](https://www.postgresql.org/docs/17/sql-grant.html) | `PUBLIC` 대상 부여, `WITH GRANT OPTION`(PUBLIC에는 줄 수 없음), 역할 부여의 `WITH ADMIN OPTION`과 같은 뜻의 `ADMIN TRUE` 및 `INHERIT`·`SET` 옵션 — GRANT 검토 신호 기준(`lib/sql-scan.cjs`) |
| 18 | [PostgreSQL 17 Documentation — ALTER DEFAULT PRIVILEGES](https://www.postgresql.org/docs/17/sql-alterdefaultprivileges.html) | 이후 만들어질 객체에 적용되는 기본 권한과 `... TO PUBLIC` 부여 — 기본 권한 PUBLIC 부여 검토 신호 기준(`lib/sql-scan.cjs`) |
| 16 | [PostgreSQL 17 Documentation — DO](https://www.postgresql.org/docs/17/sql-do.html) | `DO [ LANGUAGE lang_name ] code` 익명 코드 블록 구문 — 16번 DO 블록 표식 기준(`lib/controls.cjs`) |
| 35–36 | [PostgreSQL 17 Documentation — 32.15. Environment Variables](https://www.postgresql.org/docs/17/libpq-envars.html) | `PGPASSWORD`는 `ps`로 환경 변수가 보일 수 있어 보안상 권하지 않고 `PGSSLMODE`는 `sslmode` 연결 매개변수와 같다는 설명 — `package.json` 스크립트의 `PGPASSWORD` 리터럴과 `PGSSLMODE` 값 점검 기준(`lib/config-scan.cjs`, `lib/js-scan.cjs`) |
| 35 | [PostgreSQL 18 Documentation — 32.16. The Password File](https://www.postgresql.org/docs/18/libpq-pgpass.html) | `.pgpass` 항목 형식과 그룹·다른 사용자의 접근을 막는 권한(`chmod 0600`) — 저장소에 커밋된 `.pgpass` 항목 표시 기준(`lib/config-scan.cjs`, `lib/workspace.cjs`) |
| 35 | [PostgreSQL 18 Documentation — 32.17. The Connection Service File](https://www.postgresql.org/docs/18/libpq-pgservice.html) | 사용자별 `~/.pg_service.conf`와 시스템 `pg_service.conf` 서비스 파일의 위치와 연결 매개변수 형식 — 서비스 파일의 `password` 리터럴 표시 기준(`lib/config-scan.cjs`, `lib/workspace.cjs`) |
| 36 | [PostgreSQL 17 Documentation — 32.19. SSL Support](https://www.postgresql.org/docs/17/libpq-ssl.html) | `sslmode`별 보호 수준(`allow`·`prefer`는 도청 방지가 보장되지 않고 중간자 공격을 막지 못함) — 컨테이너 `PGSSLMODE` 약한 모드 표시 기준(`lib/config-scan.cjs`) |
| 36 | [PostgreSQL 18 Documentation — 19.3. Connections and Authentication](https://www.postgresql.org/docs/18/runtime-config-connection.html) | `ssl_min_protocol_version`(`TLSv1`·`TLSv1.1`·`TLSv1.2`·`TLSv1.3`)과 `ssl_ciphers` 기본값 `HIGH:MEDIUM:+3DES:!aNULL` — 서버 TLS 최소 버전·약한 암호군 표시 기준(`lib/config-scan.cjs`) |
| 28 | [PostgreSQL 18 Documentation — 19.8. Error Reporting and Logging](https://www.postgresql.org/docs/18/runtime-config-logging.html) | PostgreSQL 18의 목록형 `log_connections`(기본값인 빈 문자열은 연결 로그를 끄고 `on`·`off` 등 이전 값도 허용)와 `log_disconnections`, 파스 트리·재작성 결과·실행 계획을 로그에 쓰는 `debug_print_parse`·`debug_print_rewritten`·`debug_print_plan` — 서버 로그 설정 표시 기준(`lib/config-scan.cjs`) |
| 36 | [OpenSSL 3.0 — openssl-ciphers](https://docs.openssl.org/3.0/man1/openssl-ciphers/) | 암호 목록 형식(`:` 구분, 쉼표·공백도 허용)과 `!`·`-`·`+` 접두어와 `@` 명령, `aNULL`·`LOW`·`MD5`·`RC4`·`DES` 등 암호 문자열 범주 — `ssl_ciphers` 토큰 해석 기준(`lib/config-scan.cjs`) |
| 릴리스·무결성 | [GitHub Docs: About rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) · [SLSA v1.2 Source requirements](https://slsa.dev/spec/v1.2/source-requirements) | `refs/tags/v*` 불변 릴리스 태그 보호 규칙 및 출처 한계 공시(`SECURITY.md`) |
| 릴리스·재현성 | [SOURCE_DATE_EPOCH specification (Reproducible Builds)](https://reproducible-builds.org/specs/source-date-epoch/) | 타임존 독립적 결정적 릴리스 아카이브 패키징 및 `SHA256SUMS.txt` 검증 기준 |

## v0.13.0 하이브리드 영점·체인 서명·컴바이너·상태 서명·키 묶음 근거

| 적용 범위 | 공개 출처 | 사용 맥락 |
| --- | --- | --- |
| 39 · X25519 영점·저위수 점 | [RFC 10024 (PQ/T Hybrid Key Agreement for TLS 1.3)](https://www.rfc-editor.org/rfc/rfc10024.html) · [RFC 9794 §4·§5 (hybrid terminology)](https://www.rfc-editor.org/rfc/rfc9794.html) · [CVE-2026-102824 / GHSA-w3jg-pjxf-73p4 (russh < 0.63.0 zero-point shared secret)](https://github.com/advisories/GHSA-w3jg-pjxf-73p4) · [RFC 7748 §6.1 (X25519 low-order points)](https://www.rfc-editor.org/rfc/rfc7748#section-6.1) | 고전 성분이 0이면 하이브리드가 ML-KEM 단독으로 조용히 약화되는 경로를 `x25519ZeroPoint` 런타임 검사와 `sslmode=prefer/allow` 재시도 창 경고로 닫는다. |
| 40 · 체인·CA 별칭 | [RFC 9763 (Related Certificates)](https://www.rfc-editor.org/rfc/rfc9763.html) · [RFC 9794 §6 (mixed chains)](https://www.rfc-editor.org/rfc/rfc9794.html) · [node-postgres TLS options (ssl.ca)](https://node-postgres.com/features/ssl) | 잎뿐 아니라 중간·루트 CA 서명 계열을 `signatureChain`으로 보고하고, `ssl.ca` 아닌 별칭 키가 시스템 신뢰로 되돌아가는 함정을 경고한다. |
| 47 · 컴바이너·상태 서명 | [NIST SP 800-227 (KEM combiners)](https://csrc.nist.gov/pubs/sp/800/227/final) · [RFC 9629 §5·§7 (CMS KEMRecipientInfo)](https://www.rfc-editor.org/rfc/rfc9629.html) · [RFC 9802 (HSS/XMSS in X.509)](https://www.rfc-editor.org/rfc/rfc9802.html) · [NIST SP 800-208 (stateful hash-based signatures)](https://csrc.nist.gov/pubs/sp/800/208/final) | 커바이너 입력·도메인 분리 바인딩과 일회용 서명키 index 재사용을 점검 항목으로 명시한다. |
| 48 · PKCS#12·CRL | [RFC 9879 (PBMAC1 in PKCS#12)](https://www.rfc-editor.org/rfc/rfc9879.html) · [RFC 8018 (PBKDF2)](https://www.rfc-editor.org/rfc/rfc8018.html) · [RFC 5280 §5 (CRL profile)](https://www.rfc-editor.org/rfc/rfc5280#section-5) | 키 묶음 MAC과 폐기 응답 서명 계열·nextUpdate를 전환 증적으로 요구한다. |

## v0.12.0·0.12.1 전환 성적서(attestation)와 결함 종류 근거

| 통제 | 인용 출처 | 쓰이는 자리 |
| --- | --- | --- |
| 40, 43 | [RFC 9881 (ML-DSA in X.509)](https://datatracker.ietf.org/doc/rfc9881/) | `certificate-signature` 결함 종류를 ML-DSA-65 인증서로 닫는 루프백의 X.509 프로파일 |
| 39, 40 | [RFC 9266 (tls-exporter)](https://www.rfc-editor.org/rfc/rfc9266.html) | 루프백 TLS 1.3 양 끝의 32 B 내보내기 값 비교 근거 |
| 41 | [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) | HPKE-ML-KEM-768 KAT 사례의 근거(키 캡슐화, TLS 핸드셰이크 아님) |
| 39 | [RFC 8446 Section 5 (Record Payload Protection)](https://www.rfc-editor.org/rfc/rfc8446#section-5) | 키 교환 종류를 TLS 1.3 `TLS_AES_256_GCM_SHA384` 협상으로 닫는 근거 |
