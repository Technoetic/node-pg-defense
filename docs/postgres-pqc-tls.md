# 일회용 PostgreSQL 18+ 실연결 PQC TLS 검증

`scripts/verify-postgres-pqc.cjs`는 PostgreSQL 18 이상(18/19)과 Node.js 클라이언트 사이의 **한 실제 TLS 연결**에서 하이브리드 키 교환, 인증된 인증서 경로, 같은 연결에서 수행한 읽기 전용 SQL 결과를 대조하는 별도 실험용 명령입니다. 기존 `check`, `apply`, `diff` 및 일반 로컬 PostgreSQL SQL 시험을 변경하지 않으며 런타임 의존성을 추가하지 않습니다.

- PostgreSQL 18 이상(18/19)의 기본 `ssl_groups`는 고전 그룹 `X25519:prime256v1`입니다. 새 시험은 설정 파일에 PQC 이름이 있는지 아닌지가 아니라 실제로 협상된 그룹을 관찰합니다.
- 공식 [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)의 `X25519MLKEM768`(기본값) 또는 `--group`으로 지정한 `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`와 TLS 1.3, `TLS_AES_256_GCM_SHA384`를 요구합니다.
- `pg_stat_ssl`은 해당 백엔드 PID의 SSL 사용 여부, TLS 버전, cipher 및 비트 수를 알려 주지만 키 교환 그룹을 알려 주지는 않습니다. 그룹은 **바로 그 PostgreSQL 클라이언트의 실제** `TLSSocket.getEphemeralKeyInfo()`에서 읽습니다. `TLSSocket.isSessionReused()`가 명시적으로 false인 새 핸드셰이크만 통과하며, 재개 세션 또는 확인할 수 없는 상태는 통과시키지 않습니다. 별도의 OpenSSL 테스트 연결에서 얻은 그룹을 SQL 연결에 이식하지 않습니다.

## 실행 조건

실험 전용 PostgreSQL 18 이상(18/19), Node.js 24 이상 및 OpenSSL 3.5 이상, 그리고 신뢰할 수 있는 설치 경로의 `pg@8.23.1`이 필요합니다. 새 데이터베이스에만 사용하세요. 클라이언트 계정과 데이터베이스 이름을 모두 `fixture`로 만들고 임시 비밀번호와 유효한 임시 CA 및 서버 인증서를 설정합니다. 서버 인증서의 DNS SAN은 `npd-pg18-fixture`여야 하며 이 이름을 실제 TLS SNI 및 호스트명 검증에 사용합니다. 루트 CA는 단일 자체 서명 CA PEM 파일이어야 합니다.

가장 간단한 재현 방법은 Docker가 가능한 격리된 테스트 환경에서 다음 저장소 CI 스크립트를 실행하는 것입니다. 공식 PostgreSQL 18.7-trixie 이미지의 OCI digest 및 GitHub Verify 작업의 Node.js 24.24.0을 고정하고, 별도 임시 디렉터리에서 npm lockfile로 고정한 시험용 드라이버를 설치하며, 단기 테스트 CA와 인증서를 생성한 뒤 루프백으로만 공개된 컨테이너들을 순차 실행합니다.

```sh
bash scripts/fixtures/postgres-pqc/docker-matrix.sh
```

별도로 구성한 일회용 fixture에서 단일 연결을 확인할 수도 있습니다. 프로그램은 DB에 변화를 주지 않고 읽기 전용 SQL 한 건만 수행하며, 주소는 `127.0.0.1` 또는 `[::1]`의 명시적 포트로 제한합니다. 실제 운영 DB 또는 프록시에는 이 명령을 사용하지 마세요. 모듈의 직접 호출도 동일한 루프백·fixture 조건을 CA 파일 접근 및 드라이버 로드 이전에 다시 확인합니다.

```sh
node scripts/verify-postgres-pqc.cjs --disposable "postgres://fixture@127.0.0.1:5432/fixture" --ca "/absolute/path/to/ca.crt" --pg-module "/absolute/path/to/node_modules/pg" --group X25519MLKEM768 --json
```

| 옵션 | 의미 |
| --- | --- |
| `--disposable` | 일회용 루프백 DB URL, 계정·DB는 `fixture`, 명시적 포트 필수. 비밀번호·쿼리 옵션·fragment·외부 주소 금지 |
| `--ca` | 신뢰하는 단일 자체 서명 CA 인증서의 절대 경로 |
| `--pg-module` | 신뢰하는 시험용 `pg@8.23.1` 설치 디렉터리의 절대 경로 |
| `--group` | 요구할 RFC 10024 하이브리드 그룹 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`; 기본값 `X25519MLKEM768`, `--probe-classical`과 병용 불가) |
| `--probe-classical` | 음성 대조군에 한해 X25519만 제시. SQL 연결에 성공해도 PQC 판정은 실패 |
| `--json` | 단일 행 JSON 출력. 그 외에는 들여쓰기된 JSON |
| `--help` | 안내 출력 |

비밀번호는 `NPD_FIXTURE_PASSWORD`로만 전달합니다. 보고서에는 계정 정보, 비밀번호, 인증서 PEM, 지문 원문 및 서버가 반환한 임의 문자열을 출력하지 않습니다. 종래 플러그인의 Node.js 22.16.0 최저 지원 요건은 그대로이며 이 별도 시험은 PQC TLS 지원 조건을 충족하지 않는 런타임에서 `unsupported`를 반환합니다.

## 판정과 증거

보고서 스키마는 `node-pg-defense/postgres-pqc-tls/v1`입니다. 성공은 **단일 일회용 DB 연결에 대한 하이브리드 키 교환 + 인증된 TLS + SQL 증거 일치**만 뜻합니다.

| 필드 | 확인 내용 |
| --- | --- |
| `socket` | 실제 TLS 소켓의 승인 여부·TLS 버전·cipher·협상 그룹·세션 재개 여부(`sessionReused`) 및 인증서 증거 |
| `socket.certificate` | SAN 호스트명 확인과 명시적 CA까지의 인증서 경로, 공개키·인증서 서명 계열, 인식된 공개키 알고리즘과 서명 OID, 각 행의 증거 출처(`socket-api` 또는 `supplied-ca-verified`). `pqc-certificate-chain`, `classical-certificate-chain`, `mixed-certificate-chain`, `unknown`으로 별도 표시 |
| `postgres` | 같은 세션의 PostgreSQL 18 이상(18/19) 버전·백엔드 PID와 SQL 표식값 일치·`pg_stat_ssl` 증거 |
| `sameSocket` | SQL 실행 전후에 같은 TLS 소켓이 실제로 유지되었는지 |
| `status` | `pass`(종료 0), `fail`(관찰된 정책 위반), `unmeasured`(필수 증거 미확보), `unsupported`(해당 런타임 또는 드라이버 미지원). 비성공은 종료 1, 잘못된 CLI 옵션은 종료 2 |

`pass`가 나와도 보통 고전 인증서 경로일 수 있습니다. ML-DSA 계열 인증서 경로를 별도 구분하며 TLS CertificateVerify 메시지의 실제 wire 서명 식별자를 직접 캡처한 것은 아닙니다. PostgreSQL 서버의 인증서 검증과 하이브리드 그룹이 관찰된 것 외의 포스트퀀텀 인증·상호운용성·운영망 경로 MTU·PgBouncer 각 구간·FIPS 140-3 인증은 증명하지 않습니다.

### 독립 시험 행렬

| 대상 fixture | 기대 |
| --- | --- |
| X25519MLKEM768 + ECDSA P-384 CA/리프 | KEX/SQL 통과, 고전 인증서 경로로 분류 |
| X25519MLKEM768 + ML-DSA-65 CA/리프 | KEX/SQL 통과, PQC 인증서 경로로 분류 |
| 고전 X25519 전용 서버에 하이브리드만 제시 | 연결 미성립, 비성공. PostgreSQL fixture 서버의 no suitable key share 로그로 원인 별도 대조 |
| 고전 X25519 전용 서버에 음성 대조군 X25519 제시 | TLS/SQL은 실제 성공하지만 하이브리드 그룹 판정은 실패 |
| 다른 CA를 신뢰하도록 지정 | 인증서 경로 거절 |
| 같은 CA 아래 잘못된 SAN | 호스트명 거절 |
| fixture 종료 후 연결 | 증거 미확보, 통과 금지 |

PostgreSQL이 TLS 협상을 중단하면서 Node.js에 구체적인 오류 대신 소켓 종료만 전달되는 경우 클라이언트 보고서는 `unmeasured`로 남깁니다. 이를 임의로 TLS 협상 실패로 추정하지 않습니다. 시험 전용 서버 로그는 별도 대조군의 원인 근거입니다. 오프라인 회귀 시험은 그룹 누락·알 수 없는 그룹·TLS 세션 재개/미확인·인증서 및 동일 세션 증거 누락, 백엔드 불일치·버전·cipher 불일치·외부 접속 옵션을 검증합니다. Docker가 없는 개발 환경에서는 기존 이미지의 digest-검증된 서버 바이너리와 해당 환경의 OpenSSL로 실행한 독립 로컬 시험이 가능하지만, Docker CI 실행 여부와 구분해야 합니다.

검사기가 사전에 정한 양성·음성 대조군을 실제로 구분하는지 시험한다는 방법론에는 [Injection-Recovery Study (arXiv:2506.19990)](https://arxiv.org/abs/2506.19990)를 참고했습니다. 천문학 데이터나 물리 모델을 암호학의 안전성 증거로 사용하지 않습니다.

## 참고 자료

- [PostgreSQL 18 — Connections and Authentication, ssl_groups](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS)
- [PostgreSQL 18 — pg_stat_ssl](https://www.postgresql.org/docs/18/monitoring-stats.html#MONITORING-PG-STAT-SSL-VIEW)
- [Node.js TLS — getEphemeralKeyInfo](https://nodejs.org/api/tls.html#tlssocketgetephemeralkeyinfo)
- [Node.js TLS — isSessionReused](https://nodejs.org/api/tls.html#tlssocketissessionreused)
- [RFC 10024 — PQ/T Hybrid Key Agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [IETF draft-ietf-uta-pqc-app](https://datatracker.ietf.org/doc/draft-ietf-uta-pqc-app/) (진행 중인 Internet-Draft)
- [공식 PostgreSQL 18.7-trixie 이미지 소스](https://github.com/docker-library/postgres/tree/5f4fd2610c1a678ef1bc7ec2962e39f32d895387/18/trixie), OCI index `sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579`. Linux amd64 매니페스트 `sha256:07315615d76e42127d2030b527f049d8a0af49e64f2b6fe6fcde26f9ce4bf786`.
