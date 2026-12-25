# Node PG Defense

<div align="center">
  <a href="https://github.com/Technoetic/node-pg-defense/releases/tag/v0.31.0"><img src="docs/art/badge-release.svg" alt="릴리스 v0.31.0"></a>
  <a href="package.json"><img src="docs/art/badge-node.svg" alt="Node.js 22.16.0 이상"></a>
  <a href="LICENSE"><img src="docs/art/badge-license.svg" alt="MIT 라이선스"></a>
</div>

![SQL 본문은 고정하고 입력값은 PostgreSQL의 $1에 따로 전달하는 예시](docs/art/hero.svg)

**Node.js + PostgreSQL** 프로젝트의 SQL 인젝션 방어를 리팩터링하는 **Antigravity CLI(agy) · Claude Code · Codex** 플러그인입니다. 설치기는 기존 코드에서 단순한 `pg` 조회를 찾아 매개변수 쿼리로 고칩니다. 이어서 에이전트가 프로젝트의 정책과 테스트를 근거로 후속 변경을 적용합니다.

> [!IMPORTANT]
> **12개 분류의 73개 항목**(SQL 방어·권한·TLS·자격증명 + **NIST FIPS 203/204/205 · RFC 10024/9964/9909/9846/10073/10082/10042/9980/9807 · SP 800-227 · PostgreSQL TOAST/B-tree · AWS KMS ML-KEM · 국정원/KpqC 포스트퀀텀 암호(PQC) · 제로 의존성 PQC 실구현 키트(`lib/pqc-kit.cjs`) · ML-KEM 수신자 키쌍 일치·인증 디렉터리(72번) · ML-DSA Hedged-only 서명·결함 주입/사이드채널 경계(73번) · ECMA-424 CycloneDX 1.6 CBOM & diff · 오프라인 검증 계약(`lib/contracts.cjs`: 치환 체인·계층 수렴·예측 vs 실측·근접 밀도 이상) · PgBouncer 1.26.2·Knex·pgvectorscale·anon·Node 2026-12 KNVD 규칙 · 서버 열 이름 프로토타입 오염(`pg` 8.21.0 하한)·PgBouncer `set_config(..., true)` 테넌트 누출·에이전트 다중 쿼리 탈출·Validate-Before-Canonicalize 호스트 검증 규칙**)을 점검하며, 설치기가 직접 고치는 범위는 **01번 ‘SQL 본문과 값 분리’의 일부**입니다. 테넌트 간 접근이나 호스트 인증·감사 로그 보존 기간·KMS/FIPS 운영 정책이 필요한 항목은 보고서에 확인할 근거를 남깁니다. [73개 항목과 확인 방법](docs/controls.md)

[설치](#install) · [코드 예시](#example) · [12개 분류](#coverage) · [미리보기와 복구](#commands) · [검증](#verification) · [ML-DSA 서명 검증](docs/evidence-file-verification.md) · [일회용 승인](docs/evidence-admission.md)

**v0.31.0**은 일회용 PostgreSQL 18의 동일 TLS 소켓에서 실제 협상된 X25519MLKEM768과 새 핸드셰이크 여부, 인증서 경로, SQL 및 pg_stat_ssl 증거를 대조합니다. 고전 인증서와 PQC 인증서 경로·실패·미측정·미지원 상태를 구분합니다. [릴리스 안내](docs/releases/v0.31.0.md) · [시험 및 검증 범위](docs/postgres-pqc-tls.md)

**v0.30.2**는 PQC 인증서의 서명 크기·인증서 크기 추정·실제 경로 MTU 미측정을 구분하고, PostgreSQL·PgBouncer의 불완전한 숫자 이미지 태그를 실행 버전 미확인으로 보고합니다. [릴리스 안내](docs/releases/v0.30.2.md)

**v0.30.1**은 Node.js 26 패치 하한을 26.15.1로 올리고, V1 암호화 레코드의 버전·알고리즘·키 버전을 복호화 전에 확인합니다. [릴리스 안내](docs/releases/v0.30.1.md)

**v0.30.0**부터 외부 시험 결과를 제출한 키와 파일을 확인하고, 같은 요청이 두 번 승인되는 일을 막을 수 있습니다. 검토자가 발급한 번호와 정책 지문을 ML-DSA-65로 서명합니다. 검토자 PC 한 대에서 키를 교체하거나 폐기하면 이전 키로 발급한 미처리 요청도 중단됩니다. 이 기능은 별도로 실행하며 기존 검사 결과와 자동 수정 범위는 유지됩니다.

<a name="install"></a>
<a name="설치하고-적용하기"></a>

## 🚀 설치하고 적용하기

**준비물**은 Node.js 22.16.0 이상, Git, 사용할 호스트의 CLI입니다. 대화형 리팩터링에는 해당 호스트의 로그인 또는 모델 설정이 필요합니다. 플러그인은 분석에 필요한 파서를 포함하며 로컬에서 실행됩니다.

플러그인과 대상 앱을 서로 다른 디렉터리에 둡니다. 아래 명령의 `../my-service`를 **기존 앱의 `package.json`이 있는 폴더**로 바꾸세요.

```sh
git clone --branch v0.31.0 https://github.com/Technoetic/node-pg-defense.git
cd node-pg-defense
```

먼저 [릴리스 서명과 ZIP 출처](docs/release-signing.md)를 확인하세요. 아래 설치 명령은 대상 코드에 변경을 적용합니다. 파일을 바꾸지 않고 후보만 보려면 `node scripts/pg-defense.cjs check --project "../my-service" --json`을 실행하세요.

설치할 때는 사용하는 호스트의 **한 줄**을 실행하세요.

**Antigravity CLI**

```sh
node scripts/install.cjs --host agy --project "../my-service" --start-agent
```

**Claude Code**

```sh
node scripts/install.cjs --host claude --project "../my-service" --start-agent
```

**Codex**

```sh
node scripts/install.cjs --host codex --project "../my-service" --start-agent
```

설치기는 대상 패키지를 확인하고 호스트에 플러그인을 등록합니다. 자동 변환할 파일의 원본을 보관한 뒤 변경을 적용합니다. <kbd>--start-agent</kbd>를 붙이면 대상 폴더에서 호스트의 일반 권한으로 대화가 시작됩니다. 이 옵션을 생략하면 등록과 자동 변환까지 실행합니다.

> [!NOTE]
> **마켓플레이스에서 직접 등록**했다면 대상 앱에서 아래 명령으로 리팩터링을 시작하세요. 로컬 마켓플레이스를 통해 업데이트하려면 설치에 사용한 플러그인 폴더를 보관하세요.

<details>
<summary><strong>이미 설치한 호스트에서 다시 호출하기</strong></summary>

| 호스트 | 대상 프로젝트에서 호출 |
| --- | --- |
| agy | `/node-pg-defense` 또는 설치된 스킬 이름으로 요청 |
| Claude Code | `/node-pg-defense:node-pg-defense` |
| Codex | `$node-pg-defense:node-pg-defense` |

“이 프로젝트의 73개 항목을 검토하고, 기존 테스트로 확인할 수 있는 변경을 적용해 줘. 운영 증거가 필요한 항목은 따로 표시해 줘”라고 요청할 수 있습니다.

</details>

<a name="example"></a>
<a name="바뀌는-코드"></a>

## 🧩 바뀌는 코드

**시연용 예시.** 공식 `pg` 패키지에서 이 파일이 직접 생성한 `Pool`에 호출자가 가공 전 이메일을 넘깁니다. 단순 `SELECT`의 동등 비교에서 문자열 전체가 보간 값이면 다음과 같이 바뀝니다.

```js
// 변경 전
pool.query(`SELECT id FROM people WHERE email = '${email}'`);

// 변경 후
pool.query("SELECT id FROM people WHERE email = $1", [`${email}`]);
```

`$1`이 이메일의 자리를 표시하고, 배열이 실제 이메일을 전달합니다. 배열 안의 템플릿은 기존 JavaScript 보간의 문자열 변환과 평가 횟수를 보존합니다. 같은 코드에 다시 적용하면 추가 수정은 0건입니다.

<a name="coverage"></a>
<a name="적용-범위"></a>

## 🗂️ 적용 범위

<details open>
<summary><strong>12개 분류의 점검 항목과 로컬 명령</strong></summary>

| 점검 항목의 분포 | 파일을 다루는 명령 |
| :---: | :---: |
| <img src="docs/art/controls-by-category.svg" width="420" alt="SQL 값 바인딩 3개, 안전한 데이터 접근 API 3개, 입력 검증 3개, 동적 SQL 처리 7개, DB 권한과 피해 범위 5개, 배포 전 검증 5개, 운영 탐지와 유지관리 4개, 서버 기능과 권한 상승 경로 4개, 전송 암호화·인증·자격증명과 백업 경계 4개, 포스트퀀텀 암호(PQC) 전환과 암호 민첩성 31개, 확장 공급망과 Node 런타임 경계 2개, PQC 실구현·키 무결성과 사이드채널 경계 2개"> | <picture><source media="(prefers-reduced-motion: reduce)" srcset="docs/art/refactor-flow.png"><img src="docs/art/refactor-flow.gif" width="420" alt="check는 미리보기, apply는 원본 보관 후 자동 변환, restore는 필요할 때 최근 자동 변환 복구"></picture> |
| [73개 항목별 적용·확인 방법](docs/controls.md) | [미리보기·적용·복구 명령](#commands) |

</details>

8번 분류 ‘서버 기능과 권한 상승 경로’(31–34번)와 9번 분류 ‘전송 암호화·인증·자격증명과 백업 경계’(35–38번)는 서버 파일·프로그램 실행 SQL, 서버 밖에 닿는 확장·절차 언어, 고위험 역할 속성, ALTER SYSTEM, 하드코딩 DB 자격증명(값 비노출, 패키지 루트나 경로에 점(`.`)으로 시작하는 디렉터리가 없는 하위 디렉터리에 커밋된 `.pgpass`·`pg_service.conf`/`.pg_service.conf`와 `package.json` 스크립트의 `PGPASSWORD` 포함), TLS 비활성화와 검증 우회(`rejectUnauthorized: false`·`sslmode=require` 약화, node-postgres가 인식하지 못해 TLS 없이 연결하게 되는 `PGSSLMODE` 값 포함), `pg_hba.conf`/`postgresql.conf`/`postgresql.auto.conf`/`pgbouncer.ini` 인증·TLS 설정, 논리 복제 슬롯과 비신뢰 `psql` 덤프 메타명령의 줄을 검토 위치로 알려 줍니다. 10번 분류 ‘포스트퀀텀 암호(PQC) 전환과 암호 민첩성’(39–69번)은 RFC 10024 하이브리드 TLS 1.3(`X25519MLKEM768`·`SecP256r1MLKEM768`·`SecP384r1MLKEM1024`)·Kyber draft 그룹·`node-postgres` `connectionString` SSL 덮어쓰기, SCRAM 채널 바인딩과 ML-DSA 인증서(`CVE-2026-54291` 유형)·DB 프록시(`PgBouncer`·`Cloud SQL Auth Proxy`·`RDS Proxy`), SP 800-227 하이브리드 KEM 컴바이너·메모리 제로화(`Buffer.fill(0)`), `pgcrypto` 배제(`CVE-2026-2005`)·TOAST `STORAGE EXTERNAL`·B-tree 2,704 B 해시 인덱스, Pure `ML-DSA`/`SLH-DSA`·RFC 9964 PQ-JWT 4 KB 쿠키 한계, AWS KMS ML-KEM 공식 API(`EncapsulationAlgorithm: 'ML_KEM'`·`SharedSecretCiphertextBlob`)·암묵적 거부·백업/WAL 키 수명주기, 이벤트 루프 비동기 격리, 그리고 FIPS 140-3(`#5586`)·ACVP·CBOM·국정원/KpqC 민첩성 경계를 점검합니다. 50–56번은 CNSA 2.0 최상위 파라미터셋(`ML-KEM-1024`·`ML-DSA-87`), 복합 ML-DSA X.509(RFC 10073·10082), HPKE-ML-KEM 앱 사용, PQ SSH(RFC 10042), PQC 키 폐기·재캡슐화·고전 폴백 금지, `SLH-DSA` 192/256s 크기 한계, 그리고 **56번(KEM MAL-BIND·BUFF 키·서명 바인딩, `RSA_PKCS1_PADDING` 역방향 패딩 오라클 차단, RFC 9846 TLS 1.0/1.1 금지, 암호화 공개 PEM DoS `CVE-2026-143948` 선차단, TLS 1.2 mTLS 재협상 인증 우회 `CVE-2026-143942`·대괄호 IPv6 우회 `CVE-2026-143943` 및 Node.js `22.24.0/24.24.0/26.15.0`·OpenSSL `CVE-2026-84786` 2026-12 공지 기준선)**을 점검합니다. 57–61번은 백업·WAL 아카이브의 ML-KEM 하이브리드 래핑(고전 `openssl enc aes-*-cbc` 래핑 배제), ML-DSA 서명 릴리스 아티팩트 검증(미서명 아티팩트·해시 전용 검증 거절), QUIC·DoH·DoT·DoQ 연결의 PQC KEM 협상, VPN/IPsec(IKEv2·ESP)의 ML-KEM 하이브리드 KEX, 그리고 KpqC 4종 식별자 매핑과 HNDL 장기 보존 데이터 인벤토리(PQ 보호 여부 보고)를 점검합니다. 62–66번은 TLS 세션 재개의 SNI·클라이언트 인증서 바인딩(`CVE-2026-143947`)과 PSK 재개의 PQ 보호·0-RTT 재전송 제한, TLS 1.3 핸드셰이크 ML-DSA 인증 협상(고전 서명 무음 다운그레이드 거절), ECH의 하이브리드/PQ HPKE KEM·평문 SNI 폴백 금지·키 회전, KAT 너머 형식 검증 증거 등급(스펙·신뢰 기반·미완성 증명 표식), 그리고 HQC·FN-DSA 식별자 워치리스트(등록만 허용, 운영 활성화 금지)를 점검합니다. 67–69번은 ML-KEM 역캡슐화 사이드채널·실패 오라클 증거(상수 시간 비교·암묵적 거부, wolfSSL `CVE-2026-10097` 부류), PQ DNSSEC 존 서명·검증 정책(ML-DSA-44, IANA 알고리즘 18, 이중 서명 다운그레이드·TCP 폴백), 그리고 Merkle Tree Certificates(MTC·PLANTS, WG draft 단계라 경고 수준)의 inclusion proof·cosigner·landmark·standalone fallback 정책을 점검합니다. 11번 분류 ‘확장 공급망과 Node 런타임 경계’(70–71번)는 `extension_control_path` 그림자 교체·확장 허용목록·버전 고정·PostgreSQL Anonymizer/`@extschema@`·`pgvectorscale`과 Node permission model 오용(`--allow-fs-read=*`, child-process·addons 동시 허용, `BlockList`+`Worker`)을 점검합니다. 12번 분류 ‘PQC 실구현·키 무결성과 사이드채널 경계’(72–73번)는 재사용 가능한 제로 의존성 PQC 실구현 키트(`lib/pqc-kit.cjs`)와 연계해 ML-KEM 수신자 공개키 인증·키쌍 일치(`CVE-2026-75525`·`115408`)와 시드 무결성(길이·비제로·바이트 다양성·파생 공개키 일치, `ePrint 2025/2009`), 복합 KEM·PQ-JWE/COSE 초안 경계·`RFC 9980`, 그리고 ML-DSA Hedged-only 서명·결함 주입(`ePrint 2025/904`)·거절 샘플링 타이밍(`ePrint 2025/214`)·비밀키 제로화를 점검합니다. 패치 대조(30번)는 공급자 공지와 함께 KISA KNVD를 국내 교차 확인 출처로 씁니다. 49번은 PQC 신뢰 앵커부터 판정합니다 — PQ 리프 인증서를 고전 CA 아래 두면 경로는 고전이므로(`draft-ietf-uta-pqc-app` §6.5) 체인 각 인증서의 `signatureAlgorithmOid`를 승인 서명 계열과 대조하고, PostgreSQL 18/19의 기본 `ssl_groups = X25519:prime256v1`이나 명시 고전 그룹 목록, 그룹을 증명하지 않은 상태를 표시하며, `pg_stat_ssl`에 그룹 칼럼이 없어 SQL 조회만으로는 협상 그룹을 증명할 수 없음을 보고합니다. 또한 `package.json`에 고정한 정확한 버전, npm 잠금 파일(`package-lock.json`·`npm-shrinkwrap.json`)과 컨테이너 설정의 이미지 태그를 2023–2026 주요 PostgreSQL·PgBouncer·ORM CVE의 오프라인 패치 하한과 대조합니다. `pnpm-lock.yaml`·`yarn.lock`은 버전 단서로만 읽고 패치 하한과 대조하지 않으므로, pnpm·Yarn 프로젝트는 별도 CI에서 [OSV-Scanner의 잠금 파일 검사 결과](docs/dependency-evidence.md)를 확인할 수 있습니다.

| 처리 방식 | 적용할 수 있는 범위 |
| --- | --- |
| **설치기가 직접 변환** | JS·CJS·ESM에서 출처가 확인되는 `pg.Pool`·`pg.Client`의 인자 한 개짜리 템플릿 호출을 다룹니다. 고정된 단순 `SELECT`에서 값 전체를 비교하는 등호 조건이 대상이며, 여러 조건은 `AND`로 연결할 수 있습니다. 비표준 클라이언트 설정, SQL 이스케이프 흔적, 출처가 불분명한 호출은 검토 대상으로 남깁니다. |
| **에이전트가 확인 후 적용** | TypeScript·JSX, 조직의 쿼리 래퍼, PostgreSQL용 ORM, 정렬 허용 목록, JSON 검색, 세션 설정, 저장 함수, 원시 SQL 규칙과 회귀 테스트를 다룹니다. 자동 변환은 가공 전 값과 일반 PostgreSQL 문자열 설정을 전제로 하므로 다른 모듈의 사전 인용, 커스텀 드라이버와 서버 문자열 설정도 확인합니다. |
| **운영 환경에서 확인** | 풀러 모드, 역할 상속, 행 수준 보안(RLS)의 읽기·쓰기 동작, 시간 제한, 감사 설정, 패키지·DB 패치 상태를 실제 환경과 대조합니다. 운영 권한이나 DB 상태를 변경하려면 적용 대상과 권한을 별도로 정합니다. |

<details>
<summary><strong>검사할 수 있는 패키지와 파일</strong></summary>

패키지의 실행·선택·피어 의존성에 표준 PostgreSQL 드라이버가 있거나 Prisma 데이터소스가 PostgreSQL로 지정돼 있어야 합니다. 중첩된 Node 패키지는 따로 점검합니다. 상위 워크스페이스나 드라이버 재정의로 `pg`의 출처를 확정하기 어려우면 에이전트가 검토합니다. TypeScript와 분석할 수 없는 소스는 보고서에 남깁니다.

스캔 대상은 선택한 패키지의 JS·TS·SQL·Prisma 소스, 패키지·잠금 파일과 선별된 CI·DB·Edge/암호 구성 파일(`nginx*.conf`·`haproxy*.cfg`·`envoy*.ya?ml`·`openssl*.cnf`·`fipsmodule.cnf`·`sshd_config`·`ssh_config` 포함)입니다. 컨테이너 설정은 `Dockerfile`·`Dockerfile.<이름>`·`<이름>.Dockerfile`과 `compose.yml`·`docker-compose.yml`(`.yaml`과 `docker-compose.prod.yml` 같은 변형 포함)을 읽습니다. 커밋된 libpq 클라이언트 파일(`.pgpass`·`pg_service.conf`·`.pg_service.conf`)은 패키지 루트와 경로에 점(`.`)으로 시작하는 디렉터리가 없는 하위 디렉터리에서만 읽습니다. 점으로 시작하는 디렉터리에서는 `.github/workflows`·`.github/codeql`·`.semgrep`의 YAML·JSON 파일만 읽고, `.devcontainer/`·`.config/` 같은 그 밖의 점 디렉터리 안 파일은 읽지 않으며 건너뛴 파일 목록에도 넣지 않습니다. Git 작업 트리에서는 Git의 무시 규칙을 따르고, 링크·빌드 결과·의존성 디렉터리는 건너뜁니다. 개별 파일이 4 MiB를 넘으면 건너뜁니다. JavaScript 파일은 내장 Acorn 파서(`vendor/acorn.cjs`, 수정하지 않음)를 `lib/js-parse.cjs`를 거쳐 읽습니다. 이 모듈은 한 범위의 선언 수, 정규식 리터럴 하나의 같은 이름 그룹 수, 문법 오류 메시지가 인용하는 이름의 길이의 제곱으로 분석 시간이 늘지 않게 파서를 실행 중에 확장합니다. 그 과정에서 정규식 리터럴의 패턴을 검증하지 않으므로, 잘못된 정규식 패턴만 문제인 파일도 분석과 자동 변환 대상이 됩니다. 숫자와 구분자(`_`)를 합쳐 1,024자를 넘는 BigInt 리터럴은 같은 규칙으로 읽되 값으로 변환하지 않습니다. 동시에 열린 범위(함수·블록 등, 최상위 범위 포함)나 한 함수 본문·클래스 정적 블록·파일 최상위 안에서 동시에 열린 라벨·반복문·`switch`가 128개를 넘거나 동시에 열린 클래스 본문이 32개를 넘는 파일, 그리고 파싱 한 번에 글자당 16단계(토큰 읽기·노드 완성·대입 대상과 패턴 검사·배열 패턴의 빈 자리·선언을 한 단계로 셈, 보통 코드는 1단계 미만이고 짧은 파일에도 65,536단계까지는 허용)를 넘게 쓰는 파일은 파싱하지 않고(모듈로 읽다가 이렇게 중단된 파일을 스크립트로 다시 읽지도 않습니다), 파싱할 수 없는 다른 파일처럼 수동 검토 대상으로 표시한 뒤 제한된 보조 검사를 적용합니다. 자동 변환 결과를 다시 검사하는 파싱이 이 한도에 걸리면 그 변환은 하지 않고 수동 검토 대상으로 표시합니다. 전체 스캔 예산 64 MiB 또는 대상 15,000파일을 넘으면 더 작은 패키지를 선택하세요. 런타임을 재정의하는 다른 모듈과 실제 배포 권한은 별도로 확인합니다.

</details>

<a name="commands"></a>
<a name="먼저-미리-보거나-되돌리기"></a>

## 🛠️ 미리보기와 복구

플러그인 폴더에서 필요한 명령을 선택하세요. 엔진은 소스와 설정 파일을 읽어 분석합니다. 대상 앱의 실행 코드·설정 모듈 로드와 DB 접속은 수행하지 않습니다.

**미리보기** · 파일을 변경하기 전에 후보와 근거를 확인합니다.

```sh
node scripts/pg-defense.cjs check --project "../my-service" --json
```

**적용** · 원본과 해시를 앱의 `.node-pg-defense/`에 보관하고 자동 변환을 적용합니다.

```sh
node scripts/pg-defense.cjs apply --project "../my-service" --json
```

**복구** · 가장 최근에 복구할 수 있는 자동 변환을 되돌립니다. 같은 파일을 추가 편집했다면 충돌을 알리고 편집 내용을 보존합니다. 대화 중 에이전트가 편집한 파일은 앱의 버전 관리로 추적하세요.

```sh
node scripts/pg-defense.cjs restore --project "../my-service" --json
```

**검사 결과 비교(`diff`)** · 같은 패키지에서 만든 두 시점의 `check --json` 보고서를 오프라인으로 비교합니다. `note.js`를 고쳐 경고가 사라진 경우와, 다음 검사에서 이 파일을 읽지 못한 경우를 구분합니다.

```sh
node scripts/pg-defense.cjs diff --before before.json --after after.json --json
```

| 결과 | 해석 |
| --- | --- |
| `disappeared` / `appeared` | 비교 가능한 범위에서 경고가 사라지거나 새로 관찰됐습니다. 수정·회귀 여부는 변경 내용을 확인하세요. |
| `unassessed` | 파일 누락, 읽기·분석 실패, 제한된 검사, 통제 제외 등으로 한쪽을 판단할 수 없습니다. `side`와 `reason`을 확인하세요. |
| `ambiguous` | 같은 경고가 반복되거나 문구가 달라졌습니다. 가능한 짝을 임의로 정하지 않고 전후 위치를 묶어 보여줍니다. |
| `moved` / `unchanged` | 파일·통제·문구가 일치하며, 짝이 하나인 경고의 줄이 바뀌었거나 같은 줄에서 다시 관찰됐습니다. |
| `revealed` | 새 통제가 추가되면서 경고가 드러났습니다. |

**CI에서 부분 검사 감지** · `--fail-on-incomplete`를 켜면 파일 건너뜀, JavaScript 파싱 실패, TypeScript 토큰 검사 또는 미검증 pnpm·Yarn 잠금 파일이 있을 때 보고서를 출력하고 `3`으로 종료합니다.

```sh
node scripts/pg-defense.cjs check --project "../my-service" --json --fail-on-incomplete --fail-on-candidate
```

`scanFingerprint`는 읽은 입력·규칙 버전·기준선을, `coverageFingerprint`는 검사 경로와 각 경로의 검사 상태를 구분합니다. 이전 보고서는 범위 비교 결과가 `null`일 수 있습니다. [보고서 비교 방법과 한계](docs/report-comparison.md)를 참고하세요.

> [!TIP]
> **방금 바뀐 건수**는 JSON의 `summary.appliedEdits`에서 확인하세요. `controls`의 근거는 수정 전 스캔 기준입니다. 변경 후 상태를 보려면 `check`를 다시 실행하세요.

> [!WARNING]
> CI에서 `check --project "../my-service" --fail-on-candidate`의 종료 코드 `0`은 자동 수정 후보가 0건이라는 뜻입니다. 운영 권한과 나머지 점검 항목은 보고서에서 확인하세요. 후보가 있으면 `2`, 실행 오류는 `1`입니다. 두 옵션을 모두 켜면 부분 검사 `3`이 후보 `2`보다 우선합니다.

> [!CAUTION]
> 실행 중단으로 `writer.lock`이 남았다면 잠금에 기록된 호스트와 PID를 대조하세요. 해당 프로세스가 완전히 종료된 것을 확인한 뒤에만 잠금 파일을 치우고 `restore`를 실행하세요.

<details>
<summary><strong>결과 보고서의 네 가지 상태 읽기</strong></summary>

```mermaid
flowchart TB
    report["항목별 점검 결과"]:::neutral
    report --> candidate["candidate<br/>01번의 자동 수정 후보"]:::teal
    report --> observed["observed<br/>관련 API나 설정 발견"]:::blue
    report --> review["needs-review<br/>소스와 사용 범위 확인"]:::violet
    report --> external["external-evidence-required<br/>운영·테스트 결과 필요"]:::amber
    classDef neutral fill:#172337,stroke:#91A5BD,color:#F1F5F9
    classDef teal fill:#083B3A,stroke:#00F5D4,color:#D3FFFA
    classDef blue fill:#102E46,stroke:#38BDF8,color:#E0F2FE
    classDef violet fill:#35244C,stroke:#C084FC,color:#F3E8FF
    classDef amber fill:#3D2D15,stroke:#FFBB54,color:#FFF2CA
```

`observed`는 주석이나 문자열에서도 발견될 수 있으므로 표시한 줄을 열어 확인하세요. [상태 해석과 근거 기록 방식](docs/controls.md#결과-읽기)

</details>

<a name="verification"></a>
<a name="검증과-라이선스"></a>

## 🧪 검증과 라이선스

| 확인할 질문 | 실행 안내 |
| --- | --- |
| 같은 풀 연결을 재사용해도 두 테넌트의 행이 격리되는가? | [일회용 PostgreSQL에서 A와 B 각각의 커밋 뒤 다음 요청의 문맥·행 확인](docs/rls-verification.md) |
| 배포할 pnpm·Yarn 잠금 파일을 실제로 검사했는가? 네이티브 libpq 공지는 이 배포본에 적용되는가? | [OSV-Scanner 결과와 배포본의 클라이언트 증거 확인](docs/dependency-evidence.md) |
| 세 CLI에서 설치와 복구가 실제로 동작하는가? | [임시 프로필에서 등록·활성화, 재적용, 원본 복구 확인](docs/host-verification.md) |
| 같은 동작의 JS·TypeScript 예제에서 어느 규칙까지 검사되는가? | [기존 10쌍과 SQL·ORM·트랜잭션 등을 다룬 신규 32쌍에서 검토 위치·경고·수동 검토 결과 대조](docs/ts-coverage.md) |
| Node.js 런타임·루프백 TLS 1.3·ACVP 벡터·오프라인 PQC CBOM은 충족되는가? | [FIPS 203–205·SP 800-227·RFC 10024 루프백 TLS·ACVP·CBOM 검증](docs/pqc-verification.md) |
| 일회용 PostgreSQL 18 실연결에서 하이브리드 PQC가 실제 협상되는가? | [동일 TLS 소켓·인증서·SQL·pg_stat_ssl 증거 대조](docs/postgres-pqc-tls.md) |

암호 시험 38건은 **외부 정답 벡터 36건**과 **HPKE-ML-KEM-1024 자체 일관성 시험 2건**으로 구성됩니다. JSON의 `kat.bySource`에서 출처별 시도·통과 건수를 확인할 수 있습니다. 현재 런타임에서 시험을 실행하고, 연결된 OpenSSL·Node.js 버전의 2026년 KISA KNVD/공급자 패치 범위와 CTX 키 커밋 AEAD·TLS 기본값을 확인하려면 다음 명령을 실행합니다. NIST·C2SP·Wycheproof·X-Wing·HPKE 검증은 오프라인으로 동작합니다. GitHub CI에서는 별도로 C 구현인 `mlkem-native` 및 `mldsa-native`와 Node.js가 같은 NIST 입력에서 같은 값을 내는지 확인합니다. [결과 해석과 검증 범위](docs/pqc-verification.md)

```sh
node scripts/verify-pqc.cjs --runtime --kat --json
```

```sh
node --test
node scripts/check-doc-parity.cjs --json
node scripts/verify-pqc.cjs --runtime --json
node scripts/verify-postgres.cjs --help
```

두 번째 명령은 문서↔코드 양방향 CLI 플래그·오류 코드·73개 통제 목록·`SECURITY.md` 일치를 검증합니다([적대적 보안 감사 규약](docs/security-audit-protocol.md)). 세 번째 명령은 현재 Node.js 런타임의 네이티브 PQC(`ML-KEM-768`·`ML-KEM-1024`·`ML-DSA-65`·`ML-DSA-87`·`SLH-DSA` 128s·192s·256s), `lib/pqc-kit.cjs` 실구현 자가 검증, SP 800-227 하이브리드 컴바이너, 제로화 DEK 캐시 및 SHA-384 머클 배치 서명을 검증합니다([PQC 검증 계약](docs/pqc-verification.md)). 네 번째 명령은 일회용 PostgreSQL에서 변환 결과를 대조하는 방법을 안내합니다(`--disposable <postgres-url>`과 `--pg-module <pg-path>`로 대상 DB와 드라이버 경로를 명시). 테스트 DB와 드라이버를 명시하면 변환된 쿼리를 세션 임시 테이블에서 실행합니다. 일반 이름·따옴표·빈 문자열·역슬래시·공백·유니코드·문자열 강제 변환(`null`·`undefined`)·없는 이름과 다중 `AND` 조건(값 하나에 인젝션 페이로드를 넣은 경우 포함)은 결과 행을 매개변수 기준 쿼리와 기대한 행 ID에 비교하고, SQL 인젝션 페이로드 3개는 기준 쿼리 없이 결과가 0행인지와 실행 뒤 시드 행 8개가 모두 남아 있는지만 확인합니다. [GitHub Actions 검증 기록](https://github.com/Technoetic/node-pg-defense/actions/workflows/verify.yml) · [보안 정책](SECURITY.md) · [공개 참고 출처](docs/references.md)

<details>
<summary><strong>저장소 구조</strong></summary>

```text
node-pg-defense/  ← 플러그인 저장소
├── docs/         ← 73개 방어 항목과 확인 방법
├── lib/          ← 소스 분석·자동 변환·복구·PQC 실구현 키트·오프라인 계약
├── scripts/      ← 설치·점검·PostgreSQL·PQC 검증 명령
├── skills/       ← 에이전트의 점검·리팩터링 지침
├── test/         ← 변환기·호스트·복구·PQC 회귀 테스트
└── vendor/       ← 내장 Acorn 파서와 라이선스
```

</details>

[MIT 라이선스](LICENSE) · [포함된 Acorn 파서의 출처와 라이선스](vendor/README.md) · [공개 참고 출처](docs/references.md)
