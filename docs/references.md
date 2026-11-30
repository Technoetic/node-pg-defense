# 공개 참고 출처 (References)

Node PG Defense (`v0.5.0`, 9개 분류·38개 통제)의 설계·검토 기준·복구 내구성·검증 절차가 참고한 공개 1차 문서, 오픈소스 프로젝트, 규격, 보안 공지 및 학술 논문이다. 이 목록은 참조 근거를 기록하며, 각 프로젝트의 코드 복사·런타임 의존성·벤치마크 재현을 뜻하지 않는다(내장 Acorn 파서의 출처와 라이선스는 [vendor/README.md](../vendor/README.md)에 별도로 기록한다).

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
| 01–02, 15, 36 | [node-postgres (`brianc/node-postgres`)](https://github.com/brianc/node-postgres) | `pg.Pool`·`pg.Client` 위치 매개변수 `$1` 바인딩, 트랜잭션 생명주기 및 SSL 연결 옵션 |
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
| 30, 38 | [KISA KNVD (사이버 보안 취약점 정보 포털)](https://knvd.krcert.or.kr/info/cve) | PostgreSQL·PgBouncer·Node.js ORM 2025–2026 CVE 교차 확인 기준 |
| 30 | [PostgreSQL: Versioning Policy](https://www.postgresql.org/support/versioning/) | PostgreSQL 메이저·마이너 지원 주기와 배포 서버 패치 버전 대조 기준 |
| 30 | [PostgreSQL Security Information — CVE-2024-4317](https://www.postgresql.org/support/security/CVE-2024-4317/) | 마이너 수정판 설치 뒤 클러스터 모든 DB·템플릿에 보정 SQL 실행이 필요한 사례 |
| 06, 30 | [PostgreSQL Security Information — CVE-2025-1094](https://www.postgresql.org/support/security/CVE-2025-1094/) | 유효하지 않은 UTF-8에서 인용 API 이스케이프 누락으로 인한 SQLi(17.3 패치) |
| 30, 38 | [PostgreSQL Security Information — CVE-2025-8714](https://www.postgresql.org/support/security/CVE-2025-8714/) · [CVE-2025-8715](https://www.postgresql.org/support/security/CVE-2025-8715/) · [CVE-2026-18408](https://www.postgresql.org/support/security/CVE-2026-18408/) | 비신뢰 `pg_dump`·객체명 개행·`psql \unrestrict` 우회를 통한 클라이언트 임의 코드 실행(18.6/17.11 패치) |
| 30, 38 | [PostgreSQL Security Information — CVE-2026-6471](https://www.postgresql.org/support/security/CVE-2026-6471/) | 논리 디코딩 플러그인 인가 누락으로 인한 임의 파일 `dlopen` 실행(18.6/17.11 패치) |
| 30 | [PostgreSQL Security Information — CVE-2026-15741](https://www.postgresql.org/support/security/CVE-2026-15741/) | `EXTRACT()` 식 deparse 시 SQL 인젝션(18.6/17.11 패치) |
| 19, 30 | [PostgreSQL Security Information — CVE-2026-120154](https://www.postgresql.org/support/security/CVE-2026-120154/) | `INSERT ... ON CONFLICT DO UPDATE`를 통한 RLS 정책 우회 행 읽기(18.7/17.12/16.16/15.20/14.25 패치) |
| 03, 30, 37 | [NVD — CVE-2026-107350](https://nvd.nist.gov/vuln/detail/CVE-2026-107350) | PgBouncer 1.17.0–1.26.0 SCRAM 인증 우회(1.26.1 패치) |
| 06, 30 | [NVD — CVE-2025-29744](https://nvd.nist.gov/vuln/detail/CVE-2025-29744) | `pg-promise < 11.5.5` 음수 매개변수 치환 시 `--` 주석 주입 SQL 인젝션 |
| 10, 30 | [NVD — CVE-2026-39356](https://nvd.nist.gov/vuln/detail/CVE-2026-39356) | `drizzle-orm < 0.45.2` / `< 1.0.0-beta.20` `escapeName()` SQL 식별자 인젝션 |
| 13, 30 | [NVD — CVE-2026-30951](https://nvd.nist.gov/vuln/detail/CVE-2026-30951) | `sequelize` v6 `< 6.37.8` JSON/JSONB `::` 캐스트 분할 SQL 인젝션 |
| 10, 13, 30 | [NVD — CVE-2026-34220](https://nvd.nist.gov/vuln/detail/CVE-2026-34220) · [CVE-2026-44680](https://nvd.nist.gov/vuln/detail/CVE-2026-44680) · [CVE-2026-84993](https://nvd.nist.gov/vuln/detail/CVE-2026-84993) | MikroORM/Knex 원시 조각 객체·런타임 제어 식별자·JSON 경로·`orderBy` 방향 SQL 인젝션(`6.6.16`/`7.1.7` 패치) |
| 27 | [NVD — CVE-2026-104872](https://nvd.nist.gov/vuln/detail/CVE-2026-104872) | `@opentelemetry/instrumentation-knex` 등의 DB 사용자명 트레이스 속성 노출 |
| 19 | [NVD — CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) | PostgreSQL/Supabase 앱의 RLS 정책 누락·항상 참 정책으로 인한 비인가 접근 사례 |
| 31 | [PostgreSQL 17 Documentation — COPY](https://www.postgresql.org/docs/17/sql-copy.html) | `COPY ... PROGRAM` 및 서버 파일 경로 접근 제한과 `FROM STDIN` 대안 |
| 32 | [PostgreSQL 17 Documentation — F.11. dblink](https://www.postgresql.org/docs/17/dblink.html) | 서버 밖 외부 DB 연결 확장, `dblink_connect_u` 및 `PUBLIC` 사용자 매핑 위험 통제 |
| 17, 33 | [PostgreSQL 17 Documentation — 21.2. Role Attributes](https://www.postgresql.org/docs/17/role-attributes.html) | `SUPERUSER`·`BYPASSRLS`·`CREATEROLE`·`REPLICATION`·`VALID UNTIL` 역할 속성 점검 |
| 18, 33 | [PostgreSQL 17 Documentation — 21.5. Predefined Roles](https://www.postgresql.org/docs/17/predefined-roles.html) | `pg_read/write_server_files`·`pg_execute_server_program`·`pg_read/write_all_data` 권한 범위 |
| 34 | [PostgreSQL 17 Documentation — ALTER SYSTEM](https://www.postgresql.org/docs/17/sql-altersystem.html) | `ALTER SYSTEM` 및 `GRANT ... ON PARAMETER` 매개변수 권한 위임 제한 |
| 릴리스·무결성 | [GitHub Docs: About rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) · [SLSA v1.2 Source requirements](https://slsa.dev/spec/v1.2/source-requirements) | `refs/tags/v*` 불변 릴리스 태그 보호 규칙 및 출처 한계 공시(`SECURITY.md`) |
| 릴리스·재현성 | [SOURCE_DATE_EPOCH specification (Reproducible Builds)](https://reproducible-builds.org/specs/source-date-epoch/) | 타임존 독립적 결정적 릴리스 아카이브 패키징 및 `SHA256SUMS.txt` 검증 기준 |
