# 공개 참고 출처 (References)

Node PG Defense (`v0.3.0`, 8개 분류·34개 통제)의 설계·검토 기준·복구 내구성·검증 절차가 참고한 공개 1차 문서, 오픈소스 프로젝트, 규격 및 학술 논문이다. 이 목록은 참조 근거를 기록하며, 각 프로젝트의 코드 복사·런타임 의존성·벤치마크 재현을 뜻하지 않는다(내장 Acorn 파서의 출처와 라이선스는 [vendor/README.md](../vendor/README.md)에 별도로 기록한다).

## 논문 (Papers)

| 적용 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01, 04–06 | [The Essence of Command Injection Attacks in Web Applications (Su & Wassermann, POPL 2006)](https://doi.org/10.1145/1111037.1111070) | 사용자 입력이 SQL 구문 구조를 바꾸지 못하도록 본문과 값을 엄격히 분리하는 형식적 근거 |
| 23–26 | [Obfuscating Code Vulnerabilities against Static Analysis in JavaScript Code (arXiv:2604.01131)](https://arxiv.org/abs/2604.01131) | JavaScript 정적 패턴 검사 단독의 한계와 데이터 흐름·회귀·실 DB 통합 검증 병행 근거 |
| 01, 23, 31–34 | [Trojan Source: Invisible Vulnerabilities (Boucher & Anderson, USENIX Security 2023)](https://www.usenix.org/conference/usenixsecurity23/presentation/boucher) | 양방향(Bidi) 유니코드 제어 문자를 이용한 시각·논리 순서 괴리 탐지(`lib/unicode.cjs`, `test/integrity.test.cjs`) |
| 01, 23, 31–34 | [Bad Characters: Imperceptible NLP Attacks (Boucher et al., IEEE S&P 2022, arXiv:2106.09898)](https://arxiv.org/abs/2106.09898) | 불가시 `Default_Ignorable` 문자를 삽입한 키워드·패턴 우회 방어(`lib/unicode.cjs`, `lib/controls.cjs`) |
| 복구·저널 | [All File Systems Are Not Created Equal: On the Complexity of Crafting Crash-Consistent Applications (Pillai et al., OSDI 2014)](https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai) | `.node-pg-defense/` 백업(`.bak`) 파일 및 POSIX 부모·스테이징 디렉터리 `fsync` 순서 설계(`lib/workspace.cjs`) |
| 25–26 | [Understanding and Detecting SQL Function Bugs: Using Simple Boundary Arguments (Fu et al., EuroSys 2025)](https://doi.org/10.1145/3689031.3696064) | 빈 문자열·역슬래시·결합 유니코드·경계값 입력을 이용한 일회용 PostgreSQL 17 동치 검증(`scripts/verify-postgres.cjs`) |
| 25–26 | [Data Generation for Testing and Grading SQL Queries (XData, arXiv:1411.6704)](https://arxiv.org/abs/1411.6704) | 단일·다중 조건(`AND`) 및 경계 데이터셋 기반 SQL 의미 동치·주입 차단 대조 설계(`scripts/verify-postgres.cjs`) |
| 공급망·무결성 | [Beyond Prompt Injection: The Tool Update Gap in LLM Agent Security (Kan et al., arXiv:2611.01976)](https://arxiv.org/abs/2611.01976) | 내장 파서(`vendor/acorn.cjs`) SHA-256 고정 대조를 통한 실행 전 도구 변조 검증(`test/integrity.test.cjs`) |
| CLI·에이전트 | [Control-Flow Integrity for Agent Skills (SkillCFI, arXiv:2611.24185)](https://arxiv.org/abs/2611.24185) | 오류·거절 응답에 결정적·내용 비노출 `nextLegalSteps` 복구 안내를 제공해 에이전트 복구력을 높이는 패턴(`scripts/pg-defense.cjs`) |
| 스킬·보안 | [Who Is Prompt-Injecting Coding Agents? Hidden AI-Directed Text on GitHub (Nakibly & Babo, arXiv:2611.28763)](https://arxiv.org/abs/2611.28763) | 대상 저장소의 주석·README·숨김 텍스트를 비신뢰 데이터로 격리하는 스킬 경계 지침(`skills/node-pg-defense/SKILL.md`) |
| 스킬·보안 | [When Skills Lie: Hidden-Comment Injection in LLM Agents (Wang et al., arXiv:2602.10498)](https://arxiv.org/abs/2602.10498) | 숨김 주석·비표시 문자를 통한 에이전트 지시 가로채기 위험과 원시 바이트 확인 지침(`skills/node-pg-defense/SKILL.md`) |
| 스킬·보안 | [Defending Against Indirect Prompt Injection Attacks With Spotlighting (Hines et al., arXiv:2403.14720)](https://arxiv.org/abs/2403.14720) | 비신뢰 저장소 데이터와 실행 지시 간 경계 분리 원칙(`skills/node-pg-defense/SKILL.md`) |
| 스킬·보안 | [The Attacker Moves Second (Nasr et al., arXiv:2510.09023)](https://arxiv.org/abs/2510.09023) | 프롬프트 지침은 위생 보조 수단이며 최종 쓰기 안전은 결정적 엔진 경계에 둔다는 한계 명시(`SECURITY.md`, `SKILL.md`) |

## 공개 프로젝트 및 표준 저장소 (Projects)

| 적용 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01–30 | [OWASP Application Security Verification Standard (ASVS)](https://github.com/OWASP/ASVS) | 데이터 검증, 매개변수화 쿼리, 접근 통제, 오류 처리·감사 로그 검증 기준 |
| 01–02, 15 | [node-postgres (`brianc/node-postgres`)](https://github.com/brianc/node-postgres) | `pg.Pool`·`pg.Client` 위치 매개변수 `$1` 바인딩과 트랜잭션 클라이언트 생명주기 |
| 03 | [PgBouncer (`pgbouncer/pgbouncer`)](https://github.com/pgbouncer/pgbouncer) | 트랜잭션 풀링 모드에서의 준비된 문장(`max_prepared_statements`) 및 연결 재사용 제약 |
| 22 | [SafeQL (`ts-safeql/safeql`)](https://github.com/ts-safeql/safeql) | 실제 PostgreSQL 스키마 대비 원시 SQL 열·타입 정적 검증 모델 |
| 28 | [pgAudit (`pgaudit/pgaudit`)](https://github.com/pgaudit/pgaudit) | PostgreSQL 세션·객체 단위 감사 로그 수집 및 검토 범위 기준 |
| 복구·저널 | [ALICE (`madthanu/alice`)](https://github.com/madthanu/alice) | 중단된 파일 연산과 디렉터리 항목 내구성 순서의 개념적 참고(코드 복사·의존성 없음) |
| 25–26 | [SQLancer (`sqlancer/sqlancer`)](https://github.com/sqlancer/sqlancer) | 변환 전후 쿼리 결과 집합과 주입 차단 동치 대조 오라클 개념 참고(코드 복사·의존성 없음) |
| 검증·이식성 | [openai/math (`openai/math`)](https://github.com/openai/math) | 정확한 배포 트리 소속 검증, 벤더 파일 해시 대조 및 타 CWD 이식성 실행 시험 패턴(`test/integrity.test.cjs`) |
| 보고서·범위 | [Sourcegraph public snapshot (`sourcegraph/sourcegraph-public-snapshot`)](https://github.com/sourcegraph/sourcegraph-public-snapshot) · [Zoekt (`sourcegraph/zoekt`)](https://github.com/sourcegraph/zoekt) | “검사 후 미발견”과 “건너뜀”을 구분하는 `skipped` 사유 코드(`reasonCode`, `skippedByReason`) 구조 참고 |
| 비노출 검증 | [foldboost (`ai3inc/foldboost`)](https://github.com/ai3inc/foldboost) | 34개 통제 전체에 합성 표식을 주입해 원문 비노출(zero-leakage)을 확인하는 테스트 패턴(`test/integrity.test.cjs`) |
| CI 위생 | [rhysd/actionlint (`rhysd/actionlint`)](https://github.com/rhysd/actionlint) | CI 전용(SHA-256 검증 `v1.7.12` 바이너리) GitHub Actions 워크플로 구문·표현식 정적 검사 |
| CI 보안 | [zizmorcore/zizmor (`zizmorcore/zizmor`)](https://github.com/zizmorcore/zizmor) | CI 전용(고정 `1.32.0`) GitHub Actions 워크플로 정적 보안 감사(`zizmor --offline`) |

## 규격 · 공식 문서 및 보안 공지 (Standards, Official Documentation & Advisories)

| 적용 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01–16 | [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | 매개변수화 쿼리, 식별자 허용 목록, 패턴 검색 및 최소 권한 방어 지침 |
| 01, 23, 31–34 | [Unicode Technical Standard #39: Unicode Security Mechanisms](https://www.unicode.org/reports/tr39/) | 위험 `Default_Ignorable` 및 양방향 제어 코드 포인트 보안 기준(`lib/unicode.cjs`) |
| 01–02 | [PostgreSQL 17 Documentation — 53.2. Message Flow](https://www.postgresql.org/docs/17/protocol-flow.html) | Extended Query 프로토콜(Parse/Bind/Execute)과 서버 측 매개변수 바인딩 |
| 16 | [PostgreSQL 17 Documentation — 41.5. Basic Statements](https://www.postgresql.org/docs/17/plpgsql-statements.html) | PL/pgSQL 동적 SQL의 `format('%I', ...)` 식별자 조합과 `EXECUTE ... USING` 값 분리 |
| 16 | [PostgreSQL 17 Documentation — CREATE FUNCTION](https://www.postgresql.org/docs/17/sql-createfunction.html) | `SECURITY DEFINER` 함수의 `SET search_path` 고정과 `PUBLIC` `EXECUTE` 회수 |
| 18–19 | [PostgreSQL 17 Documentation — 39.5. Rules and Privileges](https://www.postgresql.org/docs/17/rules-privileges.html) | 뷰 소유자 대 호출자 권한 평가 및 RLS 경계 검토 기준 |
| 19–20 | [PostgreSQL 17 Documentation — 5.9. Row Security Policies](https://www.postgresql.org/docs/17/ddl-rowsecurity.html) | RLS `USING`·`WITH CHECK` 정책, 소유자 대상 `FORCE ROW LEVEL SECURITY` 및 `BYPASSRLS` |
| 19 | [PostgreSQL 17 Documentation — 5.12. Table Partitioning](https://www.postgresql.org/docs/17/ddl-partitioning.html) | 선언적 파티션 자식 테이블(`PARTITION OF`) 직접 조회 시 부모 RLS 비대칭 검토 기준 |
| 19 | [PostgreSQL 17 Documentation — 52.11. pg_class](https://www.postgresql.org/docs/17/catalog-pg-class.html) | 테이블 재작성 규칙(`CREATE RULE`, `relhasrules`)이 RLS·조회 의미에 미치는 영향 검토 기준 |
| 19 | [PostgreSQL 17 Documentation — 52.13. pg_constraint](https://www.postgresql.org/docs/17/catalog-pg-constraint.html) | 미검증 `NOT VALID` 제약(`convalidated = false`)을 검증된 불변식으로 오인하지 않도록 하는 검토 기준 |
| 19 | [PostgreSQL 17 Documentation — CREATE VIEW](https://www.postgresql.org/docs/17/sql-createview.html) | RLS 테이블 조회 뷰의 `security_invoker = true` 옵션 적용 기준 |
| 30 | [PostgreSQL: Versioning Policy](https://www.postgresql.org/support/versioning/) | PostgreSQL 메이저·마이너 지원 주기와 배포 서버 패치 버전 대조 기준 |
| 30 | [PostgreSQL Security Information — CVE-2024-4317](https://www.postgresql.org/support/security/CVE-2024-4317/) | 마이너 수정판 설치 뒤 클러스터 모든 DB·템플릿에 보정 SQL 실행이 필요한 사례 |
| 31 | [PostgreSQL 17 Documentation — COPY](https://www.postgresql.org/docs/17/sql-copy.html) | `COPY ... PROGRAM` 및 서버 파일 경로 접근 제한과 `FROM STDIN` 대안 |
| 32 | [PostgreSQL 17 Documentation — F.11. dblink](https://www.postgresql.org/docs/17/dblink.html) | 서버 밖 외부 DB 연결 확장, `dblink_connect_u` 및 `PUBLIC` 사용자 매핑 위험 통제 |
| 17, 33 | [PostgreSQL 17 Documentation — 21.2. Role Attributes](https://www.postgresql.org/docs/17/role-attributes.html) | `SUPERUSER`·`BYPASSRLS`·`CREATEROLE`·`REPLICATION`·`VALID UNTIL` 역할 속성 점검 |
| 18, 33 | [PostgreSQL 17 Documentation — 21.5. Predefined Roles](https://www.postgresql.org/docs/17/predefined-roles.html) | `pg_read/write_server_files`·`pg_execute_server_program`·`pg_read/write_all_data` 권한 범위 |
| 34 | [PostgreSQL 17 Documentation — ALTER SYSTEM](https://www.postgresql.org/docs/17/sql-altersystem.html) | `ALTER SYSTEM` 및 `GRANT ... ON PARAMETER` 매개변수 권한 위임 제한 |
| 릴리스·무결성 | [GitHub Docs: About rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) · [SLSA v1.2 Source requirements](https://slsa.dev/spec/v1.2/source-requirements) | `refs/tags/v*` 불변 릴리스 태그 보호 규칙 및 출처 한계 공시(`SECURITY.md`) |
| 릴리스·재현성 | [SOURCE_DATE_EPOCH specification (Reproducible Builds)](https://reproducible-builds.org/specs/source-date-epoch/) | 타임존 독립적 결정적 릴리스 아카이브 패키징 및 `SHA256SUMS.txt` 검증 기준 |
