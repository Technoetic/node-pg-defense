# 공개 참고 출처 (References)

Node PG Defense (`v0.2.0`, 8개 분류·34개 통제)의 설계·검토 기준·확인 절차가 참고한 공개 1차 문서, 오픈소스 프로젝트 및 학술 논문이다. 이 목록은 참조 근거를 기록하며, 각 프로젝트의 코드 복사·런타임 의존성·벤치마크 재현을 뜻하지 않는다(내장 Acorn 파서의 출처와 라이선스는 [vendor/README.md](../vendor/README.md)에 별도로 기록한다).

## 논문 (Papers)

| 통제 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01, 04–06 | [The Essence of Command Injection Attacks in Web Applications (Su & Wassermann, POPL 2006)](https://doi.org/10.1145/1111037.1111070) | 사용자 입력이 SQL 구문 구조를 바꾸지 못하도록 본문과 값을 엄격히 분리하는 형식적 근거 |
| 23–26 | [Obfuscating Code Vulnerabilities against Static Analysis in JavaScript Code (arXiv:2604.01131)](https://arxiv.org/abs/2604.01131) | JavaScript 정적 패턴 검사 단독의 한계와 데이터 흐름·회귀·실 DB 통합 검증 병행 근거 |

## 공개 프로젝트 및 표준 저장소 (Projects)

| 통제 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01–30 | [OWASP Application Security Verification Standard (ASVS)](https://github.com/OWASP/ASVS) | 데이터 검증, 매개변수화 쿼리, 접근 통제, 오류 처리·감사 로그 검증 기준 |
| 01–02, 15 | [node-postgres (`brianc/node-postgres`)](https://github.com/brianc/node-postgres) | `pg.Pool`·`pg.Client` 위치 매개변수 `$1` 바인딩과 트랜잭션 클라이언트 생명주기 |
| 03 | [PgBouncer (`pgbouncer/pgbouncer`)](https://github.com/pgbouncer/pgbouncer) | 트랜잭션 풀링 모드에서의 준비된 문장(`max_prepared_statements`) 및 연결 재사용 제약 |
| 22 | [SafeQL (`ts-safeql/safeql`)](https://github.com/ts-safeql/safeql) | 실제 PostgreSQL 스키마 대비 원시 SQL 열·타입 정적 검증 모델 |
| 28 | [pgAudit (`pgaudit/pgaudit`)](https://github.com/pgaudit/pgaudit) | PostgreSQL 세션·객체 단위 감사 로그 수집 및 검토 범위 기준 |

## 공식 문서 및 보안 공지 (Official Documentation & Advisories)

| 통제 범위 | 출처 | 참고 요지 |
| --- | --- | --- |
| 01–16 | [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | 매개변수화 쿼리, 식별자 허용 목록, 패턴 검색 및 최소 권한 방어 지침 |
| 01–02 | [PostgreSQL 17 Documentation — 53.2. Message Flow](https://www.postgresql.org/docs/17/protocol-flow.html) | Extended Query 프로토콜(Parse/Bind/Execute)과 서버 측 매개변수 바인딩 |
| 16 | [PostgreSQL 17 Documentation — 41.5. Basic Statements](https://www.postgresql.org/docs/17/plpgsql-statements.html) | PL/pgSQL 동적 SQL의 `format('%I', ...)` 식별자 조합과 `EXECUTE ... USING` 값 분리 |
| 16 | [PostgreSQL 17 Documentation — CREATE FUNCTION](https://www.postgresql.org/docs/17/sql-createfunction.html) | `SECURITY DEFINER` 함수의 `SET search_path` 고정과 `PUBLIC` `EXECUTE` 회수 |
| 18–19 | [PostgreSQL 17 Documentation — 39.5. Rules and Privileges](https://www.postgresql.org/docs/17/rules-privileges.html) | 뷰 소유자 대 호출자 권한 평가 및 RLS 경계 검토 기준 |
| 19–20 | [PostgreSQL 17 Documentation — 5.9. Row Security Policies](https://www.postgresql.org/docs/17/ddl-rowsecurity.html) | RLS `USING`·`WITH CHECK` 정책, 소유자 대상 `FORCE ROW LEVEL SECURITY` 및 `BYPASSRLS` |
| 19 | [PostgreSQL 17 Documentation — CREATE VIEW](https://www.postgresql.org/docs/17/sql-createview.html) | RLS 테이블 조회 뷰의 `security_invoker = true` 옵션 적용 기준 |
| 30 | [PostgreSQL: Versioning Policy](https://www.postgresql.org/support/versioning/) | PostgreSQL 메이저·마이너 지원 주기와 배포 서버 패치 버전 대조 기준 |
| 30 | [PostgreSQL Security Information — CVE-2024-4317](https://www.postgresql.org/support/security/CVE-2024-4317/) | 마이너 수정판 설치 뒤 클러스터 모든 DB·템플릿에 보정 SQL 실행이 필요한 사례 |
| 31 | [PostgreSQL 17 Documentation — COPY](https://www.postgresql.org/docs/17/sql-copy.html) | `COPY ... PROGRAM` 및 서버 파일 경로 접근 제한과 `FROM STDIN` 대안 |
| 32 | [PostgreSQL 17 Documentation — F.11. dblink](https://www.postgresql.org/docs/17/dblink.html) | 서버 밖 외부 DB 연결 확장, `dblink_connect_u` 및 `PUBLIC` 사용자 매핑 위험 통제 |
| 17, 33 | [PostgreSQL 17 Documentation — 21.2. Role Attributes](https://www.postgresql.org/docs/17/role-attributes.html) | `SUPERUSER`·`BYPASSRLS`·`CREATEROLE`·`REPLICATION`·`VALID UNTIL` 역할 속성 점검 |
| 18, 33 | [PostgreSQL 17 Documentation — 21.5. Predefined Roles](https://www.postgresql.org/docs/17/predefined-roles.html) | `pg_read/write_server_files`·`pg_execute_server_program`·`pg_read/write_all_data` 권한 범위 |
| 34 | [PostgreSQL 17 Documentation — ALTER SYSTEM](https://www.postgresql.org/docs/17/sql-altersystem.html) | `ALTER SYSTEM` 및 `GRANT ... ON PARAMETER` 매개변수 권한 위임 제한 |
