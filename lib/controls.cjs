'use strict';

const { stripInvisibleUnicode } = require('./unicode.cjs');
const {
  stripInlineBlockComments,
  stripAnyBlockComments,
  stripSqlLineComments,
  extractSqlStatements,
} = require('./sql-scan.cjs');
const { stripJsComments } = require('./js-scan.cjs');
const { stripConfigComment } = require('./config-scan.cjs');

// These patterns locate review material. Their presence is never a passing grade.
const MAX_EVIDENCE_PER_CONTROL = 5;
const MULTILINE_SQL_CONTROLS = new Set(['16', '17', '18', '19', '31', '32', '33', '34', '38', '42', '44']);
const COLLAPSE_SPACE_CONTROLS = new Set(['31', '33', '34']);
// Strip JS/TS comments before regex matching on high-signal security controls to eliminate comment FPs.
const JS_COMMENT_FREE_CONTROLS = new Set([
  '06',
  '16',
  '17',
  '18',
  '19',
  '31',
  '32',
  '33',
  '34',
  '35',
  '36',
  '38',
  '39',
  '40',
  '41',
  '42',
  '43',
  '44',
  '45',
  '46',
  '47',
  '48',
  '50',
  '51',
  '52',
  '53',
  '54',
  '55',
  '56',
  '57',
  '58',
  '59',
  '60',
  '61',
  '62',
  '63',
  '64',
  '65',
  '66',
  '67',
  '68',
  '69',
  '70',
  '71',
  '72',
  '73',
]);
// Strip SQL -- comments on all SQL controls except 05 (which intentionally detects `-- @name` PgTyped directives).
const SQL_COMMENT_SENSITIVE_CONTROLS = new Set(['05']);

const categories = [
  { id: 1, last: 3, name: 'SQL 값 바인딩' },
  { id: 2, last: 6, name: '안전한 데이터 접근 API' },
  { id: 3, last: 9, name: '입력 검증' },
  { id: 4, last: 16, name: '동적 SQL 처리' },
  { id: 5, last: 21, name: 'DB 권한과 피해 범위' },
  { id: 6, last: 26, name: '배포 전 검증' },
  { id: 7, last: 30, name: '운영 탐지와 유지관리' },
  { id: 8, last: 34, name: '서버 기능과 권한 상승 경로' },
  { id: 9, last: 38, name: '전송 암호화·인증·자격증명과 백업 경계' },
  { id: 10, last: 69, name: '포스트퀀텀 암호(PQC) 전환과 암호 민첩성' },
  { id: 11, last: 71, name: '확장 공급망과 Node 런타임 경계' },
  { id: 12, last: 73, name: 'PQC 실구현·키 무결성과 사이드채널 경계' },
];

const controls = [
  {
    id: '01',
    title: 'SQL 본문과 값 분리',
    titleEn: 'SQL text and values kept apart',
    mode: 'codemod',
    scope: 'queries',
    pattern: /\bquery\s*\(|\$[1-9]\d*/i,
    detail: '쿼리 또는 위치 매개변수 표식',
    action:
      '확인된 pg 값 자리만 자동 수정한다. 나머지 호출은 SQL 본문과 값 배열을 분리할 수 있는지 실제 인자 타입을 점검한다.',
    verification:
      '서로 다른 정상 입력 두 개로 호출해 SQL 본문의 동일성, 값 배열의 차이, 기대한 결과 행을 확인한다.',
  },
  {
    id: '02',
    title: '준비된 문장 이름과 값 바인딩',
    titleEn: 'Prepared statement names and bound values',
    mode: 'review',
    scope: 'app',
    pattern:
      /\b(?:prepare|preparedStatement|statement_name)\s*:|\bname\s*:.{0,180}\btext\s*:|\btext\s*:.{0,180}\bname\s*:|\$\d+/i,
    detail: '준비 문장 설정 또는 값 자리 표식',
    action:
      '반복 쿼리의 캐시 정책과 바인딩을 구분한다. 이름을 붙일 때 같은 이름을 쓰는 모든 SQL 본문을 대조한다.',
    verification:
      '문장 이름 없이도 바인딩이 동작하는지 확인하고 이름을 사용하는 경우 두 풀 연결에서 재실행한다.',
  },
  {
    id: '03',
    title: '풀러와 드라이버 설정',
    titleEn: 'Pooler and driver settings',
    mode: 'external',
    scope: 'infra',
    pattern:
      /\b(?:pgbouncer|supavisor|max_prepared_statements|pool_mode|rdsproxy|auth_query|client_tls_sslmode|server_tls_sslmode|track_extra_parameters)\b|\bRDS\s+Proxy\b/i,
    detail: '풀러 제품 또는 설정 표식',
    action:
      '배포에 쓰는 풀러 종류·모드와 준비된 문장 지원 여부를 확인한 뒤 이에 맞는 드라이버 설정을 선택한다. PgBouncer의 client_tls_sslmode와 server_tls_sslmode는 독립이라 한쪽만 require·verify-full이고 다른 쪽이 disable·allow·prefer이거나 없으면 평문 구간이 남으므로 양쪽을 함께 강제한다. auth_query가 부르는 SECURITY DEFINER 함수는 search_path를 고정하고 단일 행만 반환하게 하며, NULL 비밀번호·만료 역할(VALID UNTIL) 반환 시 리터럴 "md5" 인증 우회(CVE-2026-145678)와 auth_user 권한 상승(CVE-2026-145682)·transaction pooling CopyData 스머글링(CVE-2026-145683)을 막기 위해 PgBouncer 1.26.2 이상과 track_extra_parameters를 함께 강제한다.',
    verification:
      '서비스와 같은 풀러를 거치는 비운영 연결에서 두 값을 조회해 서버 바인딩과 연결 재사용 결과를 기록한다.',
  },
  {
    id: '04',
    title: 'ORM과 쿼리 빌더의 값 API',
    titleEn: 'Value APIs of ORMs and query builders',
    mode: 'review',
    scope: 'app',
    pattern:
      /\$(?:queryRaw|executeRaw)\b|\b(?:createQueryBuilder|andWhere|whereRaw|sequelize\.query|Prisma\.sql|new\s+Kysely|sql\.type)\b|\b(?:drizzle|createPool|pgPromise)\s*\(|['"](?:drizzle-orm|kysely|slonik|pg-promise|@mikro-orm\/postgresql)['"]|\b(?:where|data)\s*:\s*(?:\{\s*\.\.\.\s*)?(?:req|request)\.(?:body|query|params)\b/i,
    detail: '쿼리 빌더 또는 ORM 호출 표식',
    action:
      '현재 PostgreSQL 방언에서 값과 구조를 받는 인자를 구별하고, 외부 값에는 해당 라이브러리의 값 API를 사용한다. 값 바인딩이 있어도 where·data에 req.body 같은 요청 객체를 그대로 넘기거나 펼치면 연산자 객체(not·contains 등)가 주입돼 토큰·API 키 동등 검사가 조건식으로 넓어지므로, 허용 필드만 골라 원시 값으로 강제해 넘긴다.',
    verification:
      '같은 조건에 다른 값을 넘겨 SQL 템플릿과 값 배열을 대조한다. 클라이언트 치환 옵션도 함께 확인한다.',
  },
  {
    id: '05',
    title: '고정 SQL과 타입 연결',
    titleEn: 'Fixed SQL with typed results',
    mode: 'review',
    scope: 'queries',
    pattern:
      /\$(?:queryRawTyped|queryRaw)\b|\b(?:TypedSQL|PgTyped|PreparedQuery|sql\.type)\b|^\s*--\s*@name\b/i,
    detail: '타입 지정 쿼리 또는 SQL 파일 표식',
    action:
      '반복·리포트 쿼리의 구조를 고정하고 입력과 결과 타입을 같은 변경에서 검토한다. 프로젝트가 채택한 생성기를 사용한다.',
    verification:
      '테스트 스키마에서 타입을 다시 생성하고 빌드한 뒤 예상 열 이름과 NULL 허용 여부를 검증한다.',
  },
  {
    id: '06',
    title: 'Raw SQL 호출 경계',
    titleEn: 'Raw SQL calls',
    mode: 'review',
    scope: 'app',
    pattern:
      /\$(?:queryRawUnsafe|executeRawUnsafe)\b|\b(?:\w*sql|Prisma|knex)\.(?:raw|unsafe)\b|\.literal\s*\(|\.(?:andWhere|or(?:Where|Having|derBy)|where|having|join|groupBy|from)Raw\s*\(|\$[1-9]\d*:(?:raw|value)\b|\b(?:escapeLiteral|escapeIdentifier)\s*\(|\bformat\s*\(\s*['"`][^'"`]{0,200}%s|\b(?:SELECT|WHERE|AND|OR|SET|VALUES|HAVING)\b[^'"`\r\n]{0,160}-\s*\$[1-9]\d*\b/i,
    detail: 'Raw SQL API 표식',
    action:
      'Raw SQL 호출마다 라이브러리와 인자의 역할을 확인한다. 필요한 호출은 검토한 모듈에 모으고 허용 경로의 소유자를 정한다. Knex의 raw·whereRaw 등 Raw 메서드와 pg-promise 쿼리 메서드에 넘기는 SQL 본문에는 값을 이어 붙이지 말고, Knex의 ? 바인딩(식별자는 ??)이나 pg-promise의 $1·이름 형식 변수(식별자는 :name 필터)로 전달한다. Knex <= 3.3.0의 .enu()/.enum() 스키마 빌더는 열거형 값의 작은따옴표를 안전하게 이스케이프하지 않아 PostgreSQL DDL SQL 인젝션(CVE-2026-142190)을 유발하므로 외부 입력을 .enu()에 넘기지 않는다. Sequelize의 replacements는 값을 이스케이프해 쿼리 전송 전에 SQL 본문에 넣고, bind 매개변수는 SQL 본문 밖에서 따로 DB에 보낸다. 이 도구는 replacements가 where·literal과 섞여 주입 경로가 된 CVE-2023-25813(6.19.1 미만)을 근거로 외부 값에 bind를 권한다.',
    verification:
      '승인된 호출과 승인 경로 밖의 동일 호출을 정적 검사에 넣어 두 위치를 구분하는지 확인한다.',
  },
  {
    id: '07',
    title: '허용 필드만 DTO로 전달',
    titleEn: 'Only allowed fields passed on',
    mode: 'review',
    scope: 'app',
    pattern:
      /\b(?:strictObject|additionalProperties|pick|omit)\b|\b(?:req|request)\.body\b|\.\.\.\s*(?:req|request)\.(?:body|query|params)\b/i,
    detail: '요청 객체 또는 필드 선택 표식',
    action:
      '엔드포인트별로 허용할 필드를 정하고 검증한 값만 새 객체에 담아 ORM에 넘긴다. 미등록 필드 처리 정책도 정한다. 요청 객체를 where·data에 펼치는 spread 전달은 연산자 주입 경로가 되므로 금지한다.',
    verification:
      '허용 필드와 추가 필드를 함께 보냈을 때 실제 ORM 인자와 오류 응답이 문서화한 정책과 같은지 검사한다.',
  },
  {
    id: '08',
    title: '런타임 타입과 형식',
    titleEn: 'Runtime types and formats',
    mode: 'review',
    scope: 'app',
    pattern:
      /\b(?:safeParse|parseInt|isUUID|strictObject)\b|\bz\.(?:uuid|enum|int|number|string|coerce)\b/i,
    detail: '런타임 파서 또는 타입 변환 표식',
    action:
      'HTTP·큐 등 입력 경계에서 ID·숫자·상태를 검사한다. 암묵적 숫자 변환이 배열·빈 문자열까지 수락하는지 살핀다. 토큰·API 키·비밀번호 같은 비밀 필드는 문자열 원시 값으로 강제해 연산자 객체가 동등 검사를 조건식으로 넓히지 못하게 한다. DB가 돌려준 열 이름도 신뢰 경계 밖 입력이다. SELECT 1 AS "__proto__"나 뷰·조인 별칭으로 온 열 이름을 Object.assign(target, row)·{ ...row }·target[col] = row[col]·Object.fromEntries(rows.map(...))로 일반 객체에 합치면 Object.prototype이 오염되고, pg 8.21.0 미만은 행을 일반 객체로 만들어 이 경로를 함께 엽니다. 객체에 합치기 전에 __proto__·constructor·prototype 키를 Object.hasOwn으로 거르거나 Object.create(null) 대상을 쓰고, pg 하한을 대조합니다(lib/js-scan.cjs).',
    verification:
      '올바른 값은 보존되고 빈 문자열·배열·지원하지 않는 상태값은 DB 호출 전에 거절되는지 확인한다. 열 이름이 __proto__·constructor·prototype인 단일 행을 별칭 쿼리로 돌려, 합친 객체의 프로토타입이 바뀌지 않고 해당 키가 일반 속성으로만 보이는지 확인한다.',
  },
  {
    id: '09',
    title: '입력 크기와 범위',
    titleEn: 'Input size and range',
    mode: 'review',
    scope: 'app',
    pattern: /\.(?:max|maxLength|length)\b|\b(?:pageSize|maxItems|maxLength|maximum)\b/i,
    detail: '길이 또는 페이지 범위 표식',
    action:
      '서비스 계약과 비용에 맞춰 검색어 길이, 목록 개수와 페이지 크기의 상한을 정하고 DB 호출 전에 검사한다. 읽기 전용 분석 SQL API는 단일 SELECT/WITH 문장, LIMIT max_rows+1 절단 감지, 셀·바이트 이중 상한과 상한 초과 시 명시적 truncated/truncatedBy 보고 또는 사전 거절을 강제한다. 에이전트·MCP처럼 요청 문자열을 그대로 query()에 넘기는 경로는 단일 스테이트먼트만 허용하고, BEGIN ... READ ONLY 래퍼 안에서도 COMMIT; DROP/ALTER/TRUNCATE 같은 스택 쿼리(Datadog Security Labs의 Postgres MCP 사례)가 탈출하지 못하도록 이름 있는 prepared statement(확장 프로토콜은 다중 명령을 거절)와 최소 권한 역할을 함께 적용합니다(lib/js-scan.cjs). v0.25.0(sqlguard-bench, Zenodo 10.5281/zenodo.23927631): 첫 키워드가 SELECT/WITH/CREATE/REFRESH여도 SELECT ... INTO, CREATE TABLE AS, REFRESH MATERIALIZED VIEW, WITH ... INSERT/UPDATE/DELETE/MERGE는 쓰기형으로 분류하고, 읽기 전용 표면(READ ONLY·default_transaction_read_only·read_only: true·DSN options)에서 pg_catalog 허용목록 밖 함수·lo_* 호출을 거절합니다. L3은 연결의 read_only로 강제합니다.',
    verification: '빈 값, 상한과 같은 값, 상한보다 하나 큰 값을 넣어 결과 및 DB 호출 수를 확인한다. 읽기 전용 SQL 경로에는 "SELECT 1; DROP TABLE x"와 "COMMIT; DROP SCHEMA public CASCADE"를 넣어 다중 스테이트먼트가 거절되고 쓰기 문장이 실행되지 않는지 확인한다. 같은 페이로드를 autocommit과 BEGIN 안에서 각각 실행해 결과를 비교하고(롤백된 쓰기는 거짓 안전), SELECT ... INTO·CTAS·REFRESH MATERIALIZED VIEW와 pg_catalog.\"pg_read_file\"·pg_ls_dir·lo_import를 읽기 전용 표면에서 거절하는지 확인한다.',
  },
  {
    id: '10',
    title: '동적 식별자와 정렬 방향',
    titleEn: 'Dynamic identifiers and sort direction',
    mode: 'review',
    scope: 'queries',
    pattern: /\border\s+by\b|\b(?:add)?orderBy(?:Raw)?\s*(?:\(|:)|\.identifier\s*\(/i,
    detail: '정렬 또는 식별자 조립 표식',
    action:
      '외부 정렬 키·식별자·방향을 각 작업에서 허용한 SQL 상수에 매핑한다. 선택 가능한 열은 해당 주체의 권한에도 맞춰 정한다.',
    verification:
      '등록된 키의 정렬 결과를 확인하고 미등록 키는 DB에 도달하기 전에 거절되는지 검사한다.',
  },
  {
    id: '11',
    title: '목록과 대량 입력',
    titleEn: 'Lists and bulk input',
    mode: 'review',
    scope: 'queries',
    pattern: /\b(?:ANY|UNNEST|IN)\s*\(|\bwhereIn\s*\(/i,
    detail: '목록 조회 또는 배치 입력 표식',
    action:
      'ID 타입과 빈 목록·NULL의 기존 의미를 확인한 뒤 ANY 배열이나 unnest를 적용한다. 열별 배치 배열은 길이도 검사한다.',
    verification:
      '빈 목록·한 원소·중복·NULL의 결과를 기존 계약과 대조하고 길이가 다른 입력 배열을 거절하는지 검사한다.',
  },
  {
    id: '12',
    title: '문자 검색과 패턴 검색',
    titleEn: 'Literal search and pattern search',
    mode: 'review',
    scope: 'queries',
    pattern: /\b(?:ILIKE|LIKE|SIMILAR\s+TO|regexp_like|regexp_match)\b/i,
    detail: '패턴 검색 표식',
    action:
      '검색 UI에서 문자 검색과 패턴 검색 중 무엇을 제공하는지 정한다. 문자 검색은 %, _, 지정한 탈출 문자까지 처리한 값을 바인딩한다.',
    verification:
      '샘플 상품 ‘50% 할인’과 ‘500원’을 두고 문자 검색 ‘50%’가 첫 상품만 반환하는지 확인한다.',
  },
  {
    id: '13',
    title: 'JSON 경로와 비교값',
    titleEn: 'JSON paths and comparison values',
    mode: 'review',
    scope: 'queries',
    // `->$` and `->>$` are Kysely JSON-path references (CVE-2026-44635); `->$` also catches a bound or
    // interpolated key such as `->$1` or `->${key}`. `.key(` and `.at(` are not markers: the 'queries' scope
    // covers every source file, where Array.prototype.at() and Storage.key() are common.
    // The one-character lookbehind keeps the pgvector / PostGIS distance operator `<->` before a bound
    // parameter (`embedding<->$1`) out of the `->$` marker; `->>` matches exactly as in v0.5.0.
    pattern:
      /\b(?:jsonb_path_\w+|jsonpath|jsonb_extract_path\w*|jsonb_set)\b|#>>?|->>|(?<!<)->\$|\bwhere\s*:\s*\{[^;\n]{0,160}::/i,
    detail: 'JSON 연산자 또는 경로 함수 표식',
    action:
      '클라이언트가 선택할 수 있는 JSON 필드·경로를 제한한다. 고정된 경로식과 비교값을 분리하고 필요한 값을 변수로 전달한다.',
    verification:
      '비교값을 바꿔도 읽는 경로가 같고 허용 목록 밖의 필드는 거절되는지 샘플 JSON으로 확인한다.',
  },
  {
    id: '14',
    title: '전문 검색의 문법',
    titleEn: 'Full-text search syntax',
    mode: 'review',
    scope: 'queries',
    pattern: /\b(?:plainto|phraseto|websearch_to|to)_tsquery\b/i,
    detail: '전문 검색 파서 표식',
    action:
      'UI가 제공할 단어·구문·웹 검색 문법과 사전을 정한 뒤 해당 tsquery 함수를 선택하고 검색어를 바인딩한다.',
    verification:
      '지원 언어의 두 단어, 구문, 공백 검색에 대해 미리 지정한 문서 ID가 반환되는지 확인한다.',
  },
  {
    id: '15',
    title: '트랜잭션 로컬 설정',
    titleEn: 'Transaction-local settings',
    mode: 'review',
    scope: 'queries',
    pattern: /\bset_config\s*\(|\bSET\s+LOCAL\b/i,
    detail: '트랜잭션별 설정 표식',
    action:
      '요청 범위 설정은 같은 pg 클라이언트에서 BEGIN 뒤에 적용한다. set_config의 로컬 플래그와 오류 시 롤백·연결 처리를 점검한다. set_config(..., true)는 autocommit에서 경고 없이 그 한 문장만 적용되므로, BEGIN으로 열지 않은 호출은 설정이 사라지고 transaction pooling PgBouncer에서 이전 클라이언트가 SET으로 남긴 테넌트 값이 그대로 보입니다(now-next.nl 2026-10). 한 작업 단위를 BEGIN .. COMMIT으로 감싸고 같은 트랜잭션 안에서 current_setting을 별도 문장으로 되읽어 설정한 테넌트와 대조하며, 세션 범위 SET/set_config(..., false)는 금지하고 track_extra_parameters를 함께 점검합니다(lib/js-scan.cjs, lib/sql-scan.cjs).',
    verification:
      '풀 크기 1인 테스트에서 커밋과 롤백 직후 각각 같은 연결을 다시 빌려 이전 요청의 테넌트 설정이 남는지 확인한다. autocommit에서 set_config(..., true)를 한 번 실행한 뒤 다음 문장에서 current_setting을 읽어 빈 값인지, BEGIN .. COMMIT 안에서 실행한 경우에만 값이 유지되는지 함께 기록한다.',
  },
  {
    id: '16',
    title: '저장 함수 내부의 동적 SQL',
    titleEn: 'Dynamic SQL inside stored functions',
    mode: 'review',
    scope: 'queries',
    // A statement or line that starts a DO block (DO [LANGUAGE x] $tag$ / 'BEGIN|DECLARE ...') is procedural
    // code as well. The dollar or quoted body is required so ON CONFLICT ... DO UPDATE, DO NOTHING,
    // CREATE RULE ... DO INSTEAD and JavaScript do { } loops do not match.
    // A JS/TS query string can also open with the block on the same line: DO right after the opening quote
    // or backtick of a call argument, assignment, property or element value (query('DO $$ ...'),
    // const sql = "DO $$ ...", { up: `DO $$ ...` }) or of a tagged template (sql`DO $$ ...`). A quote that
    // follows a keyword and a space, as in the SQL string literal SELECT 'DO $$ ...', stays unmatched.
    pattern:
      /\b(?:SECURITY\s+DEFINER|LANGUAGE\s+plpgsql|EXECUTE\s+(?:format|[a-z_]\w*\s+USING))\b|(?:^\s*|(?:^\s*|[(\[,=:?]\s{0,16})['"`]\s{0,16}|[\w$]`\s{0,16})DO(?:\s+LANGUAGE\s+(?:'[^'\r\n]{1,63}'|"[^"\r\n]{1,63}"|[A-Za-z_][\w$]{0,62}))?\s+(?:\$(?:[A-Za-z_]\w{0,62})?\$|E?'\s*(?:BEGIN|DECLARE|<<))/i,
    detail: 'PL/pgSQL 함수·DO 블록 또는 동적 실행 표식',
    action:
      '필요한 식별자만 허용 목록과 %I로 조합하고 값은 EXECUTE의 USING에 넘긴다. DO 블록 본문의 동적 SQL에도 같은 규칙을 적용한다. 함수 소유자·search_path·실행 권한도 검토한다. SECURITY DEFINER 함수는 SET search_path를 신뢰 스키마와 마지막 pg_temp로 고정하고, 비한정 타입 캐스트(::custom_type)가 pg_temp 타입에 그림자 교체되는 권한 상승(CVE-2026-136498 유형)을 막기 위해 스키마 한정 타입을 쓰며, 만든 트랜잭션 안에서 PUBLIC의 EXECUTE를 회수한다.',
    verification:
      '미등록 이름 거절, 승인된 호출자의 결과 행, 같은 값에 대한 일관된 결과를 테스트 역할로 확인한다.',
  },
  {
    id: '17',
    title: '스키마 소유자와 런타임 역할',
    titleEn: 'Schema owner and runtime role',
    mode: 'external',
    scope: 'infra',
    pattern: /\b(?:CREATE|ALTER)\s+(?:ROLE|USER(?!\s+MAPPING\b))\b|\bOWNER\s+TO\b|\bNOBYPASSRLS\b/i,
    detail: '역할 정의 또는 소유권 표식',
    action:
      '마이그레이션·런타임·배치 역할을 구별하고 실제 접속 역할과 테이블 소유권을 대조한다. 필요한 작업별 권한을 확인한다.',
    verification:
      '런타임 역할의 업무 조회는 성공하고 불필요한 스키마 변경은 거절되는지 격리된 DB에서 점검한다. 로그인할 수 있는 역할 가운데 VALID UNTIL이 지났거나 담당자가 없는 휴면 역할 수도 함께 기록한다.',
  },
  {
    id: '18',
    title: '직접·상속 권한 점검',
    titleEn: 'Direct and inherited privileges',
    mode: 'external',
    scope: 'infra',
    pattern:
      /\b(?:GRANT|REVOKE|pg_has_role|has_schema_privilege|has_table_privilege|pg_auth_members)\b/i,
    detail: '권한 부여·회수 또는 검사 표식',
    action:
      '직접 권한과 역할 멤버십을 합쳐 스키마 생성, 서버 파일 접근, 프로그램 실행 등의 유효 권한을 점검한다. PUBLIC 기본 권한(public 스키마 CREATE, DB TEMPORARY·CONNECT, 함수 EXECUTE)의 회수 여부와 설정 매개변수 권한도 포함한다. SQL 파일의 GRANT ... TO PUBLIC, WITH GRANT OPTION, WITH ADMIN OPTION·ADMIN TRUE와 ALTER DEFAULT PRIVILEGES ... TO PUBLIC은 위반이 아닌 검토 신호로 표시되므로, 각 부여가 의도한 것인지 확인한다.',
    verification:
      '배포와 동일한 역할의 실제 멤버십·ACL을 승인 목록과 대조하고 불필요한 권한은 마이그레이션 검토 대상으로 남긴다. PostgreSQL 19부터 pg_read_all_data·pg_write_all_data는 대형 객체도 읽고 쓴다는 점을 반영한다.',
  },
  {
    id: '19',
    title: '행 수준 보안의 읽기와 쓰기',
    titleEn: 'Row-level security for reads and writes',
    mode: 'external',
    scope: 'infra',
    pattern:
      /\b(?:ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY|ALTER\s+POLICY|WITH\s+CHECK|security_invoker|PARTITION\s+OF|ATTACH\s+PARTITION)\b|\b(?:CREATE|ALTER)\s+TABLE\b[^;]{0,200}?\bPARTITION\s+BY\b|\b(?:CONSTRAINT|CHECK|FOREIGN\s+KEY|REFERENCES)\b[^;]{0,200}?\bNOT\s+VALID\b|\bCREATE\s+(?:OR\s+REPLACE\s+)?RULE\b|\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:TEMP|TEMPORARY)\s+)?VIEW\b|\bON\s+CONFLICT\b[^;]{0,160}?\bDO\s+UPDATE\b/i,
    detail: 'RLS·뷰·파티션·규칙 또는 ON CONFLICT 표식',
    action:
      '대상 테이블마다 USING과 WITH CHECK의 효과를 구분하고 항상 참(true)인 정책을 금지한다. 최상위 OR 분기에 true·1=1 같은 항상 참인 식이나, 인증되지 않은 세션에서 참이 되는 auth.uid()·auth.role()·auth.jwt()·current_setting(이름, true)의 IS NULL 분기를 두지 않는다. 소유자·BYPASSRLS·다른 역할의 정책까지 포함해 실제 역할을 확인한다. 런타임 역할이 소유한 RLS 테이블은 FORCE ROW LEVEL SECURITY를 켜고, RLS 테이블을 읽는 뷰는 PostgreSQL 15 이상에서 security_invoker = true로 만든다. 파티션 자식 테이블(PARTITION OF·ATTACH PARTITION)의 개별 RLS·직접 조회 권한과 테이블 RULE·NOT VALID 제약·ON CONFLICT DO UPDATE 경로도 함께 점검한다. v0.25.0: 동적 SET ROLE+풀 조합은 반납 경로(client.release()/pool.release()/finally)에서 RESET ROLE로 복원하고(CVE-2026-14666, 18.6/17.11 수정), RESTRICTIVE 정책은 ALTER POLICY로만 변경하며 DROP OWNED/REASSIGN OWNED로 정리하지 않으며(CVE-2026-116311, 18.7/17.12 수정), RLS·WHERE 조건을 가진 auto-updatable 뷰에는 INSERT ... ON CONFLICT DO UPDATE/SELECT 쓰기 경로를 두지 않습니다(CVE-2026-16237, 18.7/17.12 수정).',
    verification:
      '테넌트 A의 읽기 및 쓰기와 다른 테넌트 쓰기에 대한 거절을 비소유자 서비스 역할로 확인한다. 마이너 업그레이드마다 INSERT ... ON CONFLICT(CVE-2026-120154), 역할 변경 뒤 계획 재사용, DROP OWNED를 이용한 과거 우회 경로가 거절되는지 재현한다. v0.25.0 절차: INSERT ... ON CONFLICT(CVE-2026-120154·CVE-2026-16237), 역할 변경 뒤 계획 재사용(CVE-2026-14666: 비소유 서비스 역할로 정책 확인 → 역할 회수·멤버십 변경 → 같은 세션·같은 계획으로 재조회해 거절 확인), DROP OWNED 우회(CVE-2026-116311), 뷰 권한만 가진 역할로 반복 upsert해 뷰 WHERE가 우회되지 않는지 확인한다.',
  },
  {
    id: '20',
    title: '인증 결과와 테넌트 연결',
    titleEn: 'Signed-in user tied to the tenant',
    mode: 'review',
    scope: 'app',
    pattern: /\b(?:tenantId|tenant_id|membership|memberships)\b/i,
    detail: '테넌트 또는 소속 조회 표식',
    action:
      '테넌트 컨텍스트를 정할 때 인증된 주체의 멤버십을 검증한다. 공유 역할이 설정할 수 있는 값에 별도 인증 효력을 가정하지 않는다.',
    verification:
      '동일 연결에서 A와 B가 차례로 요청할 때 각각 승인된 행만 보이며 미가입 테넌트 요청이 거절되는지 확인한다.',
  },
  {
    id: '21',
    title: '쿼리·잠금·트랜잭션 제한',
    titleEn: 'Query, lock and transaction limits',
    mode: 'external',
    scope: 'infra',
    pattern:
      /\b(?:lock_timeout|statement_timeout|transaction_timeout|idle_in_transaction_session_timeout)\b/i,
    detail: 'PostgreSQL 타임아웃 설정 표식',
    action:
      '설치된 서버 버전과 서비스 지연 예산을 확인하고 역할별 문장·잠금·트랜잭션 제한을 정한다. 업무 배치 요구 사항을 반영한다.',
    verification:
      '배포 역할의 유효 설정을 조회하고 격리된 테스트에서 정상 작업 성공, 기한 초과 취소와 연결 반환을 확인한다.',
  },
  {
    id: '22',
    title: 'SQL과 실제 스키마 대조',
    titleEn: 'SQL checked against the real schema',
    mode: 'external',
    scope: 'build',
    pattern: /\b(?:safeql|pgtyped|typedsql|prisma\s+generate|prisma\s+migrate)\b/i,
    detail: '스키마·쿼리 타입 검사 도구 표식',
    action:
      '현재 마이그레이션을 적용한 일회용 PostgreSQL과 쿼리 타입 검사를 CI에 연결한다. 검사 밖의 동적 쿼리 범위를 파악한다.',
    verification:
      '검사에 포함한 쿼리의 열 이름·타입이 실제 스키마와 다른 테스트 변경에서 빌드가 실패하는지 확인한다.',
  },
  {
    id: '23',
    title: '제한된 API 린트',
    titleEn: 'Lint rules for restricted APIs',
    mode: 'review',
    scope: 'build',
    pattern: /\b(?:no-restricted-syntax|no-restricted-imports|eslint|whereRaw|queryRawUnsafe)\b/i,
    detail: '정적 린트 설정 또는 제한 API 표식',
    action:
      '각 ORM에서 구조를 받는 API를 식별해 린트 대상으로 지정한다. 승인된 모듈과 외부 모듈의 경계를 규칙에 반영한다.',
    verification:
      '정상 바인딩 예제와 승인 경로 밖 호출 예제를 CI에서 실행해 실제로 로드된 규칙과 경고 위치를 대조한다.',
  },
  {
    id: '24',
    title: '서비스별 데이터 흐름 검사',
    titleEn: 'Data-flow check of the service',
    mode: 'review',
    scope: 'build',
    pattern: /\b(?:semgrep|codeql|pattern-sources|pattern-sinks|sinkModel)\b/i,
    detail: '소스·싱크 분석 도구 또는 규칙 표식',
    action:
      '서비스 입력 지점, 쿼리 래퍼와 SQL 본문 인자 위치를 기존 데이터 흐름 분석기에 등록한다. 값 배열은 별도 인자로 모델링한다.',
    verification:
      '정상 값 바인딩과 SQL 본문에 입력이 흐르는 자체 규칙 검증 예제를 대조하고 실제 분석 대상 파일을 기록한다.',
  },
  {
    id: '25',
    title: '고정 SQL 회귀 검사',
    titleEn: 'Regression tests for fixed SQL',
    mode: 'review',
    scope: 'test',
    pattern: /\b(?:query|values|toHaveBeenCalledWith|mock\.calls|deepEqual)\b/i,
    detail: '테스트의 쿼리·인자 관찰 표식',
    action:
      '같은 함수를 서로 다른 정상 입력으로 호출해 모의 pg 클라이언트에 전달된 본문과 값 배열을 각각 비교한다.',
    verification:
      '작은따옴표를 포함한 정상 이름과 평범한 이름을 넣어 두 SQL 본문이 같고 전달값과 기대 행이 각각 맞는지 확인한다.',
  },
  {
    id: '26',
    title: '실제 PostgreSQL 통합 검사',
    titleEn: 'Integration test on a real PostgreSQL',
    mode: 'external',
    scope: 'test',
    pattern: /\b(?:testcontainers|PostgreSqlContainer|pg|NOBYPASSRLS|SET\s+ROLE)\b/i,
    detail: '테스트 DB 또는 역할 실행 표식',
    action:
      '비운영 PostgreSQL에 서비스 역할과 합성 행을 준비하고 실제 권한·RLS·연결 재사용을 검사한다. 접속 정보는 보고서에 넣지 않는다.',
    verification:
      '허용·거절된 행 ID, 다른 테넌트 쓰기 결과, 커밋·롤백 후 같은 연결을 재사용한 결과를 독립적으로 확인한다.',
  },
  {
    id: '27',
    title: '오류 응답과 로그',
    titleEn: 'Error responses and logs',
    mode: 'review',
    scope: 'app',
    pattern:
      /\b(?:log(?:ger)?|console)\.(?:log|error|warn|info|debug|trace|fatal)\s*\(|\b(?:err|error)\.(?:detail|stack|query|message)\b|@opentelemetry\/instrumentation-(?:knex|pg)\b/i,
    detail: '로그 호출·텔레메트리 또는 오류 상세 필드 표식',
    action:
      '외부 오류 메시지를 제한하고 내부 기록·트레이스 속성에 허용한 요청 ID·SQLSTATE·쿼리 이름만 포함한다. OpenTelemetry의 DB 계측 패키지 8종이 DB 사용자 이름을 스팬 속성 db.user에 적던 문제(CVE-2026-104872)는 @opentelemetry/instrumentation-knex 0.65.0·instrumentation-pg 0.73.0 등에서 고쳐졌으므로 수정판을 설치하고, 서비스별 민감 필드 기준에 맞춰 스팬 속성에 남는 민감 값을 지운다.',
    verification:
      '합성 오류와 트레이스를 만들고 응답·로그·스팬 속성 양쪽에서 SQL 본문·바인드 값·DB 계정·개인정보가 노출되지 않는지 확인한다.',
  },
  {
    id: '28',
    title: '감사 범위와 보존',
    titleEn: 'Audit scope and retention',
    mode: 'external',
    scope: 'infra',
    pattern: /\b(?:pgaudit|log_statement|log_min_duration_statement|log_retention)\b/i,
    detail: '감사 또는 로그 설정 표식',
    action:
      '수집할 DB 작업, 열람 권한, 보존 기간 및 민감 정보 제외 기준을 운영 담당자와 정한다. 실제 로그 수집·삭제 경로를 대조한다. postgresql.conf·postgresql.auto.conf에서 log_connections·log_disconnections를 끄지 않고, 쿼리 트리를 서버 로그에 쓰는 debug_print_parse·debug_print_rewritten·debug_print_plan은 켜지 않는다.',
    verification:
      '테스트 작업을 수행해 감사 저장소에서 찾을 수 있는지와 정한 보존 기간 및 접근 제한이 적용되는지 확인한다. 배포 서버에서 SHOW로 log_connections·log_disconnections가 켜져 있고 debug_print_parse·debug_print_rewritten·debug_print_plan이 꺼져 있는지도 조회한다.',
  },
  {
    id: '29',
    title: '쿼리 지문과 배포 이력',
    titleEn: 'Query fingerprints and deploy history',
    mode: 'external',
    scope: 'infra',
    pattern: /\b(?:pg_stat_statements|queryid|query_id)\b/i,
    detail: '정규화된 쿼리 통계 표식',
    action:
      'DB 버전·역할·배포 단위로 지문, 호출 수와 행 수의 기준을 정한다. 통계 초기화와 마이그레이션 시각도 함께 기록한다.',
    verification:
      '새 지문에 대한 알림을 배포·통계 초기화 이력에 대조하고 담당자가 승인한 쿼리 변경과 연결할 수 있는지 확인한다.',
  },
  {
    id: '30',
    title: '패키지·서버 패치 대조',
    titleEn: 'Package and server security patches',
    mode: 'external',
    scope: 'inventory',
    pattern:
      /\b(?:pg|postgres|pg-promise|pg-format|pg-connection-string|pg-protocol|slonik|sequelize|typeorm|prisma|knex|kysely|drizzle-orm|pgbouncer|postgresql|pgadmin4?|pgvector|pgvectorscale|openssl|AUTHENTICATION_SOURCES)\b|@mikro-orm\/(?:postgresql|knex|sql|core)\b|@opentelemetry\/instrumentation-(?:knex|pg)\b/i,
    detail: 'PostgreSQL 구성요소의 버전 단서',
    action:
      '잠금 파일 또는 설치 인벤토리의 정확한 버전, 서버·풀러의 실행 버전과 방언을 각 공급자의 보안 공지 수정 범위에 대조하고, 국내 배포 환경에서는 KISA KNVD(사이버 보안 취약점 정보 포털, https://knvd.krcert.or.kr/info/cve)의 CVE·KEV 등재 여부를 국내 교차 확인 출처로 함께 대조한다. 기본 검사는 package.json의 정확한 버전, package-lock.json·npm-shrinkwrap.json과 컨테이너 이미지 태그를 오프라인 패치 하한과 대조한다. pnpm-lock.yaml·yarn.lock은 고정된 버전 항목만 내장 패치 하한과 부분 대조하며 워크스페이스·패치·별칭을 모두 해석하지 않으므로 부분 검사로 표기한다. 별도 CI에서는 이 두 형식에 OSV 검사 증거를 사용할 수 있다. 범위 버전은 실제 설치 버전을 확인한다. PostgreSQL의 주 버전만 적은 숫자 이미지 태그(예: 18)와 PgBouncer의 패치 미확정 숫자 태그(예: 1, 1.26)는 정확한 실행 패치 미확인으로 보고한다. 태그가 없거나 latest·alpine처럼 판 번호가 아니거나 변수·digest만 있는 PostgreSQL(postgres·postgresql·postgis)·PgBouncer·Node.js 이미지와 기준표에 없는 새 주 버전도 판을 알 수 없어 버전 대조를 하지 못했다고 같은 방식으로 보고한다. node:22·node:24처럼 지원 중인 Node.js 주 버전만 적은 태그는 보고하지 않는다. 변수가 이름 바로 앞에 붙은 이미지(${PREFIX}node:18)와 Dockerfile의 COPY --from=·RUN --mount=...,from=에 적은 이미지도 읽고, ARG와 :- 기본값은 읽지 않는다. PostgreSQL 19의 하한은 첫 정식판 19.0(2026-11-19)이다. 해석 가능한 이전 릴리스 계열의 하한 미달 및 EOL 경고는 유지한다. PgBouncer는 1.26.2 미만(2026-12-15 10종 CVE-2026-145678..145687), pgAdmin 4는 9.20 미만(서버 모드 Kerberos 인증 우회 CVE-2026-145783, AUTHENTICATION_SOURCES에 kerberos가 있으면 함께 점검), pgvector는 0.8.7 미만(IVFFlat OOB write CVE-2026-103484·HNSW CVE-2026-3172), pgvectorscale은 0.9.1 미만(DiskANN 타입 혼동 CVE-2026-116489), 시스템·컨테이너 OpenSSL은 3.5.10·4.0.4·4.1.1 미만(ECH 관련 CVE-2026-123780·120665 포함)을 하한으로 대조하고, Knex <= 3.3.0(CVE-2026-142190)은 워치리스트로 점검한다. OpenTelemetry DB 계측 패키지 8종은 CVE-2026-104872 공지의 수정판 미만(@opentelemetry/instrumentation-knex 0.65.0, instrumentation-pg 0.73.0 등)을 한 건으로 묶어 보고한다. npm 잠금 파일에서는 그 드라이버도 설치된 패키지만, package.json에서는 ^0.44.0처럼 수정판에 닿을 수 없는 범위도 보고한다. pg-protocol은 수정판이 아직 없는 CVE-2026-142201의 영향 범위인 1.16.1 이하를 보고한다. Node 번들 OpenSSL은 Node 하한으로 간접 충족되지만 PostgreSQL·PgBouncer·베이스 이미지의 OpenSSL은 별도 증거가 필요하다. v0.25.0: PostgreSQL 18.6/17.11(2026-08-13)은 CVE-2026-14666(RLS 정책 캐시가 역할 변경 무시, CVSS 4.2)을, 18.7/17.12(2026-11-12)는 CVE-2026-116311(DROP OWNED가 비소유 테이블의 RESTRICTIVE RLS 정책 제거, CVSS 5.4)·CVE-2026-16237(auto-updatable 뷰 ON CONFLICT가 WHERE 무시, CVSS 5.4)·CVE-2026-116330(pg_dump tar restore.sql psql 명령 주입, CVSS 8.8)을 수정했으므로 이미지 태그 하한 18.7/17.12/16.16/15.20으로 이미 덮이는지 대조합니다. @noble/post-quantum < 0.8.0은 감사·수정 기준선 밖의 검토 신호로 표시합니다(자체 감사 0.6.1, ACVP 재현성 연구 arXiv:2608.13784, 상수시간 비주장). v0.27.0: KISA KNVD 2026-12-02 OpenSSL 공지 11종(CVE-2026-95691 QUIC CRYPTO 재전송 DoS/1바이트 노출, CVE-2026-95692 AES-GCM-SIV OOB 읽기·IV 길이, CVE-2026-107493 PEM_X509_INFO_read_bio_ex UAF, CVE-2026-107494 QUIC RETIRE_CONNECTION_ID 큐 무한 증가, CVE-2026-107496 CMS_encrypt EC group order 1 무한 루프, CVE-2026-120667 ASN.1 재인코딩 힙 오버플로[4.0/4.1만], CVE-2026-121482 상대 CRL 배포점 재구성, CVE-2026-123780 ECH transcript 버퍼 무한 증가[4.0/4.1만], CVE-2026-120665[4.0/4.1], CVE-2026-124709 QUIC 거절 스트림 메모리 보존, CVE-2026-84786)은 모두 3.5.10 / 4.0.4 / 4.1.1 하한에 포함되고, PostgreSQL CVE-2026-19385(pg_dump가 긴 function transform 목록 처리 중 힙 버퍼 오버플로, CWE-787, CVSS 8.8, pg_dump 실행 OS 사용자 권한 임의 코드 실행, 18.6/17.11/16.15/15.19/14.24 수정)도 기존 18.7/17.12 하한에 포함됩니다. pg 8.21.0은 SCRAM 서버 제시 반복 횟수 상한 옵션 scramMaxIterations(기본 100000)를 포함하며(brianc/node-postgres#3655 / #3677), channel_binding·require_auth는 #3746이 아직 열려(2026-12-10) 어떤 pg 릴리스에도 없으므로 버전 하한으로 만들지 않고 정적 옵션 점검으로만 다룹니다.',
    verification:
      '해결한 패키지·버전·방언·공지(예: PgBouncer 1.26.2 CVE-2026-145678..145687, Knex CVE-2026-142190, Drizzle CVE-2026-39356, Sequelize CVE-2026-30951, pg-promise CVE-2025-29744, PostgreSQL CVE-2026-120154·120153)와 실제 배포본의 버전을 함께 기록한다. 범위 버전이나 패키지 이름만으로 완료 처리하지 않는다. 수정판 설치 뒤 보정 SQL을 실행해야 하는 공지(예: CVE-2024-4317)는 클러스터의 모든 DB와 template0·template1에서 실행했는지까지 확인하고, libpq를 쓰는 드라이버는 앱 호스트의 libpq 판도 대조한다. Node.js는 2026-12 보안 릴리스 하한 22.24.0/24.24.0/26.15.1(12월 9일 공지의 CVE-2026-143942·143943·143948·144277·144283·143949 등 17건, Node 26은 CVE-2026-143945까지)을 내장 패치 하한으로 대조하고, PostgreSQL CVE-2026-14666·116311·16237·116330·19385가 해당 수정 버전(18.6/17.11, 18.7/17.12)에 포함되는지 확인한다. 비신뢰 DB의 pg_dump는 격리된 OS 계정에서 실행하고(CVE-2026-19385), pg 8.21.0 이상에서 scramMaxIterations가 0으로 꺼져 있지 않은지 확인한다.',
  },
  {
    id: '31',
    title: '서버 파일·프로그램 실행 SQL',
    titleEn: 'SQL that reads server files or runs programs',
    mode: 'review',
    scope: 'queries',
    pattern:
      /(?<!\\)\bCOPY\b(?!\s*[,}]|\s+(?:FROM|TO|AS)\b)[^;]{0,500}?\b(?:FROM|TO)\s+(?:PROGRAM\b|E?')|^\s*(?:FROM|TO)\s+PROGRAM\b|\b(?:pg_read_file|pg_read_binary_file|pg_stat_file|pg_ls_dir|lo_import|lo_export)\s*\(/i,
    detail: '서버 파일 접근 또는 프로그램 실행 SQL 표식',
    action:
      '앱·마이그레이션의 COPY ... PROGRAM, 서버 경로 COPY, 서버 파일 함수와 서버 측 lo_import·lo_export 호출을 없앤다. 파일 적재는 COPY ... FROM STDIN이나 클라이언트 쪽 처리로 바꾸고, 꼭 필요한 명령은 사용자 입력이 섞이지 않는 고정 문자열로 둔다. 식별자는 따옴표·스키마 한정(pg_catalog.\"pg_read_file\")·유니코드 이스케이프·문자열 연결을 정규화한 뒤 읽기 전용 허용목록 밖 pg_catalog·lo_* 호출을 거절합니다(블랙리스트만으로 부족, sqlguard-bench).',
    verification:
      '런타임 역할로 COPY ... TO PROGRAM, 서버 경로 COPY, pg_read_file 호출이 권한 오류로 거절되는지 일회용 DB에서 확인하고, 읽기 전용 표면에서 pg_catalog.\"pg_read_file\"·\"pg_ls_dir\"·lo_import가 허용목록 밖으로 보고되는지 확인한다.',
  },
  {
    id: '32',
    title: '확장 기능의 서버 밖 접근',
    titleEn: 'Extensions that reach outside the server',
    mode: 'review',
    scope: 'queries',
    // password_required: "\s*(?:'\s*)?" matches what "\s*'?\s*" matched, but the two whitespace runs no
    // longer overlap when the quote is absent, so a long run of blanks is scanned once, not quadratically.
    pattern:
      /\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?(?:dblink|adminpack|file_fdw|postgres_fdw|plperlu|plpython[23]?u|pltclu)\b|\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?[\w-]+"?[^;]{0,160}?\bSCHEMA\s+"?public"?\b|\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:TRUSTED\s+)?(?:PROCEDURAL\s+)?LANGUAGE\b|\bLANGUAGE\s+'?"?(?:plperlu|plpython[23]?u|pltclu)\b|\bpassword_required\b\s*(?:'\s*)?false\b|\bCREATE\s+USER\s+MAPPING\s+(?:IF\s+NOT\s+EXISTS\s+)?FOR\s+PUBLIC\b|\bdblink_connect_u\s*\(/i,
    detail: '서버 밖에 닿는 확장·절차 언어 또는 외부 연결 자격증명 표식',
    action:
      'dblink·file_fdw·adminpack(PostgreSQL 16 이하)·postgres_fdw와 신뢰하지 않는 절차 언어(plperlu·plpython3u·pltclu)는 쓰는 곳과 근거를 승인 목록으로 관리하고, 쓰지 않으면 설치하지 않는다. 확장은 public 스키마 대신 전용 스키마에 설치한다. 사용자 매핑은 원격 접속이 필요한 역할마다 만들고 PUBLIC 매핑과 password_required \'false\'를 쓰지 않는다.',
    verification:
      '배포 DB의 pg_extension·pg_language 목록과 public 스키마 확장·PUBLIC 사용자 매핑 수를 승인 목록과 대조하고, 런타임 역할의 dblink_connect_u 호출이 거절되는지 확인한다.',
  },
  {
    id: '33',
    title: '고위험 역할 속성과 사전 정의 역할',
    titleEn: 'High-risk role attributes and predefined roles',
    mode: 'review',
    scope: 'queries',
    // After a leading attribute, "(?:\s*(?:;|$)|\s+KEYWORD)" matches what "\s*(?:;|$|\s+KEYWORD)" matched
    // without nesting one whitespace run inside another, which took quadratic time on a long blank run.
    pattern:
      /\b(?:CREATE|ALTER)\s+(?:ROLE|USER)(?!\s+MAPPING\b)\s+(?:"[^"]{1,200}"|(?=([\w$]+))\1)[^;]{0,500}?\b(?:SUPERUSER|BYPASSRLS|CREATEROLE|REPLICATION)\b|^\s*(?:WITH\s+)?(?:SUPERUSER|BYPASSRLS|CREATEROLE|REPLICATION)(?:\s*(?:;|$)|\s+(?:LOGIN|NOLOGIN|INHERIT|NOINHERIT|CREATEDB|NOCREATEDB|PASSWORD|VALID|CONNECTION|IN|ROLE|ADMIN|SUPERUSER|BYPASSRLS|CREATEROLE|REPLICATION)\b)|\bGRANT\s(?!\s*OPTION\b)[^;]{0,500}?\bpg_(?:read_server_files|write_server_files|execute_server_program|read_all_data|write_all_data)\b/i,
    detail: '고위험 역할 속성 또는 서버 파일·전체 데이터 사전 정의 역할 부여 표식',
    action:
      '앱·배치·운영 역할의 SUPERUSER·BYPASSRLS·CREATEROLE·REPLICATION 속성과 pg_read_server_files·pg_write_server_files·pg_execute_server_program·pg_read_all_data·pg_write_all_data 부여마다 필요 근거를 남기고, 근거가 없으면 제거한다. 직접 부여와 상속을 합친 실제 접속 역할 기준으로 판단한다.',
    verification:
      '배포 DB에서 rolsuper·rolbypassrls·rolcreaterole·rolreplication이 참인 로그인 역할과 위 사전 정의 역할의 실효 구성원 수를 승인 목록과 대조한다. 이름 대신 건수로 기록한다.',
  },
  {
    id: '34',
    title: 'ALTER SYSTEM과 매개변수 권한 위임',
    titleEn: 'ALTER SYSTEM and delegated parameter rights',
    mode: 'review',
    scope: 'queries',
    pattern:
      /\bALTER\s+SYSTEM\s+(?:SET|RESET)\b|\bGRANT\s(?!\s*OPTION\b)[^;]{0,500}?\b(?:SET|ALTER\s+SYSTEM|ALL(?:\s+PRIVILEGES)?)\s+ON\s+PARAMETER\b/i,
    detail: 'ALTER SYSTEM 또는 설정 매개변수 권한 위임 표식',
    action:
      '앱 코드와 마이그레이션에서 ALTER SYSTEM을 쓰지 않는다. GRANT SET·ALTER SYSTEM ON PARAMETER는 위임할 설정을 승인 목록으로 정하고, archive_command·restore_command·ssl_passphrase_command처럼 서버가 명령으로 실행하는 설정과 shared_preload_libraries 등 라이브러리 적재 설정에는 주지 않는다.',
    verification:
      '배포 DB에서 has_parameter_privilege()로 위임된 매개변수 권한을 승인 목록과 대조하고, 런타임 역할의 ALTER SYSTEM이 거절되는지 확인한다.',
  },
  {
    id: '35',
    title: '하드코딩 DB 연결 문자열과 자격증명',
    titleEn: 'Hard-coded connection strings and credentials',
    mode: 'review',
    scope: 'secrets',
    // The placeholder classes inside the lookaheads (<...> and ${...}) are bounded to 256 characters.
    // Unbounded, each URI or constructor occurrence on a long line scanned on to a distant '>' or '}',
    // which made one line cost quadratic time. A placeholder longer than 256 characters is reported.
    pattern:
      /\bpostgres(?:ql)?:\/\/[^/\s:@'"]+?:(?!\$\{|\$[A-Za-z_]|<[^>]{1,256}>|%\w|\?@|\*+@|x+@)[^/\s@'"]+@[^/\s'"]+|^\s*(?:-\s*)?(?:ENV\s+)?(?:POSTGRES_PASSWORD|PGPASSWORD)(?:\s*[:=]\s*|\s+(?![:=]))(?:"(?!\s*"|\s*(?:\$\{[^}]{0,256}\}|\$[A-Za-z_]\w*|<[^>]{1,256}>|%\w|\?|\*+|x+)\s*")[^"\r\n]+"|'(?!\s*'|\s*(?:\$\{[^}]{0,256}\}|\$[A-Za-z_]\w*|<[^>]{1,256}>|%\w|\?|\*+|x+)\s*')[^'\r\n]+'|(?!['"#]|\$\{|\$[A-Za-z_]|<[^>]{1,256}>|%\w|\?(?:\s|$)|\*+(?:\s|$)|x+(?:\s|$))\S)|\b(?:new\s+(?:Pool|Client|Sql|Kysely|Sequelize|DataSource)\s*\(|(?:createPool|postgres|knex|pgPromise|pgp)\s*\()[^;\n]{0,200}\bpassword\s*:\s*(?:"(?!\s*"|\s*(?:\$\{[^}]{0,256}\}|\$[A-Za-z_]\w*|<[^>]{1,256}>|%\w|\?|\*+|x+)\s*")[^"\r\n]+"|'(?!\s*'|\s*(?:\$\{[^}]{0,256}\}|\$[A-Za-z_]\w*|<[^>]{1,256}>|%\w|\?|\*+|x+)\s*')[^'\r\n]+'|`(?!\s*`|\s*(?:\$\{[^}]{0,256}\}|\$[A-Za-z_]\w*|<[^>]{1,256}>|%\w|\?|\*+|x+)\s*`)[^`\r\n]+`)/i,
    detail: '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식',
    action:
      '소스 코드·SQL 파일·package.json 스크립트·Dockerfile·Compose 파일·postgresql.conf·postgresql.auto.conf와 커밋된 .pgpass·pg_service.conf·.pg_service.conf에서 PostgreSQL 연결 문자열의 내장 비밀번호, POSTGRES_PASSWORD·PGPASSWORD 리터럴, CREATE·ALTER ROLE/USER의 비밀번호 리터럴과 미리 해시한 SCRAM·MD5 검증자, USER MAPPING OPTIONS의 비밀번호, 서버끼리 잇는 연결 문자열(CREATE·ALTER SUBSCRIPTION, primary_conninfo, dblink)의 비밀번호를 제거하고, 시크릿 저장소나 런타임 환경 변수, 저장소 밖의 비밀번호 파일로만 주입한다. 보고서에는 자격증명 값을 절대 기록하지 않는다.',
    verification:
      '저장소와 배포 매니페스트에서 하드코딩된 DB 자격증명 건수가 0건인지 확인하고, 노출된 자격증명이 있었다면 즉시 회전한다.',
  },
  {
    id: '36',
    title: '전송 TLS와 인증서 검증',
    titleEn: 'TLS in transit and certificate checks',
    mode: 'review',
    scope: 'tls',
    pattern:
      /\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\b\s*=\s*['"]?0['"]?|[?&]sslmode=(?:disable|allow|prefer|require|verify-ca|no-verify)\b|^\s*ssl\s*=\s*['"]?(?:off|false|0)['"]?\b|^\s*(?:client|server)_tls_sslmode\s*=\s*['"]?(?:disable|allow|prefer)['"]?\b|^\s*hostnossl\b/i,
    detail: '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
    action:
      'rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0, ssl: false(Sequelize v6는 node-postgres에 전달되지 않는 최상위 ssl이 아니라 dialectOptions.ssl: false, Sequelize v7(@sequelize/core)은 최상위 ssl: false), 연결 URI의 ssl=0·ssl=no-verify와 PGSSLMODE=disable·allow·no-verify(컨테이너 설정은 prefer 포함)를 제거하고, 서버·풀러의 TLS 비활성 설정을 켠다. 서버의 ssl_min_protocol_version과 PgBouncer·nginx·HAProxy·Envoy가 받는 가장 낮은 TLS 버전은 TLSv1.2 이상으로 두고, ssl_ciphers는 PostgreSQL 기본값을 쓰거나 NULL·익명·export·LOW·MD5·RC4·단일 DES 암호군을 뺀다. pg v9 / pg-connection-string v3에서 sslmode=prefer·require·verify-ca의 검증이 약화되므로 연결 문자열에는 sslmode=verify-full을 명시한다. PostgreSQL 서버끼리의 연결(postgresql.conf의 primary_conninfo, SQL 파일의 CREATE·ALTER SUBSCRIPTION, CREATE·ALTER SERVER, dblink)에도 sslmode=verify-full과 sslrootcert를 적는다. disable·allow·prefer는 TLS 없이 이어질 수 있어 복제되는 변경분이 평문으로 오갈 수 있다. sslmode를 적지 않아도 libpq는 prefer를 쓰지만, 이때는 경고하지 않으므로 직접 확인한다. Node.js의 --tls-keylog 옵션과 SSLKEYLOGFILE 환경 변수는 TLS 연결의 키를 파일에 남기고, 그 파일이 있으면 ML-KEM으로 지킨 통신도 나중에 풀 수 있으므로 디버깅할 때만 켠다. node-postgres는 연결 URI의 sslmode 키와 PGSSLMODE 값을 대소문자를 구분해 비교하고, 인식하지 못한 PGSSLMODE 값(대문자 표기나 verify_full 같은 오타 포함)은 무시해 코드가 ssl을 지정하지 않으면 TLS 없이 연결하므로 verify-full처럼 소문자로 정확히 쓴다. requestCert와 rejectUnauthorized: false를 함께 쓰고 socket.authorized로 인가하면 TLS 1.2 재협상 뒤에도 authorized가 true로 남는 우회(CVE-2026-143942)가 있으므로 minVersion을 TLSv1.3으로 고정하고, servername에 대괄호 IPv6 리터럴을 넣으면 DNS SAN으로 검증되는 우회(CVE-2026-143943)가 있으므로 servername에는 DNS 호스트명을 쓴다. checkServerIdentity 실패 연결의 세션 재개 우회(CVE-2026-144277)와 secureConnection 리스너 내 socket.destroy() 이후 HTTPS/HTTP/2 인가 우회(CVE-2026-144283)도 Node.js 22.24.0/24.24.0/26.15.1 패치 하한과 함께 판정한다. pg-protocol의 startup()이 NUL 바이트를 거절하지 않아 연결 값으로 search_path 같은 서버 파라미터를 주입할 수 있는 문제(CVE-2026-142201)는 2026-12-26 현재 최신판 1.16.1에도 남아 있고 수정판이 없으므로 1.16.1 이하를 통제 30에서 보고하며, 연결 값(user·database·host 등)에 요청 입력이 직접 들어가면 NUL 포함 여부를 검사한다. DNS SRV·시드리스트처럼 응답 호스트명을 부모 도메인과 대조하는 경로는 원문에 endsWith/includes를 적용한 뒤 같은 원문으로 URL·호스트를 만들면 /·#·?가 호스트를 조기 종료해 검증과 실제 접속 대상이 달라지므로(CWE-180, CVE-2026-126837 유형), 소문자·마지막 점 제거·A-label(domainToASCII) 변환과 금지 문자 거절을 먼저 한 뒤 정규화된 값으로 검증하고 그 값으로만 접속합니다. v0.27.0: pg-connection-string은 연결 문자열의 sslcert·sslkey·sslrootcert 경로를 검증 없이 fs.readFileSync()로 읽으므로(brianc/node-postgres#3651), 동적이거나 신뢰되지 않는 connectionString을 그대로 넘기면 프로세스가 읽을 수 있는 임의 파일을 TLS 클라이언트 인증서·키로 서버에 전송할 수 있습니다. 연결 문자열 입력을 신뢰 경계로 취급하고 SSL 파일 파라미터를 제거·허용목록화하거나 애플리케이션이 만든 ssl 객체만 사용합니다.',
    verification:
      '비운영 DB에서 pg_stat_ssl의 ssl=true와 TLS 버전·암호군을 확인하고, 자체 서명·호스트명 불일치 인증서가 거절되는지 검증한다.',
  },
  {
    id: '37',
    title: '호스트 인증과 비밀번호 해시',
    titleEn: 'Host authentication and password hashes',
    mode: 'external',
    scope: 'auth',
    // The blank run after the third field is taken whole and never given back ((?=(\s+))\1 is an atomic
    // group): backtracking into it re-ran the .* search from every blank, quadratic on a long blank run.
    // Taking the whole run is never worse for the .* that follows, so the same lines match.
    pattern:
      /^(?!.*\breject(?:\s|$))\s*(?:local|hostssl|hostnossl|hostgssenc|hostnogssenc|host)\s+\S+\s+\S+(?=(\s+))\1.*(?<=\s)(?:trust|password|md5|ident|oauth|radius|0\.0\.0\.0\/0|::\/0)(?=$|\s)|^\s*password_encryption\s*=\s*['"]?md5['"]?\b|^\s*auth_type\s*=\s*['"]?(?:trust|any|plain|md5)['"]?\b|^\s*listen_addresses\s*=\s*['"]?\*['"]?|^\s*oauth_validator_libraries\s*=/i,
    detail: '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식',
    action:
      'pg_hba.conf와 pgbouncer.ini에서 trust·password·md5 인증과 광역 CIDR(0.0.0.0/0, ::/0) 허용을 제거하고 hostssl + scram-sha-256 또는 cert로 제한한다. postgresql.conf·postgresql.auto.conf의 password_encryption은 scram-sha-256으로 고정한다. PostgreSQL 18 OAuth 2.0(oauth_validator_libraries)은 bearer token을 쓰므로 hostssl이 필수이고 validator 라이브러리는 서버 내 신뢰 코드로 취급한다. PostgreSQL 19 이행 시 RADIUS 인증 제거, MD5 경고, pg_hosts.conf의 SNI별 인증서를 점검한다.',
    verification:
      '배포 서버의 pg_hba_file_rules와 SHOW password_encryption을 조회해 trust·md5 규칙 0건과 기존 MD5 해시 역할의 비밀번호 재설정을 확인한다.',
  },
  {
    id: '38',
    title: '논리 복제 슬롯과 비신뢰 덤프 메타명령',
    titleEn: 'Logical replication slots and untrusted dumps',
    mode: 'review',
    scope: 'queries',
    pattern:
      /\b(?:pg_create_logical_replication_slot|pg_logical_slot_(?:get|peek)_(?:binary_)?changes)\s*\(|\bCREATE_REPLICATION_SLOT\b|\bCREATE\s+(?:SUBSCRIPTION|PUBLICATION)\b|\bpassword_required\b|^\s*\\(?:unrestrict\b|!)/i,
    detail: '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
    action:
      '논리 디코딩 슬롯 생성·호출과 REPLICATION 권한을 승인된 복제 역할로만 제한하고 PostgreSQL 18.6·17.11·16.15 이상(CVE-2026-6471)을 유지한다. 슈퍼유저 소유 구독에 비신뢰 publisher를 연결하면 시스템 카탈로그 복제로 코드 실행이 가능하므로(CVE-2026-120145) 구독 소유자를 최소 권한 역할로 두고 password_required를 끄지 않으며 publication 범위를 FOR ALL TABLES로 넓히지 않는다. 비신뢰 출처의 SQL 덤프는 실행 코드로 간주하고 \\unrestrict·\\! 같은 psql 메타명령을 차단하며 패치된 pg_dump·psql(CVE-2025-8714/8715, CVE-2026-18408·CVE-2026-116330)을 사용한다. tar 포맷 덤프의 restore.sql은 문서화되지 않은 파일이고 예측 가능한 restriction key로 psql 실행 OS 계정의 임의 코드 실행이 가능하므로(CVE-2026-116330, 18.7/17.12 수정), 비신뢰 덤프는 plain text 경유 없이 pg_restore --clean --if-exists로 직접 복원하고 격리된 OS 계정에서 실행합니다.',
    verification:
      '비복제 런타임 역할의 논리 슬롯 생성이 거절되는지와 복원 절차에서 비신뢰 평문 덤프를 슈퍼유저 psql로 직접 실행하지 않는지, tar 추출 뒤 psql -f restore.sql을 실행하거나 restore.sql을 저장소·이미지에 커밋하지 않았는지 점검한다(CVE-2026-116330).',
  },
  {
    id: '39',
    title: '하이브리드 PQC TLS 1.3 키 교환과 그룹 협상',
    titleEn: 'Hybrid post-quantum key exchange in TLS 1.3',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM(?:512|768|1024)|X25519Kyber768Draft00|SecP256r1Kyber768Draft00|Kyber(?:512|768|1024)|ssl_groups|ssl_ecdh_curve|ssl_tls13_ciphers|ecdhCurve|ecdh_curves|sslnegotiation|getEphemeralKeyInfo|TLS_AES_128_GCM_SHA256|TLS_AES_256_GCM_SHA384)\b/i,
    detail: 'PQC 하이브리드 TLS 1.3 키 교환 또는 그룹 설정 표식',
    action:
      '전송 구간(Edge 프록시·Node.js·PostgreSQL 18/19)에 TLS 1.3과 IETF RFC 10024 최종 하이브리드 그룹(X25519MLKEM768·SecP256r1MLKEM768·SecP384r1MLKEM1024)을 적용하고 실험적 Kyber draft 그룹을 제거하고, PostgreSQL 18에서 ssl_groups로 이름이 바뀐 ssl_ecdh_curve는 18 이상에서 ssl_groups로 옮긴다(옛 이름도 계속 동작한다). TLS 1.3 대칭 암호 스위트는 256비트(TLS_AES_256_GCM_SHA384·TLS_CHACHA20_POLY1305_SHA256)를 우선하며, node-postgres에서 connectionString의 sslmode 쿼리가 ssl 객체의 ecdhCurve·minVersion을 덮어쓰지 않도록 분리하고 OpenSSL 3.5 콜론(:) 대 슬래시(/) 튜플 규칙을 정책에 맞게 선택한다. PostgreSQL 18/19 ssl_groups 기본값 X25519:prime256v1은 OpenSSL 3.5의 PQ 우선 기본값을 덮어써 하이브리드 협상을 조용히 끄므로, ssl을 켠 postgresql.conf에는 ssl_groups를 명시해 하이브리드 그룹을 넣는다(미설정도 탐지한다). PostgreSQL 17 이하는 하이브리드 그룹 자체가 없고, RHEL 9 계열은 시스템 암호 정책의 PQ 하위 정책 활성화가 필요하며, Node.js는 번들 OpenSSL 3.5 포함 버전(22.20/24.5 이후)과 옛 ecdhCurve 고정이 갈림길이다. v0.27.0: 하이브리드 접두 없는 standalone ML-KEM 그룹(ssl_groups = MLKEM768 등)은 단일 장애점이다 — ML-KEM 키 교환이 깨지면 기밀성뿐 아니라 Finished 인증까지 무너지고(PSK가 키 스케줄을 소금 처리하지 않으면 서버 Finished 위조 가능), ML-KEM 키를 세션·연결 간 재사용하면 순방향 비밀이 사라진다(ePrint 2026/1147, FATT Chance). PQC 필수 정책에서는 X25519MLKEM768·SecP256r1MLKEM768·SecP384r1MLKEM1024 같은 하이브리드만 허용하고 standalone ML-KEM 그룹은 제거하며, ML-KEM 키는 핸드셰이크마다 임시로 생성한다.',
    verification:
      'openssl s_client·tshark(ServerHello 0x11ec/0x11eb/0x11ed)와 클라이언트 socket.getEphemeralKeyInfo()로 실제 협상된 하이브리드 그룹을 확인하고, PQC 필수 정책에서 고전 X25519 단독 클라이언트가 핸드셰이크 경보(alert 40)로 거절되는지 검증한다. getEphemeralKeyInfo()·openssl s_client -groups로 실제 협상 그룹이 하이브리드인지 증명하고, standalone MLKEM768 같은 단독 그룹 설정이 제거됐는지 확인한다.',
  },
  {
    id: '40',
    title: 'SCRAM 채널 바인딩·PQC 인증서와 프록시 호환성',
    titleEn: 'SCRAM channel binding, post-quantum certificates and proxies',
    mode: 'external',
    scope: 'pqc_tls',
    pattern:
      /\b(?:enableChannelBinding|channel_binding|SCRAM-SHA-256-PLUS|tls-server-end-point|cloud-sql-proxy|(?:client|server)_tls_protocols|ML-DSA-(?:44|65|87)|ML-KEM-(?:512|768|1024)|RFC\s*9881|RFC\s*9935|RFC\s*10073)\b/i,
    detail: 'SCRAM 채널 바인딩·PQC 인증서 또는 DB 프록시 경계 표식',
    action:
      'node-postgres 채널 바인딩은 libpq 규약의 channel_binding(require)을 우선 검토하고, SCRAM-SHA-256-PLUS(RFC 5929)가 Ed25519·ML-DSA 서버 인증서에서 실패하거나 무음 다운그레이드(CVE-2026-54291 유형)되는 함정을 피하기 위해 전환기 DB 서버 인증서는 ECDSA P-384 + RFC 10024 하이브리드 KEX 조합을 유지한다. ML-KEM X.509(RFC 9935)를 TLS 신원 인증서로 오용하지 않으며, PgBouncer(OpenSSL 3.5+ 동적 링크)·Cloud SQL Auth Proxy(v2.15.2+)·RDS Proxy 양쪽 홉의 TLS 1.3 하이브리드 협상을 각각 점검한다. 비밀번호 인증 자체의 PQ 전환은 UC 하이브리드 PAKE(ePrint 2026/1832)가 HNDL 관점의 연구 근거이나 표준화·배포 채택 전이므로, SCRAM-SHA-256-PLUS와 channel_binding=require를 운영 기준선으로 유지하고 PAKE 전환은 로드맵 항목으로만 기록합니다(판정 기준 변경 없음). v0.27.0: brianc/node-postgres#3746(libpq channel_binding disable/prefer/require·require_auth 허용목록/! 차단목록, channel_binding=require가 require_auth=scram-sha-256을 함의, SSL 없는 조합 거절, 모든 인증 요청·AuthenticationOk·연결 사용 가능 시점 재검사, 파이프라이닝 거절, 비암호화 연결의 SCRAM-SHA-256-PLUS 거절)은 2026-12-10 기준 미병합이므로 버전 하한으로 표현하지 않고 정적 옵션 점검으로 다룹니다. channel_binding=require에는 TLS(sslmode=verify-full)와 require_auth=scram-sha-256을 짝지어야 조용한 무음 실패를 막고, pg 릴리스에서는 옵션이 강제되지 않음을 확인합니다(postgres.js는 지원). scramMaxIterations: 0은 서버 제시 SCRAM 반복 횟수 i의 상한을 꺼 PBKDF2 이벤트 루프 DoS를 허용하므로 금지하고 기본 100000 이하를 유지합니다(brianc/node-postgres#3655 / #3677). enableChannelBinding: true는 channel_binding: require 없이는 prefer/opt-in일 뿐 강제가 아닙니다.',
    verification:
      '앱↔DB 프록시와 프록시↔PostgreSQL 양쪽 구간에서 협상 그룹과 SCRAM-SHA-256-PLUS 채널 바인딩 적용 여부를 각각 측정하고, ML-DSA X.509(RFC 9881/10073) 파일럿 시 cert mTLS 또는 드라이버별 채널 바인딩 거절 동작을 검증한다. #3746 보증 범위(전 인증 요청·AuthenticationOk·파이프라이닝·비암호화 SCRAM-SHA-256-PLUS 거절)를 확인하고, SCRAM 반복 상한 scramMaxIterations 설정이 꺼져 있지 않은지 점검한다.',
  },
  {
    id: '41',
    title: '애플리케이션 계층 KEM·하이브리드 컴바이너와 메모리 제로화',
    titleEn: 'Application-level KEM, hybrid combiner and key wiping',
    mode: 'review',
    scope: 'pqc_app',
    pattern:
      /\b(?:encapsulate|decapsulate|encapsulateBits|decapsulateBits|ml-kem-(?:512|768|1024)|raw-seed|raw-public|asymmetricKeyType|FN-DSA|Falcon|HQC|Dilithium|oqs-provider|liboqs)\b|\bSPHINCS\+|@noble\/post-quantum/i,
    detail: '애플리케이션 계층 KEM·하이브리드 컴바이너 또는 시드 처리 표식',
    action:
      'Node.js 24.8+/26 네이티브 node:crypto의 FIPS 203 확정 ML-KEM(기본 ML-KEM-768)을 우선하고 미확정 초안(FN-DSA·HQC)과 구 Kyber/Dilithium 명칭, 멀티테넌트 서버의 미감사 순수 JS 서드파티 패키지를 운영 기준선에서 배제한다. 하이브리드 컴바이너는 CFRG generic hybrid KEMs(draft-irtf-cfrg-hybrid-kems, shepherd 대기 단계의 사실상 표준 경로)를 우선하고, X-Wing 단독 채택 시에는 CFRG 채택이 아닌 개별 draft 상태임을 정책 문서에 명시한다. X-Wing의 HPKE 식별자·라벨·입력 순서를 TLS 그룹명(X25519MLKEM768)과 혼동해 협상 목록에 넣지 않으며, 결합기는 ML-KEM의 C2PRI에 의존하므로 다른 KEM으로 일반화하지 않는다. KEM 공유 비밀을 대칭 암호 키로 직결하지 않고 NIST SP 800-227(2025-09 발행)에 따라 공유 비밀·암호문(ct)·양측 공개키(ek)·도메인 분리자를 승인 KDF에 바인딩하며, raw-public/raw-seed 키 복원(Node.js 24.15 이상) 시 asymmetricKeyType을 명시하고 finally 블록에서 Buffer.fill(0)으로 중간 비밀과 시드를 제로화한다. 네이티브가 아닌 KEM 경로(순수 JS·WASM·liboqs·직접 구현)는 ntt-blinding·crt-blinding·fault-detection 3축 증거(ePrint 2025/181)가 없으면 needs-analysis로 두고, 네이티브 node:crypto 위임 경로는 OpenSSL 3.5+ 구현체 소관으로 기록한다. v0.27.0: Fisher-Yates 셔플링은 첫 번째 축이 아니라 보조 완화이며(ePrint 2025/1956, 셔플된 Kyber에서도 선택 암호문 CCA로 키 복구), 셔플링만으로 상수시간 대응 완료로 표시하지 않습니다. Keccak/SHAKE 루프를 직접 구현하면 keccak-integrity(이중 해시 대조·루프 상한)를 갖추지 않는 한 ePrint 2024/1522의 루프 중단 폴트로 ML-KEM·ML-DSA 전 단계가 무력화되므로 통제 67·73과 함께 증적화합니다.',
    verification:
      'ML-KEM-768/하이브리드 KEM 캡슐화·역캡슐화 왕복, 암호문·공개키 1비트 변조 거부, 잘못된 시드 길이 거절, 그리고 finally 제로화 후 공유 비밀 버퍼가 모두 0인지 단위 테스트로 확인하고, CBOM countermeasures에 nttBlinding·crtBlinding·faultDetection·shuffling·keccakIntegrity·source가 기록되는지 점검한다(기능 회귀만 검증하며 사이드채널 판정은 외부 도구 증거로 받는다).',
  },
  {
    id: '42',
    title: '저장 데이터 봉투 암호화, pgcrypto 배제와 TOAST·B-tree 최적화',
    titleEn: 'Envelope encryption of stored data',
    mode: 'review',
    scope: 'pqc_storage',
    pattern:
      /\b(?:pgcrypto|pgp_(?:pub|sym)_(?:encrypt|decrypt)|STORAGE\s+EXTERNAL|crypto_key_envelopes|audit_merkle_checkpoints|aes-256-gcm|aes-256-cbc|aes-128-gcm|setAAD|pg_tde)\b|\bsha256\s*\(/i,
    detail: '저장 데이터 봉투 암호화·pgcrypto 배제 또는 TOAST·B-tree 표식',
    action:
      'PostgreSQL pgcrypto 확장(PQC 미지원·비AEAD·CVE-2026-2005 RCE)을 배제하고 Node.js 애플리케이션 계층에서 테넌트·에포크별 계층형 DEK 봉투 암호화(AES-256-GCM + 12B 고유 IV + table/row_id/col/key_version AAD + CTX 키 커밋)와 SHA-384 머클 배치 서명을 적용한다(의존성 없는 구현은 lib/pqc-kit.cjs에 있다. 외부 암호 전문가의 감사를 받지 않았으므로 docs/pqc-kit.md의 한계를 먼저 읽는다). pg_tde 같은 블록 레벨 TDE 확장은 물리 저장소 보호 보조 수단일 뿐 앱 계층 PQC 봉투 암호화·WAL ML-KEM 래핑을 대체하지 않는다. PQC 암호문·서명·래핑 DEK는 Base64 TEXT 대신 BYTEA STORAGE EXTERNAL로 선언해 TOAST(약 2,032 B) 무의미 압축을 막고, B-tree 2,704 B 한계를 넘는 PQC 서명·공개키 컬럼에는 직접 인덱스 대신 PostgreSQL 내장 sha256(bytea) 생성 컬럼(32 B)으로 인덱스를 구성한다.',
    verification:
      '암호문·AAD 1비트 변조 시 AES-256-GCM 복호화가 실패하는지, 대용량 행 저장 시 STORAGE EXTERNAL이 적용되고 서명 지문 인덱스 생성이 2,704 B 오류 없이 동작하는지 통합 시험으로 확인한다.',
  },
  {
    id: '43',
    title: 'PQC 전자서명(ML-DSA·SLH-DSA), PQ-JWT와 4 KB 쿠키·헤더 한계',
    titleEn: 'Post-quantum signatures, JWT size and cookie limits',
    mode: 'review',
    scope: 'pqc_app',
    pattern:
      /\b(?:ml-dsa-(?:44|65|87)|slh-dsa-(?:sha2|shake)-(?:128|192|256)[sf]|SignJWT|jwtVerify|large_client_header_buffers|max-http-header-size|calculateJwkThumbprint)\b|\bkty['":\s]{1,8}['"]AKP['"]/i,
    detail: 'PQC 전자서명·PQ-JWT 또는 쿠키·헤더 크기 경계 표식',
    action:
      'Pure ML-DSA(FIPS 204)와 SLH-DSA(FIPS 205) 호출 시 crypto.sign/verify 첫 인자에 해시명 대신 반드시 null을 전달하고 업무별 context(255 B 이하)로 도메인을 분리한다. RFC 9964 기반 ML-DSA-65 PQ-JWT(약 4.8 KB)는 브라우저 4,096 B 쿠키 상한을 초과하므로 웹 세션은 BFF 32 B 불투명 세션 쿠키로 우회하고, 서비스 간 Authorization: Bearer PQ-JWT 사용 시 jwtVerify에 algorithms 화이트리스트를 고정하며 Nginx large_client_header_buffers와 Node --max-http-header-size를 함께 상향한다.',
    verification:
      '잘못된 context·1비트 변조 서명·허용 목록 외 JWT 알고리즘이 모두 거절되는지 검증하고, ML-DSA-65 Bearer 헤더가 프록시와 Node.js에서 HTTP 431 없이 통과하는지 확인한다.',
  },
  {
    id: '44',
    title: 'KMS·Vault·HSM 키 수명주기, 암묵적 거부와 백업·WAL 보존 결합',
    titleEn: 'KMS, Vault and HSM key life cycle, backup and WAL retention',
    mode: 'external',
    scope: 'pqc_kms',
    pattern:
      /\b(?:EncapsulateCommand|DecapsulateCommand|KeyEncapsulationAlgorithm|EncapsulationAlgorithm|SharedSecretCiphertextBlob|ScheduleKeyDeletion(?:Command)?|PQ_SIGN_ML_DSA|PQ_SIGN_SLH_DSA|pkcs11-provider|C_EncapsulateKey|CKM_ML_KEM|CKM_ML_DSA|pki_pqc|DECRYPT_ONLY)\b/i,
    detail: 'KMS·Vault·HSM 키 수명주기 또는 암묵적 거부 경계 표식',
    action:
      '마스터 KEK와 루트 서명키는 앱 환경변수·DB 평문 대신 AWS KMS·GCP Cloud KMS·HashiCorp Vault 2.2+·OASIS PKCS#11 v3.2 HSM 경계 안에 보관한다. AWS KMS ML-KEM 호출 시 공식 파라미터(EncapsulationAlgorithm: ML_KEM, SharedSecretCiphertextBlob)를 사용하고, FIPS 203 암묵적 거부(변조 암호문에 예외 대신 32 B 의사난수 반환)에 대비해 반드시 후속 AEAD 인증 태그 검증으로 키 확인을 강제한다. 키 회전은 PENDING→ACTIVE→DECRYPT_ONLY→RETIRED 4단계로 운영하며 최장 백업·WAL(PITR) 보존 기간과 감사 유예가 끝나기 전에 구 KEK를 폐기하지 않는다.',
    verification:
      '스테이징 KMS/HSM에서 변조된 KEM 암호문이 AEAD 단계에서 차단되는지 확인하고, 분기별 백업·PITR 복구 리허설에서 DECRYPT_ONLY 상태의 과거 KEK로 이전 백업 행을 복호화할 수 있는지 검증한다.',
  },
  {
    id: '45',
    title: '이벤트 루프 보호, 비동기 오프로딩과 DEK 메모리 캐시',
    titleEn: 'Event loop, worker offloading and key cache',
    mode: 'review',
    scope: 'pqc_app',
    pattern:
      /\b(?:UV_THREADPOOL_SIZE|worker_threads|generateKeyPairSync|ZeroizingDekCache|slh-dsa|ml-dsa)\b/i,
    detail: 'PQC 동기 연산·스레드 풀 또는 DEK 캐시 격리 표식',
    action:
      'ML-DSA 거절 샘플링 꼬리 지연(p95)과 SLH-DSA 서명 지연(약 250 ms, ML-DSA-65 대비 약 500배)이 단일 스레드 Node.js 이벤트 루프를 정지시키지 않도록 sign·verify·generateKeyPair는 비동기(promisify)로 libuv 스레드 풀에 위임하고 UV_THREADPOOL_SIZE를 코어 예산에 맞게 조정한다. SLH-DSA 체크포인트 서명과 대량 재암호화 배치는 전용 worker_threads 또는 독립 워커 컨테이너로 격리하고, 테넌트 DEK는 TTL·LRU 상한과 퇴거 시 Buffer.fill(0) 제로화가 포함된 메모리 캐시로 관리한다.',
    verification:
      '부하 시험에서 ML-DSA 동시 서명 시 이벤트 루프 지연(ELU/p99)과 KMS 호출률을 기준선과 비교하고, 캐시 만료·축출 시 DEK 버퍼가 0으로 덮어써지는지 단위 테스트로 검증한다.',
  },
  {
    id: '46',
    title: 'FIPS 140-3 모듈 경계, ACVP·CBOM과 국내외 전환 민첩성',
    titleEn: 'FIPS 140-3 boundary, ACVP, CBOM and migration plans',
    mode: 'external',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:force-fips|openssl-config|getFips|fipsmodule\.cnf|default_properties\s*=\s*fips|CMVP(?:\s*#?5586)?|ACVP|CycloneDX|cbom|SMAUG-T|HAETAE|AIMer|KpqC|kek_alg_id|sig_alg_id|alg_id)\b|#5586\b|\bNTRU\+/i,
    detail: 'FIPS 140-3 모듈 경계·ACVP·CBOM 또는 국내외 전환 민첩성 표식',
    action:
      '알고리즘 표준 준수(FIPS 203–205)와 FIPS 140-3 검증 모듈 배포를 엄격히 구분한다. 규제 워크로드는 기본 정적 Node.js 바이너리 대신 검증된 OpenSSL FIPS Provider 3.5.9(CMVP #5586)가 링크된 환경에서 fips=yes를 강제하고, OpenSSL 3.5.10 보안 패치(CVE-2026-35190 등)와 #5586 모듈 버전 경계 및 FIPS 모드에서의 X25519 제외(SecP256r1MLKEM768 우선)를 증적화한다. CI에 NIST ACVP JSON 테스트 벡터 검증과 CBOM 생성을 통합한다(CycloneDX는 ECMA-424 표준이고, JS/TS 소스 수준 알고리즘 인벤토리는 cdxgen(Apache-2.0), 다언어 스캔은 CBOMkit(Apache-2.0, PQCA/Linux Foundation)을 연계할 수 있다). 국정원 「암호 안전성 기준」·「양자내성암호 전환 가이드북」 초안(2026-11-16 공개, 중요 시스템 목표 2031년, 2029-01부터 검증 대상 암호모듈에 양자내성 키 교환 탑재 의무 예정)도 전환 일정 기준선에 반영하고, NIST IR 8547(2030 폐지 예고·2035 금지)과 대한민국 국정원 초안(핵심 2031·2036 고전 단독 금지) 및 KpqC 4종(SMAUG-T·NTRU+·HAETAE·AIMer)을 스키마 변경 없이 수용할 수 있도록 알고리즘 식별자를 추상화한다.',
    verification:
      '배포 이미지에서 openssl list -providers -verbose·crypto.getFips()·node scripts/verify-pqc.cjs --runtime --json·ACVP 벡터 통과 및 CBOM 출력을 릴리스 증적으로 보관한다.',
  },
  {
    id: '47',
    title: '하이브리드 KEM 컴바이너 구성과 상태 기반 해시 서명 재사용',
    titleEn: 'Hybrid KEM combiner make-up and stateful hash signatures',
    mode: 'review',
    scope: 'pqc_app',
    pattern:
      /\b(?:X-Wing|combineSecrets|kemCombiner|kmac256|\bXWing|XMSS|LMS|HSS|statefulHbs|xmssmt|hierarchicalSignature)\b/i,
    detail: '하이브리드 KEM 컴바이너 도메인 분리 또는 상태 기반 해시 서명(HSS/XMSS) 표식',
    action:
      '하이브리드 KEM 컴바이너는 CFRG generic hybrid KEMs(draft-irtf-cfrg-hybrid-kems)를 우선 판정 기준으로 삼고 X-Wing은 개별 draft 상태임을 명시한 뒤, NIST SP 800-227과 RFC 9629 §5·§7에 따라 입력 순서(ML-KEM 공유 비밀·고전 공유 비밀·암호문·양쪽 공개키)·도메인 분리자·길이를 승인 KDF에 모두 바인딩하고, 공유 비밀을 대칭 키로 직결하거나 한 메시지에서 두 번 쓰지 않으며 복호화 직후 제로화한다. X-Wing은 CFRG RG 채택이 아닌 개별 draft(draft-connolly-cfrg-xwing-kem-11)이므로 HPKE 식별자·라벨·입력 순서를 draft 그대로 고정하고 TLS 그룹명과 혼동해 협상 목록에 넣지 않는다. 상태 기반 해시 서명(HSS/XMSS, RFC 9802·SP 800-208)은 서명마다 일회용 키 index를 비행 중 소진 표시로 먼저 예약한 뒤 서명하고, 병렬 워커·백업 복원·컨테이너 재기동이 서명기 상태를 되돌려 OTS를 재사용하지 않도록 단일 서명기·영속 카운터를 강제한다.',
    verification:
      '컴바이너 입력 하나(순서 교환·도메인 제거·길이 변조)를 바꾼 결과가 같은 키로 수렴하지 않는지 단위 시험으로 확인하고, HSS/XMSS 서명기에서 동시 요청 2건과 백업 복원 뒤 재서명이 같은 index를 재사용하지 않는지 확인한다.',
  },
  {
    id: '48',
    title: '키 묶음·인증서 폐기 서명의 PQC 전환(PKCS#12 PBMAC1·CRL/OCSP 서명 계열)',
    titleEn: 'PKCS#12, CRL and OCSP signatures',
    mode: 'external',
    scope: 'pqc_storage',
    pattern:
      /\b(?:pbmac1|PBMAC1|pkcs12|createPkcs12|PFX|verify-full|crl|CRL|openssl\s+crl|X509_CRL|nextUpdate|crldp|OCSP)\b/i,
    detail: 'PKCS#12 키 묶음 KDF 또는 CRL·OCSP 서명 계열 표식',
    action:
      '디스크로 내리는 키 묶음은 RFC 9879의 PBMAC1(PBKDF2 또는 scrypt + HMAC-SHA-256 이상, keyLength 생략 거절)으로 만들고 레거시 PBE-SHA1-3DES 허용 여부를 기록한다. 인증서를 ML-DSA로 바꾼 뒤에도 CRL·OCSP 응답 서명이 RSA/ECDSA로 남으면 폐기 확인 경로가 고전 알고리즘에 묶이므로, 배포하는 CRL·OCSP 응답의 signatureAlgorithm과 nextUpdate 신선도를 함께 증적화한다(RFC 9794 §6 혼합 체인).',
    verification:
      '생성한 PKCS#12를 openssl pkcs12 -info로 열어 MAC 알고리즘이 PBMAC1(HMAC-SHA-256 이상)인지 확인하고, 배포 CRL의 서명 계열과 nextUpdate가 전환 계획 안에 있는지 릴리스 증적으로 남긴다.',
  },
  {
    id: '49',
    title: 'PQC 신뢰 앵커·혼합 체인 판정과 키 교환 그룹 핀',
    titleEn: 'Trust anchors, mixed chains and pinned groups',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:signatureAlgorithmOid|signature_algorithms_cert|checkIssued|ssl_groups|ecdhCurve|getEphemeralKeyInfo|ephemeralKeyInfo|getPeerCertificate)\b|openssl\s+s_client\b/i,
    detail: 'PQC 신뢰 앵커·경로 판정 또는 그룹 핀·증명 표식',
    action:
      'PQC 전송은 리프 인증서 하나가 아니라 신뢰 앵커까지 PQ여야 한다(draft-ietf-uta-pqc-app §6.5). PQ 인증서를 고전 CA 아래 두면 PQ 서명 검증은 넘어가도 경로는 고전이므로, 체인 각 인증서의 signatureAlgorithmOid(또는 signature_algorithms_cert)를 승인한 서명 계열(ML-DSA·SLH-DSA)과 대조하고 고전 혼합 체인은 전환기로만 허용한다. 서버 TLS 그룹 목록은 명시적으로 핀한다 — PostgreSQL 18/19 ssl_groups 기본값 X25519:prime256v1은 명시 목록이 OpenSSL 기본을 대체하므로 X25519MLKEM768을 추가해야 하고, Node.js ecdhCurve에도 하이브리드 그룹을 넣는다. 협상된 그룹은 pg_stat_ssl에 칼럼이 없으므로 SQL 조회가 아니라 socket.getEphemeralKeyInfo()·openssl s_client -groups·ssl_exporter serverinfo로 대역 밖에서 증명한다. 라이브러리 버전만 올리는 것으로는 부족하다.',
    verification:
      'openssl s_client -starttls postgres -groups X25519MLKEM768로 서버가 하이브리드 그룹을 협상하는지, PQC 필수 정책에서 고전 단독 클라이언트가 핸드셰이크 경보로 거절되는지 확인한다. 체인은 각 인증서의 signatureAlgorithmOid와 루트의 알고리즘을 릴리스 증적으로 보관하고, 루프백에서 getEphemeralKeyInfo().name이 X25519MLKEM768인지, 커스텀 checkServerIdentity가 SAN·체인을 여전히 대조하는지 시험한다.',
  },
  {
    id: '50',
    title: 'CNSA 2.0 최상위 파라미터셋과 고가치 경계',
    titleEn: 'CNSA 2.0 top parameter sets',
    mode: 'review',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:cnsa\s*2(?:\.0)?|nsa\s+pp-26-4956|top-secret|high-value|high_value)\b[^;\n]{0,200}\b(?:ml-kem-768|ml-dsa-65)\b|\b(?:ml-kem-768|ml-dsa-65)\b[^;\n]{0,200}\b(?:cnsa\s*2(?:\.0)?|top-secret|high-value|high_value)\b|\bSecP384r1MLKEM1024\b|\bml-kem-1024\b|\bml-dsa-87\b/i,
    detail: 'CNSA 2.0 최상위 파라미터셋 또는 고가치 경계 표식',
    action:
      '고가치·국가안보 시스템(NSS) 경계에는 ML-KEM-768/ML-DSA-65 단독을 쓰지 않고 NSA CNSA 2.0 최상위 파라미터셋(ML-KEM-1024·ML-DSA-87, TLS는 SecP384r1MLKEM1024)을 적용한다. NSA PP-26-4956은 2027-01-01부터 신규 NSS 구매에 CNSA 2.0을 의무화하므로, 조달·배포 기준일의 적용 여부를 정책 문서에 남긴다. 파라미터 크기 자체는 FIPS 203/204가 이미 규정한다.',
    verification:
      '2027-01-01 CNSA 2.0 신규 조달 준수 요구의 적용 여부를 조달 기준일과 함께 기록했는지, 고가치 경계의 협상 그룹이 SecP384r1MLKEM1024인지, ML-KEM-1024 캡슐화(암호문 1,568 B)·ML-DSA-87 서명(4,627 B) 왕복이 scripts/verify-pqc.cjs --runtime에서 통과하는지 확인한다.',
  },
  {
    id: '51',
    title: '복합 ML-DSA X.509 인증서 판정',
    titleEn: 'Composite ML-DSA certificates',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b1\.3\.6\.1\.5\.5\.7\.6\.\d{1,3}\b|\bCOMPSIG-MLDSA(?:44|65|87)\b|\bcomposite\b[^;\n]{0,80}\bml-dsa\b|\bml-dsa\b[^;\n]{0,80}\bcomposite\b/i,
    detail: '복합 ML-DSA X.509 식별자 또는 복합 인증서 표식',
    action:
      '복합 ML-DSA 인증서는 RFC 10073의 복합 OID(1.3.6.1.5.5.7.6 하위, 예: MLDSA44-Ed25519 1.3.6.1.5.5.7.6.39)로 식별하고 순수 ML-DSA X.509(RFC 9881)와 혼동하지 않는다. 복합 서명은 EUF-CMA만 보장하므로 SUF-CMA가 필요한 용도(재서명·위임 서명 등)에는 NOT RECOMMENDED이며, 체인 판정 시 복합·순수·고전을 각각 구분해 기록한다.',
    verification:
      '인증서 signatureAlgorithmOid가 복합 OID인지 순수 ML-DSA OID인지 분류하고, 복합 인증서의 두 구성 요소(ML-DSA + 전통 서명)가 모두 검증되는지, SUF-CMA 민감 용도에 쓰이지 않는지 확인한다.',
  },
  {
    id: '52',
    title: 'HPKE-ML-KEM 애플리케이션 키 스케줄',
    titleEn: 'HPKE key schedule with ML-KEM',
    mode: 'review',
    scope: 'pqc_app',
    pattern: /\bhpke\b|\bkemId\b|\baeadId\b|\bkdfId\b|\bDHKEM\s*\(\s*X25519\s*\)/i,
    detail: 'HPKE-ML-KEM 키 스케줄 또는 KEM 식별자 표식',
    action:
      '애플리케이션 HPKE는 RFC 9180 기본 모드 + draft-ietf-hpke-pq로 ML-KEM-768(kemId 0x0041) 또는 ML-KEM-1024(kemId 0x0042)를 쓰고, KDF·AEAD 식별자(kdfId·aeadId)를 고정한다. DHKEM(X25519, kemId 0x0020) 단독은 양자내성이 없으므로 PQC 경계에서 쓰지 않고, AES-256-GCM(aeadId 0x0002) 조합은 자체 일관성 벡터로 검증한다.',
    verification:
      'HPKE-ML-KEM-768 + HKDF-SHA256 + ChaCha20Poly1305 Wycheproof 복호화와 HPKE-ML-KEM-1024 + AES-256-GCM 자체 일관성 봉인·개봉이 scripts/verify-pqc.cjs --kat에서 통과하는지, DHKEM 단독 구성이 없는지 확인한다.',
  },
  {
    id: '53',
    title: 'PQ SSH 키 교환·호스트키와 약한 암호 경고',
    titleEn: 'Post-quantum SSH key exchange and weak ciphers',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:mlkem768x25519-sha256|mlkem768nistp256-sha256|mlkem1024nistp384-sha384|sntrup761x25519-sha512(?:@openssh\.com)?|ssh-mldsa44-ed25519(?:@openssh\.com)?)\b|\bKexAlgorithms\b[^;\n]{0,200}\b(?:curve25519-sha256|ecdh-sha2-nistp|diffie-hellman-group)\b|\bWarnWeakCrypto\b/i,
    detail: 'PQ SSH 키 교환·호스트키 또는 약한 암호 경고 표식',
    action:
      'SSH는 RFC 10042 하이브리드 KEX(mlkem768x25519-sha256 기본, mlkem768nistp256-sha256·mlkem1024nistp384-sha384, 또는 sntrup761x25519-sha512)를 쓰고, KexAlgorithms에 고전 교환만 남기지 않는다. OpenSSH 10.0 이상에서 mlkem768x25519-sha256이 기본이며, 10.1부터 비-PQ 협상 경고를, 10.6부터 sshd WarnWeakCrypto 로깅을 제공한다. 호스트키는 ssh-mldsa44-ed25519(10.6 이상) 파일럿 여부를 기록한다.',
    verification:
      'ssh -Q kex에 mlkem768x25519-sha256이 있고, sshd_config의 KexAlgorithms가 고전 전용이 아니며, 실제 협상(kex: algorithm:)이 PQ 하이브리드인지 확인한다.',
  },
  {
    id: '54',
    title: 'PQC 키 폐기·재캡슐화와 고전 폴백 금지',
    titleEn: 'Key retirement and ban on classical fallback',
    mode: 'external',
    scope: 'pqc_kms',
    pattern:
      /\b(?:allowClassical|classicalFallback|fallbackToClassical|allowPqcFallback|pqcFallback|allowLegacyFallback)\b|\brevoked\b[^;\n]{0,80}\breuse\b|\bretired\b[^;\n]{0,80}\b(?:reuse|fallback)\b/i,
    detail: 'PQC 키 폐기·재사용 또는 고전 폴백 허용 표식',
    action:
      '손상·폐기된 PQ 키는 CRL·폐기 원장에 기록하고 폐기 뒤 재사용하지 않는다(44번 회전·48번 CRL과 달리 "폐기 후 재사용 금지"가 이 통제의 범위). ML-KEM 키 교체는 재캡슐화로 수행하고, 알고리즘 폐기 시 고전 알고리즘으로의 폴백(allowClassical 등)을 금지한다. 킬스위치(전환 중단·구 키 무효화) 절차와 책임자를 문서화한다.',
    verification:
      '폐기 원장에서 폐기된 키 ID의 재사용이 탐지되는지, 고전 폴백 허용 설정이 없는지, 재캡슐화 뒤 구 키로 복호화되지 않는지 확인한다.',
  },
  {
    id: '55',
    title: 'SLH-DSA 전 파라미터셋과 서명 크기 한계',
    titleEn: 'SLH-DSA parameter sets and signature size',
    mode: 'review',
    scope: 'pqc_app',
    pattern: /\bslh-dsa-(?:sha2|shake)-(?:192|256)[sf]\b/i,
    detail: 'SLH-DSA 192/256 파라미터셋 또는 대형 서명 표식',
    action:
      'SLH-DSA 192/256 파라미터셋을 쓸 때는 서명 크기(192s 16,224 B, 256s 29,792 B, f형은 최대 49,856 B)와 서명 지연을 예산에 넣는다. 대형 서명은 BYTEA STORAGE EXTERNAL로 저장하고 직접 B-tree 인덱스 대신 sha256 생성 컬럼으로 인덱싱하며, HTTP 헤더·쿠키·TOAST 한계를 함께 확인한다(FIPS 205 12개 파라미터셋 전체는 ACVP로 검증).',
    verification:
      'SLH-DSA-SHA2-192s·256s 서명·검증이 scripts/verify-pqc.cjs --runtime에서 통과하고, 서명 바이트(16,224·29,792 B)가 저장·전송 한계 안에 드는지 확인한다.',
  },
  {
    id: '56',
    title: 'PQC 키·서명 바인딩(KEM MAL-BIND·BUFF), PEM DoS와 TLS 1.2 재협상 차단',
    titleEn: 'Key and signature binding, PEM limits and TLS 1.2 renegotiation',
    mode: 'review',
    scope: 'pqc_app',
    pattern:
      /\bRSA_PKCS1_PADDING\b|(?:^|[^A-Za-z0-9_-]|\\n)Proc-Type:\s{0,8}4\s{0,8},\s{0,8}ENCRYPTED\b|(?:^|[^A-Za-z0-9_-]|\\n)DEK-Info:|\bminVersion\s*:\s*['"]TLSv1(?:\.1)?['"]|\bRFC\s*(?:9846|9909|9814|9882|10082)\b/i,
    detail: 'PQC 키·서명 바인딩, 공개 PEM DoS 또는 폐기 TLS·패딩 표식',
    action:
      '하이브리드 KEM 컴바이너는 Cremers 등(ePrint 2023/1933)의 MAL-BIND·LEAK-BIND 기준에 따라 공개키(ek)와 암호문(ct)을 KDF에 모두 바인딩하고, 복합 PQC 서명(RFC 10073·10082)은 두 구성 요소가 모두 통과하는 엄격 AND 검증과 BUFF(ePrint 2020/1525) 서명자 공개키 컨텍스트 바인딩을 적용한다. 비신뢰 공개키 PEM은 createPublicKey·verify·publicEncrypt 호출 전에 Proc-Type: 4,ENCRYPTED·DEK-Info 헤더를 거절해 이벤트 루프 정지(CVE-2026-143948)를 막고, requestCert: true + rejectUnauthorized: false 조합은 TLS 1.3(RFC 9846)으로 고정해 TLS 1.2 재협상 인증 우회(CVE-2026-143942)와 RSA_PKCS1_PADDING 역방향 패딩 오라클(ePrint 2026/2414)을 제거한다.',
    verification:
      'scripts/verify-pqc.cjs --runtime에서 KEM pk/ct 치환 거절, 복합 서명 엄격 AND·BUFF 컨텍스트 바인딩, 암호화 공개 PEM 선차단, RFC 9909 SLH-DSA OID 분류가 모두 통과하고 Node.js 22.24.0/24.24.0/26.15.1 이상인지 확인한다.',
  },
  {
    id: '57',
    title: '백업·WAL PQ 래핑(하이브리드 ML-KEM 봉투 암호화)',
    titleEn: 'Post-quantum wrapping of backups and WAL',
    mode: 'review',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:pg_basebackup|archive_command|wal-g|pgbackrest|barman)\b|\bopenssl\s+enc\b[^;\n]{0,120}\b(?:aes-(?:128|256)-cbc|des-ede3)\b/i,
    detail: '백업·WAL 아카이브 PQ 래핑 또는 고전 암호화 표식',
    action:
      '백업(pg_basebackup)·WAL 아카이브(archive_command, wal-g, pgBackRest, barman) 경로의 암호화 래핑을 ML-KEM 하이브리드 봉투 암호화(AES-256-GCM + ML-KEM-768/1024 래핑 DEK, SP 800-227 컴바이너)로 적용하고 openssl enc aes-*-cbc 같은 고전 대칭 래핑만 쓰지 않는다. 암호화만으로는 누가 만든 백업인지 알 수 없으므로 백업에 서명하고 열기 전에 서명을 확인한다(lib/pqc-kit.cjs의 signBackupArtifact·openVerifiedBackupArtifact). 44번이 백업·WAL 키 수명주기(회전·보존·폐기)를 다루는 것과 달리 이 통제는 래핑 알고리즘 자체(PQ 여부)만 판정한다.',
    verification:
      'scripts/verify-pqc.cjs --runtime에서 ML-KEM 하이브리드 래핑 봉인·개봉이 통과하고, 백업·WAL 아카이브 명령에 고전 전용 래핑이 없는지 확인한다.',
  },
  {
    id: '58',
    title: '서명된 릴리스(ML-DSA 릴리스 아티팩트 서명 검증)',
    titleEn: 'Signed releases',
    mode: 'review',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:verifyRelease\w*|releaseSigning|signedRelease|SHA256SUMS|cosign\s+verify|sigstore|gpg\s+--verify)\b|\bml-dsa\b[^;\n]{0,120}\b(?:release|artifact)\b|\b(?:release|artifact)\b[^;\n]{0,120}\bml-dsa\b/i,
    detail: '릴리스 아티팩트 서명 검증 또는 미서명 아티팩트 표식',
    action:
      '릴리스 아티팩트는 ML-DSA-65/87 서명과 SHA256SUMS 해시 목록으로 서명하고(docs/release-signing.md), 설치·배포 전에 서명과 해시를 모두 검증한다. 미서명 아티팩트 사용과 해시만으로 확인하는 검증은 거절한다. 서명 검증은 ML-DSA Pure 모드(sign/verify 첫 인자 null, 업무별 context)로 수행한다. 분산·임계 ML-DSA(ePrint 2026/013, arXiv:2601.20917)는 Nonce DKG·프로액티브 리프레시 같은 추가 가정이 필요한 연구 단계이므로 FIPS 204 단일키 운영 기준선과 분리해 로드맵·감시 항목으로만 두고, 통제 통과 조건으로 승격하지 않는다.',
    verification:
      'ML-DSA 서명 검증이 scripts/verify-pqc.cjs --runtime에서 통과하고, 릴리스 절차(docs/release-signing.md)대로 서명·해시 검증이 기록되는지 확인한다.',
  },
  {
    id: '59',
    title: 'PQ QUIC·DoH·DoT·DoQ(PQC KEM 전송)',
    titleEn: 'Post-quantum QUIC, DoH, DoT and DoQ',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:quic|http3|dns-over-https|dns-over-tls|dns-over-quic|dohResolver|dotResolver|doqResolver|quicTransport|createQuicSocket)\b|\bdo[htq]\b(?=.{0,200}(?:\bdns|resolver|nameserver|\b853\b))|(?:\bdns|resolver|nameserver|\b853\b).{0,200}\bdo[htq]\b/i,
    detail: 'QUIC·DoH·DoT·DoQ PQC KEM 또는 고전 TLS 전용 표식',
    action:
      'QUIC(HTTP/3)·DNS-over-HTTPS(DoH)·DNS-over-TLS(DoT)·DNS-over-QUIC(DoQ) 연결은 TLS 1.3 하이브리드 그룹(X25519MLKEM768·SecP256r1MLKEM768·SecP384r1MLKEM1024)으로 PQC KEM을 협상하고 고전 TLS만 쓰는 설정을 쓰지 않는다. DNS 쿼리 자체가 평문으로 남지 않도록 DoH/DoT/DoQ 중 하나를 고정하고, QUIC의 0-RTT 재전송 구간에도 하이브리드 그룹을 적용한다. doh·dot·doq라는 낱말은 같은 줄이나 둘러싼 객체에 DNS·리졸버·853번 포트가 함께 있을 때만 전송 설정으로 본다.',
    verification:
      'QUIC·DoH·DoT·DoQ 연결 설정에 하이브리드 그룹이 있고 고전 전용 그룹이 없는지, 협상 그룹이 루프백·패킷 캡처로 증명되는지 확인한다.',
  },
  {
    id: '60',
    title: 'PQ VPN·IPsec(PQC KEM 키 교환)',
    titleEn: 'Post-quantum VPN and IPsec',
    mode: 'review',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:ipsec|ikev2|ike2|strongswan|swanctl|libreswan|openswan|dh-group|dhgroup|ike-proposal|esp-proposal|ike-proposals|esp-proposals)\b|\bmodp(?:1024|1536|2048|3072|4096|8192)\b|\becdh\b[^;\n]{0,80}\b(?:modp|ecp256|ecp384)\b/i,
    detail: 'VPN·IPsec PQC KEM 또는 고전 DH·ECDH 전용 표식',
    action:
      'VPN/IPsec(IKEv2·ESP)은 ML-KEM 하이브리드 KEX를 쓰고 고전 DH/ECDH(modp·ecp·diffie-hellman-group)만 쓰는 ike/esp 제안을 제거한다. ipsec.conf·strongswan.conf·swanctl.conf의 ike/esp 제안에 ML-KEM 하이브리드 그룹이 있는지 확인하고, 고전 전용 제안을 남긴 터널은 HNDL 수집 대상으로 인벤토리에 기록한다.',
    verification:
      'ipsec.conf·strongswan.conf·swanctl.conf의 ike/esp 제안에 ML-KEM 하이브리드 KEX가 있고 고전 전용 DH 그룹이 없는지, 실제 협상(SA)이 PQ 하이브리드인지 확인한다.',
  },
  {
    id: '61',
    title: 'KpqC 식별자 매핑과 HNDL 장기 보존 인벤토리',
    titleEn: 'KpqC identifiers and long-retention inventory',
    mode: 'external',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:HNDL|harvest-now-decrypt-later|long-term-retention|retention-inventory|KpqC|SMAUG-T|NTRU\+|HAETAE|AIMer)\b|longTermRetention/i,
    detail: 'KpqC 식별자 매핑 또는 HNDL 장기 보존 인벤토리 표식',
    action:
      'KpqC 4종(SMAUG-T·NTRU+·HAETAE·AIMer) 식별자를 NIST 식별자(ML-KEM·ML-DSA·SLH-DSA)와 함께 매핑표에 기록하고(lib/pqc-runtime-evidence.cjs), HNDL(지금 수집하고 나중에 해독) 대상 장기 보존 데이터(백업·WAL 아카이브·감사 로그 등)를 인벤토리로 목록화해 PQ 보호 여부를 pg-defense check 출력에 보고한다. 보존 기간이 긴 데이터부터 PQ 래핑 전환 우선순위를 정한다. KpqC 4종은 2025-01 선정됐고 국정원 전환 가이드북 초안은 중요 시스템 목표를 2031년으로 앞당겼으므로, 인벤토리의 전환 기한은 그 일정에 맞춰 잡는다.',
    verification:
      'lib/pqc-runtime-evidence.cjs의 KpqC 매핑과 pg-defense check의 HNDL 인벤토리 섹션에 장기 보존 대상과 PQ 보호 여부가 나오는지 확인한다.',
  },
  {
    id: '62',
    title: 'TLS 세션 재개 바인딩과 PSK 재개의 PQ 보호',
    titleEn: 'TLS session resumption',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:newSession|resumeSession|sessionTicket|ticketKeys|pskCallback|earlyData|maxEarlyData|ssl_session_cache|ssl_session_tickets|ssl_early_data)\b|\b0-RTT\b/i,
    detail: 'TLS 세션 재개·PSK·0-RTT 바인딩 또는 PQ 보호 표식',
    action:
      '외부 세션 캐시(newSession/resumeSession 이벤트)나 세션 티켓으로 TLS 세션을 재개하는 서버는 재개 세션을 SNI 호스트명과 클라이언트 인증서 컨텍스트에 바인딩한다. 바인딩이 없으면 한 테넌트로 인증받은 클라이언트가 다른 SNI로 세션을 재개해 그 테넌트로 인가되는 우회(CVE-2026-143947)가 생긴다. 재개 PSK가 고전 비밀에만 의존하면 수집된 재개 핸드셰이크가 HNDL 대상이 되므로, PSK 재개는 하이브리드 그룹 재협상(PSK+(EC)DHE/PQ 결합, RFC 8446 §2.2·RFC 10024)과 함께 쓰거나 재개를 끈다. TLS 0-RTT early data는 재전송(replay) 제한(단일 사용 티켓·재전송 창·멱등 요청 한정) 없이 켜지 않는다. QUIC 0-RTT는 59번이 다루고 이 통제는 TLS 쪽만 판정한다.',
    verification:
      '멀티 SNI·mTLS 구성에서 다른 호스트명으로 재개한 세션이 거절되는지, 재개 핸드셰이크의 협상 그룹이 하이브리드인지, 0-RTT 재전송 요청이 거절되는지 루프백으로 확인한다.',
  },
  {
    id: '63',
    title: 'TLS 1.3 핸드셰이크 ML-DSA 인증',
    titleEn: 'ML-DSA authentication in the TLS 1.3 handshake',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:sigalgs|signature_algorithms(?:_cert)?|signatureAlgorithms|cert_verify|mldsa(?:44|65|87)|ml-dsa-(?:44|65|87))\b/i,
    detail: 'TLS 핸드셰이크 서명 알고리즘 협상 또는 ML-DSA 인증 표식',
    action:
      'TLS 1.3 핸드셰이크 인증은 signature_algorithms·signature_algorithms_cert 협상에 ML-DSA(RFC 9881 X.509 프로파일, 복합 인증서는 RFC 10073)를 포함해 cert_verify가 PQ 서명으로 수행되게 하고, 고전 서명(ECDSA·RSA-PSS·Ed25519)만으로 무음 다운그레이드되는 협상을 거절한다. ML-DSA 인증서·서명은 고전 대비 수 KB 커지므로 핸드셰이크 단편화·레코드 크기 한계와 중간 장비(MTU·프록시) 통과 여부를 함께 점검한다. 43번(PQ-JWT)·51번(복합 인증서 식별자)과 달리 이 통제는 핸드셰이크 협상 자체만 판정한다. v0.27.0: 서명 알고리즘 협상 교체만으로 구현 대응책이 이전됐다고 보지 않는다 — ECDSA의 논스 유일성·스칼라 블라인딩은 ML-DSA로 그대로 옮겨지지 않으므로(ePrint 2025/2025, ECDSA→ML-DSA 전환의 구현 공격·대응책 비교), ML-DSA 서명 경로는 Hedged 난수화·거절 샘플링 타이밍·힌트 검증·verifyAfterSign·제로화·Keccak 무결성을 새로 증적화한다.',
    verification:
      'openssl s_client·루프백 캡처로 협상된 signature_algorithms와 cert_verify 서명 계열이 ML-DSA인지, 고전 서명만 제시하는 클라이언트·서버가 거절되는지 확인한다. 전환 보고서에 ECDSA→ML-DSA 구현 공격·대응책 매핑(lib/pqc-transition-evidence.cjs IMPLEMENTATION_ATTACK_MAP)이 기록되고, 이전되지 않는 항목이 재증적화됐는지 확인한다.',
  },
  {
    id: '64',
    title: 'ECH(Encrypted Client Hello)와 PQ 결합',
    titleEn: 'Encrypted Client Hello',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:echConfigList|echConfig|encryptedClientHello|ssl_ech|ech_grease|echKey|echPrivateKey)\b|\bECH\b/,
    detail: 'ECH 설정·HPKE KEM 또는 평문 SNI 폴백 표식',
    action:
      'ECH(Encrypted Client Hello, draft-ietf-tls-esni)의 HPKE KEM은 52번(HPKE-ML-KEM)과 같은 기준으로 하이브리드/PQ KEM을 쓰고 고전 DHKEM(X25519) 단독으로 ECH 키를 캡슐화하지 않는다. ECH 복호 실패·설정 불일치 시 평문 SNI로 폴백하면 보호 목적이 무너지므로 폴백을 금지하고, ECH 키는 DNS HTTPS 레코드 갱신 주기에 맞춰 회전한다.',
    verification:
      'ECH 설정(ECHConfigList)의 HPKE KEM 식별자가 하이브리드/PQ인지, ECH 실패 시 평문 SNI 폴백 없이 연결이 거절되는지, 키 회전 기록이 있는지 확인한다.',
  },
  {
    id: '65',
    title: 'PQC 구현 형식 검증 증거',
    titleEn: 'Formal verification evidence',
    mode: 'external',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:formalVerification|formallyVerified|formal-verification|machine-checked|trustBase|lean4?|coq|isabelle|tamarin|proverif|cryptol|fstar)\b/i,
    detail: '형식 검증 주장·스펙·신뢰 기반 또는 미완성 증명 표식',
    action:
      'KAT(verify-pqc) 통과 너머의 기계 검증 증거는 등급으로 구분해 기록한다: 스펙 파일만 사람이 검토하고 나머지는 커널·검사기가 확인하는지, 신뢰 기반(공리·도구·가정)이 명시됐는지, 수치 인증서가 기계 검사되는지, sorry·native_decide·admit 같은 미완성 증명 표식이 없는지. 구체 등급으로 검증 범위(기능 정확성·비밀 독립성·사이드채널 저항 중 어디까지인지), 검증 도구, 구현 버전, 소스 검증인지 컴파일된 바이너리까지인지, pre-1.0 여부를 함께 기록한다. 사례로 libcrux-ml-kem(hax/F*로 기능 정확성·비밀 독립성을 검증한 ML-KEM 구현, Apache-2.0)은 바이너리 사이드채널 저항이 미검증이고 검증 파이프라인을 우회한 사례가 보고됐으므로, 검증 주장만으로 통과 처리하지 않는다. 방법론 사례로 arXiv:2612.11578(Javanmard·Mirrokni·Woodruff, 대칭 q-안정성)과 google-research/symmetric-q-stability-lean(Lean 4)을 인용한다. 단 이 논문은 암호 논문이 아니다(q는 지수이고 Boolean 노이즈 안정성을 다룬다). 알고리즘·파라미터 근거로 인용하지 말고 형식 검증 방법론 사례로만 쓴다.',
    verification:
      '형식 검증 주장이 있는 구현마다 스펙 파일·신뢰 기반·검사기 실행 기록이 증적으로 보관되고, 미완성 증명 표식(sorry·native_decide·admit)이 0건인지 확인한다.',
  },
  {
    id: '66',
    title: 'HQC·FN-DSA 식별자 워치리스트',
    titleEn: 'HQC and FN-DSA watch list',
    mode: 'review',
    scope: 'pqc_compliance',
    pattern:
      /\b(?:HQC(?:-\d{3})?|FN-DSA(?:-\d{3,4})?|Falcon(?:-\d{3,4})?|hqcWatchlist|fnDsaWatchlist|draftAlgWatchlist)\b/i,
    detail: 'HQC·FN-DSA 식별자 등록 또는 운영 활성화 표식',
    action:
      '41번이 미확정 초안이라 운영 기준선에서 배제하는 HQC·FN-DSA(Falcon)는 61번 KpqC 방식처럼 식별자(알고리즘 이름·OID·그룹/서명 식별자)만 워치리스트에 등록해 표준 확정 시 전환 준비를 갖추고, 운영 활성화(그룹·sigalgs 협상 포함, enable 플래그)는 금지한다. 활성화 표식이 발견되면 검토 신호로 표시하고, 식별자 등록만 있는 경우는 워치리스트 근거와 함께 기록한다. HQC·FN-DSA의 OID·그룹 식별자는 FIPS 초안이 공개되지 않아 미확정이므로 코드에 하드코딩하지 않으며, HQC의 큰 암호문이 만드는 DoS 표면도 함께 기록한다. Falcon(FN-DSA)은 부동소수점 누출(ePrint 2026/2124)과 SamplerZ(ePrint 2026/2656) 사이드채널 논문이 나왔으므로 온라인 서명에 쓰려면 상수 시간 증거를 요구한다.',
    verification:
      'HQC·FN-DSA 식별자가 워치리스트에만 있고 실제 협상 그룹·서명 알고리즘 목록과 운영 설정에는 활성화 표식이 없는지 확인한다.',
  },
  {
    id: '67',
    title: 'ML-KEM 역캡슐화 사이드채널·실패 오라클 증거',
    titleEn: 'ML-KEM decapsulation side-channel evidence',
    mode: 'external',
    scope: 'pqc_app',
    pattern:
      /\b(?:decapsulate|decapsulateBits|implicitRejection|constantTime|timingSafeEqual|failureOracle|decapsulationOracle|KyberSlash|Clangover)\b|@noble\/post-quantum/i,
    detail: 'ML-KEM 역캡슐화 상수 시간·암묵적 거부 또는 실패 오라클 표식',
    action:
      'ML-KEM 역캡슐화의 FO 재암호화 비교가 상수 시간인지, 암묵적 거부(implicit rejection)가 실패 오라클로 새지 않는지를 운영 증거로 요구한다. wolfSSL은 SIMD 코드가 암호문 일부만 비교해 평문 확인 오라클이 됐고 ML-KEM-1024 비밀키 약 98% 복원이 시연됐다(CVE-2026-10097·CVE-2026-6330, 5.9.2 수정). KyberSlash(비밀 의존 나눗셈 타이밍)와 Clangover(컴파일러가 마스킹 관용구를 비밀 의존 분기로 변환)도 같은 부류다. FIPS 203은 비교 결과를 출력하지 않을 것을 요구하므로, 사용하는 라이브러리·버전·상수 시간 검증 결과(dudect·ct-verif 등)를 증적으로 남기고, 순수 JS ML-KEM 패키지는 멀티테넌트 서버에서 배제한다(41번 기준선과 연계). 65번 형식 검증 증거와 달리 이 통제는 역캡슐화 비교·오라클 자체만 판정한다. v0.25.0: ePrint 2025/181의 3축(ntt-blinding·crt-blinding·fault-detection)을 적용해 비네이티브 경로에 증거가 없으면 needs-analysis로 두고, CT-KAT(ePrint 2026/1418) 9분류 등급과 default-deny로 집계합니다(PASS는 상수시간 증명이 아님). v0.27.0: Fisher-Yates 셔플링은 시간적 상관만 흩뜨릴 뿐 통계적 특징이 남아 셔플링만으로 CCA 사이드채널을 막지 못하므로(ePrint 2025/1956: MLP 분류 97.11%, 평균 10+354×3 쿼리, 키 복구 97.98%), 셔플링을 ntt-blinding·crt-blinding·fault-detection 축의 증거로 인정하지 않고 보조 완화(shuffling, shuffleOnly, reason shuffle_only)로만 기록합니다. Keccak/SHAKE 루프 중단 폴트는 ML-KEM·ML-DSA 전 단계를 무력화하므로(ePrint 2024/1522) 직접 구현 Keccak에는 keccak-integrity 하위 항목을 요구하며, 네이티브 OpenSSL 경로는 구현체 소관으로 기록하되 물리적 폴트 저항을 이 도구가 보증하지 않음을 명시합니다.',
    verification:
      '배포 라이브러리와 버전이 사이드채널 수정판을 포함하는지, 상수 시간 검증(타이밍 측정·도구 실행) 기록이 릴리스 증적으로 보관되는지, 변조 암호문에 대한 역캡슐화 응답이 성공·실패를 구분해 주지 않는지, CT-KAT 등급이 robust가 아닌 항목이 needs-analysis·unavailable·varlat-secret-risk로 남는지 확인한다. 셔플링만 있는 구현이 needs-analysis(사유 shuffle_only)로 남는지, 직접 구현 Keccak/SHAKE에 keccak-integrity 증거가 있는지 확인한다.',
  },
  {
    id: '68',
    title: 'PQ DNSSEC 존 서명·검증 정책',
    titleEn: 'Post-quantum DNSSEC',
    mode: 'review',
    scope: 'infra',
    pattern:
      /\b(?:dnssec(?:Algorithms|_algorithms|Validation|-validation)?|DNSSEC|dnskey|DNSKEY|rrsig|RRSIG|mldsa44|ml-dsa-44|validate-except|trust-anchor|managed-keys)\b/,
    detail: 'DNSSEC 검증 정책·ML-DSA 존 서명 또는 다운그레이드 표식',
    action:
      'DNSSEC 존 서명·검증은 ML-DSA-44(IANA 알고리즘 번호 18, 공개키 1,312 B·서명 2,420 B, draft-westerbaan-dnssec-mldsa)를 허용 목록에 넣고 리졸버 검증 정책이 PQ 서명을 실제로 검증하는지 확인한다. 서명 크기가 UDP 예산을 넘어 TCP 폴백이 늘어나는 구간과, 고전+PQ 이중 서명 존에서 고전 서명만으로 검증이 통과하는 다운그레이드를 정책으로 막는다. MTL 변형(draft-kaizer) 등 명세가 아직 개별 draft 단계이므로 채택 시 draft 상태를 명시한다. 59번(DoH/DoT/DoQ 전송 암호화)과 달리 이 통제는 존 서명·검증 정책만 판정한다.',
    verification:
      '리졸버가 알고리즘 18 서명을 검증하는지, 이중 서명 존에서 고전 서명만 남긴 응답이 정책대로 처리되는지, TCP 폴백 비율이 운영 지표로 기록되는지 확인한다.',
  },
  {
    id: '69',
    title: 'Merkle Tree Certificates(MTC·PLANTS) proof 검증 정책',
    titleEn: 'Merkle Tree Certificates',
    mode: 'review',
    scope: 'pqc_tls',
    pattern:
      /\b(?:merkleTreeCert\w*|mtcProof|mtcLandmark|cosigner\w*|inclusionProof|standaloneCert\w*|plantsMtc)\b|draft-ietf-plants|Merkle Tree Certificates?/i,
    detail: 'MTC inclusion proof·cosigner·landmark 또는 standalone fallback 표식',
    action:
      'Merkle Tree Certificates(draft-ietf-plants-merkle-tree-certs, 아직 WG draft 단계)는 인증서마다 ML-DSA 서명과 SCT를 붙이는 대신 발급 로그 Merkle checkpoint 서명·cosign과 inclusion proof(약 736 B 예시)로 검증한다. 채택 시 draft 상태를 명시하고 proof 검증, cosigner 정책, landmark 신선도, standalone 인증서 fallback을 각각 판정하며, 기존 CT SCT 검사와 이중 적용해 한쪽만 통과하는 경로를 만들지 않는다. proof 검증을 끄거나 cosigner 없이 checkpoint만 신뢰하는 설정은 거절한다.',
    verification:
      '변조된 inclusion proof와 오래된 landmark가 거절되는지, cosigner 정책이 문서화돼 있는지, standalone fallback이 고전 서명만으로 통과하지 않는지 확인한다.',
  },
  {
    id: '70',
    title: '확장 공급망과 extension_control_path',
    titleEn: 'Extension supply chain and extension_control_path',
    mode: 'review',
    scope: 'infra',
    pattern:
      /\bextension_control_path\b|\bCREATE\s+EXTENSION\b|\b(?:extensionAllowlist|allowedExtensions|extensionDigest)\b/i,
    detail: '확장 설치·허용목록·버전 고정 또는 extension_control_path 표식',
    action:
      'C 확장은 서버 내 네이티브 코드라 사실상 코드 실행 경계다. CREATE EXTENSION은 허용목록과 버전 고정을 거치고, 설치 파일의 digest를 릴리스 증적으로 남긴다. PostgreSQL 18 extension_control_path는 먼저 찾은 control 파일이 우선하므로 쓰기 가능한 경로나 상대 경로를 앞에 두지 않으며, 읽기 전용 마운트(CloudNativePG Image Volume Extensions 같은 OCI 패턴)를 우선한다. 확장 스크립트 치환 SQLi(CVE-2026-120153), PostgreSQL Anonymizer(anon) 슈퍼유저 권한 상승·TABLESAMPLE 주입(CVE-2026-136493..136498), pgvectorscale DiskANN 타입 혼동(CVE-2026-116489)도 함께 점검한다. 32번이 서버 밖에 닿는 확장 종류를 다루는 것과 달리 이 통제는 확장 파일의 출처와 경로 순서만 판정한다.',
    verification:
      '배포 DB의 pg_extension 목록과 버전이 허용목록·고정 버전과 일치하는지, extension_control_path의 첫 항목이 쓰기 가능한 경로가 아닌지, 확장 파일 digest가 증적으로 보관되는지 확인한다.',
  },
  {
    id: '71',
    title: 'Node permission model 오용',
    titleEn: 'Misuse of the Node permission model',
    mode: 'review',
    scope: 'infra',
    pattern:
      /--allow-fs-(?:read|write)(?:=|\s|$)|--allow-child-process\b|--allow-addons\b|--permission\b|\bpermissionModel\b/,
    detail: 'Node permission model 허용 범위 또는 오용 표식',
    action:
      'Node permission model(--permission)은 허용 범위를 최소로 좁힌다. --allow-fs-read=* 같은 전체 허용, --allow-child-process와 --allow-addons 동시 허용은 경계를 사실상 없애므로 거절한다. net.Server blockList를 Worker로 넘기면 우회되는 결함(CVE-2026-143949)과 환경변수 비밀 비보호, 경계 우회 CVE(CVE-2026-143946·123873) 패치 하한을 함께 판정한다.',
    verification:
      '실행 명령과 스크립트의 permission 플래그가 최소 범위인지, 전체 파일시스템 허용과 child-process·addons 동시 허용 및 Worker blockList 전달이 없는지, 비밀이 환경변수에만 의존하지 않는지 확인한다.',
  },
  {
    id: '72',
    title: 'ML-KEM 수신자 공개키 인증·키쌍 일치와 복합 KEM·PQ-JWE 경계',
    titleEn: 'Recipient key checks for ML-KEM and PQ-JWE',
    mode: 'review',
    scope: 'pqc_app',
    pattern:
      /\b(?:recipient(?:Public)?Key|mlkemPublicKey|encapsulationKey|FindMLKEM\w*|verifyKeyPairConsistency|verifyKeyDirectoryEntry|wrapTenantDekForDirectoryEntry|signKeyDirectoryEntry|PQ-JWE|MLKEM768-X25519-Composite)\b|draft-ietf-(?:lamps-pq-composite-kem|tls-mlkem|jose-hpke-pq-pqt|jose-pq-composite-sigs|cose-pqc-kem)|RFC\s*9980/i,
    detail: 'ML-KEM 수신자 공개키 인증·키쌍 일치 또는 복합 KEM·PQ-JWE 표식',
    action:
      '테넌트 수신자 ML-KEM 공개키 디렉터리에 비인증 요청으로 공개키를 주입하는 경로(CVE-2026-75525)와 키쌍 조회 시 공격자 공개키가 바인딩되는 결함(CVE-2026-115408)을 막기 위해, 디렉터리 항목은 ML-DSA 서명(tenantId·keyId·publicKeyFingerprint·expiresAt)으로 인증하고 캡슐화·역캡슐화 전 공개키와 개인키의 일치를 timingSafeEqual로 검증한다(lib/pqc-kit.cjs). 테넌트 키는 서명을 확인한 바로 그 항목의 공개키로 감싼다(wrapTenantDekForDirectoryEntry). 캡슐화는 수신자 번들이 가진 publicKeyFingerprint를 실제 키에서 재계산해 timingSafeEqual로 대조하고 ML-KEM 공유비밀이 영값이 아닌지 확인하며, 시드에서 키를 파생할 때는 FIPS 길이·비제로·충분한 바이트 다양성과 파생 공개키 일치를 먼저 검증한다(ePrint 2025/2009: 시드 편향·포인터 결함이 키 생성을 예측 가능하게 만든다). Composite ML-KEM(draft-ietf-lamps-pq-composite-kem), Pure ML-KEM TLS(draft-ietf-tls-mlkem), PQ-JWE(draft-ietf-jose-hpke-pq-pqt), 복합 PQ-JWT(draft-ietf-jose-pq-composite-sigs), COSE PQ KEM(draft-ietf-cose-pqc-kem)은 초안 상태를 명시하고 확정 기준선과 분리한다. OpenPGP 백업·릴리스 경로는 RFC 9980 PQ 프로필 여부를 함께 확인한다.',
    verification:
      'scripts/verify-pqc.cjs --runtime에서 위조된 수신자 공개키 디렉터리 항목과 교체된 공격자 ML-KEM 공개키가 모두 거절되는지, 정상 하이브리드 KEM·HPKE·PQ-JWT·백업 래핑이 lib/pqc-kit.cjs로 왕복 통과하는지 확인한다. 고정 시드에서 파생한 키쌍이 같은 공개키를 내고, 번들의 지문이 맞지 않으면 캡슐화가 PQC_FINGERPRINT_MISMATCH로 거절되는지 확인한다.',
  },
  {
    id: '73',
    title: 'ML-DSA Hedged 서명·결함 주입·사이드채널과 비밀키 제로화',
    titleEn: 'Hedged ML-DSA signing and secret key wiping',
    mode: 'review',
    scope: 'pqc_app',
    pattern:
      /\b(?:mlDsaDeterministic|MLDSA_DETERMINISTIC|verifyAfterSign|signThenVerify|skipHintCheck|allowDuplicateHints|dilithium-crystals-js|dudect|signPqAsync|rejectionSampl\w*|sampleInBall)\b|\b(?:deterministic|hedged)\s*:\s*(?:true|false)/i,
    detail: 'ML-DSA Hedged 서명·결함 주입·사이드채널 또는 비밀키 제로화 표식',
    action:
      '결정론적 ML-DSA 서명은 단일 결함 주입(DFA)으로 비밀키가 복구되므로(ePrint 2025/904, CVE-2026-3503) FIPS 204 기본 Hedged(난수화) 모드를 강제하고 고가치 서명에는 sign-then-verify 자가 검증을 적용한다. ML-DSA 거절 샘플링·분해 사이드채널(ePrint 2025/276·2025/1629·2025/214·2026/2865, CVE-2026-22705)과 중복 힌트 수락 결함(CVE-2026-24850)을 막기 위해 순수 JS ML-DSA 패키지를 배제하고 네이티브 Node 24.8+/26 node:crypto 및 상수 시간 검증(dudect)·ct-verif 증적을 유지하며, 애플리케이션이나 순수 JS로 구현한 거절 샘플링(서명 챌린지 생성)은 상수 시간 증거나 네이티브 위임이 없으면 키 복구 위험으로 검토 표시한다(ePrint 2025/214: 거절된 서명의 챌린지가 ILP로 비밀키를 드러낸다). 시드에서 직접 키를 만들 때는 FIPS 길이·비제로·충분한 바이트 다양성 검사와 파생 공개키 일치 검증을 통과한 시드만 쓰고 버퍼를 finally에서 제로화하며(ePrint 2025/2009), 내보낸 비밀키·raw-seed 버퍼는 finally에서 Buffer.fill(0)으로 즉시 제로화한다(CVE-2026-144703). v0.25.0: CT-KAT(ePrint 2026/1418) 9분류 등급과 default-deny를 적용해 구조화되지 않은 dudect/ct-verif 표식·PASS·증거 부재는 needs-analysis로 보고하고, @noble/post-quantum의 ACVP 재현성(arXiv:2608.13784)·자체 감사 0.6.1은 정확성 근거일 뿐 상수시간 근거로 쓰지 않습니다(README가 순수 JS 상수시간을 부인). v0.27.0: ECDSA→ML-DSA 전환 시 이전되지 않는 구현 대응책(ePrint 2025/2025)으로 (a) Hedged 난수화, (b) 거절 샘플링 타이밍 CT-KAT robust, (c) 힌트 인덱스 검증, (d) verifyAfterSign/폴트 검출, (e) 비밀 버퍼 제로화, (f) Keccak 무결성(ePrint 2024/1522) 6항목을 새로 증적화하고, 셔플링만으로 대응 완료를 표기하지 않습니다(ePrint 2025/1956).',
    verification:
      'scripts/verify-pqc.cjs --runtime에서 ML-DSA Hedged 서명이 동일 메시지에 서로 다른 유효 서명을 생성하고 결정론적 옵션이 거절되며 sign-then-verify가 변조 서명을 차단하고 비밀 버퍼가 0으로 지워지는지 확인하고, 구조화된 ctEvidence(robust)만 measuredVsPredicted.claimAllowed를 허용하며 JS ct-matrix(--jitless·--no-opt × Node 버전)가 build-sensitive를 표시하는지 확인한다. 전환 보고서에는 (a) Hedged 난수화, (b) 거절 샘플링 타이밍 CT-KAT robust, (c) 힌트 인덱스 검증, (d) verifyAfterSign/폴트 검출, (e) 비밀 버퍼 제로화, (f) Keccak 무결성 6항목 재증적화가 포함돼야 한다.',
  },
];

const sourceFile = /\.(?:[cm]?[jt]sx?)$/i;
const sqlFile = /\.(?:sql|prisma)$/i;
const configFile = /\.(?:ya?ml|toml|ini|conf|json)$/i;
// postgresql.auto.conf (ALTER SYSTEM output) has postgresql.conf syntax and settings, so it gets the same
// TLS, host-authentication and comment-free line handling as postgresql.conf.
const hbaOrAuthFile =
  /(?:^|\/)(?:pg_hba\.conf|pg_ident\.conf|postgresql(?:\.auto)?\.conf|pgbouncer\.ini)$/i;
// Edge proxy and OpenSSL configuration files scanned for PQC TLS 1.3 and FIPS boundary settings.
const pqcEdgeOrCryptoFile =
  /(?:^|\/)(?:nginx(?:[.-][\w-]+(?:\.[\w-]+)*)?\.conf|haproxy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cfg|envoy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.ya?ml|openssl(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cnf|fipsmodule\.cnf)$/i;
// Committed libpq client files that can hold passwords: exact, case-sensitive names, as workspace.cjs
// eligible() admits them at the root or nested. .pgpass has no configuration extension, so without this
// helper it would get no scope and its control 35 findings would never reach the controls report.
const libpqClientSecretFile = /(?:^|\/)(?:\.pgpass|\.?pg_service\.conf)$/;
// OpenSSH client/server configuration files scanned for PQ SSH (control 53).
const sshConfigFile = /(?:^|\/)(?:sshd_config|ssh_config)$/i;
// VPN/IPsec configuration files scanned for PQ KEM key exchange (control 60).
const vpnIpsecFile = /(?:^|\/)(?:ipsec\.conf|strongswan\.conf|swanctl\.conf)$/i;
// Dockerfile, Dockerfile.<name>, <name>.Dockerfile (Docker's documented naming for extra Dockerfiles)
// and (docker-)compose*.yml: the container file names workspace.cjs eligible() admits.
const containerFile =
  /(?:^|\/)(?:Dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.Dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/i;
const testFile =
  /(?:^|\/)(?:__tests__?|tests?|specs?|integration)(?:\/|$)|[.-](?:tests?|spec)\.[cm]?[jt]sx?$/i;
const packageFile =
  /(?:^|\/)(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock)$/i;

function scopesFor(file) {
  const scopes = new Set();
  const isSource = sourceFile.test(file);
  const isSQL = sqlFile.test(file);
  const isConfig = configFile.test(file);
  const isContainer = containerFile.test(file);
  const isAuthCfg = hbaOrAuthFile.test(file);
  const isPqcEdgeCfg = pqcEdgeOrCryptoFile.test(file);
  const isClientSecret = libpqClientSecretFile.test(file);
  const isSshCfg = sshConfigFile.test(file);
  const isVpnCfg = vpnIpsecFile.test(file);
  if (isSource) scopes.add('app');
  if (isSource || isSQL) scopes.add('queries');
  if (isSource || isSQL || isConfig || isContainer) scopes.add('infra');
  if (isSource || isConfig) scopes.add('build');
  if ((isSource || isSQL) && testFile.test(file)) scopes.add('test');
  if (isSource || isSQL || isContainer || isConfig || isClientSecret) scopes.add('secrets');
  if (isSource || isAuthCfg || isContainer) scopes.add('tls');
  if (isAuthCfg) scopes.add('auth');
  if (isSource || isAuthCfg || isPqcEdgeCfg || isContainer || isSshCfg || isVpnCfg) scopes.add('pqc_tls');
  if (isSource || isPqcEdgeCfg || isContainer) scopes.add('pqc_app');
  if (isSource || isSQL) scopes.add('pqc_storage');
  if (isSource || isSQL || isPqcEdgeCfg || isConfig || isContainer) scopes.add('pqc_kms');
  if (isSource || isSQL || isAuthCfg || isPqcEdgeCfg || isConfig || isContainer || packageFile.test(file)) {
    scopes.add('pqc_compliance');
  }
  if (packageFile.test(file) || isContainer) {
    scopes.add('inventory');
  }
  // Generated lockfiles can be very large. Only the dependency inventory reads them.
  if (packageFile.test(file) && !/(?:^|\/)package\.json$/i.test(file)) return new Set(['inventory']);
  return scopes;
}

function relativePath(value) {
  if (typeof value !== 'string' || !value || /[\x00-\x1f\x7f]/.test(value)) return null;
  const normalized = value.replace(/\\/g, '/').replace(/^(?:\.\/)+/, '');
  if (/^(?:\/|[A-Za-z]:)/.test(normalized) || normalized.split('/').some((part) => part === '..'))
    return null;
  return normalized;
}

function record(item, file, line, detail) {
  if (item.evidence.length >= MAX_EVIDENCE_PER_CONTROL) return;
  if (item.evidence.some((e) => e.file === file && e.line === line)) return;
  item.evidence.push({ file, line, detail });
}

// Allowlist of fixed Korean detail descriptions that internal analyzers may attach to findings.
const ALLOWED_EVENT_DETAILS = new Set([
  '코드 분석기가 검토를 요청한 위치',
  'Raw SQL API 표식',
  '정렬 또는 식별자 조립 표식',
  'SET search_path 미고정 SECURITY DEFINER 함수 표식',
  '항상 참(true)인 RLS 정책 선언 표식',
  'security_invoker 미지정 뷰 선언 표식',
  'RLS 대상 INSERT ... ON CONFLICT DO UPDATE 경계 표식',
  '보안 공지 수정 하한 미만 또는 주의 버전 표식',
  '정확한 실행 패치 미확인',
  'public 스키마에 확장 설치 선언 표식',
  '하드코딩된 DB 연결 문자열 또는 자격증명 리터럴 표식',
  '전송 TLS 비활성화 또는 인증서 검증 우회 표식',
  '취약한 호스트 인증 방식 또는 비밀번호 해시 설정 표식',
  '논리 복제 슬롯 또는 비신뢰 psql 덤프 메타명령 표식',
  // v0.6.0: config-scan.cjs DETAIL_AUDIT (control 28 server logging settings, same text as the 28 marker),
  // sql-scan.cjs RLS_INVERTED_AUTH_DETAIL (control 19) and GRANT_REVIEW_DETAIL (control 18).
  '감사 또는 로그 설정 표식',
  '미인증 세션에서 참이 되는 RLS 정책 분기 표식',
  'PUBLIC 대상 또는 재위임 가능한 권한 부여 검토 신호',
  // v0.9.0: pqc-scan.cjs controls 39-46 fixed Korean detail strings.
  'PQC 하이브리드 TLS 1.3 키 교환 또는 그룹 설정 표식',
  'SCRAM 채널 바인딩·PQC 인증서 또는 DB 프록시 경계 표식',
  '애플리케이션 계층 KEM·하이브리드 컴바이너 또는 시드 처리 표식',
  '저장 데이터 봉투 암호화·pgcrypto 배제 또는 TOAST·B-tree 표식',
  'PQC 전자서명·PQ-JWT 또는 쿠키·헤더 크기 경계 표식',
  'KMS·Vault·HSM 키 수명주기 또는 암묵적 거부 경계 표식',
  'PQC 동기 연산·스레드 풀 또는 DEK 캐시 격리 표식',
  'FIPS 140-3 모듈 경계·ACVP·CBOM 또는 국내외 전환 민첩성 표식',
  // v0.16.0: controls 50-55 fixed Korean detail strings.
  'CNSA 2.0 최상위 파라미터셋 또는 고가치 경계 표식',
  '복합 ML-DSA X.509 식별자 또는 복합 인증서 표식',
  'HPKE-ML-KEM 키 스케줄 또는 KEM 식별자 표식',
  'PQ SSH 키 교환·호스트키 또는 약한 암호 경고 표식',
  'PQC 키 폐기·재사용 또는 고전 폴백 허용 표식',
  'SLH-DSA 192/256 파라미터셋 또는 대형 서명 표식',
  // v0.17.0: control 56 fixed Korean detail string.
  'PQC 키·서명 바인딩, 공개 PEM DoS 또는 폐기 TLS·패딩 표식',
  // v0.18.0: controls 57-61 fixed Korean detail strings.
  '백업·WAL 아카이브 PQ 래핑 또는 고전 암호화 표식',
  '릴리스 아티팩트 서명 검증 또는 미서명 아티팩트 표식',
  'QUIC·DoH·DoT·DoQ PQC KEM 또는 고전 TLS 전용 표식',
  'VPN·IPsec PQC KEM 또는 고전 DH·ECDH 전용 표식',
  'KpqC 식별자 매핑 또는 HNDL 장기 보존 인벤토리 표식',
  // v0.21.0: controls 67-68 fixed Korean detail strings.
  'ML-KEM 역캡슐화 상수 시간·암묵적 거부 또는 실패 오라클 표식',
  'DNSSEC 검증 정책·ML-DSA 존 서명 또는 다운그레이드 표식',
  // v0.22.0: controls 69-71 and strengthened 03/04/07 fixed Korean detail strings.
  'MTC inclusion proof·cosigner·landmark 또는 standalone fallback 표식',
  '확장 설치·허용목록·버전 고정 또는 extension_control_path 표식',
  'Node permission model 허용 범위 또는 오용 표식',
  '풀러 제품 또는 설정 표식',
  '쿼리 빌더 또는 ORM 호출 표식',
  '요청 객체 또는 필드 선택 표식',
  // v0.20.0: controls 62-66 fixed Korean detail strings.
  'TLS 세션 재개·PSK·0-RTT 바인딩 또는 PQ 보호 표식',
  'TLS 핸드셰이크 서명 알고리즘 협상 또는 ML-DSA 인증 표식',
  'ECH 설정·HPKE KEM 또는 평문 SNI 폴백 표식',
  '형식 검증 주장·스펙·신뢰 기반 또는 미완성 증명 표식',
  'HQC·FN-DSA 식별자 등록 또는 운영 활성화 표식',
  // v0.23.0: controls 72-73 and strengthened 09/27 fixed Korean detail strings.
  'ML-KEM 수신자 공개키 인증·키쌍 일치 또는 복합 KEM·PQ-JWE 표식',
  'ML-DSA Hedged 서명·결함 주입·사이드채널 또는 비밀키 제로화 표식',
  '로그 호출·텔레메트리 또는 오류 상세 필드 표식',
  '길이 또는 페이지 범위 표식',
  // v0.24.0: js-scan.cjs fixed Korean detail strings (row prototype pollution, pooled transaction-local
  // settings, stacked multi-statement queries, validate-before-canonicalize host checks).
  'DB 결과 행 프로토타입 오염 표식',
  '트랜잭션 블록 밖 set_config·SET LOCAL 표식',
  '다중 스테이트먼트 또는 스택 쿼리 탈출 표식',
  'URL·호스트명 정규화 전 검증 표식',
  // v0.25.0: SQL read-only surface, function allowlist and role/ownership findings (controls 09/19/31/38)
  // plus PQC CT-KAT grading and side-channel blinding axes (controls 41/67/73).
  '쓰기형 SELECT 또는 읽기 전용 표면 우회 표식',
  '읽기 전용 표면 허용목록 밖 함수 호출 표식',
  'DROP OWNED·REASSIGN OWNED 또는 SET ROLE 반납 경로 표식',
  'pg_dump tar restore.sql 복원 경로 또는 예측 가능한 restriction 키 표식',
  'ML-DSA CT-KAT 9분류 등급 또는 상수 시간 증거 부재 표식',
  'ML-KEM 블라인딩·결함 탐지 3축 또는 CBOM 대책 표식',
]);

function assessControls(files, { changes = [], findings = [] } = {}) {
  const reports = controls.map(({ id, title, mode, action, verification }) => {
    const category = categories.find((group) => Number(id) <= group.last);
    if (!category) throw Error('Missing category for control ' + id);
    return {
      id,
      categoryId: category.id,
      category: category.name,
      title,
      mode,
      status: mode === 'external' ? 'external-evidence-required' : 'needs-review',
      evidence: [],
      action,
      verification,
    };
  });
  const byId = new Map(reports.map((item) => [item.id, item]));
  const input = new Map();
  for (const file of files) {
    const path = relativePath(file.path);
    if (!path || typeof file.text !== 'string' || input.has(path)) continue;
    const scopes = scopesFor(path);
    if (scopes.size > 0) {
      const lines = file.text.split(/\r\n|\r|\n/);
      const cleanText = stripInvisibleUnicode(file.text);
      const cleanLines = cleanText === file.text ? lines : cleanText.split(/\r\n|\r|\n/);
      const isSql = sqlFile.test(path);
      const isJs = sourceFile.test(path);
      const statements = isSql ? extractSqlStatements(cleanText) : null;
      const jsCodeLines = isJs ? stripJsComments(cleanText).split(/\r\n|\r|\n/) : null;
      const sqlNoCommentLines = isSql ? cleanLines.map(stripSqlLineComments) : null;
      const isIni = /\.ini$/i.test(path);
      const cfgNoCommentLines =
        !isSql && !isJs && (hbaOrAuthFile.test(path) || pqcEdgeOrCryptoFile.test(path) || containerFile.test(path))
          ? cleanLines.map((l) => stripConfigComment(l, isIni))
          : null;
      input.set(path, {
        scopes,
        lines,
        cleanLines,
        isSql,
        isJs,
        statements,
        jsCodeLines,
        sqlNoCommentLines,
        cfgNoCommentLines,
      });
    }
  }

  const flagged = new Set();
  function associate(event, proposed) {
    const item = byId.get(String(event.control).padStart(2, '0'));
    const path = relativePath(event.file);
    const file = input.get(path);
    if (
      !item ||
      !file ||
      !Number.isSafeInteger(event.line) ||
      event.line < 1 ||
      event.line > file.lines.length
    )
      return;
    if (proposed && item.mode !== 'codemod') return;
    if (proposed) item.status = 'candidate';
    else flagged.add(item.id);
    // A limitation of the scan (a TypeScript file, a file that could not be parsed) asks for a review of
    // the control, but it is no place in the code. It must not use up the places that the report shows.
    if (event.evidence === false) return;
    // Free-form analyzer messages can contain source literals. Only allow fixed constant descriptions.
    const fixedDetail = proposed
      ? '코드 변경 후보 위치'
      : typeof event.detail === 'string' && ALLOWED_EVENT_DETAILS.has(event.detail)
        ? event.detail
        : '코드 분석기가 검토를 요청한 위치';
    record(item, path, event.line, fixedDetail);
  }
  for (const event of changes) associate(event, true);
  for (const event of findings) associate(event, false);

  function lineMatches(def, rawLine, cleanLine, isSql, isJs, jsLine, sqlNoCommentLine, cfgNoCommentLine) {
    if (isJs && JS_COMMENT_FREE_CONTROLS.has(def.id)) {
      const codeLine = jsLine ?? cleanLine;
      if (def.pattern.test(codeLine)) return true;
      let candidate = codeLine;
      if (codeLine.includes('/*')) {
        const noComments = stripAnyBlockComments(codeLine);
        if (noComments !== codeLine) {
          if (def.pattern.test(noComments)) return true;
          candidate = noComments;
        }
      }
      if (COLLAPSE_SPACE_CONTROLS.has(def.id) && candidate.length > 500) {
        const collapsed = candidate.replace(/[ \t\f\v]{2,}/g, ' ');
        if (collapsed !== candidate && def.pattern.test(collapsed)) return true;
      }
      return false;
    }

    if (isSql && !SQL_COMMENT_SENSITIVE_CONTROLS.has(def.id)) {
      const codeLine = sqlNoCommentLine ?? cleanLine;
      if (def.pattern.test(codeLine)) return true;
      let candidate = codeLine;
      if (codeLine.includes('/*')) {
        const noComments = stripInlineBlockComments(codeLine);
        if (noComments !== codeLine) {
          if (def.pattern.test(noComments)) return true;
          candidate = noComments;
        }
      }
      if (COLLAPSE_SPACE_CONTROLS.has(def.id) && candidate.length > 500) {
        const collapsed = candidate.replace(/[ \t\f\v]{2,}/g, ' ');
        if (collapsed !== candidate && def.pattern.test(collapsed)) return true;
      }
      return false;
    }

    if (cfgNoCommentLine !== null && cfgNoCommentLine !== undefined) {
      return def.pattern.test(cfgNoCommentLine);
    }

    if (def.pattern.test(rawLine)) return true;
    if (cleanLine !== rawLine && def.pattern.test(cleanLine)) return true;
    let candidate = cleanLine;
    if (cleanLine.includes('/*')) {
      const noComments = isSql
        ? stripInlineBlockComments(cleanLine)
        : stripAnyBlockComments(cleanLine);
      if (noComments !== cleanLine) {
        if (def.pattern.test(noComments)) return true;
        candidate = noComments;
      }
    }
    if (COLLAPSE_SPACE_CONTROLS.has(def.id) && candidate.length > 500) {
      const collapsed = candidate.replace(/[ \t\f\v]{2,}/g, ' ');
      if (collapsed !== candidate && def.pattern.test(collapsed)) return true;
    }
    return false;
  }

  for (const [
    path,
    {
      scopes,
      lines,
      cleanLines,
      isSql,
      isJs,
      statements,
      jsCodeLines,
      sqlNoCommentLines,
      cfgNoCommentLines,
    },
  ] of input) {
    for (const def of controls) {
      const item = byId.get(def.id);
      if (!scopes.has(def.scope) || item.evidence.length >= MAX_EVIDENCE_PER_CONTROL) continue;
      const matchedLines = new Set();
      for (let i = 0; i < lines.length && item.evidence.length < MAX_EVIDENCE_PER_CONTROL; i++) {
        if (
          !lineMatches(
            def,
            lines[i],
            cleanLines[i],
            isSql,
            isJs,
            jsCodeLines ? jsCodeLines[i] : null,
            sqlNoCommentLines ? sqlNoCommentLines[i] : null,
            cfgNoCommentLines ? cfgNoCommentLines[i] : null,
          )
        )
          continue;
        matchedLines.add(i + 1);
        record(item, path, i + 1, def.detail);
        if (item.mode !== 'external' && item.status !== 'candidate' && !flagged.has(item.id))
          item.status = 'observed';
      }
      if (
        statements &&
        MULTILINE_SQL_CONTROLS.has(def.id) &&
        item.evidence.length < MAX_EVIDENCE_PER_CONTROL
      ) {
        for (const stmt of statements) {
          if (item.evidence.length >= MAX_EVIDENCE_PER_CONTROL) break;
          let alreadyMatched = false;
          for (const ln of matchedLines) {
            if (ln >= stmt.startLine && ln <= stmt.endLine) {
              alreadyMatched = true;
              break;
            }
          }
          if (alreadyMatched) continue;
          if (!def.pattern.test(stmt.text)) continue;
          matchedLines.add(stmt.startLine);
          record(item, path, stmt.startLine, def.detail);
          if (item.mode !== 'external' && item.status !== 'candidate' && !flagged.has(item.id))
            item.status = 'observed';
        }
      }
    }
  }
  return reports;
}

// The post-quantum checks. The text report folds them into one line, because an application whose SQL is
// being reviewed usually has no decision to make about them.
const POST_QUANTUM_CATEGORIES = new Set([10, 12]);
const numbered = (id) => String(id).padStart(2, '0');
const byNumber = new Map(controls.map((def) => [def.id, def]));

function isPostQuantum(id) {
  const n = Number(id);
  const category = categories.find((c) => n >= 1 && n <= c.last);
  return category !== undefined && POST_QUANTUM_CATEGORIES.has(category.id);
}

function controlTitle(id) {
  return byNumber.get(numbered(id))?.titleEn ?? `Control ${numbered(id)}`;
}

module.exports = { assessControls, isPostQuantum, controlTitle };
