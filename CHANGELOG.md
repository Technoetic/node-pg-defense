# 변경 기록

판마다 쓰는 사람에게 달라진 점과 할 일만 짧게 적었습니다. 자세한 내용은 판 번호에 걸린 릴리스 글에 있습니다. 날짜는 GitHub 릴리스를 공개한 날(UTC)이고, 태그만 있는 판은 태그를 만든 날입니다. 올리는 방법은 [설치, 새 판으로 올리기, 지우기](docs/upgrade.md)에 있습니다.

## 지금까지 번호를 붙인 방식

- 모든 판이 0.x입니다. 1.0은 아직 없습니다.
- 가운데 번호는 검사 항목, 명령, 보고서 형식이 늘거나 바뀔 때 올렸습니다. 이전 형식과 호환되지 않는 변경도 가운데 번호를 올려 냈습니다(0.28.0).
- 끝 번호는 고침과 표기 정리에 썼습니다(0.12.1, 0.15.1, 0.15.2, 0.30.1, 0.30.2, 0.34.1, 0.35.1, 0.37.1). 그래도 0.12.1, 0.15.1, 0.30.1, 0.30.2, 0.35.1, 0.37.1은 검사 결과나 보고서 값이 달라질 수 있습니다.

"경고가 늘 수 있습니다"는 코드를 바꾸지 않아도 새 판이 더 많은 곳을 알려 줄 수 있다는 뜻입니다. `check`는 `--fail-on-`으로 시작하는 옵션을 붙이지 않는 한 경고가 늘어도 종료 코드를 바꾸지 않습니다.

## [0.41.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.41.0) · 2027-01-02

`readiness`와 `shield-replay`에서 발행자의 ML-DSA-65 서명과 요청 기한을 확인할 수 있습니다. 서명 검증은 선택 사항입니다. 통제 30은 npm `pg-native` 3.0.1 미만과 npm `libpq` 1.8.10 미만을 경고합니다.

[변경점과 적용 조건](docs/releases/v0.41.0.md) · [서명 예제와 검증 범위](docs/operations.md#signed-operations)

## [0.40.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.40.0) · 2027-01-02

`readiness`로 익명화한 운영 기록을 16개 기준에 대조합니다. `shield-replay`로 과거 요청을 다시 계산해 정상 요청을 막을지 확인합니다. Node.js 앱에서 명시적으로 연결할 수 있는 미들웨어도 추가했습니다. 기본 모드는 관찰이며 기존 설치와 `check` 동작은 그대로입니다.

[실행 예제와 한계](docs/releases/v0.40.0.md) · [입력 형식과 운영 가이드](docs/operations.md)

## [0.39.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.39.0) · 2027-01-01

`package.json`이나 lock 파일을 읽다가, 또는 보고서를 만들다가 이 도구의 예상하지 못한 오류가 나도 `check`가 나머지 결과를 보여 줍니다. 전에는 보고서가 통째로 나오지 않았습니다. 못 만든 부분은 `--json`에서 `null`이거나, 비어 있거나, 온전하지 않고, `internalErrors`의 `part`에 이름이 나옵니다. `overrides`가 수천 겹인 `package.json`과, PostgreSQL 드라이버의 버전이 `{"toString": 1}` 같은 객체인 `package.json`에서 멈추던 문제도 고쳤습니다. 이런 오류가 없던 앱의 경고와 종료 코드는 그대로입니다.

할 일: 이런 오류의 종료 코드가 1에서, `--fail-on-`으로 시작하는 옵션을 붙였으면 3으로, 붙이지 않았으면 0으로 바뀝니다. CI에서 옵션 없이 `check`만 쓰고 있었다면 옵션을 붙이세요. 자세한 내용은 [릴리스 안내](docs/releases/v0.39.0.md)에 있습니다.

## [0.38.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.38.0) · 2027-01-01

파일 하나가 이 도구의 예상하지 못한 오류를 일으켜도 `check`가 그 파일만 건너뛰고 나머지 결과를 보여 줍니다. 전에는 보고서가 통째로 나오지 않았습니다. 건너뛴 파일은 보고서 맨 위의 `INTERNAL ERROR` 줄과 `--json`의 `internalErrors`에 나옵니다. 이런 오류가 없던 앱의 경고와 종료 코드는 그대로입니다. 오래된 Git으로 일부만 내려받은 저장소에서 가끔 멈추던 문제도 고쳤습니다.

할 일: 이런 오류의 종료 코드가 1에서, `--fail-on-`으로 시작하는 옵션을 붙였으면 3으로, 붙이지 않았으면 0으로 바뀝니다. CI에서 옵션 없이 `check`만 쓰고 있었다면 옵션을 붙이세요. 자세한 내용은 [릴리스 안내](docs/releases/v0.38.0.md)에 있습니다.

## [0.37.1](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.37.1) · 2027-01-01

일부 앱에서 `check`와 `apply`가 `Cannot read properties of null (reading 'v')` 같은 오류로 멈추고 아무 결과도 내지 않던 문제를 고쳤습니다. 0.34.0부터 0.37.0까지 있던 문제입니다. 위험한 자리를 거른 곳(`low`)으로 잘못 적던 경우도 함께 고쳤습니다.

할 일: 멈추던 앱을 다시 검사하세요. 경고가 늘 수 있으니 `--fail-on-warning`을 쓰는 CI는 먼저 한 번 돌려 보고, `diff`에 쓸 앞 보고서는 새로 만드세요. 예상하지 못한 다른 오류가 나면 보고서 전체가 나오지 않는 것은 그대로입니다. 자세한 내용은 [릴리스 안내](docs/releases/v0.37.1.md)에 있습니다.

## [0.37.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.37.0) · 2027-01-01

복제, 구독, `postgres_fdw`, dblink처럼 PostgreSQL 서버끼리 잇는 연결을 `check`가 더 봅니다. 연결 문자열에 적힌 비밀번호(35번)와, `sslmode`를 `disable`·`allow`·`prefer`로 적어 TLS 없이 이어질 수 있는 연결(36번)을 경고합니다. TLS 키를 파일로 남기게 하는 `--tls-keylog`와 `SSLKEYLOGFILE`도 경고합니다(36번). 검사 항목 73개와 자동 수정 범위는 그대로입니다.

할 일: 경고가 늘 수 있으니 `--fail-on-warning`을 쓰는 CI는 먼저 한 번 돌려 보고, `diff`에 쓸 앞 보고서는 새로 만드세요. 비밀번호가 나오면 바꾸되, 복제가 끊기지 않게 안내의 순서를 따르세요. 일부 앱에서 `check`가 오류로 멈추는 문제는 v0.36.0과 같이 남아 있습니다. 자세한 내용은 [릴리스 안내](docs/releases/v0.37.0.md)에 있습니다.

## [0.36.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.36.0) · 2026-12-31

여러 고객이 함께 쓰는 앱에서, 요청에서 받은 번호로 행을 고르면서 `org_id` 같은 고객의 열을 조건에 쓰지 않은 쿼리를 `check`가 따로 적습니다(20번). 확인할 곳이고 경고가 아니어서 경고 수와 종료 코드는 그대로입니다. `--json`에 `rowScope`가 생겼습니다.

할 일: `check`를 한 번 돌리고 목록이 나오면 [읽는 법](docs/row-scope.md)에 따라 자리마다 확인하세요. 목록이 없다고 안전한 것은 아닙니다. 일부 앱에서 `check`가 오류로 멈추는 문제는 v0.35.1과 같이 남아 있습니다. 자세한 내용은 [릴리스 안내](docs/releases/v0.36.0.md)에 있습니다.

## [0.35.1](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.35.1) · 2026-12-31

`check`가 `postgres` 드라이버의 `sql()`에 요청 객체를 그대로 넘기는 자리를 놓치던 문제를 고쳤습니다. 3.0.0~3.4.10과 4.0.0~4.2.0에서 경고가 늘 수 있습니다. 30번 항목은 해당 판을 확인하면 3.x는 3.4.11 이상, 4.x는 4.3.0 이상으로 올리도록 안내합니다. 자세한 내용은 [릴리스 안내](docs/releases/v0.35.1.md)에 있습니다.

## [0.35.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.35.0) · 2026-12-31

v0.34.1과 100% 하위 호환됩니다. 73개 항목, 기본 10 KB 보고서 상한, 자동 수정 범위, 무의존 구조는 그대로 유지됩니다.

- **CNSA 2.0·FIPS 140-3 PQC 키트 확장 (`lib/pqc-kit.cjs`, `lib/evidence-receipt.cjs`, `scripts/verify-postgres-pqc.cjs`).** `SecP256r1MLKEM768`·`SecP384r1MLKEM1024` 하이브리드 KEM(명시적 타원곡선 점 검증 포함), RFC 10073/10082 `MLDSA65-ECDSA-P384`·`MLDSA87-ECDSA-P384` 복합 서명, PQ-안전 블라인드 인덱스(`HMAC-SHA384`·`scrypt-sha384` + 다중 에폭 회전), 무테이블 상수시간 `GF(2^8)` Shamir `t-of-n` 시드 에스크로, 실험적 PQ-JWE(`draft-ietf-jose-hpke-pq-pqt-02`), RFC 9449 ML-DSA `AKP` DPoP, 서명 키 정기 대체(`superseded`)와 침해 폐기(`revoked`) 분리 평가, `pg-protocol` NUL 시작 파라미터 런타임 가드(`assertSafePgStartupConfig`), 선택형 PG 18+ v2 DDL(RLS·블라인드 인덱스·투명성 로그), RFC 9942 COSE 영수증/SCITT 바인딩, 그리고 PostgreSQL 19 및 `--group` 선택을 지원하는 `verify-postgres-pqc.cjs`를 추가했습니다.
- **2026-12-30 권고·잠금 파일·PG 19/Pgpool-II·USG PQC 규칙 (`lib/advisories.cjs`, `lib/pqc-runtime-evidence.cjs`, `lib/pqc-scan.cjs`, `lib/config-scan.cjs`, `lib/js-scan.cjs`, `lib/workspace.cjs`).** OpenSSL 2026-12-22 CVE(`CVE-2026-120664`·`95690`·`120666`·`54872`, 총 19종), Node.js `CVE-2026-143937`, `@feathersjs/knex < 5.1.0`(`CVE-2026-162582`), `undici`(`CVE-2026-137980`·`133890`·`141997`), Adminer `< 6.3.4`(`GHSA-ppcf-545x-q33p`·`GHSA-g58q-jvwr-x3pg`), Pgpool-II(`CVE-2026-92867`..`92873`), KNVD PgBouncer 1.26 교차 근거를 추가했습니다. 선형 시간 `pnpm-lock.yaml`·`yarn.lock` 고정 버전 점검(부분 검사 표기 유지), PG 19 `md5_password_warnings = off`·`pg_hosts.conf`, Pgpool-II `pgpool.conf`, 2026-12-30 USG PQC 공동 성명(DSA·페어링 곡선·RFC 5114 IKE DH 22~24·단독 고전 신뢰 앵커), Sequelize 동적 `dialectModulePath`, Knex `.select($select)`, `pg` `options`/`replication`, MCP `DATABASE_URL` 읽기 전용 경계 점검을 추가했습니다.
- **선택형 오프라인 인식론 계약 5종 (`lib/contracts.cjs`).** BioQ·AstroQ 패턴을 외부 호출 없이 오프라인 계약으로 흡수했습니다: 3축 신뢰도(`assessThreeAxisReliability`, v0.34.1 실측 기준선 `MEASURED_CORPUS_V034`), SQL 자리 제거 로그(`triageSqlSitesWithElimination`), 시드 고정 층화 귀무 대조군(`sampleMatchedNullControls`, `arXiv:2601.11415`), 스트림 청크 완전성 검증(`verifyChunkCompleteness`), 캐시 재사용 정직성 평가(`assessCacheReuseHonesty`).

할 일: 필수 마이그레이션은 없습니다. 새로 추가된 권고·잠금 파일·PG 19/Pgpool-II·USG PQC 규칙에 해당하는 파일이 있으면 경고가 늘 수 있습니다.

## [0.34.1](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.34.1) · 2026-12-29

보안 결함 두 건을 고쳤습니다. 0.1.0부터 0.34.0까지 모든 판에 있는 결함입니다. 남에게 받은 프로젝트에서 `check`나 `apply`를 실행하면 그 프로젝트에 든 `git.exe`(Windows)나 Git 설정에 적힌 프로그램이 실행될 수 있었습니다. 0.9.0부터는 `verify-pqc.cjs`도 같은 방식으로 `ssh.exe`나 `openssl.exe`를 실행할 수 있었습니다(Windows). `restore`는 프로젝트와 함께 온 `.node-pg-defense/`의 기록대로 소스 파일을 바꿀 수 있었습니다. `check`가 찾아내는 것은 그대로입니다.

할 일: 0.34.1로 올리세요. 올리기 전에는 남에게 받은 프로젝트에 `check`, `apply`, `restore`를 실행하지 마세요. 0.34.0 이하로 고친 것을 되돌릴 때는 `restore`에 [`--own-history`](docs/upgrade.md#코드를-고치기-전에-커밋하세요)를 붙이세요.

아직 막지 못하는 것: Windows에서는 프로젝트와 함께 온 `.git`이 다른 컴퓨터의 파일을 가리키면 Git이 그 컴퓨터에 접속하고, Windows가 거기에 로그인할 수도 있습니다. 압축 파일로 받은 프로젝트는 하위 폴더에 든 것까지 `.git`을 모두 지운 복사본을 검사하세요.

두 결함의 보안 권고는 [GHSA-6227-4cf7-mc3g](https://github.com/Technoetic/node-pg-defense/security/advisories/GHSA-6227-4cf7-mc3g)(프로그램 실행)와 [GHSA-7c4g-4cf3-9f85](https://github.com/Technoetic/node-pg-defense/security/advisories/GHSA-7c4g-4cf3-9f85)(`restore`)입니다. 어떤 경우에 걸리는지 더 자세히 적었습니다.

## [0.34.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.34.0) · 2026-12-29

`check`가 SQL 글에 값이 들어가는 자리를 찾아 먼저 볼 순서로 늘어놓습니다. 요청이나 데이터베이스에서 온 값을 함수와 파일을 넘어 따라가고 TypeScript도 읽습니다. 먼저 볼 곳만 경고이고, 끝까지 알지 못한 곳은 "확인할 곳"으로 따로 적습니다. `--json`에 `sqlSites`가 생겼습니다. PostgreSQL 드라이버가 `package.json`에 없어도 SQL 글이 있으면 검사하고 첫 줄에 `PostgreSQL not confirmed`라고 적습니다. 드라이버 버전을 pnpm 카탈로그로 적은 패키지를 알아봅니다. 자동 수정 범위는 그대로입니다.

할 일: 경고가 늘거나 줄 수 있으니 `--fail-on-warning`을 쓰는 CI는 먼저 한 번 돌려 보세요. `diff`에 쓸 앞 보고서는 새로 만드세요. 큰 앱에서는 1분 넘게 걸릴 수 있습니다. 목록은 [읽는 법](docs/sql-sites.md)을 보세요.

## [0.33.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.33.0) · 2026-12-27

v0.32.0과 100% 하위 호환됩니다. 기본 보고서(10 KB 상한), 73개 항목, 자동 수정 범위, 무의존 구조는 그대로입니다.

- **STREAM 온라인 인증 스트리밍 PQC 백업 (`lib/pqc-kit.cjs`).** 단일 버퍼 2 GiB 한계와 청크 누락·재정렬 사각지대를 없애는 `sealBackupStream` / `openVerifiedBackupStream`을 추가했습니다(CRYPTO 2015 STREAM 12 B 청크 논스 + CTX 키 커밋 + RFC 9162 머클 루트 + ML-DSA/복합 서명 매니페스트).
- **하이브리드 복합 서명·RFC 9864 가드·송신자 인증 HPKE (`lib/pqc-kit.cjs`).** 엄격 AND 검증 복합 서명(`MLDSA65-Ed25519`·`MLDSA87-Ed25519`), 다형성 `EdDSA` 차단 `assertFullySpecifiedPqAlg`, Encrypt-then-Sign 송신자 인증 HPKE(`hpkeSealAuthenticated`·`hpkeOpenAuthenticated`)를 추가했습니다.
- **롤백 방지 머클 투명성 로그와 `t-of-n` 다중 서명자 정족수 (`lib/pqc-transparency.cjs`, `lib/evidence-receipt.cjs`).** 무의존 RFC 9162 포함/일관성 증명, C2SP 형식 서명 체크포인트(`AntiRollbackLog`·`verifyCheckpointExtension`), 발행자·독립 재현자를 분리하는 `t-of-n` ML-DSA-65 정족수 API(`signQuorumEvidenceReceipt`·`authenticateQuorumReceipt`)를 추가했습니다.
- **비-OpenSSL 교차 라이브러리 상호운용 CI (`scripts/crosscheck-circl.cjs`).** 고정된 Go `cloudflare/circl v1.6.5`와 Node.js 24(OpenSSL 3.5+) 간 NIST ACVP 및 양방향 실시간 `ML-DSA-65`·`ML-KEM-768` 상호운용을 Verify CI에서 검증합니다.
- **2026 보안 규칙·차세대 PQC 인지·선택형 계약 (`lib/advisories.cjs`, `lib/js-scan.cjs`, `lib/pqc-scan.cjs`, `lib/contracts.cjs`).** `@payloadcms/drizzle < 3.73.0`(CVE-2026-25544 / GHSA-xx6w-jxg9-2wh8), `SNICallback`/`addContext` 빈 `ca` + `requestCert: true`(CVE-2026-143938), PQ-JWT/AKP 경로의 RFC 9864 다형성 `EdDSA`(통제 43), NIST SP 800-232 Ascon 경계(통제 46), 실험적 `KEMTLS` 워치리스트(통제 66), 그리고 선택형 `assessMeasuredDetectionReliability`·`combineSequentialEValues`를 추가했습니다.

할 일: 필수 마이그레이션은 없습니다. 위 5가지 새 규칙에 해당하는 코드나 패키지가 있으면 경고가 늘 수 있습니다.

## [0.32.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.32.0) · 2026-12-26

**호환되지 않는 변경.** 화면에 나오는 보고서의 모양이 바뀌었고, JSON에서 "통과"나 "없음이 증명됨"으로 읽히던 값은 더는 그렇게 말하지 않습니다. 읽을 파일이 하나도 없는 폴더에서는 종료 코드 0 대신 `NOTHING_TO_READ` 오류로 끝납니다. 양자내성 키트(`lib/pqc-kit.cjs`)는 테넌트, 만료 시각, 받는 쪽을 빠뜨린 호출과, 개인키 묶음을 그대로 `JSON.stringify`에 넘기는 호출을 거절합니다. 전에는 키가 빠진 파일이 오류 없이 만들어졌습니다.

`check`의 기본 보고서가 앱 크기와 상관없이 10KB를 넘지 않습니다. `diff`의 모든 수에 자동으로 고칠 수 있는 곳이 들어갑니다. `--all`, `--pqc`, `--sarif`, `--fail-on-warning`, `diff --fail-on-new-warning`, 설치기의 `--no-apply`, 서명이 맞는 백업만 여는 `openVerifiedBackupArtifact`가 생겼습니다. 읽지 않은 하위 모듈과 하위 저장소, 열지 못한 폴더를 보고서에 적습니다. 경고 문장을 300자 안으로 줄였습니다. Codex에서 새 폴더로 올릴 때 나던 오류를 고쳤습니다. `restore`와 다음 `apply`는 중간에 끊긴 실행이 남긴 임시 파일을 지우고, 막힌 파일의 이름을 모두 알립니다. `writer.lock`이 남았을 때 늘 `restore`를 하라던 안내는 멈춘 명령을 다시 실행하라고 바로잡았습니다.

**이 도구의 보안 결함을 고쳤습니다.** 0.31.0까지는 이름이나 내용을 일부러 꾸민 파일 하나로 검사를 몇 분에서 몇 시간까지 붙잡아 둘 수 있었습니다. 믿을 수 없는 코드를 검사한다면 올리세요.

할 일: 글 보고서를 읽는 스크립트는 `--json`이나 `--sarif`로 바꾸고, 문장으로 경고를 거르는 스크립트는 확인하세요. `diff`에 쓸 앞 보고서는 새로 만드세요. 키트를 쓰면 [옮기는 방법](docs/pqc-kit.md#6-v0310에서-옮기기)을 먼저 읽고, 토큰은 발급하는 쪽부터 올리세요. 경고가 늘거나 줄 수 있습니다.

## [0.31.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.31.0) · 2026-12-25

일회용 PostgreSQL 18에 실제로 연결해 양자내성 키 교환으로 TLS가 맺어졌는지 확인하는 명령 `scripts/verify-postgres-pqc.cjs`가 생겼습니다. 검사 항목 73개, 자동 수정 범위, 최소 패치 버전은 그대로입니다.

할 일: 없습니다. 새 명령을 쓸 때만 Node.js 24 이상, OpenSSL 3.5 이상, 따로 설치한 `pg` 드라이버가 필요합니다.

## [0.30.2](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.30.2) · 2026-12-25

`postgres:18`, `pgbouncer:1.26`처럼 패치 번호가 없는 이미지 태그를 "실행 버전 미확인"(30번)으로 알려 줍니다. 양자내성 인증서 시험의 `fitsPathMtu`와 `exceedsSingleMtu`는 재지 않은 값이라 이제 항상 `null`입니다.

할 일: 이 두 값을 읽는 스크립트가 있으면 `null`을 처리하세요. 경고가 늘 수 있습니다.

## [0.30.1](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.30.1) · 2026-12-24

Node.js 26의 최소 패치를 26.15.1로 올렸습니다(CVE-2026-143945). 양자내성 키트는 V1 암호화 레코드를 풀기 전에 버전, 알고리즘, 키 버전을 확인하고 맞지 않으면 거절합니다.

할 일: Node.js 26을 쓰면 26.15.1 이상으로 올리세요. 형식에 맞는 레코드는 그대로 읽히며 다시 암호화할 필요가 없습니다.

## [0.30.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.30.0) · 2026-12-23

외부 시험 결과를 누가 서명했고 어떤 파일을 냈는지 확인하는 명령이 생겼습니다. 검토자는 요청 한 건을 한 번만 승인할 수 있고, 키를 바꾸거나 폐기하면 이전 키로 만든 미처리 요청은 거절됩니다. 기존 검사와 자동 수정 범위는 그대로입니다.

할 일: 없습니다. 서명과 승인 명령을 쓸 때만 Node.js 24.8 이상이 필요합니다.

## [0.29.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.29.0) · 2026-12-22

받은 증거 파일이 미리 정한 기준과 같은 파일인지 인터넷 없이 대조하는 도구가 생겼습니다. 파일이 같은지만 알려 주며, 누가 만들었는지나 안전한지는 판정하지 않습니다.

할 일: 없습니다.

## [0.28.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.28.0) · 2026-12-21

**호환되지 않는 변경.** 보고서의 `evidenceTriangulation` 형식이 v2로 바뀌었습니다. 확인하지 못했거나 실행하지 않았거나 서로 어긋나는 증거를 더는 일치로 세지 않습니다. `diff`는 v1 보고서도 읽지만 형식이 다르다고 표시합니다.

할 일: JSON 보고서에서 이 부분을 읽는 스크립트가 있으면 v2에 맞게 고치세요. v1과 v2 보고서의 요약 차이를 보안이 좋아졌거나 나빠진 것으로 읽지 마세요.

## [0.27.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.27.0) · 2026-12-19

ML-KEM만 단독으로 쓴 TLS 설정, `channel_binding`과 `require_auth`의 약한 조합, 너무 큰 `scramMaxIterations`, 서버 파일을 읽게 만들 수 있는 연결 문자열을 새로 알려 줍니다. 보고서에 네 부분이 늘었고 `check --timing-series`가 생겼습니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.26.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.26.0) · 2026-12-19

`diff`가 사라진 경고와 이번에 검사하지 못한 경고를 나눠 보여 줍니다(`unassessed`, `ambiguous`). `check --fail-on-incomplete`를 붙이면 검사하지 못한 파일이 있을 때 종료 코드 3으로 끝납니다. 붙이지 않으면 종료 코드는 이전과 같습니다.

할 일: `diff` 결과를 읽는 스크립트가 있으면 새 분류 두 개를 처리하세요.

## [0.25.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.25.0) · 2026-12-18

읽기 전용 연결에서 데이터를 바꾸는 `SELECT`(`SELECT … INTO` 등)와 허용 목록에 없는 서버 함수 호출을 알려 줍니다. PostgreSQL 보안 공지 4건과 같은 꼴의 코드, 0.8.0보다 낮은 `@noble/post-quantum`도 알려 줍니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.24.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.24.0) · 2026-12-17

8.21.0보다 낮은 `pg`와 2.13.0보다 낮은 `pg-connection-string`을 알려 줍니다. 트랜잭션 밖의 `SET LOCAL`과 `set_config(…, true)`, 한 번에 여러 문장을 보내는 `query()`도 알려 줍니다. 양자내성 키트는 시드나 키가 서로 맞지 않으면 거절합니다.

할 일: `pg`를 8.21.0 이상으로 올리세요. 경고가 늘 수 있습니다.

## [0.23.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.23.0) · 2026-12-16

검사 항목이 71개에서 73개로 늘었습니다. 두 보고서를 비교하는 `pg-defense.cjs diff`와 앱에서 불러 쓰는 양자내성 암호 키트 `lib/pqc-kit.cjs`(Node.js 24.15 이상, 서명은 24.8 이상)가 생겼습니다. PgBouncer의 최소 버전을 1.26.2로 올렸습니다.

할 일: PgBouncer를 쓰면 1.26.2 이상으로 올리세요. 경고가 늘 수 있습니다.

## [0.22.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.22.0) · 2026-12-15

검사 항목이 68개에서 71개로 늘었습니다. PostgreSQL 확장 설치 경로와 Node.js 권한 옵션을 새로 봅니다. pgAdmin 9.20, pgvector 0.8.7, OpenSSL 3.5.10·4.0.4·4.1.1보다 낮은 버전과, ORM의 `where`·`data`에 요청 객체를 그대로 넘기는 코드를 알려 줍니다.

할 일: 이 프로그램을 쓰면 버전을 확인하세요. 경고가 늘 수 있습니다.

## [0.21.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.21.0) · 2026-12-13

검사 항목이 66개에서 68개로 늘었습니다. DNS 서버 설정 `named.conf`와 `unbound.conf`도 읽습니다. TLS를 켠 `postgresql.conf`에 `ssl_groups`가 없으면 알려 줍니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.20.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.20.0) · 2026-12-13

검사 항목이 61개에서 66개로 늘었습니다. TLS 세션 재사용, 서명 방식 협상, ECH 설정을 새로 봅니다. 패치 확인에 쓰는 국내 출처로 KISA KNVD를 더했습니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.19.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.19.0) · 2026-12-12

릴리스 파일에 서명과 빌드 출처 증명이 붙기 시작했습니다. 확인할 수 있는 것은 첨부한 ZIP이며, GitHub가 자동으로 만드는 소스 압축 파일은 아닙니다. 세 호스트의 실제 CLI로 설치와 복구를 시험하기 시작했습니다.

할 일: 없습니다. 확인 방법은 [릴리스 파일과 서명 확인](docs/release-signing.md)에 있습니다.

## [0.18.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.18.0) · 2026-12-11

검사 항목이 56개에서 61개로 늘었습니다. 백업 암호화, 내려받은 파일의 서명 확인, QUIC와 DNS 암호화, VPN 설정을 새로 봅니다. `ipsec.conf`, `strongswan.conf`, `swanctl.conf`도 읽습니다. 오래 보관하는 자료 목록이 보고서에 추가됐습니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.17.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.17.0) · 2026-12-11

검사 항목 56번이 생겼고 Node.js의 최소 패치를 22.24.0, 24.24.0, 26.15.0으로 올렸습니다. 인증서의 서명 종류를 잘못 나누던 오류를 고쳤습니다.

할 일: Node.js를 이 버전 이상으로 올리세요. 경고가 늘 수 있습니다.

## [0.16.0](https://github.com/Technoetic/node-pg-defense/tree/v0.16.0) · 2026-12-10 · 태그만 있음

검사 항목이 49개에서 55개로 늘었습니다. `sshd_config`와 `ssh_config`도 읽습니다. GitHub 릴리스와 첨부 파일은 없습니다.

할 일: 이 판의 변경은 0.17.0부터 모두 들어 있습니다. 0.17.0 이상을 쓰세요.

## [0.15.2](https://github.com/Technoetic/node-pg-defense/tree/v0.15.2) · 2026-12-10 · 태그만 있음

문서와 플러그인 설명에 남아 있던 검사 항목 수를 49개로 맞췄습니다. 검사와 명령은 0.15.1과 같습니다. GitHub 릴리스와 첨부 파일은 없습니다.

할 일: 없습니다.

## [0.15.1](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.15.1) · 2026-12-09

49번 검사를 고쳤습니다. 여러 줄에 걸친 암호 그룹 설정과 JSX·TSX 파일에서 놓치던 경우를 찾고, 해시 이름만 보고 잘못 알리던 경우를 없앴습니다.

할 일: 없습니다. 40번과 49번 경고가 늘거나 줄 수 있습니다.

## [0.15.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.15.0) · 2026-12-09

검사 항목이 48개에서 49개로 늘었습니다. 코드 앞부분에서 검사가 멈춰 그 뒤의 함수 본문을 보지 못하던 결함, 소문자로 쓴 알고리즘 이름과 고정된 초기화 값을 놓치던 결함을 고쳤습니다.

할 일: 없습니다. 그동안 놓치던 코드가 잡혀 경고가 늘 수 있습니다.

## [0.14.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.14.0) · 2026-12-08

`verify-pqc.cjs --runtime`이 47번과 48번을 실제로 실행해 확인합니다. 전에는 설명과 코드 검색만 있었습니다.

할 일: 없습니다.

## [0.13.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.13.0) · 2026-12-07

검사 항목이 46개에서 48개로 늘었습니다. 첫 연결이 평문일 수 있는 `sslmode: 'prefer'`와 `'allow'`, `pg`가 읽지 않는 인증서 옵션 이름(`caFile`, `rootCa` 등)을 알려 줍니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.12.1](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.12.1) · 2026-12-06

양자내성 암호가 없는 Node.js 22에서 TLS 시험 전체가 멈추던 문제를 고쳤습니다. 이제 지원하지 않는다고 적고 나머지 시험을 계속합니다. 실행하지 않은 시험을 통과한 것처럼 적지 않습니다.

할 일: 없습니다.

## [0.12.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.12.0) · 2026-12-06

`verify-pqc.cjs` 보고서가 확인하지 못한 항목을 따로 적습니다. 인증서까지 시험하는 `--pqc-cert`, 기준 날짜를 고정하는 `--baseline-as-of`, 서명한 보고서를 만들고 확인하는 `--attest`, `--verify`, `--consistency`, `--claim`이 생겼습니다. 기본 동작은 그대로입니다.

할 일: 없습니다.

## [0.11.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.11.0) · 2026-12-05

양자내성 암호 시험에 쓰는 공개 정답이 15건에서 36건으로 늘었습니다. 42번이 짧은 인증 태그, 고정된 초기화 값, 빠진 `final()`과 `setAuthTag()`를 찾습니다. Node.js와 OpenSSL의 보안 공지 기준도 새로 맞췄습니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.10.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.10.0) · 2026-12-04

`verify-pqc.cjs --kat`이 이 PC의 양자내성 암호 결과를 공개 정답 15건과 대조합니다. AES-128-GCM과 CCM에 인증 기능이 없는 것처럼 적던 설명을 바로잡았습니다.

할 일: 없습니다.

## [0.9.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.9.0) · 2026-12-04

양자내성 암호 분류가 생겨 검사 항목이 38개에서 46개로 늘었습니다. 이 PC의 암호 기능과 TLS를 시험하는 `scripts/verify-pqc.cjs`가 추가됐습니다. Nginx, HAProxy, Envoy, OpenSSL 설정 파일도 읽습니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.8.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.8.0) · 2026-12-03

TypeScript에서 `new Pool`과 `new Client`의 여러 줄 옵션에 적은 `ssl: false`를 찾습니다(36번). 테넌트 분리 시험에 연결을 번갈아 빌리는 순서를 더했습니다.

할 일: 없습니다. TypeScript 프로젝트는 경고가 늘 수 있습니다.

## [0.7.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.7.0) · 2026-12-02

연결 하나를 번갈아 쓰는 두 테넌트가 자기 행만 읽고 쓰는지 일회용 DB에서 확인하는 시험이 생겼습니다. pnpm과 Yarn 잠금 파일은 OSV-Scanner의 검사 결과를 받아 확인할 수 있습니다. 기본 검사 항목 38개는 그대로입니다.

할 일: 없습니다. 둘 다 따로 실행하는 명령입니다.

## [0.6.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.6.0) · 2026-12-01

큰 JavaScript 파일의 검사 시간을 줄였습니다. 4 MiB 시험 파일에서 2분쯤 걸리던 검사가 몇 초로 줄었습니다. 너무 깊게 겹친 코드는 파싱하지 않고 수동 검토로 표시합니다. 접속 암호, TLS, 행 수준 보안, Knex와 pg-promise 호출에서 찾는 것이 늘었고 PostgreSQL 14는 지원 종료로 알려 줍니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.5.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.5.0) · 2026-11-30

코드를 고치거나 되돌린 기록을 앱의 `.node-pg-defense/events.jsonl`에 남깁니다. 기록하는 도중에 멈춰도 파일이 깨지지 않게 했습니다. 문서와 코드가 어긋나면 CI가 실패합니다. 검사 항목 38개는 그대로입니다.

할 일: 없습니다.

## [0.4.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.4.0) · 2026-11-29

검사 항목이 34개에서 38개로 늘었습니다. 소스에 적힌 DB 암호, 꺼진 TLS, `pg_hba.conf` 같은 접속 설정, 복제와 백업 파일을 봅니다. 잠금 파일과 이미지 태그를 보안 공지의 최소 버전과 대조합니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.3.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.3.0) · 2026-11-28

소스에 숨은 보이지 않는 문자를 찾고, 그런 파일은 `apply`가 고치지 않습니다. 원본 보관 파일을 디스크에 확실히 쓴 뒤에 코드를 고칩니다. 오류에 이유 코드와 다음에 할 수 있는 일이 함께 나옵니다.

할 일: 없습니다. 보이지 않는 문자가 든 파일은 직접 고쳐야 합니다.

## [0.2.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.2.0) · 2026-11-28

검사 항목이 30개에서 34개로 늘었습니다. 서버 파일과 프로그램을 실행하는 SQL, 서버 밖에 닿는 확장, 권한이 큰 역할, `ALTER SYSTEM`을 봅니다. `CREATE USER MAPPING`을 역할로 잘못 알리던 문제를 고쳤습니다.

할 일: 없습니다. 경고가 늘 수 있습니다.

## [0.1.0](https://github.com/Technoetic/node-pg-defense/releases/tag/v0.1.0) · 2026-11-27

첫 공개판입니다. 7개 분류 30개 항목을 검사하고, 단순한 `pg` 조회를 값이 분리된 쿼리로 고칩니다. 미리보기와 되돌리기가 있고 Antigravity CLI, Claude Code, Codex에 설치할 수 있습니다.
