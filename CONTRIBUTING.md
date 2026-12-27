# 기여하기

놓친 경고나 잘못된 경고를 알리는 방법, 검사 사례를 더하는 방법, 코드를 바꿀 때 지킬 것을 적었습니다. 보안 취약점은 공개 이슈에 쓰지 말고 [보안 취약점 신고](#보안-취약점-신고)를 따르세요.

## 시험 돌리기

Node.js 22.16.0 이상과 Git이 필요합니다. 의존성이 없어 `npm install`은 하지 않습니다.

```sh
git clone https://github.com/Technoetic/node-pg-defense.git
cd node-pg-defense
node --test
```

- 고치는 동안에는 관련된 파일만 돌리세요. 예: `node --test test/security-v040.test.cjs`
- 시간을 재는 시험이 있어 PC가 바쁘면 실패할 수 있습니다. 그 파일만 다시 돌리거나 `node --test --test-concurrency=2`로 전체를 돌리세요.
- Node.js 22에는 양자내성 암호 기능이 없어 그 기능을 쓰는 시험은 건너뜁니다. 양자내성 암호 코드를 바꿨으면 최신 Node.js 24에서 돌리세요.
- 명령 옵션, 오류 코드, 검사 항목을 바꿨으면 문서도 고치고 `node scripts/check-doc-parity.cjs --json`을 돌리세요.

## 놓친 경고나 잘못된 경고 알리기

[이슈](https://github.com/Technoetic/node-pg-defense/issues)에 아래 내용을 적어 주세요.

```text
판: node-pg-defense <버전>, Node.js <버전>, <운영체제>
명령: node scripts/pg-defense.cjs check --project <앱 폴더> --json
파일 이름: <예: src/db.js>
코드: <복사해서 그대로 돌릴 수 있는 가장 작은 코드>
package.json의 의존성: <문제와 관련된 줄만>
기대한 결과: <예: 36번 경고가 나와야 한다>
실제 결과: <예: 36번 경고가 없다>
```

- 코드는 관계없는 줄을 지우고 파일 하나로 줄이세요. 줄인 코드로 같은 결과가 나오는지 한 번 더 확인하세요.
- 실제 비밀번호, 접속 주소, 회사 코드, 고객 자료를 넣지 마세요. 이름과 값은 `example`처럼 지어낸 것으로 바꾸세요.
- JSON 보고서에는 앱의 파일 경로가 들어 있습니다. 전체를 붙이지 말고 관련된 항목만 옮기세요.

## 검사 사례 더하기

알려야 하는 코드와, 비슷하지만 알리면 안 되는 코드를 한 쌍으로 넣습니다. 규칙을 고치기 전에 시험부터 쓰고, 그 시험이 실패하는 것을 먼저 확인하세요.

```js
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { inspectJsSecurity } = require('../lib/js-scan.cjs');

const pool = (ssl) => `const { Pool } = require('pg');\nconst pool = new Pool({ ssl: ${ssl} });\n`;
const reports36 = (code) =>
  inspectJsSecurity(code, 'src/db.js').findings.some((finding) => finding.control === '36');

test('control 36 reports a pg Pool with TLS turned off', () => {
  assert.equal(reports36(pool('false')), true);
  assert.equal(reports36(pool('{ rejectUnauthorized: true }')), false);
});
```

| 바꿀 것 | 파일 |
|---|---|
| JavaScript, TypeScript 코드 | `lib/js-scan.cjs` |
| SQL | `lib/sql-scan.cjs` |
| `postgresql.conf`, `pg_hba.conf`, Dockerfile 같은 설정 파일 | `lib/config-scan.cjs` |
| 양자내성 암호 | `lib/pqc-scan.cjs` |
| 패키지와 이미지의 최소 버전 | `lib/advisories.cjs` |
| 항목 이름과 설명 | `lib/controls.cjs`, `docs/controls.md` |

- 검사 시간은 파일 크기에 비례해야 합니다. 정규식의 반복에는 상한을 두세요. 파일이 커질 때 검사 시간이 그보다 훨씬 빨리 늘어나면 취약점으로 다룹니다.
- 경고 문장에 앱의 코드, 비밀번호, 접속 주소를 옮기지 마세요. 파일 이름과 줄 번호로 가리킵니다.
- 보안 공지를 근거로 최소 버전을 바꿀 때는 발행한 곳의 공지 주소를 `docs/references.md`에 적으세요.
- 코드는 CommonJS, 들여쓰기 두 칸, 작은따옴표를 씁니다. 주석은 영어로 짧게, 왜 그렇게 했는지를 적습니다.

## 보안 취약점 신고

[SECURITY.md의 신고 절차](SECURITY.md#reporting-a-vulnerability)를 따르세요. GitHub 저장소의 **Security → Report a vulnerability**에서 비공개로 보낼 수 있습니다. 프로젝트 폴더 밖의 파일을 읽거나 쓰는 경우, 자동 수정이 코드의 뜻을 바꾸는 경우, 파일 하나로 검사를 오래 붙잡아 둘 수 있는 경우가 여기에 듭니다.

## CI가 확인하는 것

Pull request마다 다음을 돌립니다.

- Ubuntu, Windows, macOS에서 Node.js 22.16.0과 24로 전체 시험
- 문서와 코드의 옵션, 오류 코드, 검사 항목이 서로 맞는지
- 양자내성 암호 결과를 공개 정답, 별도의 C 구현과 대조
- PostgreSQL 17에서 자동 수정 전과 후의 조회 결과 비교, PostgreSQL 18에서 양자내성 TLS 연결
- TypeScript 구문 분석기와 검사 결과 비교
- 워크플로 파일의 문법과 보안 점검(actionlint, zizmor)
- 이 도구의 코드에 대한 CodeQL 검사

`scripts/verify-rls.cjs`나 `scripts/verify-postgres.cjs`를 바꾸면 테넌트 분리 시험도 돕니다.

세 호스트에 실제로 설치하는 시험은 릴리스 때와 수동 실행에서만 돕니다. 설치기를 바꿨으면 Codex, Claude Code, Antigravity CLI가 있는 PC에서 `node scripts/verify-hosts.cjs`를 직접 돌리고 결과를 적어 주세요. 이 명령은 임시 프로필만 씁니다.

## 의존성

`package.json`에 의존성을 넣지 않습니다. 시험이 이를 확인합니다. 저장소에 함께 넣은 외부 프로그램은 JavaScript 파서 `vendor/acorn.cjs`와 TypeScript 파서 `vendor/babel-parser.cjs` 둘이며, 시험이 `vendor/README.md`에 적힌 SHA-256과 대조합니다. `vendor`의 폴더에는 공개 시험 자료가 있습니다. 개발할 때만 쓰는 패키지는 `scripts/ts-coverage`처럼 플러그인과 나눠 둡니다.
