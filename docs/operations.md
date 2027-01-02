# 운영 증빙 점검과 요청 차단

기존 `check`가 읽는 코드와 설정으로는 퇴사 당일 키가 교체됐는지, 백업이 실제로 복구됐는지 알 수 없습니다. `readiness`는 운영자가 별도로 수집한 기록을 대조하고, `shield-replay`는 차단 정책을 가상으로 적용합니다. 두 명령은 서버와 DB에 접속하지 않습니다. Node.js 미들웨어는 앱에서 직접 연결한 경우에만 동작합니다.

## 1. 예제로 확인하기

저장소나 압축을 푼 릴리스의 최상위 폴더에서 실행합니다. Node.js 22.16 이상이 필요합니다. 별도 설치 작업은 없습니다.

```sh
node scripts/pg-defense.cjs readiness --evidence docs/examples/readiness.json
node scripts/pg-defense.cjs shield-replay --evidence docs/examples/shield-replay.json --json
```

[가상 운영 증빙](examples/readiness.json)은 일부러 외부 자산 하나를 등록 목록에서 뺐습니다. 키를 회수한 뒤 거절을 확인하기까지는 301초가 걸렸고 복구 훈련 기록도 없습니다. 집계는 `13 met, 2 gap, 1 unknown`입니다. [가상 요청 4건](examples/shield-replay.json) 중 2건은 차단 대상으로 계산됩니다. 이 결과를 실제 조직의 실적으로 사용하지 마세요.

- `met`은 제출된 범위에서 기준을 충족했다는 뜻입니다. 외부 자산의 수집 범위, 원본 로그의 진위, 검사자의 신원은 별도로 확인해야 합니다.
- `gap`은 관측값이 기준을 벗어났다는 뜻입니다. 같은 항목에서 누락도 발견하면 `missing`에 수를 남깁니다.
- `unknown`은 범위나 관측이 빠졌거나 아직 기한이 지나지 않은 미완료 건입니다. 해당 사례가 한 건도 없을 때도 미확인으로 둡니다.
- `--json`은 원문과 식별자를 빼고 요약, 판정, 집계, 후속 확인 방법을 출력합니다. 기본 종료 코드는 성공적으로 계산하면 0, 형식이나 파일 오류면 1입니다. CI에서 `--strict`를 붙이면 미확인이나 누락이 있을 때 3, 미충족만 남으면 4, 모두 충족하면 0입니다. 3이 4보다 우선합니다.
- 재생 명령의 종료 코드는 **모의 정책**에만 적용됩니다. 운영 점검 10번은 별도의 **실측 결과**만 사용합니다. 두 결과는 서로 다를 수 있습니다.

<a id="signed-operations"></a>

### 선택 사항 · 발행자와 제출 파일 확인

개발판의 이 기능은 ML-DSA-65를 지원하는 최신 패치의 Node.js 24.8 이상에서 동작합니다. 운영 자료를 외부로 전송하지 않습니다. 서명이 필요한 CI에서는 검토자가 관리하는 작업 정의에 두 옵션을 모두 고정하세요.

1. 검토자는 별도 경로로 확인한 발행자의 공개키를 사용해 검토 건마다 새 요청을 만듭니다. 본인이 관리하는 디렉터리에 원본을 보관하고 발행자에게 그 사본을 줍니다. 제출자가 변경할 수 있는 요청 파일이나 제출물 속 공개키를 신뢰하면 발행자 확인이 무의미해집니다.
2. 발행자는 점검 명령과 대상 환경(`audience`)을 확인하고 본인이 수집한 비식별 자료에만 서명합니다. 개인키는 발행 측의 `KeyObject`로 유지합니다. 검토자에게는 원본 자료와 분리 서명 파일만 보냅니다.
3. 검토자는 자신의 요청 원본, 제출된 서명, 제출된 자료를 지정합니다. 재생 명령에는 별도로 발급한 재생 전용 요청과 서명이 필요합니다.

```sh
node scripts/pg-defense.cjs readiness --evidence review.json --trust request.json --signature signature.json --strict --json
node scripts/pg-defense.cjs shield-replay --evidence traffic.json --trust replay-request.json --signature replay-signature.json --strict --json
```

다음 예제는 저장소 최상위에서 실행할 수 있습니다. 가상 자료로 두 역할을 한 프로세스에서 시연합니다. 실제 운용 시에는 역할과 키 보관 위치를 분리하세요.

```js
const crypto = require('node:crypto');
const { createOperationRequest, signOperationEvidence, verifyOperationEvidence } =
  require('./lib/operation-signature.cjs');

async function demo() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
  const request = createOperationRequest('readiness', publicKey, {
    audience: 'demo-ci', ttlSeconds: 900, maxAgeSeconds: 3600,
  });
  const evidence = Buffer.from(JSON.stringify({
    schema: 'node-pg-defense/operations/v1',
    asOf: new Date().toISOString().slice(0, 19) + 'Z',
  }));
  const envelope = await signOperationEvidence(evidence, privateKey, request);
  const report = verifyOperationEvidence('readiness', evidence, envelope, request);
  console.log(report.authentication, report.summary);
}
demo().catch(() => { process.exitCode = 1; });
```

예제에서는 서명이 확인돼도 관측값이 비어 있어 16개 항목이 모두 미확인입니다. CLI로 옮기려면 검토자 측에서 `JSON.stringify(request)`, 발행자 측에서 `JSON.stringify(envelope)`를 각 파일에 UTF-8로 저장하세요. 자료는 서명 당시의 바이트를 그대로 유지하세요. 줄바꿈만 달라도 검증이 중단됩니다.

- `--trust`와 `--signature`는 각각 최대 16 KiB, `--evidence`는 최대 2 MiB입니다. 중복 키를 거절합니다. 두 옵션을 모두 생략하면 기존 무서명 방식입니다. 하나만 쓰거나 검증에 실패하면 결과 없이 종료 코드 1을 반환합니다. 인증이 필요한 검토에서 옵션을 빼고 재시도하지 마세요.
- `audience`는 영문자 또는 숫자로 시작하는 1~64자의 영문자·숫자·점·밑줄·하이픈 조합입니다. 검토자 시계로 요청 발급 시각부터 만료 직전까지 허용합니다. `ttlSeconds`는 1~86,400초, 기본 900초입니다. 검토 건마다 32바이트 무작위 값을 새로 발급합니다. 같은 요청과 서명은 만료 전까지 반복 검증할 수 있습니다.
- `readiness`는 `asOf`가 미래이면 거절하고, 지정한 수명 이내일 때만 `request-and-as-of`를 표시합니다. `maxAgeSeconds`는 1~604,800초, 기본 86,400초입니다. `shield-replay`는 상대 시각만 있어 `request-only`로 표시합니다. 수집 시각의 진실성, 수집 누락, 키 폐기 여부는 따로 확인하세요. 서명은 내용을 암호화하지 않습니다.
- 인증 성공 시 JSON의 `authentication.verified`는 `true`입니다. `--strict`의 운영 판정과 종료 코드 0·3·4는 그대로 유지됩니다.
- 파일 읽기·크기 오류, 보조 파일의 JSON 문법·중복 키 오류, 무서명 자료 오류는 `INVALID_REPORT`입니다. 서명한 원자료가 다르거나 평가할 수 없을 때, 발행자·대상·시점이 일치하지 않을 때는 `EVIDENCE_AUTH_FAILED`입니다. 옵션 오류는 `INVALID_OPTIONS`, 지원하지 않는 Node 버전은 `PQC_UNSUPPORTED_RUNTIME`입니다.

**상호운용 규약** · 요청 형식은 `node-pg-defense/operation-request/v1`입니다. 공개키는 DER SPKI의 표준 Base64, challenge는 소문자 16진수, issuedAt은 UTC 유닉스 초, 재생용 maxAgeSeconds는 null입니다. 요청의 `[schema, command, audience, issuerSpki, challenge, issuedAt, ttlSeconds, maxAgeSeconds]` 값을 이 순서의 JSON 배열로 직렬화해 SHA-256을 구합니다. 본문은 `JSON.stringify({ command, requestSha256, evidenceSha256 })`로 만들고 모든 해시는 소문자 16진수로 표기합니다. 자료 해시는 원본 바이트 기준입니다. DSSE의 payloadType은 `application/vnd.node-pg-defense.operation-statement.v1+json`입니다. UTF-8 본문과 타입을 DSSE PAE로 묶어 ML-DSA-65로 한 번 서명합니다. 선택적인 keyid는 `sha256:` 뒤에 SPKI 해시를 붙입니다. 신뢰 키는 검토자가 보관한 요청에서만 가져옵니다.

## 2. 운영 자료 만들기

검토자가 통제하는 경로에 새 UTF-8 JSON 파일을 만듭니다. 예제는 입력 형식 확인에만 쓰고, 실제 확인한 항목만 새 파일에 기록하세요. 인증키, 사용자명, IP, 주소, URL, 원본 로그나 응답 본문을 쓰지 마세요. 식별자는 원본과 분리한 1~1,000,000,000의 정수를 사용합니다. 한 파일에서 같은 대상은 같은 번호를 쓰세요. 파일은 일반 파일 한 개, 최대 2 MiB입니다. 알 수 없는 필드, 중복 키, 잘못된 자료형은 거절합니다. CLI는 이 파일을 변경하지 않습니다.

```json
{
  "schema": "node-pg-defense/operations/v1",
  "asOf": "2026-12-31T12:00:00Z",
  "timeZone": "Asia/Seoul"
}
```

이 최소 입력은 16개 모두 미확인입니다. `asOf`는 평가 기준 시각입니다. 보고서는 그 시점의 기록으로 한정됩니다. CI에서는 제출 전에 자료가 최신인지 확인하세요. 시각은 모두 초 단위 UTC(`YYYY-MM-DDTHH:mm:ssZ`)로 쓰며 기준 시각을 넘을 수 없습니다. `timeZone`은 퇴사 당일을 계산할 IANA 시간대입니다. 생략하면 교체 시점을 판정하지 않습니다.

`inventory`의 목록은 평가 범위입니다. `external`은 외부에서 관찰된 자산 번호, `registered`는 관리 대장에 있는 자산 번호입니다. `development`, `services`, `repositories`, `resetFlows`, `apis`는 각 대상의 번호 배열입니다. `keys`에는 키 값을 쓰지 않습니다. 각 항목은 `id`(가명 번호), `services`(해당 키의 사용처 번호 배열), `provider`(`ai`, `cloud`, `other`), `external`(외부 발급 여부)입니다. 키 분리 검토에는 사용 중인 키를, 퇴사와 회수 기록에는 각 사건 당시의 키 범위를 사용하세요.

### 항목별 판정

번호는 [AI3 자체 점검표](https://doc4.ai/v/9VnNgj#79)의 순서입니다. 아래 필드와 대조 방식은 이 도구의 구현 기준입니다. 먼저 담당자가 각 범위와 기간을 확정한 후 해당 범위에서 수집한 기록 전체를 넣어야 합니다.

| 번호 | 입력 | 기준 |
| --- | --- | --- |
| 1 | `inventory.external`, `registered` | 관찰된 각 자산이 관리 대장에 있는지 대조합니다. |
| 2 | `tls[]` | 외부 자산별 `asset`과 실제 TLS 1.3 연결 성공 여부 `tls13`을 확인합니다. |
| 3 | `exposure[]` | 개발 사이트별 `site`와 외부 도달 여부 `externalReachable`을 대조합니다. 외부에서 도달하거나 같은 번호가 외부 관찰 자산에 있으면 미충족입니다. |
| 4 | `isolation[]` | 분리해야 하는 서비스의 모든 방향에서 권한 밖 접근이 거절돼야 합니다. `source`에서 `target`으로의 시도에 `allowed: false`가 필요합니다. 정상 업무 호출은 넣지 마세요. |
| 5 | `secretScans[]` | 저장소별 `repo`, 완료 여부 `complete`, 발견 수 `findings`를 봅니다. 검사 미완료와 0건을 구분합니다. |
| 6 | `reset[]` | 복구 절차별 `flow`에 올바른 인증은 성공(`validAccepted`), 누락·재사용·만료된 인증은 거절(`missingAccepted`, `replayAccepted`, `expiredAccepted`)돼야 합니다. |
| 7 | `inventory.keys`, `services` | 서비스마다 키 연결 기록이 있어야 하며 명시된 서비스 목록 밖에서 키를 쓰거나 같은 키를 여러 서비스에서 쓰면 미충족입니다. 서비스 목록 자체가 빠지면 공유가 확인된 경우 외에는 미확인입니다. |
| 8 | `budgets[]` | AI·클라우드 키별 `key`에 0보다 큰 정수 일일 한도 `dailyLimit`(최소 통화 단위)와 실제 집행 여부 `hardStop`이 필요합니다. 알림만 보내면 미충족입니다. |
| 9 | `ownership[]` | API별 `api`에 소유자 허용(`ownerAccepted`), 권한 없는 다른 사용자 거절(`otherAccepted`가 거짓)이 필요합니다. |
| 10 | `traffic` | 아래 재생 형식의 정상·이상 요청과 **실제** `autoBlocked` 결과를 대조합니다. 오탐과 미차단을 모두 셉니다. |
| 11 | `departures[]` | `leftAt`과 당사자가 접근하던 `keys` 전체를 `rotations[]`의 `key` 및 교체 시각 `at`과 대조합니다. 퇴사 이후 같은 현지 날짜여야 합니다. |
| 12 | `revocations[]` | 외부 발급 `key`의 `requestedAt`부터 실제 거절 `rejectedAt`까지 300초 이내이고 대조용 키는 계속 작동(`otherKeyWorks`)해야 합니다. |
| 13 | `alerts[]` | 심각한 경보의 `at`부터 담당자가 확인한 `acknowledgedAt`까지 600초 이내여야 합니다. 자동 수신 시각을 넣지 마세요. |
| 14 | `logs` | 별도 환경(`separate`)에서 실제 보관 기간 `days`가 90일 이상이어야 합니다. |
| 15 | `patches[]` | 인지 시점 `knownAt`부터 조치 확인 `patchedAt`까지 7일 이내여야 합니다. |
| 16 | `restores[]` | 마지막 훈련 `at`이 기준 시각에서 1년 이내이고 복구(`restored`) 및 무결성 확인(`verified`)이 모두 성공해야 합니다. |

회수·경보·패치의 종료 시각과 회전 기록의 `at`은 진행 중이면 `null`로 둡니다. 기한이 지나면 미충족입니다. 기록 자체를 빠뜨리면 진행 중인 사건이 있는지 알 수 없습니다. 자산·서비스·키 목록과 대상별 결과에는 같은 번호를 중복 입력하지 마세요. 요청 재생에서는 같은 주체가 여러 차례 나타날 수 있습니다. 목록 범위 밖의 행으로 빠진 대상을 채울 수 없습니다. 2·5·9·14·15번의 `relatedControl`은 연관된 기존 정적 검사 번호입니다. 정적 검사로 운영 결과를 대신 채우지 않습니다.

## 3. 차단 전 요청 재생

`node-pg-defense/replay/v1` 자료의 `events`에 요청 순서대로 다음 값만 넣습니다. 예제의 숫자는 실제 세션과 관련이 없습니다.

| 필드 | 뜻 |
| --- | --- |
| `atMs` | 재생 시작을 0으로 둔 정수 밀리초입니다. 시간이 거꾸로 흐를 수 없습니다. |
| `subject` | 신뢰할 수 있는 주체 번호 또는 식별할 수 없을 때 `null`입니다. |
| `kind` | 전용 경로면 `decoy`, 그 밖의 요청은 `request`입니다. |
| `label` | 독립 검토 결과인 `normal` 또는 `unwanted`입니다. 정책이 막았다는 이유로 이상 요청으로 표시하면 오탐을 측정할 수 없습니다. |
| `autoBlocked` | 실제로 자동 차단했는지 확인한 경우에만 쓰는 불리언입니다. |

두 종류의 라벨이 모두 필요합니다. 전용 경로 요청을 차단 대상으로 계산하고, 식별 가능한 경우 그 주체의 후속 요청도 정해진 시간 동안 차단 대상으로 봅니다. `falsePositives`는 정상 요청 중 차단 대상 수, `missed`는 원치 않은 요청 중 정책이 통과시키는 건수입니다. `measured` 안의 `falsePositives`와 `missed`는 실제 차단 기록의 오탐과 미차단입니다. `missing`은 결정이 빠진 행 수, `missingClasses`는 두 라벨 중 아예 없는 종류의 수입니다. 검토 창의 트래픽과 실제 정책이 다르면 결과도 달라집니다.

## 4. 앱에서 직접 선택하는 방어 기능

기본값은 관찰입니다. 사용하지 않는 정확한 경로를 소유자와 합의한 뒤, 일반 라우터 앞에 연결합니다. 경로가 인증된 사용자와 연결되어야 한다면 신뢰할 수 있는 인증·세션 처리 **뒤에** 배치하세요. 아래 예제는 프로젝트 루트에서 가져오는 CommonJS 코드입니다.

```js
const { createShield } = require('./lib/request-shield.cjs');
const guard = createShield({
  decoys: ['/reserved-unused-marker'],
  mode: 'observe',
  ttlMs: 60000,
  maxSubjects: 4096,
  identify: req => req.session?.opaqueGuardId ?? null,
  onEvent: event => counters.increment(event.reason, event.action)
});
app.use(guard);
```

- `identify`는 신뢰된 앱이 확인한 동기식 가명 식별자(1~1,000,000,000 정수 또는 128자 이내 문자열)를 반환합니다. 입력값, 전달 헤더, IP, 계정 비밀번호, 인증 토큰을 그대로 넘기지 마세요. 기본값은 식별하지 않는 것입니다. 같은 IP를 쓰는 여러 사용자를 묶지 않습니다.
- 경로는 1~64개, 각각 최대 256자입니다. 현재 라우터의 `req.url`에서 쿼리를 제외한 문자열을 정확히 대조합니다. URL을 디코딩하거나 정규화하지 않습니다. 실제 서비스 경로와 겹치지 않도록 배포 전에 확인하세요.
- `guard.stats()`는 누적 카운터만 줍니다. `onEvent`는 전용 경로 접근 또는 격리 대상일 때만 사유와 동작을 받습니다. 정상 트래픽 라벨과 실제 결정은 별도 감사 기록에서 확보합니다. 원본 URL이나 요청 정보는 전달하지 않습니다.
- 생성 옵션 `mode: 'enforce'`는 첫 요청부터 차단 정책을 적용합니다. 관찰 중에는 `guard.setMode('enforce')`로 전환합니다. 차단 모드에서 전용 경로에는 본문 없이 404, 격리된 주체의 일반 요청에는 403으로 응답합니다. 신뢰할 식별자가 없으면 전용 경로만 거절합니다. 관찰한 상태가 차단으로 넘어가지 않도록 모드가 바뀌면 격리 목록을 비웁니다.
- `guard.release(id)`로 한 주체를 풀고 `guard.setMode('observe')`로 관찰만 하거나 `guard.setMode('off')`로 중지합니다. 이러한 조작을 공개 HTTP 경로에 노출하지 마세요.
- 보관 시간 `ttlMs`는 1,000~3,600,000ms, 최대 주체 수 `maxSubjects`는 1~65,536개입니다. 재생에도 같은 설정을 씁니다. 반복 접근으로 기한을 연장하지 않습니다. 용량이 차면 기존 주체를 유지하고 추가 격리는 생략하며 `overflows`를 늘립니다. 프로세스별 메모리만 사용하므로 재시작하면 초기화되고 서버 간에 공유되지 않습니다.
- 식별자를 가져올 수 없으면 추가 격리를 생략합니다. 시계나 요청 형식 오류가 나면 앱에 처리를 넘기며 `errors`에 집계합니다. 이벤트 수집 실패는 차단 결정을 바꾸지 않습니다.
- 운영 서비스의 인증·권한 확인, 네트워크 경계, 속도 제한과 감사 체계는 계속 유지하세요. 미들웨어를 연결하기 전에는 어떤 요청도 받지 않습니다. CLI로 운영 서버의 차단 정책, 키, 과금 한도, DB나 백업을 변경할 수 없습니다.

[근거와 적용 범위](references.md) · [보안 경계](../SECURITY.md)
