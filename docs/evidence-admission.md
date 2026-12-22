# 서명된 증거를 한 번만 승인하기

같은 빌드의 시험 결과를 두 번 제출하더라도 한 번만 승인하려면 검토자가 먼저 요청 번호를 발급한다. 발행자는 그 번호, 정책 지문, 제출 목록을 함께 서명한다. 검토자 PC가 서명과 증거 파일을 확인한 뒤 사용한 번호를 기록한다.

| 작업 | 명령 | 성공의 의미 |
| --- | --- | --- |
| 기존 파일 대조 | `verify-evidence.cjs`와 정책 v1 | 기대한 파일의 바이트 일치 |
| 발행 키까지 확인 | `verify-evidence.cjs`와 정책 v2 | 파일과 제출 목록이 일치하고 지정한 키의 서명이 유효함. 반복 확인 가능 |
| 한 번만 승인 | `accept-evidence.cjs accept` | 검토자가 발급한 요청에 대해 키, 시각, 파일을 확인하고 새 승인 1건을 기록함 |

## 준비

검토자는 패치를 적용한 Node.js 24 또는 26, 내장 `node:sqlite`, 네이티브 ML-DSA-65와 신뢰한 버전의 도구를 사용한다. 서명 API 하한은 24.8이다. Node.js 22는 서명과 승인 명령을 중단한다. [파일 대조 가이드](evidence-file-verification.md)에 따라 `trusted-policy.json`(정책 v2), `submitted.json`(제출 목록 v1), `issuer.der`(공개키), `evidence/`(고정한 증거 파일)를 준비한다.

- **검토자**가 신뢰할 수 있는 경로로 공개키 지문과 업무 범위를 확인한다. 정책에 실행별로 다른 `contextSha256`을 넣는다. 신뢰한 설치본에서만 아래 명령을 실행한다. 제출자가 제공한 실행 파일·옵션·설정·키 지문을 그대로 사용하지 않는다.
- **발행자**는 개인키를 자체 서명 환경에 보관한다. 검토자에게는 공개키와 서명 결과만 전달한다.
- **승인 기록**은 한 대의 PC에서 검토자 전용 계정이 관리한다. 저장소, 입력 폴더, 네트워크 공유, 동기화 폴더 밖의 빈 디렉터리를 사용한다. Unix는 디렉터리 0700, 파일 0600을 권장한다. Windows는 검토자가 NTFS 권한으로 접근을 제한해야 한다. 모든 상위 경로, SQLite 보조 파일과 백업도 보호한다. 제출자가 기록에 쓸 수 있으면 신뢰할 수 없다.

## 1. 검토자가 최초 한 번만 설정한다

아래 예시에서 `STATE`는 승인 기록의 절대 경로, `PIN`은 검토자가 확인한 DER SPKI의 SHA-256 지문(소문자 16진수 64자), `UNTIL`은 기관의 키 만료 시각(UTC, `YYYY-MM-DDTHH:mm:ssZ`)이다. 셸 변수는 실행 전에 지정한다. 예시 명령은 신뢰한 플러그인 폴더에서 실행한다.

```sh
node scripts/accept-evidence.cjs --help
node scripts/accept-evidence.cjs init --state "$STATE"
node scripts/accept-evidence.cjs trust --state "$STATE" --spki-sha256 "$PIN" --valid-until "$UNTIL"
node scripts/accept-evidence.cjs status --state "$STATE"
```

기록 파일이 이미 있으면 `init`은 실패한다. 다른 명령은 기록이 없을 때 자동으로 생성하지 않는다. 한 기록에는 한 시점에 발행 키 하나만 허용한다.

## 2. 검토자가 검토 건별로 번호를 발급한다

```sh
node scripts/accept-evidence.cjs issue --state "$STATE" --policy trusted-policy.json --ttl-seconds 600 > request.json
```

종료 코드 0을 확인하고 `request.json`을 인증된 경로로 발행자에게 보낸다. 32바이트 무작위 번호 `challenge`, 정책 원본 바이트의 SHA-256 `policySha256`, 키 지문 `spkiSha256`, 만료 시각 `expiresAt`이 담긴다. 유효기간은 1~86,400초이며 발행 키 만료 시각을 넘길 수 없다. 검토자가 발급한 당시의 정책이 저장되므로 이후에 파일을 바꿔도 기존 요청은 바뀌지 않는다. 번호와 정책 지문을 해당 빌드의 검토 기록에 남긴다.

## 3. 발행자가 자체 제출 목록을 확인하고 서명한다

발행자는 요청의 발신자, 유효기간, 발행 키, 정책 지문이 해당 업무와 일치하는지 확인한다. 별도로 확보한 정책의 **원본 바이트**를 사용한다. 아래 함수에는 발행자가 보관 중인 ML-DSA-65 개인키 `KeyObject`를 전달한다.

```js
const fs = require('node:fs');
const crypto = require('node:crypto');
const { signAdmissionReceipt } = require('./lib/evidence-receipt.cjs');
const hash = data => crypto.createHash('sha256').update(data).digest('hex');

async function signRequest(privateKey) {
  const request = JSON.parse(fs.readFileSync('request.json', 'utf8'));
  const spki = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  if (hash(spki) !== request.spkiSha256 ||
      hash(fs.readFileSync('trusted-policy.json')) !== request.policySha256 ||
      !(Date.parse(request.expiresAt) > Date.now())) throw new Error('check the review request');
  const envelope = await signAdmissionReceipt(fs.readFileSync('submitted.json'), privateKey, request);
  fs.writeFileSync('admission.dsse.json', JSON.stringify(envelope), { flag: 'wx' });
}
```

봉투는 `application/vnd.node-pg-defense.evidence-receipt.v2+json`을 사용한다. 서명 대상은 DSSE v1 PAE로 구성한 자료형과 제출 목록 v2의 바이트다. 목록에는 `schema`, `challenge`, `policySha256`, `subject`, `claims`만 담는다. 검토자는 저장한 만료 시각과 키를 사용한다. 기존 v1 서명 봉투는 일회용 승인에 쓸 수 없고, 일회용 봉투도 일반 파일 대조에 쓸 수 없다.

## 4. 검토자가 승인 결과를 확인한다

`CHALLENGE`에는 검토자가 발급 시 보관한 번호를 넣는다. 서명 봉투나 제출자가 제시한 값으로 교체하지 않는다. 별도 폴더에 복사한 파일을 검증 중에 변경하지 않는다.

```sh
node scripts/accept-evidence.cjs accept --state "$STATE" --challenge "$CHALLENGE" --receipt admission.dsse.json --issuer-spki issuer.der --artifacts evidence
node scripts/accept-evidence.cjs status --state "$STATE" --challenge "$CHALLENGE"
```

신규 승인은 **`accept`의 종료 코드 0 및 `admitted: true`**가 모두 필요하다. 출력된 요청 번호·정책 지문·키 지문이 검토 건과 같은지 대조한다. `receiptSha256`은 서명된 목록의 지문이다. 승인 후 응답을 잃으면 `status`의 `consumedAt`과 `receiptSha256`으로 기존 기록을 확인한다. 조회 결과를 새 승인으로 집계하지 않는다.

- 종료 코드 1이면 인수, 형식, 런타임, 접근권한, 기록 손상 또는 잠금 상태를 확인한다. 종료 코드 2이면 신뢰 조건이나 내용 대조에 실패했다. 약한 검사로 재시도하지 않는다.
- `pending`은 미사용, `consumed`는 사용 완료다. `expired`, `retired`, `revoked` 요청은 사용할 수 없다. 서명이나 증거 불일치로 거절된 요청은 유효기간과 키가 유효한 동안 수정해서 다시 제출할 수 있다.
- 파일 검사를 마치면 SQLite 쓰기 트랜잭션에서 키 상태, 정책 지문, 만료, 사용 여부를 다시 대조한다. 경쟁한 승인 중 하나만 사용 기록을 남긴다. 승인 전에 커밋된 폐기는 미처리 요청에 즉시 적용된다.

## 5. 신뢰하는 키를 교체하거나 폐기한다

정기 교체 시 새 지문과 이전 지문을 함께 지정한다. 잘못된 이전 지문으로는 교체할 수 없다. 교체 후 새 정책과 요청을 발급한다.

```sh
node scripts/accept-evidence.cjs trust --state "$STATE" --spki-sha256 "$NEW_PIN" --replaces "$PIN" --valid-until "$NEW_UNTIL"
```

현재 키를 즉시 차단하려면 현재 지문으로 폐기한다. 다음 등록은 `--replaces` 없이 새로운 키로 진행한다.

```sh
node scripts/accept-evidence.cjs revoke --state "$STATE" --spki-sha256 "$CURRENT_PIN"
```

교체되거나 폐기된 키는 같은 기록에 다시 등록할 수 없다. 과거에 승인한 기록은 사라지지 않는다. 키 유출이 의심되면 관련 승인과 후속 조치를 별도로 재검토한다.

## 보장 범위와 복구

일회성은 **같은 승인 기록과 같은 요청 번호**에 적용된다. 검토자가 새 번호를 발급하면 별도 요청이다. 다른 PC의 독립 기록, 과거 백업 복원, 관리자에 의한 기록 변조까지 막을 수 없다. 마지막 쓰기보다 이른 시각이면 작업을 차단한다. 신뢰할 수 있는 시스템 시계가 필요하며 외부 시각 인증은 제공하지 않는다.

기록을 분실했거나 복원 시점이 불확실하면 승인을 중지한다. 기존 키를 별도 신뢰 경로에서 폐기하고 새 키, 새 기록, 새 실행 맥락 및 새 요청으로 복구한다. 공개 투명성 로그, 시험의 독립 재실행, 운영 배포 판단은 별도 절차다. [설계 근거](references.md)와 `node --test test/evidence-admission.test.cjs`로 확인할 수 있다.
