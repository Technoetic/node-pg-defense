# 외부 증거 파일 오프라인 재검증

`scripts/verify-evidence.cjs`는 별도로 확보한 검토 기준과 제출된 증거 목록, 실제 파일 바이트를 대조한다. **v1 정책**은 기존 해시 대조를 유지한다. **v2 정책**은 검토자가 지정한 ML-DSA-65 키로 목록의 서명까지 확인한다. 일반 `check`·`diff`·자동 수정·기존 증거 결합 v2·릴리스 서명 검사는 그대로다. 검증기는 네트워크, 모델, 외부 패키지 없이 동작하고 파일을 실행하거나 프로젝트를 수정하지 않는다.

같은 정책과 서명을 여러 번 대조할 수 있다. 키 유효기간·폐기와 한 번만 가능한 승인이 필요하면 [검토자용 일회용 승인 절차](evidence-admission.md)를 사용한다. 이 경우 서명하기 전에 검토자가 번호를 발급해야 한다.

## v1 입력 준비

기존 v1의 정상 입력과 결과 형식은 유지한다. 두 정책 모두 같은 객체에서 이름이 중복된 JSON 멤버를 거부한다. 정책 최상위의 `issuer`는 v2 전용이다. 이 필드를 기존 v1의 부가 정보로 썼다면 별도 메타데이터에 둔다.

1. 검토자가 신뢰하는 별도 경로에서 **기준 파일**을 만든다. 제출물에서 지문을 복사해 기준으로 삼지 않는다. 기준에 적힌 SHA-256은 이미 검토한 정확한 바이트의 지문이어야 한다.
2. 기준은 `schema: "node-pg-defense/evidence-policy/v1"`인 JSON 객체다. `subject`에 `scanSha256`, `coverageSha256`, `contextSha256` 세 지문을 담는다. 실행 맥락은 검토자가 정한 정확한 빌드와 환경을 식별하며 null은 허용하지 않는다.
3. `claims` 배열에 `{"claimId":"control:01:parameter-contract","artifactSha256":"…"}` 같은 항목을 1~16개 넣는다. 지문은 소문자 16진수 64자이고, 주장 ID는 증거 결합 v2와 같은 `control:NN:slug` 형식이다. 한 문서에서 같은 주장 ID를 두 번 쓸 수 없다.
4. **제출 목록**도 같은 형태에 `schema: "node-pg-defense/evidence-receipt/v1"`을 사용한다. 기존 v2 보고서 전체를 받는 명령은 아니다. 목록에 없는 주장은 미제출로 남는다.
5. 검토자가 관리하는 디렉터리에 증거 파일을 `<artifactSha256>.bin`이라는 이름으로 둔다. 실행 중 이 디렉터리와 입력을 변경하지 않는다. 제출 목록의 경로나 URL은 열지 않는다. 입력은 문서당 64 KiB, 증거는 파일당 8 MiB까지이며 심볼릭 링크와 특수 파일을 거부한다.

세 입력을 준비한 뒤 실행한다.

```sh
node scripts/verify-evidence.cjs --policy expected.json --receipt submitted.json --artifacts evidence
```

## v2 서명 필수 정책

서명자와 검토자는 키의 소유자와 허용 업무를 별도 경로로 확인한다. 검토자가 관리하는 v1 기준의 `schema`를 `node-pg-defense/evidence-policy/v2`로 바꾸고 최상위에 `issuer`를 추가한다. `issuer.algorithm`은 `ML-DSA-65`로 고정한다. `issuer.spkiSha256`에는 신뢰한 공개키를 DER SubjectPublicKeyInfo로 내보낸 파일 전체의 SHA-256을 소문자 16진수 64자로 기록한다. 원시 공개키 지문과 구분한다. 제출자가 제공한 값으로 기준을 자동 생성하지 않는다.

```sh
node scripts/verify-evidence.cjs --policy trusted-policy.json --receipt receipt.dsse.json --artifacts evidence --issuer-spki issuer.der
```

두 입력이 함께 있어야 한다. v2에서 공개키를 빼거나 v1에 공개키를 주면 중단한다. 제출 목록은 DSSE 봉투 하나로 받는다. 봉투의 `keyid`가 키를 선택할 권한을 갖지 않는다. 검토자가 허용한 지문과 정확히 같은 DER 키를 가져온 뒤 서명을 확인하고, 검증에 사용한 버퍼에서 직접 주장을 읽는다.

### 제출자용 서명 API

기존 v1 제출 목록의 UTF-8 바이트와 서명자가 관리하는 Node.js `KeyObject`를 넘긴다. 개인키는 CLI 인자, 저장소, 결과 JSON에 포함하지 않는다. 아래 함수는 플러그인 루트 기준이다.

```js
const fs = require('node:fs');
const { signEvidenceReceipt } = require('./lib/evidence-receipt.cjs');

async function issue(privateKey) {
  const receipt = fs.readFileSync('submitted.json');
  const envelope = await signEvidenceReceipt(receipt, privateKey);
  fs.writeFileSync('receipt.dsse.json', JSON.stringify(envelope), { flag: 'wx' });
}
```

- 패치된 Node.js 24 또는 26과 네이티브 PQC 지원이 필요하다. 서명기는 기존 `signPqAsync`의 서명 후 자체 검증을 사용한다. Node.js 22에서는 기존 v1이 작동하며 v2는 중단한다.
- 봉투의 `payloadType`은 `application/vnd.node-pg-defense.evidence-receipt.v1+json`이다. 이 프로젝트 전용 프로필은 서명 1개를 요구한다. 선택적인 `keyid` 힌트가 있으면 `sha256:<SPKI 지문>`과 대조한다. `payload`와 `sig`는 표준 Base64로 출력하며 검증 시 Base64url도 허용한다. ML-DSA-65는 추가 컨텍스트 없이 DSSE v1 PAE로 인코딩한 자료형과 원본 바이트 전체에 서명한다. 페이로드 내부의 공백이나 줄바꿈도 서명 대상이다.
- 정책·페이로드는 각각 64 KiB, 봉투는 96 KiB, 증거 파일은 개당 8 MiB로 제한한다. 공개키는 1,974바이트의 DER SPKI, 서명은 3,309바이트다. 중복 JSON 키를 거부한다. 서명 모드에서는 정의되지 않은 필드와 기준 밖의 추가 주장도 거부한다.
- 키와 검토 기준을 제출 경로와 분리한다. `contextSha256`에 실행별로 새로 정한 빌드 식별자와 검토자 난수를 포함해 묶고 이미 사용한 실행은 외부에서 기록한다. 같은 기준과 맥락을 재사용하면 같은 유효 서명도 다시 사용할 수 있다. 키 교체·폐기 시 신뢰 기준을 갱신한다. 이 명령은 시간 인증이나 폐기 목록을 조회하지 않는다.

### 다중 서명자 `t-of-n` ML-DSA-65 정족수 API (v0.33.0)

발행자와 독립 재현자처럼 직무를 분리해야 하는 검토 파이프라인에서는 `lib/evidence-receipt.cjs`의 `signQuorumEvidenceReceipt(bytes, privateKeys, request)`와 `authenticateQuorumReceipt(envelope, trustedSigners, threshold, request)`를 사용할 수 있다.

- 최소 2명, 최대 16명의 서로 다른 `ML-DSA-65` DER SPKI 키를 고정하며, `threshold`는 `2 <= threshold <= trustedSigners.length` 정수여야 한다.
- 단독 정족수 프로필(`application/vnd.node-pg-defense.evidence-receipt.quorum-v1+json`)과 일회용 번호·정책 지문에 묶인 승인 정족수 프로필(`application/vnd.node-pg-defense.evidence-receipt.quorum-v2+json`)을 구분한다.
- 동일 키가 서명 목록에 중복 등장하면 서명·검증 양쪽 모두 `EVIDENCE_DUPLICATE_SIGNER`로 즉시 거절하며, 신뢰 목록 밖 키나 잘못된 서명이 하나라도 섞이면 전체 봉투를 거절한다. 기존 단일 서명자 `scripts/verify-evidence.cjs`·`scripts/accept-evidence.cjs` 동작은 그대로 유지된다.

## 결과 읽기

| 상태 | 뜻 |
| --- | --- |
| `bytes_match` | 두 문서의 대상과 명시된 주장이 일치하고 실제 파일 해시가 검토 기준과 같다. |
| `subject_mismatch` | 스캔·검사 범위·실행 맥락 중 하나 이상 다르다. 파일을 열지 않는다. |
| `claim_missing` | 기준의 주장이 제출 목록에 없다. |
| `receipt_digest_mismatch` | 같은 주장에 제출자가 선언한 지문이 기준과 다르다. |
| `artifact_missing` / `artifact_unreadable` | 파일이 없거나 읽기 조건을 만족하지 않는다. |
| `artifact_digest_mismatch` | 실제 바이트가 기준과 다르다. 줄바꿈 변환도 바이트 차이이며, 변조 원인까지 알 수 없다. |

기준에 없는 제출 주장은 `uncheckedReceiptClaims`에 표시한다. v1의 종료 코드 `0`은 **기준에 있는** 항목의 일치를 뜻한다. v2는 **종료 코드 0과 `accepted: true`**를 함께 확인한다. `signature.verified`는 서명 검증, `allExpectedBytesMatch`는 기준에 있는 증거 파일의 대조 결과다. 둘 다 참이어도 기준 밖의 주장이 있으면 v2는 거부한다.

종료 코드 `2`는 대조 실패 또는 미확인이다. 키나 서명이 맞지 않으면 `EVIDENCE_AUTH_FAILED`로 끝나며 증거 파일을 읽지 않는다. 종료 코드 `1`은 입력·형식 오류 또는 네이티브 PQC 미지원(`PQC_UNSUPPORTED_RUNTIME`)이다. 실패 시 v1로 재시도하지 않는다. 서명은 지정한 키 사용을 확인하며, 시험 재실행·증거 독립성·파일 내용의 진실성·운영 안전은 별도 검토 대상이다. 일반 검사 통제의 판정은 바뀌지 않는다.

회귀 시험은 `node --test test/evidence-file-check.test.cjs test/evidence-receipt.test.cjs`로 실행한다. 설계 근거는 [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html), [DSSE 프로토콜](https://github.com/dsse-lf/dsse/blob/b24f6483c3f94ec903fe8c90cecae1309db3fd16/protocol.md#L57-L98), [in-toto의 대상 지문](https://github.com/in-toto/attestation/blob/e3812a5945cb419e3829a416ea7fbed3e725bae2/spec/v1/statement.md#L35-L56)이다. 봉투 내부에는 이 프로젝트의 제출 목록을 담는다.

[MIT Lean 검증 기록](https://math.mit.edu/~drew/openai-bsd/)에서 검사 기준을 산출물과 별도로 구성하는 절차를 참고했다. Lean이나 수학 결과는 도입하지 않았다. `node --test test/evidence-file-check.test.cjs`로 합성 사례를 재현할 수 있다.
