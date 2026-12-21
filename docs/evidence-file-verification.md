# 외부 증거 파일 오프라인 재검증

v0.29.0의 `scripts/verify-evidence.cjs`는 별도로 확보한 검토 기준과 제출된 증거 목록, 실제 파일 바이트를 대조한다. 일반 `check`·`diff`·자동 수정·기존 증거 결합 v2·릴리스 서명 검사는 그대로다. 네트워크, 모델, 외부 패키지가 필요 없으며 파일을 실행하거나 프로젝트를 수정하지 않는다.

## 입력 준비

1. 검토자가 신뢰하는 별도 경로에서 **기준 파일**을 만든다. 제출물에서 지문을 복사해 기준으로 삼지 않는다. 기준에 적힌 SHA-256은 이미 검토한 정확한 바이트의 지문이어야 한다.
2. 기준은 `schema: "node-pg-defense/evidence-policy/v1"`인 JSON 객체다. `subject`에 `scanSha256`, `coverageSha256`, `contextSha256` 세 지문을 담는다. 실행 맥락은 검토자가 정한 정확한 빌드와 환경을 식별하며 null은 허용하지 않는다.
3. `claims` 배열에 `{"claimId":"control:01:parameter-contract","artifactSha256":"…"}` 같은 항목을 1~16개 넣는다. 지문은 소문자 16진수 64자이고, 주장 ID는 증거 결합 v2와 같은 `control:NN:slug` 형식이다. 한 문서에서 같은 주장 ID를 두 번 쓸 수 없다.
4. **제출 목록**도 같은 형태에 `schema: "node-pg-defense/evidence-receipt/v1"`을 사용한다. 기존 v2 보고서 전체를 받는 명령은 아니다. 목록에 없는 주장은 미제출로 남는다.
5. 검토자가 관리하는 디렉터리에 증거 파일을 `<artifactSha256>.bin`이라는 이름으로 둔다. 실행 중 이 디렉터리와 입력을 변경하지 않는다. 제출 목록의 경로나 URL은 열지 않는다. 입력은 문서당 64 KiB, 증거는 파일당 8 MiB까지이며 심볼릭 링크와 특수 파일을 거부한다.

세 입력을 준비한 뒤 실행한다.

```sh
node scripts/verify-evidence.cjs --policy expected.json --receipt submitted.json --artifacts evidence
```

## 결과 읽기

| 상태 | 뜻 |
| --- | --- |
| `bytes_match` | 두 문서의 대상과 명시된 주장이 일치하고 실제 파일 해시가 검토 기준과 같다. |
| `subject_mismatch` | 스캔·검사 범위·실행 맥락 중 하나 이상 다르다. 파일을 열지 않는다. |
| `claim_missing` | 기준의 주장이 제출 목록에 없다. |
| `receipt_digest_mismatch` | 같은 주장에 제출자가 선언한 지문이 기준과 다르다. |
| `artifact_missing` / `artifact_unreadable` | 파일이 없거나 읽기 조건을 만족하지 않는다. |
| `artifact_digest_mismatch` | 실제 바이트가 기준과 다르다. 줄바꿈 변환도 바이트 차이이며, 변조 원인까지 알 수 없다. |

기준에 없는 제출 주장은 `uncheckedReceiptClaims`에 표시한다. 종료 코드 `0`은 **기준에 있는** 항목의 일치, `2`는 미일치 또는 미확인, `1`은 잘못된 입력이나 입력 읽기 오류다. 선언된 대상이 같고 파일이 일치해도 시험을 다시 실행한 것은 아니다. 발행자·서명·근거 독립성·파일 내용의 진실성·운영 안전을 확인하지 않으며, 어떤 통제도 통과 상태로 바꾸지 않는다.

[MIT Lean 검증 기록](https://math.mit.edu/~drew/openai-bsd/)에서 검사 기준을 산출물과 별도로 구성하는 절차를 참고했다. Lean이나 수학 결과는 도입하지 않았다. `node --test test/evidence-file-check.test.cjs`로 합성 사례를 재현할 수 있다.
