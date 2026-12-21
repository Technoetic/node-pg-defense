# 두 검사 보고서 비교하기

같은 패키지의 같은 루트에서 수정 전후로 각각 `check`를 실행한다. 보고서 파일은 검사할 패키지 밖에 둔다. `diff`는 저장된 JSON만 읽으며 보고서 안의 파일 경로를 열지 않는다. 각 입력은 최대 16 MiB인 일반 파일이어야 한다.

```sh
node scripts/pg-defense.cjs check --project "../my-service" --json > before.json
# 변경 후 같은 패키지에서 다시 검사한다.
node scripts/pg-defense.cjs check --project "../my-service" --json > after.json
node scripts/pg-defense.cjs diff --before before.json --after after.json --json
```

## 같은 경고가 사라진 두 경우

`note.js`에서 구문 오류가 보고됐다고 하자. 다음 검사 때 같은 파일을 읽고 분석해 오류가 더 이상 관찰되지 않으면 `disappeared`에 1건을 기록한다. 다음 검사 때 파일을 읽지 못하면 `unassessed`에 1건을 기록한다. 이때 `side: "after"`와 `reason: "skipped:binary"`처럼 근거가 부족한 쪽과 이유가 남는다. 다른 파일이 건너뛰어져도 정상적으로 검사한 파일은 개별 비교할 수 있다.

| 비교 결과 | 단위와 해석 |
| --- | --- |
| `unchanged` | 파일·통제·문구·줄이 모두 같은 관찰 수. 중복은 양쪽에서 하나씩 소진한다. |
| `moved` | 일치하는 관찰을 먼저 제외하고 같은 파일·통제·문구로 전후에 한 건씩 남아 줄이 바뀐 쌍의 수. |
| `ambiguous` | 전후 경고를 유일하게 연결할 수 없는 **묶음 수**. `multiple_candidates`는 같은 문구의 후보가 복수인 경우, `message_changed`는 같은 파일·통제에 서로 다른 문구만 남은 경우다. 각 묶음의 `before[]`, `after[]`에서 줄과 문구를 확인한다. |
| `revealed` | 이전 통제 목록에 없던 통제에서 새로 관찰된 경고 수. |
| `unassessed` | 상대 보고서에 비교 근거가 부족한 단독 경고 수. `side`는 근거가 부족한 쪽이다. 새 통제에서 발견한 항목은 `revealed`가 우선한다. |
| `appeared` / `disappeared` | 상대편에 알려진 검사 제한이 없고 한쪽에서만 관찰된 경고 수. 실제 회귀나 수정은 코드 변경과 실행 증거를 함께 검토한다. |

`diff.summary`의 건수와 같은 이름의 배열을 함께 읽는다. `unchanged`는 건수만 제공한다. `ambiguous`는 묶음 단위이므로 모든 건수를 더해 경고 총수를 계산할 수 없다. 경로는 구분자만 `/`로 통일하며 대소문자를 구분한다. 파일 이름 변경, 경로 이동, 문구의 의미상 동등성은 추정하지 않는다.

## 검사 범위와 한계

- `scanFingerprint`는 읽은 경로·내용, 규칙 버전, 자문 기준일로 계산한다. `coverageFingerprint`는 경로와 각 경로의 검사 상태로 계산한다. 파일 내용만 바뀌면 범위 지문은 유지될 수 있다. 건너뛴 파일이 늘면 읽은 내용이 같아도 범위 지문이 달라진다.
- `coverageFingerprint.paths`의 키는 구분자를 통일한 패키지 상대 경로의 UTF-8 SHA-256이다. 값은 `read`, `skipped:<reasonCode>`, `js_parse_incomplete`, `typescript_token_fallback_only` 또는 `unchecked_pnpm_or_yarn_lockfile`이다. `complete`는 이 목록의 모든 상태가 `read`일 때만 참이다. 선택된 패키지·지원 형식·Git 무시 규칙 밖의 파일이나 운영 환경까지 보증하지 않는다.
- `not_in_scan`은 상대 목록에 경로 자체가 없음을 뜻한다. 파일 추가·삭제, 제외 설정 변경, 다른 패키지를 비교한 경우를 구분할 수 없다. `control_not_evaluated`는 이전 통제가 새 목록에서 빠졌다는 뜻이다. 검사에 제한이 있어도 실제로 양쪽에서 관찰된 경고는 먼저 비교한다.
- `diff.coverage.before`와 `after`에는 각 지문의 SHA-256을 담는다. 양쪽 모두 지문이 있을 때만 `changed`가 참·거짓이다. v0.26.0부터 `absenceProof.coverageSha256`를 검사 범위 지문과 대조한다. 같은 수의 파일에 같은 종류의 검사 실패가 있어도 실패한 경로가 다른 지문이 섞이면 감지한다. 지문·파일 수·건너뛴 경로 등 제공된 검증 값이 서로 모순되면 `INVALID_REPORT`로 거부한다. 원본을 다시 검사해 보고서를 재생성한다.
- 경로 해시는 추측할 수 있다. 보고서에 경고와 건너뛴 파일의 경로가 계속 들어간다. 접근 권한이 있는 사람끼리 공유한다. 지문은 서명이 아니며 출처나 동일 프로젝트 여부를 인증할 수 없다. 검사 결과를 보관하는 별도 캐시는 만들지 않는다.
- v0.25.0 이전 형식을 포함해 검사 범위 지문이 없는 보고서는 해당 지문과 `changed`를 `null`로 둔다. 기존 `skipped`와 `absenceProof`에서 확인되는 제한을 사용한다. 예를 들어 어떤 JS 파일의 분석이 실패했는지 모르면 해당 계층 전체에서 부재 판단을 보류한다. 개별 경로를 모르는 부분 검사는 `legacy_partial`로 표시할 수 있다. 근거가 전혀 없는 예전 보고서에서는 삭제·제외 여부를 판별할 수 없다. 두 보고서가 모두 구형이고 보류 결과가 없으면 원래 다섯 카운터를 유지한다. 누락된 두 추가 카운터의 값은 0으로 읽는다.

## CI 종료 코드

```sh
node scripts/pg-defense.cjs check --project "../my-service" --fail-on-incomplete --fail-on-candidate --json
```

| 종료 코드 | 조건 |
| --- | --- |
| `1` | 실행 또는 입력 오류. `--fail-on-incomplete`를 `check` 이외의 명령에 지정해도 변경 전에 거부한다. |
| `3` | `--fail-on-incomplete`가 켜져 있고 `coverageFingerprint.complete`가 거짓이다. `2`보다 우선한다. |
| `2` | `--fail-on-candidate`가 켜져 있고 자동 수정 후보가 있다. |
| `0` | 위 조건에 해당하지 않는다. 경고가 남았을 수 있다. |

종료 코드 `2`와 `3`에서도 보고서가 출력된다. 부분 검사 때 `absenceProof.incompleteReasons`와 `skipped`를 확인한다. TypeScript를 포함한 패키지에서는 토큰 기반 검사 한계로 `3`이 발생할 수 있다. `apply`가 제공하는 검사 범위는 수정 전 기준이다. 수정 후에는 `check`를 다시 실행한다.

회귀 사례는 `test/v026-coverage-diff.test.cjs`에서 실행할 수 있다. [참고 출처](references.md)에는 입력 일부를 건너뛸 때의 동작과 실행 조건에 따른 결과 일치를 시험한 공개 사례를 기록했다.


## 증거 결합 v2

v0.28.0의 `evidenceTriangulation`은 같은 통제 번호만으로 결론을 합치지 않는다. 보고서 계약이며 통제 판정, 자동 수정, 복구, 배포 게이트를 변경하지 않는다.

- 일반 `check`는 스캔 지문과 검사 범위 지문을 subject에 붙인다. 실행 맥락은 null이고 런타임 증거를 수집하지 않는다. 정적 발견과 CBOM은 같은 스캔에서 파생된 별개 관찰이다.
- 빌더에 측정·외부·자문 증거를 전달하는 호출자는 `subject`의 scanSha256, coverageSha256, contextSha256 (각각 소문자 64자리 SHA-256), 통제별 claimId (예: control:72:directory-test), originSha256, artifactSha256을 명시한다. 실행 맥락 지문은 호출자가 정한 정확한 빌드·환경의 식별자다. 같은 대상과 주장에 대해 각각 다른 종류·원본·증거 식별자를 선언한 두 출처만 합의 후보이다. 근거의 실제 바이트, 독립성, 발행자 신뢰나 서명은 이 빌더가 인증하지 않는다.
- 미실행은 not_run, 모르는 결론은 unknown, 모순된 필드는 contradictory, 대상 불일치는 subject_mismatch 등으로 제외한다. 증거가 없으면 absent, 결론 가능한 근거가 없으면 unconfirmed, 별개 주장은 mixed_scope로 남긴다. 같은 주장에 상반된 적격 결론은 conflict다. 서로 다른 주장의 결론을 합치지 않는다. 부분 범위에서 관찰한 결과도 운영 보안 통과를 보증하지 않는다.
- v1 보고서는 그대로 읽을 수 있다. `diff.contracts.evidenceTriangulationComparable`은 계약 스키마의 일치 여부만 나타낸다. false는 측정 방식 변경이며, 요약 수 변화가 보안 개선·회귀를 의미하지 않는다. 동일 스키마도 대상·검사 범위 확인을 대체하지 않는다.

참고: [ASTRA](https://github.com/astra-project/astra-spec)의 주장-산출물 연결, [FlashProve](https://www.anthropic.com/research/progress-on-flashprove)의 실행 확인과 효과 판단 구분. [Physics First Exam](https://arxiv.org/abs/2612.17605)의 독립 결과 검증은 합성 대조군 설계에 참고했다. 표준 준수 또는 암호학적 증명이라고 주장하지 않는다.

별도로 보관한 기준과 실제 증거 파일을 대조하려면 [오프라인 증거 파일 재검증](evidence-file-verification.md)을 사용한다.
