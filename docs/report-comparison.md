# 두 검사 보고서 비교하기

같은 패키지의 같은 루트에서 수정 전후로 각각 `check`를 실행한다. 보고서 파일은 검사할 패키지 밖에 둔다. `diff`는 저장된 JSON만 읽으며 보고서 안의 파일 경로를 열지 않는다. 각 입력은 최대 16 MiB인 일반 파일이어야 한다.

```sh
node scripts/pg-defense.cjs check --project "../my-service" --json > before.json
# 변경 후 같은 패키지에서 다시 검사한다.
node scripts/pg-defense.cjs check --project "../my-service" --json > after.json
node scripts/pg-defense.cjs diff --before before.json --after after.json
```

`--json`을 붙이지 않으면 새로 나온 것부터 차례로 보여 주고 10KB에서 멈춘다. `--all`을 붙이면 모든 줄이 나온다.

Windows PowerShell 5.1에서 `>`로 저장하면 파일이 UTF-16이 된다. v0.32.0부터 `diff`는 그런 파일도 읽는다. 다른 프로그램이 읽을 파일은 `>` 대신 `| Out-File -Encoding ascii before.json`으로 저장한다. 출력은 ASCII로만 되어 있어 잃는 글자가 없다.

## 앞 보고서에 없던 경고

`warnings that the earlier report does not have` 줄(JSON에서는 `diff.newWarnings`)은 뒤 보고서에만 있는 경고의 수다. 파일, 항목, 문구가 같으면 같은 경고로 보므로 줄이 밀린 것은 새 경고가 아니다. 같은 경고가 한 파일에 두 번 있던 것이 세 번이 되면 1건으로 센다.

- 자동으로 고칠 수 있는 곳도 01번 경고로 센다. 글에 들어가는 값이 상수이거나 이미 거른 값이어도 그렇다. v0.32.0부터는 아래 표의 모든 수에도 들어간다.
- 양자내성암호로 접은 경고는 `postQuantum`에 따로 센다. 종료 코드에도 넣으려면 `--pqc`를 붙인다.
- "TypeScript는 분석하지 않았다"처럼 도구의 한계를 알리는 문장은 세지 않는다.
- 앞에서는 읽지 못했다가 뒤에서 읽게 된 파일의 경고도 새 경고다.
- 두 보고서를 만든 이 도구의 버전이 다르면 그 사실을 알린다. 이때는 같은 파일의 같은 줄, 같은 항목에 남은 경고끼리는 문구가 달라도 같은 경고로 본다. 규칙이 바뀌었거나 문구와 줄이 함께 바뀐 경고는 새 경고로 나올 수 있으니, 코드 때문에 달라진 것만 보려면 앞 보고서를 새 버전으로 다시 만든다. v0.34.0은 SQL 글을 만드는 자리를 찾는 방법을 바꿨으므로, v0.33.0까지의 보고서와 견주면 전에 없던 자리가 새 경고로 나온다. 이때 01·06·10·11·16번은 같은 줄이면 번호가 달라도 같은 경고로 본다.

## 같은 경고가 사라진 두 경우

`note.js`에서 구문 오류가 보고됐다고 하자. 다음 검사 때 같은 파일을 읽고 분석해 오류가 더 이상 관찰되지 않으면 `disappeared`에 1건을 기록한다. 다음 검사 때 파일을 읽지 못하면 `unassessed`에 1건을 기록한다. 이때 `side: "after"`와 `reason: "skipped:binary"`처럼 근거가 부족한 쪽과 이유가 남는다. 다른 파일이 건너뛰어져도 정상적으로 검사한 파일은 개별 비교할 수 있다.

| 비교 결과 | 단위와 해석 |
| --- | --- |
| `unchanged` | 파일·통제·문구·줄이 모두 같은 관찰 수. 중복은 양쪽에서 하나씩 소진한다. |
| `moved` | 일치하는 관찰을 먼저 제외하고 같은 파일·통제·문구로 전후에 한 건씩 남아 줄이 바뀐 쌍의 수. |
| `ambiguous` | 전후 경고를 유일하게 연결할 수 없는 **묶음 수**. `multiple_candidates`는 같은 문구의 후보가 복수인 경우, `message_changed`는 같은 파일·통제에 서로 다른 문구만 남은 경우다. 각 묶음의 `before[]`, `after[]`에서 줄과 문구를 확인한다. |
| `revealed` | 이전 통제 목록에 없던 통제에서 새로 관찰된 경고 수. |
| `unassessed` | 상대 보고서에 비교 근거가 부족한 단독 경고 수. `side`는 근거가 부족한 쪽이다. 새 통제에서 발견한 항목은 `revealed`가 우선한다. SQL 목록이 이유이면 `reason`은 `sql_list:not_finished`(분석이 한도에 닿았거나 내부 오류를 냄), `sql_list:not_analysed`(그 파일을 끝까지 읽지 못함), `sql_list:test_file`(시험 파일로 보고 뺌) 가운데 하나다. |
| `appeared` / `disappeared` | 상대편에 알려진 검사 제한이 없고 한쪽에서만 관찰된 경고 수. 실제 회귀나 수정은 코드 변경과 실행 증거를 함께 검토한다. 값을 `clean(x)`나 `Number(x)`로 감싸면 경고는 사라져도 자리는 SQL 목록에 남는다. 그래서 같은 파일·통제에서 출처가 같은 값의 자리가 `check`나 `low`에 앞 보고서보다 많으면 `stillListed`에 그 단계가 나온다. 매개변수로 넘겼거나 지운 자리에는 나오지 않는다. 다만 같은 값을 쓰는 다른 자리가 그 사이에 `check`나 `low`로 새로 들어왔으면, 두 보고서만으로는 구별할 수 없어 넘겼거나 지운 자리에도 나올 수 있다. |

두 보고서 가운데 하나라도 `internalErrors`가 있으면 `diff`가 그 사실을 알리고 `diff.internalErrors`에 양쪽의 건수를 적는다. 분석하지 못한 파일에서 사라진 경고는 `disappeared`가 아니라 `unassessed`다. 내부 오류 때문에 SQL 목록이 온전하지 않은 보고서에만 있는 SQL 경고도 `unassessed`다. 오류가 값의 검사를 못 보게 했을 수 있고, 예전 규칙이 목록을 대신한 것일 수도 있기 때문이다. 데이터베이스가 읽기 전용인지 정하는 설정 파일을 못 읽은 보고서에만 있는 SQL 파일의 31번 경고도 `unassessed`다. 한쪽만 내부 오류로 패키지를 알아보지 못했으면, `apply`가 고칠 수 있는 자리의 경고는 어느 쪽에만 있든 `unassessed`다(`packages:not_recognised`). `apply`가 고칠 수 있는지에 따라 그 자리의 문구가 달라지기 때문이다. 그런 경고가 뒤 보고서에 있으면 `diff.newWarnings`에는 들어간다. 뒤 보고서에 내부 오류가 있으면 새 경고가 빠졌을 수 있으므로 `--fail-on-new-warning`은 종료 코드 3으로 끝난다.

`diff.summary`의 건수와 같은 이름의 배열을 함께 읽는다. `unchanged`는 건수만 제공한다. `ambiguous`는 묶음 단위이므로 모든 건수를 더해 경고 총수를 계산할 수 없다. 경로는 구분자만 `/`로 통일하며 대소문자를 구분한다. 파일 이름 변경, 경로 이동, 문구의 의미상 동등성은 추정하지 않는다.

## 검사 범위와 한계

- `scanFingerprint`는 읽은 경로·내용, 규칙 버전, 자문 기준일로 계산한다. `coverageFingerprint`는 경로와 각 경로의 검사 상태로 계산한다. 파일 내용만 바뀌면 범위 지문은 유지될 수 있다. 건너뛴 파일이 늘면 읽은 내용이 같아도 범위 지문이 달라진다.
- `coverageFingerprint.paths`의 키는 구분자를 통일한 패키지 상대 경로의 UTF-8 SHA-256이다. 값은 `read`, `skipped:<reasonCode>`, `js_parse_incomplete`, `typescript_token_fallback_only`, `unchecked_pnpm_or_yarn_lockfile` 또는 `internal_error`(이 도구가 그 파일에서 내부 오류를 냄)이다. `complete`는 이 목록의 모든 상태가 `read`일 때만 참이다. 선택된 패키지·지원 형식·Git 무시 규칙 밖의 파일이나 운영 환경까지 보증하지 않는다.
- `not_in_scan`은 상대 목록에 경로 자체가 없음을 뜻한다. 파일 추가·삭제, 제외 설정 변경, 다른 패키지를 비교한 경우를 구분할 수 없다. `control_not_evaluated`는 이전 통제가 새 목록에서 빠졌다는 뜻이다. 검사에 제한이 있어도 실제로 양쪽에서 관찰된 경고는 먼저 비교한다.
- `diff.coverage.before`와 `after`에는 각 지문의 SHA-256을 담는다. 양쪽 모두 지문이 있을 때만 `changed`가 참·거짓이다. v0.26.0부터 `absenceProof.coverageSha256`를 검사 범위 지문과 대조한다. 같은 수의 파일에 같은 종류의 검사 실패가 있어도 실패한 경로가 다른 지문이 섞이면 감지한다. 지문·파일 수·건너뛴 경로 등 제공된 검증 값이 서로 모순되면 `INVALID_REPORT`로 거부한다. 원본을 다시 검사해 보고서를 재생성한다.
- 경로 해시는 추측할 수 있다. 보고서에 경고와 건너뛴 파일의 경로가 계속 들어간다. 접근 권한이 있는 사람끼리 공유한다. 지문은 서명이 아니며 출처나 동일 프로젝트 여부를 인증할 수 없다. 검사 결과를 보관하는 별도 캐시는 만들지 않는다.
- v0.25.0 이전 형식을 포함해 검사 범위 지문이 없는 보고서는 해당 지문과 `changed`를 `null`로 둔다. 기존 `skipped`와 `absenceProof`에서 확인되는 제한을 사용한다. 예를 들어 어떤 JS 파일의 분석이 실패했는지 모르면 해당 계층 전체에서 부재 판단을 보류한다. 개별 경로를 모르는 부분 검사는 `legacy_partial`로 표시할 수 있다. 근거가 전혀 없는 예전 보고서에서는 삭제·제외 여부를 판별할 수 없다. 두 보고서가 모두 구형이고 보류 결과가 없으면 원래 다섯 카운터를 유지한다. 누락된 두 추가 카운터의 값은 0으로 읽는다.

## CI 종료 코드

```sh
node scripts/pg-defense.cjs check --project "../my-service" --fail-on-warning
node scripts/pg-defense.cjs diff --before before.json --after after.json --fail-on-new-warning
```

| 종료 코드 | 조건 |
| --- | --- |
| `1` | 실행 또는 입력 오류. 내부 오류는 `check`에서는 여기에 들지 않는다. 그 때문에 파일을 하나도 못 읽었을 때만 든다. 명령이 쓰지 않는 옵션을 붙여도 변경 전에 거부한다. |
| `3` | `check --fail-on-incomplete`가 켜져 있고 `coverageFingerprint.complete`나 `sqlSites.complete`가 거짓이다. 또는 `--fail-on-`으로 시작하는 옵션이 켜져 있고 보고서(`diff`에서는 뒤 보고서)에 `internalErrors`가 있다. `4`와 `2`보다 우선한다. |
| `4` | `check --fail-on-warning`이 켜져 있고 경고가 있다. 또는 `diff --fail-on-new-warning`이 켜져 있고 앞 보고서에 없던 경고가 있다. 양자내성암호로 접은 경고는 `--pqc`를 함께 붙였을 때만 센다. |
| `2` | `check --fail-on-candidate`가 켜져 있고 자동으로 고칠 수 있는 곳이 있다. |
| `0` | 위 조건에 해당하지 않는다. 경고가 남았을 수 있고, 안전하다는 뜻이 아니다. |

종료 코드 `2`, `3`, `4`에서도 보고서가 출력된다. 부분 검사 때 `absenceProof.incompleteReasons`, `skipped`, `sqlSites.files.notAnalysed`, `sqlSites.finished`, `internalErrors`를 확인한다. TypeScript를 포함한 패키지에서는 SQL 목록 밖의 규칙이 이름만 견주므로 늘 `3`이 나온다. `pnpm-lock.yaml`이나 `yarn.lock`이 있는 패키지도 그 안의 버전을 확인하지 않으므로 늘 `3`이다. `apply`가 제공하는 검사 범위는 수정 전 기준이다. 수정 후에는 `check`를 다시 실행한다.

`absenceProof.absentEverywhereIsProven`은 v0.32.0부터 늘 `false`다. 소스를 훑어 인젝션이 없다는 것을 증명할 수는 없다. 고른 파일을 모두 분석했는지는 `absenceProof.noKnownGapInSelectedFiles`가 알려 준다. SQL 글을 끝까지 따라갔는지는 `sqlSites.finished`와 `sqlSites.complete`에 있다.

### 새 경고만 막는 GitHub Actions 예

이미 경고가 많은 앱이라면 풀 리퀘스트가 더한 경고만 막는 편이 쓸 만하다. 합치기 전 커밋과 합친 뒤를 각각 검사해 견준다.

```yaml
name: pg-defense
on: pull_request
permissions:
  contents: read
jobs:
  new-warnings:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          path: app
      - uses: actions/checkout@v7
        with:
          repository: Technoetic/node-pg-defense
          ref: v0.41.0
          path: npd
      - run: |
          git -C app worktree add ../base "$BASE_SHA"
          node npd/scripts/pg-defense.cjs check --project base --json > before.json
          node npd/scripts/pg-defense.cjs check --project app --json > after.json
          node npd/scripts/pg-defense.cjs diff --before before.json --after after.json --fail-on-new-warning
        env:
          BASE_SHA: ${{ github.event.pull_request.base.sha }}
```

앱이 저장소의 하위 폴더에 있으면 `base/<폴더>`와 `app/<폴더>`를 고른다. 태그 대신 커밋 번호로 고정하면 받는 코드가 바뀌지 않는다.

### SARIF로 내보내기

`--sarif`는 경고를 SARIF 2.1.0으로 쓴다. 규칙 번호는 `NPD01`처럼 항목 번호에서 온다. 양자내성암호 항목이 찾은 보통 암호화와 TLS의 실수에는 `NPD42/encryption`처럼 따로 된 규칙을 쓰고, 이미지 태그에서 버전을 알 수 없다는 경고에는 `NPD30/version-not-seen`을 쓴다. 파일 경로는 Git 저장소의 루트를 기준으로 적고, 이 PC의 절대 경로는 넣지 않는다. `--all`을 함께 붙이면 SQL 목록의 확인할 곳(`check`)과 [조직 조건이 빠진 쿼리](row-scope.md)도 수준이 `note`인 결과로 들어가고, 그 문구는 `To check:`로 시작한다.

```sh
node scripts/pg-defense.cjs check --project "../my-service" --sarif > pg-defense.sarif
```

SARIF를 읽는 프로그램은 대개 UTF-8을 기대한다. Windows PowerShell 5.1에서는 이렇게 저장한다.

```powershell
node scripts/pg-defense.cjs check --project "../my-service" --sarif | Out-File -Encoding ascii pg-defense.sarif
```

GitHub의 코드 검사 화면에 올리려면 `security-events: write` 권한과 `github/codeql-action/upload-sarif`를 쓴다. 공식 스키마로 형식을 확인했고, GitHub 화면에 올려 보지는 않았다.

회귀 사례는 `test/v026-coverage-diff.test.cjs`와 `test/v032-report.test.cjs`에서 실행할 수 있다. [참고 출처](references.md)에는 입력 일부를 건너뛸 때의 동작과 실행 조건에 따른 결과 일치를 시험한 공개 사례를 기록했다.


## 증거 결합 v2

v0.28.0의 `evidenceTriangulation`은 같은 통제 번호만으로 결론을 합치지 않는다. 보고서 계약이며 통제 판정, 자동 수정, 복구, 배포 게이트를 변경하지 않는다.

- 일반 `check`는 스캔 지문과 검사 범위 지문을 subject에 붙인다. 실행 맥락은 null이고 런타임 증거를 수집하지 않는다. 정적 발견과 CBOM은 같은 스캔에서 파생된 별개 관찰이다.
- 빌더에 측정·외부·자문 증거를 전달하는 호출자는 `subject`의 scanSha256, coverageSha256, contextSha256 (각각 소문자 64자리 SHA-256), 통제별 claimId (예: control:72:directory-test), originSha256, artifactSha256을 명시한다. 실행 맥락 지문은 호출자가 정한 정확한 빌드·환경의 식별자다. 같은 대상과 주장에 대해 각각 다른 종류·원본·증거 식별자를 선언한 두 출처만 합의 후보이다. 근거의 실제 바이트, 독립성, 발행자 신뢰나 서명은 이 빌더가 인증하지 않는다.
- 미실행은 not_run, 모르는 결론은 unknown, 모순된 필드는 contradictory, 대상 불일치는 subject_mismatch 등으로 제외한다. 증거가 없으면 absent, 결론 가능한 근거가 없으면 unconfirmed, 별개 주장은 mixed_scope로 남긴다. 같은 주장에 상반된 적격 결론은 conflict다. 서로 다른 주장의 결론을 합치지 않는다. 부분 범위에서 관찰한 결과도 운영 보안 통과를 보증하지 않는다.
- v1 보고서는 그대로 읽을 수 있다. `diff.contracts.evidenceTriangulationComparable`은 계약 스키마의 일치 여부만 나타낸다. false는 측정 방식 변경이며, 요약 수 변화가 보안 개선·회귀를 의미하지 않는다. 동일 스키마도 대상·검사 범위 확인을 대체하지 않는다.

참고: [ASTRA](https://github.com/astra-project/astra-spec)의 주장-산출물 연결, [FlashProve](https://www.anthropic.com/research/progress-on-flashprove)의 실행 확인과 효과 판단 구분. [Physics First Exam](https://arxiv.org/abs/2612.17605)의 독립 결과 검증은 합성 대조군 설계에 참고했다. 표준 준수 또는 암호학적 증명이라고 주장하지 않는다.

별도로 보관한 기준과 실제 증거 파일을 대조하려면 [오프라인 증거 파일 재검증](evidence-file-verification.md)을 사용한다.
