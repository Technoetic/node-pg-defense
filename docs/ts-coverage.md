# TypeScript 분석 범위 검증

같은 동작을 하는 JavaScript와 TypeScript 예제를 공개 `check` 명령의 엔진으로 검사해, 특정 통제의 판정이 일치하는지 비교한다. TypeScript 비교 파서는 개발 검증에만 설치한다. 기본 플러그인은 기존 내장 파서를 사용한다.

저장소 루트에서 실행한다.

```sh
npm ci --prefix scripts/ts-coverage --include=dev --ignore-scripts --no-audit --no-fund
node scripts/ts-coverage/verify.cjs
```

검사는 임시 디렉터리에 합성 패키지를 만들고 종료할 때 지운다. `typescript-estree`는 고정 예제만 구문 분석하고 타입 주석을 제외한 구문 트리가 같은지 확인한다. 앱의 tsconfig, 타입 정보, 플러그인을 로드할 필요가 없다. 비교 결과에는 예제 ID와 통제 번호, 분석 방식, 판정 일치 여부가 나온다. GitHub Actions의 **TypeScript coverage**에서 같은 검사를 실행한다.

| 결과 필드 | 읽는 방법 |
|---|---|
| `analysis` | `ast`면 기본 스캐너가 구문 트리를 읽었다. `line-fallback`이면 일부 규칙만 줄 단위로 실행했다. |
| `flagged` | 해당 예제에서 검사 대상으로 고른 통제가 실제 finding에 나타났는지 표시한다. |
| `review` | 공개 `check` 엔진이 구문 분석 또는 TypeScript 검토 요청을 보고했는지 표시한다. |
| `comparison` | `match`는 해당 쌍에서 선택한 통제의 판정이 같다는 뜻이다. `coverage-gap`은 JS에서 확인한 표식을 TS 줄 단위 검사에서 놓친 경우다. |
| `referenceSyntaxRejected` | 별도로 넣은 불완전한 타입 구문은 기준 파서도 읽지 못한다. 결과는 `unknown`으로 남기고 수동 검토 표시를 확인한다. |

TLS 옵션의 한 줄·여러 줄 표기, 인증서 검증이 켜진 경우, 바인딩된 고정 쿼리, 타입 주석 없이 확장자만 바꾼 경우를 비교한다. 초기 기준은 5쌍 중 판정 일치 4쌍이다. 여러 줄 TLS 옵션은 기본 스캐너의 TypeScript 줄 단위 경로에서 표식을 놓친다. 이 알려진 차이를 결과에 따로 표시하고, 이후 해당 판정이 개선되어도 통과하게 했다. 다른 쌍의 판정이 달라지거나 필요한 수동 검토 표시가 사라지면 검증이 실패한다. 이 수치의 범위는 고정 예제와 명시된 통제다.

## 통제 24의 쿼리 래퍼 예제

같은 검증에서 로컬 함수가 SQL 본문과 바인딩 인자를 지정된 DB 객체의 `query`에 그대로 넘기는 예제 2쌍을 대조한다. 래퍼의 인자 순서를 바꿔도 SQL 본문과 바인딩 값의 원래 위치가 각각 복원되어야 한다. 다른 함수로 다시 전달하는 1쌍은 `unknown`으로 남긴다. 이 위치 검사는 개발 예제에만 적용된다. 서비스가 자체 래퍼를 쓰는 경우 해당 서비스의 정적 분석기에 검증된 인자 위치를 등록한다.

[typescript-estree 구문 분석 API](https://typescript-eslint.io/packages/typescript-estree/) · [함수 경계 데이터 흐름 분석 연구](https://doi.org/10.1145/199448.199462)
