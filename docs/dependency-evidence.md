# 통제 30 외부 검사 결과 대조

## pnpm·Yarn 잠금 파일

CI에 검증된 OSV-Scanner v2 실행 파일을 준비합니다. 아래 명령은 잠금 파일 하나를 임시 디렉터리에 복사해 검사하고, 새 디렉터리에 `osv.json`과 `receipt.json`을 생성합니다. 생성 시점의 점검 요약은 표준 출력으로 받습니다.

```sh
node scripts/dependency-evidence.cjs capture \
  --scanner /opt/osv/osv-scanner --lockfile pnpm-lock.yaml --bundle ci-evidence
```

`yarn.lock`도 같은 방식으로 검사합니다. 모노레포에 잠금 파일이 여럿이면 파일별로 실행하고 각기 다른 새 디렉터리를 지정합니다. 온라인 검사는 패키지 정보를 OSV 서비스에 질의합니다. 오프라인 CI는 OSV용 로컬 DB를 별도로 준비하고, `--offline-db <캐시 경로> --db-as-of <DB를 갱신한 UTC 시각>`을 함께 넘깁니다. 온라인 결과의 `advisoriesAsOf`는 실제 질의 시각이고 오프라인 결과에서는 제공한 DB 갱신 시각입니다.

오프라인 대조 명령은 원래 잠금 파일과 CI 산출물 두 개를 받습니다.

```sh
node scripts/dependency-evidence.cjs --lockfile pnpm-lock.yaml \
  --osv-report ci-evidence/osv.json --receipt ci-evidence/receipt.json
```

- 검사는 단일 잠금 파일과 빈 OSV 설정을 사용하며 전체 패키지와 권고를 요청합니다. 종료 코드, 경고·오류 출력 유무, 잠금 파일과 JSON의 SHA-256, 검사 시각을 함께 기록합니다. 잠금 파일 한도는 16 MiB, 보고서 한도는 32 MiB입니다.
- `no_reported_advisories`는 정확한 npm 버전이 있는 패키지를 하나 이상 확인하고 해당 검사에서 반환된 권고가 0건이라는 뜻입니다. 검사 중 경고가 발생하거나, 근거가 7일보다 오래됐거나 미래이거나, JSON과 잠금 파일 지문이 달라지거나, 파일을 읽을 수 없으면 완료 판정을 보류합니다.
- `advisories_reported`는 잠금 파일 전체의 패키지별 권고 레코드 수를 포함합니다. 지정된 공개 PG 관련 패키지는 이름과 통상적인 숫자 버전, CVE·GHSA 식별자를 표시합니다. 원시 OSV 보고서는 비공개 패키지 정보가 포함될 수 있어 접근이 제한된 CI 산출물로 보관합니다. 지문은 두 파일을 대조하는 용도이므로 CI 산출물의 출처와 접근 권한은 해당 배포 파이프라인에서 관리합니다.
- 종료 코드 `0`은 보고된 권고가 0건이거나 해당 클라이언트 판정이 완료되었음을, `1`은 패키지 권고 또는 영향이 있음을, `2`는 미점검·실패·근거 부족을 뜻합니다. 여러 검사의 결과가 섞일 때에는 `2`가 우선하며 각 항목의 상태가 JSON에 남습니다. 잠금 파일 점검의 범위는 그 파일에 기록된 해결 버전입니다.

OSV-Scanner 문서와 결과 모델에서 형식과 지원 대상을 확인할 수 있습니다. [지원 대상](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/) · [v2.7.1 결과 모델](https://github.com/google/osv-scanner/blob/v2.7.1/pkg/models/results.go)

## 배포한 네이티브 libpq의 CVE-2026-6477

배포 파이프라인에서 **실제 이미지의 digest**, 실행 경로에서 선택한 바인딩, 해당 large-object 함수 사용 여부, 프로세스가 로드하는 libpq 패키지를 확인합니다. 배포판 패키지의 수정 여부는 해당 배포판 보안 공지에서 정확한 설치판과 대조합니다. 아래는 같은 이미지에 대해 수집한 인벤토리의 예입니다.

```json
{
  "schemaVersion": 1,
  "deploymentSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "observedAt": "2026-12-03T00:00:00Z",
  "binding": "native",
  "largeObjectApi": "used",
  "packageOrigin": "distribution",
  "packageVersion": "18.3-2",
  "vendorStatus": "fixed"
}
```

```sh
node scripts/dependency-evidence.cjs --libpq deploy-libpq.json \
  --deployment-sha256 "$DEPLOYMENT_SHA256"
```

`DEPLOYMENT_SHA256`은 배포 시스템에서 **독립적으로 읽은** 64자리 소문자 SHA-256입니다. 저장한 예시를 실제 이미지 증거로 교체합니다. 한 명령에 잠금 파일 대조 옵션과 배포 인벤토리 옵션을 함께 줄 수도 있습니다.

| 필드 | 허용값과 의미 |
|---|---|
| `binding` | `javascript`는 확인한 앱 경로 전체에서 순수 JS만 사용, `native`는 네이티브 클라이언트 사용, `unknown`은 미확인 |
| `largeObjectApi` | 공지에 적힌 함수의 실제 사용을 `used`, 해당 경로 전체에 걸쳐 확인한 미사용을 `unused`, 근거 부족을 `unknown`으로 기록 |
| `packageOrigin` | `upstream`, `distribution`, `unknown`. 업스트림 정식판은 `packageVersion`의 숫자 주·부 버전을 대조 |
| `vendorStatus` | 배포판 공지가 설치된 정확한 패키지 빌드를 `fixed` 또는 `affected`로 판정할 때 사용. 미확인은 `unknown` |

업스트림 수정판은 14.23, 15.18, 16.14, 17.10, 18.4입니다. 판정은 `fixed`, `affected`, `not_applicable`, `needs_review` 중 하나입니다. 미확인 배포판 백포트, 불명확한 배포 이미지 또는 오래된 관측은 추가 확인이 필요합니다. 관측 범위는 지정한 애플리케이션 경로입니다. 다른 프로세스도 같은 libpq를 쓰는 경우 그 경로는 별도로 평가합니다. [PostgreSQL 공급자 공지](https://www.postgresql.org/support/security/CVE-2026-6477/) · [KNVD](https://knvd.krcert.or.kr/info/cve/detail?id=CVE-2026-6477) · [node-postgres 네이티브 바인딩](https://node-postgres.com/features/native)


## PostgreSQL·PgBouncer 컨테이너 버전 증거 (v0.30.2)

기본 오프라인 검사에서는 `postgres:18`처럼 주 버전만 있는 숫자 태그, `pgbouncer:1` 또는 `pgbouncer:1.26`처럼 정확한 패치가 빠진 숫자 태그를 통제 30의 **정확한 실행 패치 미확인**으로 기록합니다. 패키징 접미사나 digest가 붙어도 태그의 숫자 자체가 구체화되지는 않습니다. 확인된 하한 미달 숫자 태그(예: `postgres:18.6`, `pgbouncer:1.26.1`) 및 EOL 계열은 기존 경고로 남깁니다. `postgres:18.7` 및 `pgbouncer:1.26.2`는 해당 태그의 숫자가 설정된 하한을 충족하나 실제 배포본에 대한 합격 증거는 아닙니다.

배포 파이프라인에서 이미지 digest와 실행 중인 서버·풀러의 정확한 버전(예: PostgreSQL `SHOW server_version`, PgBouncer 관리 콘솔 `SHOW VERSION`)을 같은 배포본에 대해 대조한 뒤 공급자 공지와 비교하십시오. 이미지의 OS 패키지 백포트는 별도 증거입니다. 기본 스캔은 레지스트리나 DB에 접속하지 않습니다. 그래서 태그가 없거나 `latest`·`alpine`처럼 판 번호가 아닌 태그, 변수, digest만 있는 PostgreSQL·PgBouncer·Node.js 이미지는 판을 알 수 없어 버전 대조를 하지 못했다고 통제 30에 같은 방식으로 기록합니다(v0.32.0). `node:22`·`node:24`처럼 지원 중인 Node.js 주 버전만 적은 태그는 기록하지 않습니다. `${IMAGE:-postgres:16}`처럼 이미지 이름 전체가 변수인 참조는 읽지 않으므로 수동 확인합니다.
