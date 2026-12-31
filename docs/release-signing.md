# 릴리스 파일과 서명 확인 (통제 58)

v0.19.0부터 릴리스마다 파일 8개를 올린다. 그 가운데 ZIP은 검토한 커밋에서 `git archive`로 만든다. GitHub가 자동 생성한 **Source code** 두 파일은 이 서명 범위에 포함되지 않는다.

아래 명령은 Bash용이다. Windows에서는 Git Bash에서 실행한다. 로그인한 GitHub CLI(`gh`)가 필요하고, 전체 확인에는 Git, OpenSSH, Node.js 24.8 이상이 더 필요하다. `<version>`에는 확인할 판 번호(예: `0.31.0`)를, `<commit>`에는 그 판의 커밋 번호 40자리를 넣는다.

## 빠른 확인: ZIP 하나만

```sh
version='<version>'
repo=Technoetic/node-pg-defense
zip="node-pg-defense-v$version.zip"
gh release download "v$version" --repo "$repo" --pattern "$zip"
gh attestation verify "$zip" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-ref refs/heads/main --deny-self-hosted-runners \
  --format json --jq '.[0].verificationResult.signature.certificate.sourceRepositoryDigest'
```

커밋 번호 40자리가 나오면 통과다. 이 ZIP은 이 저장소의 `main`에서 돌아간 서명 워크플로가 그 커밋으로 만든 파일이다. ZIP이 한 바이트라도 바뀌었으면 번호 대신 오류가 나온다. 통과한 ZIP을 새 폴더에 풀어 [설치](upgrade.md)한다.

## 전체 확인

ZIP 말고도 ML-DSA 서명, 해시 목록, Git 태그까지 대조한다.

### 1. 기대하는 커밋 번호를 정한다

확인 도구는 `<commit>`에 넣은 번호를 기준으로 판정한다. 그래서 이 번호를 어디서 얻었는지가 중요하다.

| 얻는 곳 | 명령 | 무엇을 믿는가 |
| --- | --- | --- |
| 전에 적어 둔 값 | 배포 기록이나 팀 문서에 남긴 번호 | GitHub의 지금 상태와 상관없다. 가장 좋은 기준이다 |
| 출처 증명 | 위의 빠른 확인이 출력한 번호 | 빌드할 때 발급된 인증서에 적힌 값이다. Sigstore 공개 기록에도 남아서 나중에 태그나 릴리스를 바꿔도 달라지지 않는다 |
| GitHub API | `gh api repos/Technoetic/node-pg-defense/commits/v<version> --jq .sha` | GitHub가 TLS로 알려 주는 지금의 태그 |
| Git 서버 | `git ls-remote https://github.com/Technoetic/node-pg-defense.git "refs/tags/v<version>^{}"` | 위와 같다 |
| 릴리스 정보 | `gh release view v<version> --repo Technoetic/node-pg-defense --json targetCommitish --jq .targetCommitish` | 위와 같다 |

처음 확인할 때는 적어 둔 값이 없으니 표의 나머지 네 곳을 비교한다. 네 값이 같으면 태그, 릴리스, 빌드 기록이 서로 맞는다는 뜻이다. 공개한 뒤에 태그나 파일만 바꿔치기했다면 여기서 어긋난다.

네 곳 모두 GitHub를 거친 값이라는 한계가 있다. 저장소 계정을 빼앗은 사람이 나쁜 커밋을 `main`에 넣고 정상 절차로 빌드했다면 네 값이 모두 같게 나온다. 이 경우를 가려내려면 커밋의 내용을 직접 검토해야 한다. 검토를 마친 커밋 번호는 GitHub 밖에 적어 두고 다음 확인의 기준으로 쓴다.

태그의 SSH 서명은 커밋 번호를 얻는 근거로 쓰지 않는다. 빌드할 때마다 새로 만들고 버리는 키로 서명하므로 GitHub도 누구의 서명인지 확인하지 못한다(API의 답은 `unknown_key`). 이 서명은 3번에서 릴리스 파일과 함께 확인한다.

### 2. 소스와 릴리스 파일을 받아 서명을 확인한다

다운로드한 ZIP에 든 검증기를 먼저 실행하지 않는다. 커밋을 비교한 체크아웃의 검증기를 쓴다.

```sh
version='<version>'
commit='<commit>'
repo=Technoetic/node-pg-defense
tag="v$version"
out=$(mktemp -d)
git clone --branch "$tag" "https://github.com/$repo.git" node-pg-defense
cd node-pg-defense
test "$(git rev-parse HEAD)" = "$commit" &&
  gh release download "$tag" --repo "$repo" --dir "$out" &&
  node scripts/release.cjs verify "$out" "$commit"
```

각 줄은 앞 줄이 성공했을 때만 이어서 실행된다. `"verified":true`가 든 JSON이 한 줄 나오면 통과다. 클론 다음에 아무것도 나오지 않으면 체크아웃한 커밋이 `<commit>`과 다르다는 뜻이다. 통과하지 못하면 설치하지 않는다. 클론할 때 나오는 `refs/tags/… is not a commit!` 경고는 태그가 서명된 태그 객체라서 나오는 말이며 무시해도 된다.

`release.cjs verify`는 다음 순서로 확인하고 하나라도 틀리면 멈춘다.

1. `gh attestation verify`로 `release-key.pem`이 이 저장소의 `.github/workflows/release.yml`에서 생성됐는지 확인한다. GitHub 호스팅 러너, `refs/heads/main`, 지정한 소스 커밋으로 범위를 제한한다.
2. 검증된 공개키로 `SHA256SUMS.txt.sig`의 ML-DSA-65 서명을 확인한다. 서명 대상은 `SHA256SUMS.txt` 원본 바이트다. Pure 모드와 `node-pg-defense-release-signing-v1` context를 사용한다.
3. ZIP, `RELEASE.json`, `release.tag`, `tag-signing.pub`, `release-key.pem`의 해시를 대조한다. 파일명과 순서, 버전, 커밋, 저장소 정보도 일치해야 한다.

### 3. 태그와 ZIP의 출처를 따로 대조한다

같은 셸에서 이어서 실행한다. 마지막에 통과했다는 말이 나와야 한다. 서명된 목록에 포함된 태그 객체가 실제 Git 태그와 같은지 확인한 뒤 SSH 서명을 검증한다. SSH 공개키는 이 명령에만 사용한다.

```sh
git cat-file tag "$tag" | cmp - "$out/release.tag" &&
  printf 'node-pg-defense %s\n' "$(cat "$out/tag-signing.pub")" > "$out/allowed" &&
  git -c gpg.ssh.allowedSignersFile="$out/allowed" verify-tag "$tag" &&
  gh attestation verify "$out/node-pg-defense-$tag.zip" --bundle "$out/provenance.json" \
    --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners &&
  echo '태그와 ZIP의 출처 확인 통과'
```

`provenance.json`은 공개 파일 7개의 [GitHub 증명](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)을 담는다. [gh 검증 옵션](https://cli.github.com/manual/gh_attestation_verify)으로 다른 파일도 개별 확인할 수 있다.

### 4. ZIP을 직접 만들어 비교한다 (선택)

```sh
TZ=UTC git archive --format=zip --prefix="node-pg-defense-$version/" "$commit" \
  | cmp - "$out/node-pg-defense-$tag.zip" && echo 'ZIP이 바이트까지 같다'
```

`TZ=UTC`를 빼면 안 된다. `git archive`는 ZIP 안의 파일 시각을 실행한 컴퓨터의 시간대로 적는다. 릴리스 ZIP은 시간대가 UTC인 러너에서 만들었으므로, 한국 시간(+0900)에서 그냥 만들면 내용이 같아도 해시가 다르다.

## 단계마다 알 수 있는 것과 알 수 없는 것

| 단계 | 통과하면 알 수 있는 것 | 이것만으로는 알 수 없는 것 |
| --- | --- | --- |
| 빠른 확인 | ZIP을 이 저장소의 서명 워크플로가 `main`의 어떤 커밋으로 만들었는지 | 그 커밋이 내가 기대한 커밋인지 |
| 커밋 비교 | 받은 소스가 `<commit>`과 같다 | `<commit>`을 믿어도 되는지 |
| `release.cjs verify` | ZIP 등 5개 파일이 `<commit>`으로 만든 빌드의 서명 목록과 같다 | GitHub에 올라간 태그가 빌드 때의 태그인지 |
| 태그 대조와 `verify-tag` | GitHub의 태그가 그 빌드가 서명한 태그 그대로다 | 서명한 사람의 신원. 키는 빌드 한 번에만 쓴다 |
| ZIP 다시 만들기 | ZIP에 `<commit>`의 파일만 들어 있다 | 그 파일들이 안전한지 |

모든 단계를 통과해도 코드에 결함이 없다거나 운영 환경의 규격을 지킨다는 뜻은 아니다.

## v0.31.0을 확인한 결과

2026-12-26에 Windows 11의 Git Bash에서 위 명령을 모두 실행했다. gh 2.98.0, Git 2.55.0, Node.js 24.22.1, OpenSSH 10.3p1을 썼다. 커밋 번호는 네 곳에서 모두 같게 나왔다.

```text
<version>   0.31.0
<commit>    98c6eba4e489f05029ac850aacf2878b0ffdf755

빠른 확인
98c6eba4e489f05029ac850aacf2878b0ffdf755

release.cjs verify
{"verified":true,"archive":"node-pg-defense-v0.31.0.zip","version":"0.31.0","commit":"98c6eba4e489f05029ac850aacf2878b0ffdf755","keySha256":"8cb0b86dd50d8e5cc0100a059900652612ed411e9730f52cdc303731ad1a5606"}

verify-tag
Good "git" signature for node-pg-defense with ED25519 key SHA256:q8uLKLb+Z5Gah70MoIR5e+3sQdy6Cz6oAxlRYVVXeEA

SHA-256
릴리스 ZIP            b5f8b9f6145107e1adf16703b8bbb17a0f6a8f3546f9ab738b04ce3cbfac6b4c
TZ=UTC로 만든 ZIP     b5f8b9f6145107e1adf16703b8bbb17a0f6a8f3546f9ab738b04ce3cbfac6b4c
+0900에서 만든 ZIP    7342c2baeff0e99d7e56b9f7bd46c6a18e9d6a35673f2e43adc4a8ca4c1aa505
```

## 통과하지 못할 때 나오는 말

| 나온 말 | 뜻 |
| --- | --- |
| `expected SourceRepositoryDigest to be …, got …` | 이 릴리스는 `<commit>`이 아닌 다른 커밋으로 만들었다 |
| `Release checksum mismatch` | 받은 파일이 서명된 해시 목록과 다르다 |
| `HTTP 404: Not Found`(`gh attestation verify`) | 이 파일에 발급된 증명이 없다. 파일이 바뀌었거나 이 저장소가 만든 파일이 아니다 |
| `verifying with issuer "sigstore.dev"`(3번) | ZIP이 `provenance.json`에 적힌 파일과 다르다 |
| `ENOENT … node-pg-defense-v….zip` | 확인할 판과 다른 판의 체크아웃에서 검증기를 실행했다. 검증기는 자기 폴더의 판 번호로 파일을 찾는다 |
| `no attestations for tag v0.30.1`(`gh release verify`) | 이 명령은 GitHub가 [변경 불가 릴리스](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)에 만들어 주는 증명을 찾는다. v0.28.0과, v0.30.2부터 나온 모든 판은 변경 불가 릴리스라서 통과한다(2026-12-29에 v0.34.0까지 확인). v0.27.0까지의 판과 v0.29.0, v0.30.0, v0.30.1은 변경 불가 릴리스가 아니어서 그 증명이 없을 뿐이다. 파일이 바뀌었다는 뜻이 아니다 |

v0.20.0, v0.21.0, v0.22.0은 3번의 태그 대조와 `verify-tag`를 통과하지 못한다. GitHub에 서명한 태그 대신 서명 없는 태그가 올라갔기 때문이다. 이 세 판도 2번, ZIP의 출처 확인, 4번은 통과한다.

## 인터넷 없이 확인하기

**이전에 독립적으로 인증해 보관한** 해당 빌드의 공개키 PEM 파일 SHA-256이 있으면 검증 명령의 마지막 인자로 전달해 온라인 키 확인을 대체할 수 있다. 이 값은 온라인으로 통과했을 때 출력에 `keySha256`으로 나온다. 판마다 다르다. 방금 받은 파일이나 같은 릴리스의 해시 목록을 신뢰 기준으로 사용하지 않는다.

```sh
node scripts/release.cjs verify "$out" "$commit" '<keySha256>'
```

## 발행과 키 수명

- 버전을 올린 PR을 main에 병합하면 Signed release bundle 워크플로가 서명한다. 손으로 실행할 수도 있다. 쓰기 권한은 출처 증명과 OIDC 토큰 발급으로 제한한다. 이 워크플로는 태그를 푸시하거나 릴리스를 발행하지 않는다.
- 빌드마다 ML-DSA 개인키를 Node 프로세스 메모리에서 만들고 내보내지 않는다. SSH 태그 개인키는 러너의 메모리 파일 시스템에서 만들고 단계 종료 시 삭제한다. 빌드의 신원은 GitHub Actions 증명으로 확인한다. 이 일회용 키는 개인 GitHub 계정에 등록하지 않는다. 장기 서명키를 쓰는 배포에서는 KMS·HSM에 보관하고 폐기 이력을 관리한다.
- 배포 워크플로는 증명, 서명, 압축 내용과 커밋을 대조하고 그 커밋의 시험을 모두 통과한 뒤 `release.tag`를 그대로 Git 태그로 게시하고 8개 파일을 함께 공개한다. 검증에 실패하면 게시를 중단하고, 이미 공개한 태그를 옮기지 않는다.
- `node scripts/verify-pqc.cjs --runtime --json`의 `runtime.checks.releaseSigning`은 합성 데이터로 런타임 기능을 시험한다. 배포 파일 검증은 위 명령으로 따로 진행한다. 출처 증명과 서명은 코드의 안전성이나 운영 환경의 규격 준수를 보증하지 않는다.

## 병합하면 공개되는 때

**`package.json`의 버전을 올린 PR을 `main`에 병합하면 그 판이 공개된다.** 사람이 더 누를 것은 없고, 공개한 판과 태그는 되돌리거나 지울 수 없다. 그래서 버전 PR은 릴리스 안내(`docs/releases/v<version>.md`)까지 모두 확인한 뒤에 병합한다. `main`에 병합할 수 있는 사람은 곧 새 판을 공개할 수 있다.

1. [Signed release bundle](../.github/workflows/release.yml)이 병합 전과 뒤의 버전을 견준다. 버전이 올랐고, 있는 태그보다 높고, 태그가 아직 없고, 그 판의 릴리스 안내가 있을 때만 서명한다.
2. 서명이 끝나면 [Verify or publish a signed release](../.github/workflows/publish-release.yml)가 이어서 돈다. 번들의 출처 증명과 서명을 대조하고 Verify·TypeScript·호스트·풀러 RLS 시험을 그 커밋으로 모두 돌린다. 하나라도 통과하지 못하면 공개하지 않는다.
3. 서명된 태그를 올리고 초안에 8개 파일을 올려 해시를 대조한 뒤 공개하고, 공개 주소에서 로그인 없이 다시 받아 확인한다. 이때 8개 파일이 모두 맞으면 누구나 그 판을 받을 수 있다는 뜻이다.

| 병합하거나 실행한 것 | 일어나는 일 |
| --- | --- |
| 버전을 올리지 않은 PR | 아무것도 공개하지 않는다. `package.json`이 그대로면 시작하지도 않는다 |
| 앞 병합의 공개가 멈춘 상태에서 버전을 올리지 않은 다른 PR | 멈춘 판을 대신 공개하지 않는다. 멈춘 실행을 다시 실행한다 |
| 공개된 판으로 버전을 되돌린 PR | 아무것도 공개하지 않는다 |
| 있는 태그보다 낮은 버전, 릴리스 안내가 없는 버전 | 서명하기 전에 오류로 멈춘다 |
| 공개가 끝나기 전에 버전을 또 올린 PR | 공개는 한 번에 하나씩 한다. `main`의 버전이 이미 바뀌었으면 앞 판은 공개하지 않고 멈춘다. 기다리는 실행은 하나뿐이라, `package.json`을 바꾼 병합이 또 오면 기다리던 실행은 취소된다 |
| 공개가 끝나기 전에 그 판을 되돌리고 같은 번호로 다시 병합 | 되돌린 커밋은 공개하지 않는다. 다시 병합한 커밋만 공개한다. 태그가 이미 올라갔으면 아무것도 공개하지 않으므로 다음 번호를 쓴다 |
| Signed release bundle을 손으로 실행 | 서명만 한다. 공개하려면 아래처럼 배포 워크플로도 손으로 실행한다 |

멈췄을 때는 이렇게 한다.

- **GitHub가 실행할 컴퓨터를 주지 않아 시험이 시작도 못 하고 취소됨.** macOS에서 자주 있다. [Restart a release that got no machine](../.github/workflows/restart-release.yml)이 그런 작업만 다시 시작한다. 한 번에 5시간까지, 모두 12번까지 시도한다. 이 작업의 토큰은 실행을 다시 시작할 수 있지만 코드, 태그, 릴리스는 바꾸지 못한다.
- **GitHub가 조회나 내려받기를 거절함(HTTP 403, 429, 5xx).** 번들을 고르고 확인하고 공개하는 작업에서 읽기만 하는 요청은 5초, 15초, 60초, 120초를 쉬며 모두 다섯 번까지 다시 묻는다. 그래도 거절하면 멈춘다. 거절을 "그 판이 아직 없다"로 여기지 않으므로, 확인하지 못한 채 태그나 초안을 만들지 않는다. 병합으로 시작한 실행은 잠시 뒤 **Re-run failed jobs**를 누르면 이어진다. 손으로 시작한 실행은 릴리스 ID가 필요할 수 있으니 [아래](#손으로-확인하거나-공개하기)를 따른다. 태그, 초안, 파일, 공개처럼 쓰는 요청은 되묻지 않는다. 답을 받지 못했어도 이미 반영됐을 수 있기 때문이다. 다시 실행하면 이미 반영됐는지부터 확인한다. 쉬는 사이 `main`의 버전이 바뀔 수 있으므로, 병합으로 시작한 실행은 태그를 올리기 직전과 공개하기 직전에 `main`을 다시 읽는다.
- **시험이 돌았고 실패함.** 자동으로 다시 돌리지 않는다. 까닭을 확인하고, 이 판 때문이 아니면 배포 실행에서 **Re-run failed jobs**를 누른다. 대기하다 취소된 실행은 **Re-run all jobs**로 처음부터 돌린다.
- **태그를 올린 뒤나 파일을 올리다가 멈춤.** 같은 실행에서 **Re-run failed jobs**를 누르면 그 실행이 만든 초안을 찾아 이어서 공개한다. 작성자, 커밋, 안내, 파일의 해시 가운데 하나라도 다르면 멈춘다. 그 사이 `main`의 버전이 바뀌었으면 이 방법으로는 이어지지 않는다. 그때는 아래의 손으로 실행하는 방법에 릴리스 ID를 넣어 끝낸다. 초안에 올라가다 만 파일이 있으면 그 파일부터 지운다.
- **번들이 지워짐(7일 뒤).** 태그가 아직 없으면 Signed release bundle 실행을 다시 돌린다. 태그가 이미 있으면 같은 번호로는 공개할 수 없으므로 다음 번호를 쓴다. 서명 키가 빌드마다 달라 같은 태그를 다시 만들 수 없기 때문이다.

자동 공개를 멈추려면 저장소의 Actions 화면에서 Verify or publish a signed release 워크플로를 끈다.

## 손으로 확인하거나 공개하기

[Verify or publish a signed release](../.github/workflows/publish-release.yml)를 `main`에서 직접 실행할 수도 있다. 서명 작업에 사용한 전체 커밋 SHA와 성공한 **Signed release bundle** 실행 ID를 입력한다. `publish=false`(기본값)는 기존 검사를 재사용해 정확히 그 커밋을 검사하며 태그·릴리스를 쓰지 않는다.

`publish=true`는 해당 배포를 공개하는 명시적 실행이다. 원본 번들의 출처 증명, 서명, 태그 및 8개 파일을 검증한 뒤 동일한 Verify·TypeScript·호스트·풀러 RLS 작업을 호출한다. GitHub의 작업 토큰으로 푸시하면 기존 태그 이벤트 작업이 자동 실행되지 않으므로, 이 경로는 검사를 명시적으로 호출하고 태그 이름과 패키지 버전을 별도로 대조한다. 기존 태그·PR·main 이벤트도 그대로 유지한다.

쓰기는 검사 후 별도 게시 작업에서만 가능하다. 개인 계정의 CLI 토큰이나 장기 자격 증명을 사용하지 않는다. 이미 존재하는 서명 태그를 이동하거나, 다른 태그 객체로 대체하거나, 파일이 다른 기존 릴리스를 덮어쓰지 않는다. 초안에 올라간 8개 파일의 해시가 일치해야 공개하며 공개 URL에서 다시 받아 확인한다. 저장소 정책이 쓰기를 거부하면 중단한다.

손으로 실행한 게시가 중단되면 실행 요약에 남긴 숫자 릴리스 ID를 확인하고 같은 번들로 다시 실행할 때 `resume_release_id`를 지정한다. 이미 등록된 태그에 대해 ID 없이 새 초안을 만들지 않는다. 초안은 태그 조회 대신 생성 응답의 ID로 찾고, 업로드와 공개에도 같은 ID를 쓴다.
