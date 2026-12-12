# 릴리스 파일과 서명 확인 (통제 58)

v0.19.0부터 배포하는 ZIP은 검토한 커밋에서 `git archive`로 만든다. GitHub가 자동 생성한 **Source code** 두 파일은 이 서명 범위에 포함되지 않는다.

## 설치 전 확인

신뢰할 수 있는 별도 경로로 확인한 커밋의 전체 SHA와 해당 커밋에서 검토한 검증 스크립트를 사용한다. 다운로드한 ZIP에서 검증기를 먼저 실행하지 않는다. 아래는 Bash 예제다. Node.js 24.22.1, Git, OpenSSH, 인증된 GitHub CLI로 확인할 수 있다.

```sh
set -eu
repo=Technoetic/node-pg-defense
tag=v0.19.0
: "${EXPECTED_COMMIT:?Set the trusted 40-character commit SHA}"
git clone --branch "$tag" "https://github.com/$repo.git" node-pg-defense
cd node-pg-defense
test "$(git rev-parse HEAD)" = "$EXPECTED_COMMIT"
out=$(mktemp -d)
gh release download "$tag" --repo "$repo" --dir "$out"
node scripts/release.cjs verify "$out" "$EXPECTED_COMMIT"
```

1. 검증기는 `gh attestation verify`로 `release-key.pem`이 이 저장소의 `.github/workflows/release.yml`에서 생성됐는지 확인한다. GitHub 호스팅 러너, `refs/heads/main`, 지정한 소스 커밋으로 범위를 제한한다. 확인에 실패하면 중단한다.
2. 검증된 공개키로 `SHA256SUMS.txt.sig`의 ML-DSA-65 서명을 확인한다. 서명 대상은 `SHA256SUMS.txt` 원본 바이트다. Pure 모드와 `node-pg-defense-release-signing-v1` context를 사용한다.
3. 서명 확인 후 ZIP, `RELEASE.json`, `release.tag`, `tag-signing.pub`, `release-key.pem`의 해시를 대조한다. 파일명과 순서, 버전, 커밋, 저장소 정보도 일치해야 한다. 성공 시 `verified: true`와 ZIP 이름이 출력된다. 하나라도 실패하면 설치를 중단한다.

## 태그와 ZIP의 출처를 독립적으로 대조

위 셸에서 계속 실행한다. 서명된 목록에 포함된 태그 객체가 실제 Git 태그와 같은지 확인한 뒤 SSH 서명을 검증한다. SSH 공개키는 이 명령에만 사용한다.

```sh
git cat-file tag "$tag" | cmp - "$out/release.tag"
printf 'node-pg-defense %s\n' "$(cat "$out/tag-signing.pub")" > "$out/allowed"
git -c gpg.ssh.allowedSignersFile="$out/allowed" verify-tag "$tag"
gh attestation verify "$out/node-pg-defense-$tag.zip" --bundle "$out/provenance.json" \
  --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-ref refs/heads/main --source-digest "$EXPECTED_COMMIT" --deny-self-hosted-runners
```

`provenance.json`은 공개 파일 7개의 [GitHub 증명](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)을 담는다. [gh 검증 옵션](https://cli.github.com/manual/gh_attestation_verify)으로 다른 파일도 개별 확인할 수 있다. 오프라인에서는 **이전에 독립적으로 인증해 보관한** 해당 빌드의 공개키 PEM 파일 SHA-256을 검증 명령의 마지막 인자로 전달하면 온라인 키 확인을 대체할 수 있다. 방금 받은 파일이나 같은 릴리스의 해시 목록을 신뢰 기준으로 사용하지 않는다.

## 발행과 키 수명

- 관리자는 main의 검증을 마친 뒤 Signed release bundle 워크플로를 수동 실행한다. 쓰기 권한은 출처 증명과 OIDC 토큰 발급으로 제한한다. 워크플로 자체는 태그를 푸시하거나 릴리스를 발행하지 않는다.
- 빌드마다 ML-DSA 개인키를 Node 프로세스 메모리에서 만들고 내보내지 않는다. SSH 태그 개인키는 러너의 메모리 파일 시스템에서 만들고 단계 종료 시 삭제한다. 빌드의 신원은 GitHub Actions 증명으로 확인한다. 이 일회용 키는 개인 GitHub 계정에 등록하지 않는다. 장기 서명키를 쓰는 배포에서는 KMS·HSM에 보관하고 폐기 이력을 관리한다.
- 관리자는 증명, 서명, 압축 내용과 커밋을 대조하고 `release.tag`를 그대로 Git 태그로 게시한다. 태그 CI를 확인한 뒤 8개 파일을 함께 공개한다. 검증에 실패하면 게시를 중단하고, 이미 공개한 태그를 옮기지 않는다.
- `node scripts/verify-pqc.cjs --runtime --json`의 `runtime.checks.releaseSigning`은 합성 데이터로 런타임 기능을 시험한다. 배포 파일 검증은 위 명령으로 따로 진행한다. 출처 증명과 서명은 코드의 안전성이나 운영 환경의 규격 준수를 보증하지 않는다.
