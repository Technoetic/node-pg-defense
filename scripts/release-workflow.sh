#!/usr/bin/env bash
# This is only called from the reviewed main workflow, not from the release ZIP.
set -euo pipefail
die() { printf '%s\n' "$*" >&2; exit 1; }
repo=Technoetic/node-pg-defense
[[ ${GITHUB_REPOSITORY:-} == "$repo" && ${GITHUB_REF:-} == refs/heads/main ]] || die 'main workflow required'
[[ ${SOURCE_COMMIT:-} =~ ^[0-9a-f]{40}$ && ${BUNDLE_RUN:-} =~ ^[1-9][0-9]{0,15}$ ]] || die 'invalid source commit or run ID'
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
git merge-base --is-ancestor "$SOURCE_COMMIT" "$GITHUB_SHA" || die 'bundle source is not in trusted main ancestry'
version=$(git show "$SOURCE_COMMIT:package.json" | jq -er .version)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'invalid package version'
tag=v$version
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 2 'https://github.com/cli/cli/releases/download/v2.108.0/gh_2.108.0_linux_amd64.tar.gz' -o "$tmp/gh.tar.gz"
printf '%s  %s\n' 09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e "$tmp/gh.tar.gz" | sha256sum -c
tar -xzf "$tmp/gh.tar.gz" -C "$tmp" gh_2.108.0_linux_amd64/bin/gh
gh="$tmp/gh_2.108.0_linux_amd64/bin/gh"
"$gh" api "repos/$repo/actions/runs/$BUNDLE_RUN" |
  jq -e --arg sha "$SOURCE_COMMIT" --arg repo "$repo" '
    .head_sha==$sha and .head_branch=="main" and .head_repository.full_name==$repo and
    .path==".github/workflows/release.yml" and .event=="workflow_dispatch" and
    .status=="completed" and .conclusion=="success"' >/dev/null
"$gh" run download "$BUNDLE_RUN" --repo "$repo" --name node-pg-defense-release --dir "$tmp/bundle"
files=("node-pg-defense-$tag.zip" RELEASE.json SHA256SUMS.txt SHA256SUMS.txt.sig provenance.json release-key.pem release.tag tag-signing.pub)
test "$(find "$tmp/bundle" -mindepth 1 -maxdepth 1 | wc -l)" -eq 8
for file in "${files[@]}"; do
  [[ -f $tmp/bundle/$file && ! -L $tmp/bundle/$file ]] || die "invalid file: $file"
done
(cd "$tmp/bundle"; sha256sum -- "${files[@]}") > "$tmp/manifest"
manifest_sha=$(sha256sum "$tmp/manifest" | cut -d' ' -f1)
case ${1:-} in
  verify)
    for file in "${files[@]}"; do
      [[ $file == provenance.json ]] && continue
      "$gh" attestation verify "$tmp/bundle/$file" --bundle "$tmp/bundle/provenance.json" \
        --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
        --source-ref refs/heads/main --source-digest "$SOURCE_COMMIT" --deny-self-hosted-runners
    done
    key_sha=$(sha256sum "$tmp/bundle/release-key.pem" | cut -d' ' -f1)
    # Use the reviewed source verifier for that package version, not code from the artifact.
    mkdir "$tmp/source"
    git archive "$SOURCE_COMMIT" | tar -x -C "$tmp/source"
    env -u GH_TOKEN -u GITHUB_TOKEN node "$tmp/source/scripts/release.cjs" verify "$tmp/bundle" "$SOURCE_COMMIT" "$key_sha"
    object=$(git mktag < "$tmp/bundle/release.tag")
    test "$(git rev-parse "$object^{}")" = "$SOURCE_COMMIT"
    test "$(git cat-file tag "$object" | sed -n '3s/^tag //p')" = "$tag"
    git cat-file tag "$object" | cmp - "$tmp/bundle/release.tag"
    printf 'node-pg-defense %s\n' "$(cat "$tmp/bundle/tag-signing.pub")" > "$tmp/allowed"
    git -c gpg.ssh.allowedSignersFile="$tmp/allowed" verify-tag "$object"
    printf 'tag=%s\ntag_object=%s\nmanifest_sha=%s\nsource_commit=%s\nbundle_run=%s\n' \
      "$tag" "$object" "$manifest_sha" "$SOURCE_COMMIT" "$BUNDLE_RUN" >> "$GITHUB_OUTPUT"
    ;;
  publish)
    [[ $tag == "${TAG:-}" && $manifest_sha == "${EXPECTED_MANIFEST_SHA:-}" ]] || die 'bundle differs from preflight'
    object=$(git mktag < "$tmp/bundle/release.tag")
    test "$object" = "${TAG_OBJECT:-}"
    test "$(git rev-parse "$object^{}")" = "$SOURCE_COMMIT"
    git cat-file tag "$object" | cmp - "$tmp/bundle/release.tag"
    origin=$(git remote get-url origin)
    [[ $origin == "https://github.com/$repo" || $origin == "https://github.com/$repo.git" ]] || die 'unexpected origin'
    ref="refs/tags/$tag"
    remote=$(git ls-remote --refs origin "$ref")
    if [[ -z $remote ]]; then
      # Job-scoped repository token only; never save credentials or force a ref.
      git -c credential.helper= -c credential.helper="!$gh auth git-credential" push origin "$object:$ref"
    fi
    test "$(git ls-remote --refs origin "$ref" | cut -f1)" = "$object"
    test "$(git ls-remote origin "$ref^{}" | cut -f1)" = "$SOURCE_COMMIT"
    "$gh" api "repos/$repo/releases?per_page=100" --paginate --jq ".[] | select(.tag_name==\"$tag\")" > "$tmp/release.json"
    if [[ ! -s $tmp/release.json ]]; then
      git show "$SOURCE_COMMIT:docs/releases/$tag.md" > "$tmp/notes"
      "$gh" release create "$tag" --repo "$repo" --verify-tag --draft --title "Node PG Defense $tag" --notes-file "$tmp/notes"
      "$gh" api "repos/$repo/releases?per_page=100" --paginate --jq ".[] | select(.tag_name==\"$tag\")" > "$tmp/release.json"
    fi
    id=$(jq -er --arg tag "$tag" 'select(.tag_name==$tag and .prerelease==false) | .id' "$tmp/release.json")
    [[ $id =~ ^[0-9]+$ ]] || die 'release lookup was not unique'
    draft=$(jq -r .draft "$tmp/release.json")
    if [[ $draft == true ]]; then
      for file in "${files[@]}"; do
        if ! jq -e --arg name "$file" '.assets | any(.name==$name)' "$tmp/release.json" >/dev/null; then
          "$gh" release upload "$tag" "$tmp/bundle/$file" --repo "$repo"
        fi
      done
    fi
    "$gh" api "repos/$repo/releases/$id" > "$tmp/server.json"
    test "$(jq -r '.assets|length' "$tmp/server.json")" = 8
    for file in "${files[@]}"; do
      expected=$(sha256sum "$tmp/bundle/$file" | cut -d' ' -f1)
      jq -e --arg name "$file" --arg digest "sha256:$expected" \
        '.assets | any(.name==$name and .digest==$digest and .state=="uploaded")' "$tmp/server.json" >/dev/null
    done
    if [[ $draft == true ]]; then
      "$gh" release edit "$tag" --repo "$repo" --draft=false --latest
    fi
    curl --retry 2 -fsSL "https://api.github.com/repos/$repo/releases/tags/$tag" |
      jq -e --arg tag "$tag" --argjson id "$id" '.id==$id and .tag_name==$tag and .draft==false and .prerelease==false' >/dev/null
    mkdir "$tmp/public"
    for file in "${files[@]}"; do
      curl --retry 2 -fsSL "https://github.com/$repo/releases/download/$tag/$file" -o "$tmp/public/$file"
    done
    (cd "$tmp/public"; sha256sum --check "$tmp/manifest")
    printf 'Verified: https://github.com/%s/releases/tag/%s\n' "$repo" "$tag"
    ;;
  *) die 'expected verify or publish' ;;
esac
