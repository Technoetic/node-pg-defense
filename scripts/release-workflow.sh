#!/usr/bin/env bash
# This is only called from the reviewed main workflow, not from the release ZIP.
set -euo pipefail
die() { printf '%s\n' "$*" >&2; exit 1; }
# GitHub refuses some requests for a while, and the address of a new release can answer 404 for some seconds.
# So a request that only reads is made up to five times, and only the output of the try that worked is passed on.
# Never use this for a write: it may have been made although the answer was lost. A new attempt of the job sees that.
try_read() {
  local pause
  for pause in 5 15 60 120 ''; do
    if "$@" > "$tmp/answer"; then
      cat "$tmp/answer"
      return
    fi
    [[ -n $pause ]] || return 1
    printf 'GitHub did not answer this read. Trying again in %s seconds.\n' "$pause" >&2
    waited=yes
    sleep "$pause"
  done
}
fetch_bundle() {
  rm -rf "$tmp/bundle"
  "$gh" run download "$BUNDLE_RUN" --repo "$repo" --name node-pg-defense-release --dir "$tmp/bundle"
}
# A run that is started again keeps its commit. Main may have gone on to another version since, or back and then again
# to this number with other code. So every later change of the file has to keep the version. That can also happen while
# try_read waits, so this comes right before each write that cannot be taken back.
main_stayed() {
  local later id
  [[ ${AFTER_MERGE:-} == true ]] || return 0
  try_read git fetch -q origin refs/heads/main || die 'main could not be read'
  git merge-base --is-ancestor "$SOURCE_COMMIT" FETCH_HEAD || die 'the release commit is no longer in main'
  later=$(git rev-list --first-parent "$SOURCE_COMMIT..FETCH_HEAD" -- package.json) || die 'main could not be read'
  for id in FETCH_HEAD $later; do
    [[ $(git show "$id:package.json" | jq -er .version) == "$version" ]] || die "main did not stay at $version"
  done
}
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
try_read curl -fsSL 'https://github.com/cli/cli/releases/download/v2.108.0/gh_2.108.0_linux_amd64.tar.gz' -o "$tmp/gh.tar.gz"
printf '%s  %s\n' 09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e "$tmp/gh.tar.gz" | sha256sum -c
tar -xzf "$tmp/gh.tar.gz" -C "$tmp" gh_2.108.0_linux_amd64/bin/gh
gh="$tmp/gh_2.108.0_linux_amd64/bin/gh"
try_read "$gh" api "repos/$repo/actions/runs/$BUNDLE_RUN" |
  jq -e --arg sha "$SOURCE_COMMIT" --arg repo "$repo" '
    .head_sha==$sha and .head_branch=="main" and .head_repository.full_name==$repo and
    .path==".github/workflows/release.yml" and (.event=="workflow_dispatch" or .event=="push") and
    .status=="completed" and .conclusion=="success"' >/dev/null
try_read fetch_bundle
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
      # This also reads its trust roots from the network.
      try_read "$gh" attestation verify "$tmp/bundle/$file" --bundle "$tmp/bundle/provenance.json" \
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
    [[ -z ${RESUME_RELEASE_ID:-} || $RESUME_RELEASE_ID =~ ^[1-9][0-9]{0,15}$ ]] || die 'invalid resume release ID'
    git show "$SOURCE_COMMIT:docs/releases/$tag.md" > "$tmp/notes"
    main_stayed
    remote=$(try_read git ls-remote --refs origin "$ref")
    api="repos/$repo/releases"
    # One signed-in list holds the public releases and the drafts. It comes whole or not at all, so a refusal cannot
    # look like a missing release. Without a sign-in GitHub allows few requests, shared by all on the same address.
    try_read "$gh" api --paginate "$api?per_page=100" > "$tmp/releases.json"
    jq -s --arg tag "$tag" 'if length>0 and all(type=="array") then [.[][] | select(.tag_name==$tag)] else error("no list of releases") end' \
      "$tmp/releases.json" > "$tmp/found.json"
    if jq -e 'any(.draft==false)' "$tmp/found.json" >/dev/null; then
      jq 'map(select(.draft==false)) | .[0]' "$tmp/found.json" > "$tmp/release.json"
    elif [[ -n ${RESUME_RELEASE_ID:-} ]]; then
      try_read "$gh" api "$api/$RESUME_RELEASE_ID" > "$tmp/release.json"
    elif [[ ${AFTER_MERGE:-} == true ]]; then
      # An earlier attempt of this run may have stopped between the tag and publishing. Go on with its draft only.
      if [[ $(jq length "$tmp/found.json") != 0 ]]; then
        jq -e --arg commit "$SOURCE_COMMIT" --arg remote "${remote%%$'\t'*}" --arg object "$object" --rawfile notes "$tmp/notes" '
          length==1 and $remote==$object and (.[0] | .draft and .author.login=="github-actions[bot]" and
          .target_commitish==$commit and (.body|sub("\\s+$";""))==($notes|sub("\\s+$";"")))' "$tmp/found.json" >/dev/null ||
          die 'a draft for this tag was not made by this run; inspect it before resuming by release ID'
        # An upload that broke off leaves a file that is not complete and keeps its name.
        for asset in $(jq -r '.[0].assets[] | select(.state!="uploaded") | .id' "$tmp/found.json"); do
          "$gh" api --method DELETE "$api/assets/$asset"
        done
        jq '.[0] | .assets|=map(select(.state=="uploaded"))' "$tmp/found.json" > "$tmp/release.json"
      fi
    elif [[ -n $remote ]]; then
      die 'tag already exists without a public release; inspect its draft before resuming by release ID'
    fi
    if [[ -z $remote ]]; then
      [[ ! -e $tmp/release.json ]] || die 'release already exists without its tag'
      main_stayed
      # Job-scoped repository token only; never save credentials or force a ref.
      git -c credential.helper= -c credential.helper="!$gh auth git-credential" push origin "$object:$ref"
    fi
    test "$(try_read git ls-remote --refs origin "$ref" | cut -f1)" = "$object"
    test "$(try_read git ls-remote origin "$ref^{}" | cut -f1)" = "$SOURCE_COMMIT"
    if [[ ! -e $tmp/release.json ]]; then
      # Preserve the REST creation response: tag-based endpoints only return published releases.
      "$gh" api --method POST "$api" \
        -f tag_name="$tag" -f target_commitish="$SOURCE_COMMIT" -f name="Node PG Defense $tag" \
        -F body=@"$tmp/notes" -F draft=true -F prerelease=false > "$tmp/release.json"
    fi
    id=$(jq -er '.id | numbers | tostring' "$tmp/release.json")
    [[ $id =~ ^[1-9][0-9]{0,15}$ && ( -z ${RESUME_RELEASE_ID:-} || $id == "$RESUME_RELEASE_ID" ) ]] || die 'unexpected release ID'
    printf 'Release ID for recovery: %s\n' "$id"
    printf 'Release ID for recovery: %s\n' "$id" >> "$GITHUB_STEP_SUMMARY"
    jq -e --arg tag "$tag" '(.tag_name==$tag) and (.prerelease==false) and (.draft|type=="boolean")' "$tmp/release.json" >/dev/null
    draft=$(jq -r .draft "$tmp/release.json")
    if [[ $draft == true ]]; then
      upload="https://uploads.github.com/repos/$repo/releases/$id/assets"
      jq -e --arg expected "$upload{?name,label}" '.upload_url==$expected' "$tmp/release.json" >/dev/null
      for file in "${files[@]}"; do
        if ! jq -e --arg name "$file" '.assets | any(.name==$name)' "$tmp/release.json" >/dev/null; then
          "$gh" api --method POST -H 'Content-Type: application/octet-stream' \
            --input "$tmp/bundle/$file" "$upload?name=$file" |
            jq -e --arg name "$file" '.name==$name and .state=="uploaded"' >/dev/null
        fi
      done
    fi
    # Each of the two looks may wait while the other goes out of date. So both are made again until neither had to wait.
    waited=yes
    while [[ $waited == yes ]]; do
      waited=no
      main_stayed
      try_read "$gh" api "$api/$id" > "$tmp/server.json"
      jq -e --arg tag "$tag" --argjson id "$id" --argjson draft "$draft" \
        '.id==$id and .tag_name==$tag and .draft==$draft and .prerelease==false and (.assets|length)==8' "$tmp/server.json" >/dev/null
      for file in "${files[@]}"; do
        expected=$(sha256sum "$tmp/bundle/$file" | cut -d' ' -f1)
        jq -e --arg name "$file" --arg digest "sha256:$expected" \
          '.assets | any(.name==$name and .digest==$digest and .state=="uploaded")' "$tmp/server.json" >/dev/null
      done
    done
    if [[ $draft == true ]]; then
      "$gh" api --method PATCH "$api/$id" -F draft=false -f make_latest=true |
        jq -e --arg tag "$tag" --argjson id "$id" '.id==$id and .tag_name==$tag and .draft==false and .prerelease==false' >/dev/null
    fi
    try_read "$gh" api "$api/tags/$tag" |
      jq -e --arg tag "$tag" --argjson id "$id" '.id==$id and .tag_name==$tag and .draft==false and .prerelease==false' >/dev/null
    # Without a sign-in on purpose: this shows that everyone can fetch the release, and a draft would answer 404.
    mkdir "$tmp/public"
    for file in "${files[@]}"; do
      try_read curl -fsSL "https://github.com/$repo/releases/download/$tag/$file" -o "$tmp/public/$file"
    done
    (cd "$tmp/public"; sha256sum --check "$tmp/manifest")
    printf 'Verified: https://github.com/%s/releases/tag/%s\n' "$repo" "$tag"
    ;;
  *) die 'expected verify or publish' ;;
esac
