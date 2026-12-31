#!/usr/bin/env bash
# The parts of .github/workflows/release.yml that are more than one command.
#   release.sh version   prints version=X.Y.Z from main.go; refuses a tag that does not
#                        name it, and warns when main was not given a new version
#   release.sh build     builds the image; a failed test's name becomes an annotation of the
#                        run, which everybody can read (the log needs a login)
#   release.sh notes     prints the release text
#   release.sh publish   creates the release (needs gh and GH_TOKEN)
#   release.sh image     pushes the small anchor's image to ghcr.io (needs docker and GH_TOKEN)
set -euo pipefail
cd "$(dirname "$0")/.."
src=$(sed -n 's/^var version = "\(.*\)"$/\1/p' main.go)
ref=${GITHUB_REF:-refs/heads/main}
tag=main-latest; case $ref in refs/tags/*) tag=${ref#refs/tags/} ;; esac
url=https://github.com/${GITHUB_REPOSITORY:-OWNER/REPO}
docs=$tag; [ $tag != main-latest ] || docs=main
owner=${GITHUB_REPOSITORY:-OWNER/REPO}; owner=${owner%%/*}
image=ghcr.io/${owner,,}/bgprouter-anchor

# tag_commit TAG: the commit it names, nothing when there is no such tag. An annotated tag has
# a second line for the commit.
tag_commit() { git ls-remote origin "refs/tags/$1" "refs/tags/$1^{}" | awk '{c = $1} END {if (c) print c}'; }
published() { [ "$(gh release view "$1" --json isDraft --jq .isDraft 2>/dev/null)" = false ]; }

# permanent TAG GH-OPTIONS...: the release TAG of this commit. Another run may make the same
# one at the same time, when main and the tag are pushed together: that is no error.
permanent() {
  local t=$1 at i; shift
  at=$(tag_commit "$t") || return 1
  if [ -n "$at" ] && [ "$at" != "$GITHUB_SHA" ]; then
    echo "::error::tag $t names commit $at, not $GITHUB_SHA" >&2; return 1
  fi
  if published "$t"; then echo "release $t of this commit exists already"; return 0; fi
  if [ -n "$at" ]; then set -- "$@" --verify-tag; else set -- "$@" --target "$GITHUB_SHA"; fi
  gh release create "$t" "${files[@]}" "$@" && return 0
  for i in 1 2 3 4 5 6 7 8 9 10; do
    if published "$t" && [ "$(tag_commit "$t")" = "$GITHUB_SHA" ]; then
      echo "another run made release $t of this commit"; return 0
    fi
    sleep "${RELEASE_WAIT:-15}" # it may still upload
  done
  return 1
}

case ${1:-} in
  version)
    if [ $tag != main-latest ] && [ "$tag" != "v$src" ] && [[ "$tag" != "v$src-"* ]]; then
      echo "::error::tag $tag does not match version $src in main.go: change main.go first" >&2; exit 1
    fi
    v=$src; [ $tag = main-latest ] || v=${tag#v}
    at=; [ $tag != main-latest ] || at=$(tag_commit "v$src" || true)
    if [ -n "$at" ] && [ "$at" != "${GITHUB_SHA:-}" ]; then
      echo "::warning::version $src is released already: raise it in main.go to release this change" >&2
    fi
    echo "version=$v" ;;
  build)
    log=$(mktemp)
    docker build -t bgplab-gorouter . 2>&1 | tee "$log" && exit 0
    # GitHub shows at most 10 annotations of a step; docker prints the end of the log twice
    sed -nE 's/^.*(--- FAIL: [^ ]+|panic: .*)/\1/p' "$log" | awk '!seen[$0]++' | head -n 10 | sed 's/^/::error::/'
    exit 1 ;;
  notes)
    if [ $tag = main-latest ]; then
      echo "The newest \`main\`, replaced at every change. For a version that stays, use a numbered release."
    else
      echo "bgprouter ${tag#v}."
    fi
    cat <<T

Version \`$VERSION\`. Before publishing, it was installed from the ISO on BIOS and UEFI virtual machines, booted and upgraded.

**Upgrade a router** (read [what changes for existing configurations]($url/blob/$docs/docs/upgrades.md#configuration-behaviour-changes) first):

\`\`\`
install $url/releases/download/$tag/bgprouter.upg
reload
\`\`\`

**New installation:** write \`bgprouter.iso\` to a USB stick or attach it as a DVD ([guide]($url/blob/$docs/docs/vm.md#install-on-hardware)). Change the default passwords.

**Only an anchor for a WireGuard mesh** on a small server: \`bgprouter-linux-amd64\` or \`bgprouter-linux-arm64\` with \`bgprouter-anchor.service\`$([ $tag = main-latest ] || echo ", or the image \`$image:$VERSION\`") ([guide]($url/blob/$docs/docs/wg-anchor.md)).

SHA-256:

\`\`\`
$(cat vm/out/bgprouter.iso.sha256 vm/out/bgprouter.upg.sha256 anchor/out/bgprouter-linux-amd64.sha256 anchor/out/bgprouter-linux-arm64.sha256)
\`\`\`
T
    ;;
  publish)
    (cd vm/out && sha256sum -c bgprouter.iso.sha256 bgprouter.upg.sha256)
    (cd anchor/out && sha256sum -c bgprouter-linux-amd64.sha256 bgprouter-linux-arm64.sha256)
    notes=$(mktemp); bash "$0" notes > "$notes"
    files=(vm/out/bgprouter.iso vm/out/bgprouter.iso.sha256 vm/out/bgprouter.upg vm/out/bgprouter.upg.sha256
      anchor/out/bgprouter-linux-amd64 anchor/out/bgprouter-linux-amd64.sha256
      anchor/out/bgprouter-linux-arm64 anchor/out/bgprouter-linux-arm64.sha256 anchor/out/bgprouter-anchor.service)
    opts=(--notes-file "$notes")
    if [ $tag = main-latest ]; then
      # a version not released before gets its permanent release; the tag is made with it. A
      # tag on another commit is that commit's: these files are not what it names.
      at=$(tag_commit "v$src")
      if [ -z "$at" ] || [ "$at" = "$GITHUB_SHA" ]; then
        n2=$(mktemp); GITHUB_REF=refs/tags/v$src bash "$0" notes > "$n2"
        permanent "v$src" --notes-file "$n2" --title "bgprouter $src"
      else
        echo "::warning::tag v$src names commit $at: this commit gets no release of its own, raise the version in main.go" >&2
      fi
      opts+=(--prerelease --latest=false --title "main ($VERSION)" --target "$GITHUB_SHA")
      if gh release view $tag >/dev/null 2>&1; then gh release delete $tag --yes --cleanup-tag; fi
      # gh keeps the release a draft until every file is up
      gh release create "$tag" "${files[@]}" "${opts[@]}"
    else
      opts+=(--title "bgprouter ${tag#v}")
      case $tag in *-*) opts+=(--prerelease) ;; esac # v0.4.0-rc1
      permanent "$tag" "${opts[@]}"
    fi ;;
  image)
    v=v$src; [ $tag = main-latest ] || v=$tag
    if [ "$(tag_commit "$v")" != "$GITHUB_SHA" ]; then
      echo "this commit is not the release $v: no image"; exit 0
    fi
    (cd anchor/out && sha256sum -c bgprouter-linux-amd64.sha256 bgprouter-linux-arm64.sha256)
    tags=(-t "$image:${v#v}")
    # "latest" is the highest numbered release, also when an old run is repeated
    newest=$(git ls-remote --tags origin 'v*' | sed -nE 's|.*refs/tags/(v[0-9]+\.[0-9]+\.[0-9]+)$|\1|p' | sort -V | tail -n 1)
    [ "$newest" != "$v" ] || tags+=(-t "$image:latest")
    echo "$GH_TOKEN" | docker login ghcr.io -u "${GITHUB_ACTOR:-github}" --password-stdin
    docker buildx create --use >/dev/null
    docker buildx build --platform linux/amd64,linux/arm64 --provenance=false --push -f anchor/Dockerfile \
      --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" --label "org.opencontainers.image.version=${v#v}" \
      --label "org.opencontainers.image.revision=$GITHUB_SHA" "${tags[@]}" anchor/out ;;
  *) echo "usage: release.sh version|build|notes|publish|image" >&2; exit 2 ;;
esac
