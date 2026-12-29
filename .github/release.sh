#!/usr/bin/env bash
# The parts of .github/workflows/release.yml that are more than one command.
#   release.sh version   prints version=X.Y.Z from main.go; refuses a tag that does not
#                        name it, and warns when main was not given a new version
#   release.sh notes     prints the release text
#   release.sh publish   creates the release (needs gh and GH_TOKEN)
set -euo pipefail
cd "$(dirname "$0")/.."
src=$(sed -n 's/^var version = "\(.*\)"$/\1/p' main.go)
ref=${GITHUB_REF:-refs/heads/main}
tag=main-latest; case $ref in refs/tags/*) tag=${ref#refs/tags/} ;; esac
url=https://github.com/${GITHUB_REPOSITORY:-OWNER/REPO}
docs=$tag; [ $tag != main-latest ] || docs=main
case ${1:-} in
  version)
    if [ $tag != main-latest ] && [ "$tag" != "v$src" ] && [[ "$tag" != "v$src-"* ]]; then
      echo "::error::tag $tag does not match version $src in main.go: change main.go first" >&2; exit 1
    fi
    v=$src; [ $tag = main-latest ] || v=${tag#v}
    if [ $tag = main-latest ] && git ls-remote --exit-code --tags origin "refs/tags/v$src" >/dev/null 2>&1; then
      echo "::warning::version $src is released already: raise it in main.go to release this change" >&2
    fi
    echo "version=$v" ;;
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

SHA-256:

\`\`\`
$(cat vm/out/bgprouter.iso.sha256 vm/out/bgprouter.upg.sha256)
\`\`\`
T
    ;;
  publish)
    (cd vm/out && sha256sum -c bgprouter.iso.sha256 bgprouter.upg.sha256)
    notes=$(mktemp); bash "$0" notes > "$notes"
    files=(vm/out/bgprouter.iso vm/out/bgprouter.iso.sha256 vm/out/bgprouter.upg vm/out/bgprouter.upg.sha256)
    opts=(--notes-file "$notes")
    if [ $tag = main-latest ]; then
      # a version not released before gets its permanent release; the tag is made with it
      if ! gh release view "v$src" >/dev/null 2>&1; then
        n2=$(mktemp); GITHUB_REF=refs/tags/v$src bash "$0" notes > "$n2"
        gh release create "v$src" "${files[@]}" --notes-file "$n2" --title "bgprouter $src" --target "$GITHUB_SHA"
      fi
      opts+=(--prerelease --latest=false --title "main ($VERSION)" --target "$GITHUB_SHA")
      if gh release view $tag >/dev/null 2>&1; then gh release delete $tag --yes --cleanup-tag; fi
    else
      opts+=(--verify-tag --title "bgprouter ${tag#v}")
      case $tag in *-*) opts+=(--prerelease) ;; esac # v0.4.0-rc1
    fi
    # gh keeps the release a draft until every file is up
    gh release create "$tag" "${files[@]}" "${opts[@]}" ;;
  *) echo "usage: release.sh version|notes|publish" >&2; exit 2 ;;
esac
