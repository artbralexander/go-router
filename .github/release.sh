#!/usr/bin/env bash
# The parts of .github/workflows/release.yml that are more than one command.
#   release.sh version   prints version=... for this commit; refuses a tag that does not
#                        name the version in main.go
#   release.sh notes     prints the release text
#   release.sh publish   creates the release (needs gh and GH_TOKEN)
set -euo pipefail
cd "$(dirname "$0")/.."
src=$(sed -n 's/^var version = "\(.*\)"$/\1/p' main.go)
ref=${GITHUB_REF:-refs/heads/main}
tag=main-latest; case $ref in refs/tags/*) tag=${ref#refs/tags/} ;; esac
url=https://github.com/${GITHUB_REPOSITORY:-OWNER/REPO}
case ${1:-} in
  version)
    if [ $tag != main-latest ] && [ "$tag" != "v$src" ] && [[ "$tag" != "v$src-"* ]]; then
      echo "::error::tag $tag does not match version $src in main.go: change main.go first" >&2; exit 1
    fi
    echo "version=$src-$(git rev-parse --short=7 HEAD)-$(date -u +%Y%m%d%H%M)" ;;
  notes)
    if [ $tag = main-latest ]; then
      echo "Automatic build of the newest \`main\`, replaced at every change. For a version that stays, use a numbered release."
    else
      echo "bgprouter ${tag#v}."
    fi
    cat <<T

Version \`$VERSION\`, commit ${GITHUB_SHA:-HEAD}. Before publishing, it was installed from the ISO on BIOS and UEFI virtual machines, booted and upgraded.

**Upgrade a router** (read [what changes for existing configurations]($url/blob/${GITHUB_SHA:-main}/docs/upgrades.md#configuration-behaviour-changes) first):

\`\`\`
install $url/releases/download/$tag/bgprouter.upg
reload
\`\`\`

**New installation:** write \`bgprouter.iso\` to a USB stick or attach it as a DVD ([guide]($url/blob/${GITHUB_SHA:-main}/docs/vm.md#install-on-hardware)). Change the default passwords.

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
