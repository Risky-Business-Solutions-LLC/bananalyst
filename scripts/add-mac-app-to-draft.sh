#!/usr/bin/env bash
# Adds the Mac app made by scripts/sign-macos.sh, and its checksum, to the draft release on GitHub.
# It publishes nothing. All steps of a release are in docs/RELEASING.md.
#
# Needs the GitHub command line tool (gh), signed in with an account that can edit releases.

set -euo pipefail

cd "$(dirname "$0")/.."
export GH_REPO="Risky-Business-Solutions-LLC/bananalyst"

VER="$(grep '^version =' Cargo.toml | head -n1 | cut -d'"' -f2)"
TAG="v${VER}"
DMG="Bananalyst-${VER}-macos-universal.dmg"

stop() {
  echo "Nothing was added to the draft: $1" >&2
  exit 1
}

[[ -f "dist/out/$DMG" ]] || stop "dist/out/$DMG is missing. Run scripts/sign-macos.sh first."
xcrun stapler validate "dist/out/$DMG" || stop "Apple has not checked this app. Run scripts/sign-macos.sh with NOTARY_PROFILE."
command -v gh >/dev/null || stop "the GitHub command line tool (gh) is not installed."

RELEASE="$(gh release view "$TAG" --json isDraft,targetCommitish --jq '"\(.isDraft) \(.targetCommitish)"')" ||
  stop "GitHub does not show this account a draft of $TAG."
[[ "$RELEASE" == true* ]] || stop "$TAG is already published."

# The Mac app needs the same code as the other files. Only documents and scripts may differ.
MADE_FROM="${RELEASE#true }"
git fetch --quiet origin
git diff --quiet "$MADE_FROM" HEAD -- . ':!*.md' ':!docs' ':!scripts' ':!.github' ||
  stop "its files were made from other code (commit $MADE_FROM). Start again with the Release workflow."

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bananalyst-draft.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT
cp "dist/out/$DMG" "$WORK_DIR/"
cd "$WORK_DIR"

gh release download "$TAG" --pattern SHA256SUMS.txt
{ grep -vF "$DMG" SHA256SUMS.txt || true; shasum -a 256 "$DMG"; } > sums
mv sums SHA256SUMS.txt

echo "==> Uploading $DMG and its checksum to the draft of $TAG"
gh release upload "$TAG" "$DMG" --clobber
gh release upload "$TAG" SHA256SUMS.txt --clobber

echo "==> Done. The Mac app is in the draft. Nothing has been published."
