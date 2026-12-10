#!/usr/bin/env bash
# Local equivalent of the release checks (docs/QUALITY.md, "Releasing"): the version, then two
# builds of HEAD in clean temporary directories whose SHA-256 sums must be identical.
#
# Usage: scripts/check-release.sh [TAG]
#   TAG  optional, e.g. v0.1.0: must equal "v" + glasshand.__version__.
# Needs: git, tar, sha256sum and uv. Offline once the build backend is in the uv cache
# (run `uv sync` first). Builds the committed state (HEAD); uncommitted changes are ignored.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

version="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' src/glasshand/__init__.py)"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "check-release: version '$version' is not MAJOR.MINOR.PATCH" >&2
    exit 1
fi
if [[ $# -ge 1 && "$1" != "v$version" ]]; then
    echo "check-release: tag '$1' does not match version 'v$version'" >&2
    exit 1
fi
if [[ -n "$(git status --porcelain)" ]]; then
    echo "check-release: warning: uncommitted changes are not part of the build" >&2
fi

# The commit date makes the timestamps inside the archives deterministic.
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for name in a b; do
    mkdir "$work/src-$name"
    git archive HEAD | tar -x -C "$work/src-$name"
    # Different directory names also prove that the build does not depend on its path.
    (cd "$work/src-$name" && uv build --quiet --out-dir "$work/dist-$name")
    (cd "$work/dist-$name" && sha256sum -- * >"$work/sums-$name")
done

echo "version $version, SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH"
echo "build a:"
sed 's/^/  /' "$work/sums-a"
echo "build b:"
sed 's/^/  /' "$work/sums-b"
if ! cmp -s "$work/sums-a" "$work/sums-b"; then
    echo "check-release: FAILED: the two builds differ" >&2
    exit 1
fi
echo "OK: both builds are byte-identical"
