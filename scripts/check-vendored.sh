#!/bin/sh
# Prove that the vendored twin of the checked out commit builds tuta-helper
# offline from its Cargo.lock:
#
#   scripts/check-vendored.sh
#
# It vendors HEAD with vendor.sh under a temporary tag, exports that tree
# without any git metadata or submodules, fetches what Cargo.lock lists and
# builds with the network off. Needs submodules initialised, as vendor.sh does,
# and a git identity. Uncommitted changes are not part of the build.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
tag=check-vendored-$$
work=$(mktemp -d)
cleanup() {
    git -C "$here" tag -d "$tag" "$tag-vendored" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT INT TERM

git -C "$here" tag --no-sign "$tag" HEAD
sh "$here/scripts/vendor.sh" "$tag"
git -C "$here" archive --output="$work/source.tar" "$tag-vendored"
mkdir "$work/source"
tar -xf "$work/source.tar" -C "$work/source"
cd "$work/source"
cargo fetch --locked
cargo build --release --locked --offline -p tuta-helper
