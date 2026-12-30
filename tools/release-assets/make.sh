#!/bin/sh
# Collects the release assets from this repository into OUT (a new or empty
# folder), writes OUT/SHA256SUMS, and prints the gh commands that publish
# them as a draft first (it runs none). With a tag, it refuses unless the
# tree is clean, HEAD is at the tag and __version__ is the tag without "v".
# Usage: sh tools/release-assets/make.sh OUT [vX.Y.Z]
# Technologies: sh, github.
set -eu

die() { printf 'make.sh: %s\n' "$*" >&2; exit 1; }

main() {
    unset CDPATH                        # else cd may go to one of its folders, and print it
    if [ $# -lt 1 ] || [ $# -gt 2 ]; then die "Usage: sh tools/release-assets/make.sh OUT [vX.Y.Z]"; fi
    out=${1%/}
    tag=${2:-vX.Y.Z}
    repo=$(cd "$(dirname "$0")/../.." && pwd)
    if [ -e "$out" ] && [ ! -d "$out" ]; then die "$out is not a folder."; fi
    if [ -d "$out" ] && [ -n "$(ls -A "$out")" ]; then die "$out is not empty."; fi

    set -- \
        deploy/install.sh \
        src/unifi_opnsense_sync.py \
        config.example.toml \
        deploy/sync.env.example \
        deploy/lxc/unifi-opnsense-sync.service \
        deploy/lxc/unifi-opnsense-sync.timer \
        deploy/docker/compose.yaml \
        deploy/opnsense/actions_unifisync.conf \
        deploy/opnsense/run.sh \
        deploy/opnsense/unifisync.inc
    for src in "$@"; do
        [ -f "$repo/$src" ] || die "Missing: $src"
    done
    if [ "$tag" != vX.Y.Z ]; then
        dirty=$(git -C "$repo" status --porcelain) || die "$repo is not a git checkout."
        [ -z "$dirty" ] || die "Uncommitted changes (git status)."
        at=$(git -C "$repo" rev-parse -q --verify "refs/tags/$tag^{commit}") || die "No tag $tag."
        [ "$(git -C "$repo" rev-parse HEAD)" = "$at" ] || die "HEAD is not at $tag."
        version=$(sed -n 's/^__version__ = "\([^"]*\)".*/\1/p' "$repo/src/unifi_opnsense_sync.py")
        [ "v$version" = "$tag" ] || die "__version__ is $version, not ${tag#v}."
    fi

    mkdir -p "$out"
    names=
    for src in "$@"; do
        name=${src##*/}
        cp "$repo/$src" "$out/$name"
        chmod 0644 "$out/$name"
        names="$names $name"
    done
    if command -v sha256sum >/dev/null 2>&1; then sum="sha256sum"
    else sum="shasum -a 256"
    fi
    # shellcheck disable=SC2086 # sum and names: several words
    (cd "$out" && $sum $names > SHA256SUMS)

    cat <<END
Assets in $out. To publish (the tag pushed first):
  gh release create $tag --verify-tag --draft --title $tag --notes "..."
  gh release upload $tag $out/*
  gh release edit $tag --draft=false
END
}

main "$@"
