#!/bin/sh
# Prints the container image's tags for a ref, one per line:
#   refs/heads/dev, refs/heads/stg      its name; none when origin's branch is past HEAD
#   refs/tags/vX.Y.Z-beta.N or -rc.N    X.Y.Z-beta.N or -rc.N; only on stg
#   refs/tags/vX.Y.Z                    X.Y.Z; X.Y and latest, unless a higher release has them; only on main
# Refuses (exit 1) another ref, a tag that isn't at HEAD, not on its branch on
# origin, or not the script's __version__. Reads only; needs the whole history.
# Usage: sh tools/oci-image/tags.sh REF
# Technologies: sh, github.
set -eu

die() { printf 'tags.sh: %s\n' "$*" >&2; exit 1; }

# highest PATTERN: the highest release tag that matches it; betas and candidates don't count.
highest() { git tag --list | grep -E "^v$1\$" | sort -V | tail -n 1; }

main() {
    [ $# = 1 ] || die "Usage: sh tools/oci-image/tags.sh REF"
    cd "$(dirname "$0")/../.."
    n='(0|[1-9][0-9]*)'
    case $1 in
        refs/heads/dev | refs/heads/stg)
            # An older commit's run, started again or late: the image is the newer one's.
            if [ "$(git rev-parse HEAD)" = "$(git rev-parse -q --verify "refs/remotes/origin/${1#refs/heads/}")" ]; then
                echo "${1#refs/heads/}"
            else
                echo "tags.sh: HEAD is not ${1#refs/heads/}'s newest commit: no image for it" >&2
            fi
            return ;;
        refs/tags/v*) tag=${1#refs/tags/} ;;
        *) die "No image for $1." ;;
    esac
    if printf '%s\n' "$tag" | grep -qE "^v$n\.$n\.$n\$"; then
        branch=main
    elif printf '%s\n' "$tag" | grep -qE "^v$n\.$n\.$n-(beta|rc)\.[1-9][0-9]*\$"; then
        branch=stg
    else
        die "$tag is not vX.Y.Z, vX.Y.Z-beta.N or vX.Y.Z-rc.N."
    fi
    at=$(git rev-parse -q --verify "refs/tags/$tag^{commit}") || die "No tag $tag."
    [ "$(git rev-parse HEAD)" = "$at" ] || die "HEAD is not at $tag."
    git merge-base --is-ancestor "$at" "refs/remotes/origin/$branch" || die "$tag is not on $branch."
    version=$(sed -n 's/^__version__ = "\([^"]*\)".*/\1/p' src/unifi_opnsense_sync.py)
    [ "v$version" = "$tag" ] || die "__version__ is $version, not ${tag#v}."

    echo "$version"
    [ "$branch" = main ] || return 0
    minor=${version%.*}
    if [ "$(highest "$minor\\.[0-9]+")" = "$tag" ]; then echo "$minor"; fi
    if [ "$(highest '[0-9]+\.[0-9]+\.[0-9]+')" = "$tag" ]; then echo latest; fi
}

main "$@"
