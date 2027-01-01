#!/bin/sh
# Refuses (exit 1) a commit that never passed the full check on GitHub, which
# a version's tag doesn't run again: on main or stg can also be commits that
# only got dev's quick one. The names are ci.yml's jobs. Reads only.
# Usage: GITHUB_REPOSITORY=OWNER/REPO sh tools/oci-image/checked.sh COMMIT
# Needs gh, signed in (GH_TOKEN). Technologies: sh, github.
set -eu

die() { printf 'checked.sh: %s\n' "$*" >&2; exit 1; }

main() {
    [ $# = 1 ] || die "Usage: sh tools/oci-image/checked.sh COMMIT"
    case $1 in "" | *[!0-9a-f]*) die "Usage: sh tools/oci-image/checked.sh COMMIT" ;; esac
    # A check started again counts as it ended last. Later runs on the commit skip these checks: a pass still counts.
    passed=$(gh api --paginate "repos/$GITHUB_REPOSITORY/commits/$1/check-runs?per_page=100" --jq \
        '.check_runs[] | select(.conclusion == "success" and .app.slug == "github-actions") | .name') ||
        die "GitHub didn't say which checks $1 passed."
    for name in "Test, lint (Python 3.11)" "Test, lint (Python 3.15)" "Container image"; do
        printf '%s\n' "$passed" | grep -qxF "$name" ||
            die "$1 has not passed \"$name\", or longer ago than GitHub keeps checks: no image for it." \
                "Tag a commit that went into stg, or a hotfix that went into main."
    done
}

main "$@"
