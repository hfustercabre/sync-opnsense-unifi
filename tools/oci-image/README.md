# oci-image

`tags.sh` prints the container image's tags for a branch or tag, for CI's publish job. It refuses a candidate that
isn't on `stg`, a release that isn't on `main`, and a tag that isn't the script's `__version__`. It changes nothing.

```sh
sh tools/oci-image/tags.sh refs/tags/vX.Y.Z
```

`checked.sh` refuses a commit that never passed the full check on GitHub: a version's tag doesn't run it again. It needs
`gh`, signed in, and changes nothing.

```sh
GITHUB_REPOSITORY=OWNER/REPO sh tools/oci-image/checked.sh COMMIT
```

The image itself: `deploy/oci/`; its panel: `src/panel/`. Technologies: sh, github.
