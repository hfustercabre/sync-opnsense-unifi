# oci-image

`tags.sh` prints the container image's tags for a branch or tag, for CI's publish job. It refuses a candidate that
isn't on `stg`, a release that isn't on `main`, and a tag that isn't the script's `__version__`. It changes nothing.

```sh
sh tools/oci-image/tags.sh refs/tags/vX.Y.Z
```

The image itself: `deploy/oci/`. Technologies: sh, github.
