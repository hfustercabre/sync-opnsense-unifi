# release-assets

`make.sh` collects the files a release ships (`install.sh`, the script, the
examples and the deploy files) into a new or empty folder, writes
`SHA256SUMS`, and prints the `gh` commands for draft, upload, publish. It
runs no `gh` itself. Given a tag, it refuses unless the tree is clean,
`HEAD` is at the tag and the script's `__version__` is the tag without its
`v`; without one, it packs the working tree (for tests).

```sh
sh tools/release-assets/make.sh /tmp/assets v0.1.0
```

Technologies: sh, github.
