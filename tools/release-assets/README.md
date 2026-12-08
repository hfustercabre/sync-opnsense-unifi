# release-assets

`make.sh` collects the files a release ships (`install.sh`, the script, the
examples and the deploy files) into a new or empty folder, writes
`SHA256SUMS`, and prints the `gh` commands for draft, upload, publish. It
runs no `gh` itself.

```sh
sh tools/release-assets/make.sh /tmp/assets v0.1.0
```

Technologies: sh, github.
