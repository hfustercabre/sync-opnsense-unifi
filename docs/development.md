# Development

[← README](../README.md)

| Folder | What's in it |
|---|---|
| `src/` | the sync, `unifi_opnsense_sync.py`, and the container image's panel in `panel/` |
| `deploy/` | the installer, and the files for LXC, Docker, OPNsense and the container image |
| `docs/` | these pages |
| `tests/` | the tests |
| `tools/` | scripts that make the release files and the image's tags |

## Tests

From the repository's folder:

```sh
python3 -m unittest discover -v -s tests
```

They check the planning logic and do full runs against fake OPNsense, UniFi (UniFi OS with an API key, UniFi OS with a
password, self-hosted) and alert servers. For a single file, add `-p test_sync.py`.

| File | What it tests | Needs |
|---|---|---|
| `test_sync.py` | the sync | |
| `test_install.py` | the installer, under `sh` and `dash`, against a fake GitHub and into a temporary folder | |
| `test_image.py` | the container image's start script, and the image itself when `UNIFISYNC_TEST_IMAGE` names one (its first lines say how) | `jq` |
| `test_panel.py` | the panel, against the fake servers | `openssl`; `node` for the page's own script (`test_panel.js`) |
| `test_properties.py` | the name and MAC address helpers, with generated input; skipped without Hypothesis | [Hypothesis](https://hypothesis.readthedocs.io/) |

[uv](https://docs.astral.sh/uv/) can fetch Hypothesis just for the run, at the version CI uses:

```sh
uv run --no-project --with "$(grep -o '^hypothesis==[0-9.]*' tests/requirements-ci.txt)" \
    python3 -m unittest discover -v -s tests -p test_properties.py
```
