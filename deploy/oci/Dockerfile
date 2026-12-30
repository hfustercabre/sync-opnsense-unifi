# The container image: the official Python image, the script, its start script and its web page.
# CI builds and publishes it (.github/workflows/ci.yml); no RUN here, so that it
# builds for another processor without emulation.
# By hand, from the repository's folder: docker build -f deploy/oci/Dockerfile .
# Technologies: docker.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

LABEL org.opencontainers.image.title="unifi-opnsense-sync" \
      org.opencontainers.image.description="Keeps OPNsense and a UniFi Network server in step" \
      org.opencontainers.image.source="https://github.com/hfustercabre/sync-opnsense-unifi" \
      org.opencontainers.image.licenses="GPL-3.0-only"

ENV PYTHONUNBUFFERED=1

# The mode is the folder's too: without x nobody could open it.
COPY --chmod=0755 src/unifi_opnsense_sync.py deploy/oci/entrypoint.sh src/panel/panel.py src/panel/panel.html src/panel/panel.svg /app/

# nobody, by number: some platforms can't look a name up. WORKDIR after it: the folder is its.
USER 65534:65534
WORKDIR /config
VOLUME /config
EXPOSE 8443

STOPSIGNAL SIGTERM
ENTRYPOINT ["/app/entrypoint.sh"]
