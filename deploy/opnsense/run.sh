#!/bin/sh
# Runs unifi-opnsense-sync on OPNsense, with the secrets and SYNC_ARGS from
# sync.env, and sends its output to the system log (tag unifi-opnsense-sync).
# Started by the configd action in actions_unifisync.conf (cron or configctl).
set -eu

DIR=/usr/local/etc/unifi-opnsense-sync

set -a
. "$DIR/sync.env"
set +a

# shellcheck disable=SC2086 # SYNC_ARGS holds zero or more options
/usr/local/bin/python3 "$DIR/unifi_opnsense_sync.py" -c "$DIR/config.toml" ${SYNC_ARGS:-} 2>&1 \
    | /usr/bin/logger -t unifi-opnsense-sync
