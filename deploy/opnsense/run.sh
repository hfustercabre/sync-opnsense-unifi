#!/bin/sh
# Runs unifi-opnsense-sync on OPNsense, with the secrets and SYNC_ARGS from
# sync.env, and sends its output to the system log (tag unifi-opnsense-sync).
# Started by the configd action in actions_unifisync.conf (cron or configctl).
# Exits with the sync's status (0 done, 1 error, 2 safety stop); 0 when
# skipped because the last run is still going.
set -eu

DIR=/usr/local/etc/unifi-opnsense-sync
PY=/usr/local/bin/python3

# sync.env is read by the script's own reader, as --check reads it, never
# sourced as shell. If it can't be read, the run below says why.
args=$("$PY" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1])
from unifi_opnsense_sync import read_env_file
print(read_env_file(sys.argv[2]).get("SYNC_ARGS", ""))' "$DIR" "$DIR/sync.env" 2>/dev/null) || args=

# SYNC_ARGS holds zero or more options, split on whitespace as systemd and
# Compose do; set -f: no file name expansion. The sync's status comes back
# through fd 3, since a pipeline's status is logger's. lockf: one run at a
# time (75: the lock is held).
set -f
exec 4>&1
# shellcheck disable=SC2086
status=$({ { rc=0
    /usr/bin/lockf -s -t 0 /var/run/unifi-opnsense-sync.lock \
        "$PY" "$DIR/unifi_opnsense_sync.py" -c "$DIR/config.toml" --env-file "$DIR/sync.env" $args 2>&1 3>&- || rc=$?
    if [ "$rc" = 75 ]; then echo "skipped: the last run is still going"; rc=0; fi
    echo "$rc" >&3
} | /usr/bin/logger -t unifi-opnsense-sync >&4 3>&-; } 3>&1) || :   # a logger failure: still the sync's
exit "${status:-1}"                                                     # empty: killed before it said
