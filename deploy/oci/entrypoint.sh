#!/bin/sh
# Start of the container image: runs the sync, waits SYNC_INTERVAL seconds
# (default 600), and repeats. With arguments (--check, --setup, --only names):
# one run with these instead, also in a container that is running.
# /config holds config.toml and sync.env, read again for each run; a variable
# set on the container wins over its line in sync.env.
# panel.py, the web page, does the runs while it is wanted (its first lines say when).
# Technologies: sh, docker.
set -f                                  # SYNC_ARGS isn't matched against file names
PATH=${PATH:+$PATH:}/usr/local/bin:/usr/bin:/bin     # a command run in the container can bring the host's
export PATH

APP=${UNIFISYNC_ROOT:-}/app             # UNIFISYNC_ROOT: another root, for the tests
DIR=${UNIFISYNC_ROOT:-}/config
SCRIPT=$APP/unifi_opnsense_sync.py

# setting KEY: its value, by the script's own reader of sync.env, never sourced
# as shell. Empty when the file can't be read: the run says why.
setting() {
    python -I -B -c 'import os, sys; sys.path.insert(0, sys.argv[1])
from unifi_opnsense_sync import load_env_file
if os.path.exists(sys.argv[2]): load_env_file(sys.argv[2])
print(os.environ.get(sys.argv[3], ""))' "$APP" "$DIR/sync.env" "$1" 2>/dev/null
}

setup() {
    set -- python "$SCRIPT" -c "$DIR/config.toml" --env-file "$DIR/sync.env" "$@"
    # As root (some hosts' consoles): it writes as the runs' user, who has to read the files.
    if [ "$(id -u)" = 0 ]; then
        set -- setpriv --reuid=65534 --regid=65534 --clear-groups "$@"
        "$1" "$2" "$3" "$4" test -w "$DIR" || chown 65534:65534 "$DIR"
    fi
    rc=0
    UNIFISYNC_INSTALLER=1 "$@" || rc=$?     # it leaves the next steps to us
    if [ "$rc" != 0 ]; then
        # It can end with "the runs are not started", which is the installer's: here they go on.
        if [ "$rc" != 130 ] && [ -f "$DIR/config.toml" ]; then
            echo "The container's runs go on with the settings now in /config."
        fi
        return "$rc"
    fi
    if [ -z "$(setting SYNC_ARGS)" ]; then
        echo "
The container's runs use these settings from now on. They only log the plan
until SYNC_ARGS=--apply is set in sync.env."
    fi
}

if [ $# -gt 0 ]; then
    for arg in "$@"; do
        if [ "$arg" = --setup ]; then setup "$@"; exit; fi
    done
    if [ -e "$DIR/sync.env" ]; then set -- --env-file "$DIR/sync.env" "$@"; fi
    exec python "$SCRIPT" -c "$DIR/config.toml" --run-as nobody "$@"
fi

# A stop (TERM) reaches a run in progress, which finishes its reloads first.
trap 'kill -TERM $! 2>/dev/null; wait $!; exit 143' TERM INT
said=
panel=$APP/panel.py
say=--say                               # at the start and when the panel leaves: why a PANEL it can't read gives no page
while :; do
    if [ -f "$panel" ] && python -B "$panel" --wanted ${say:+"$say"}; then
        python -B "$panel" &
        wait $! && continue                 # no longer wanted
        rc=$?
        echo "The panel has stopped: the runs go on without it until the container is started again."
        panel=
        # Killed (143: it was asked to stop, and waited for its run): a run of its own may still be going.
        if [ "$rc" -gt 128 ] && [ "$rc" != 143 ]; then sleep 300 & wait $!; fi
    fi
    say=
    # Nothing to run with yet: said once, looked at again, no container that ends and starts over.
    interval=$(setting SYNC_INTERVAL)
    interval=${interval:-600}
    wrong=
    case $interval in *[!0-9]*) wrong=1 ;; *[1-9]*) ;; *) wrong=1 ;; esac
    if [ ! -f "$DIR/config.toml" ]; then
        problem="No config.toml in /config yet. Put it there with sync.env, or run the setup in this container: /app/entrypoint.sh --setup"
    elif [ -n "$wrong" ]; then
        problem="SYNC_INTERVAL must be a number of seconds over 0: no runs until it is"
    elif [ -e "$DIR/paused" ]; then         # by the panel, which may not run now
        problem="Runs are paused: delete /config/paused to go on"
    else
        problem=
    fi
    if [ -n "$problem" ]; then
        if [ "$problem" != "$said" ]; then echo "$problem"; fi
        said=$problem
        sleep 10 & wait $!
        continue
    fi
    said=

    date "+%Y-%m-%d %H:%M:%S %Z"            # a container's log has no times of its own
    # shellcheck disable=SC2046             # several options in one value
    set -- $(setting SYNC_ARGS)
    if [ -e "$DIR/sync.env" ]; then set -- --env-file "$DIR/sync.env" "$@"; fi
    # 5 minutes, then 90 s to finish, as on LXC and OPNsense: a hung run can't hold the loop for good.
    timeout -k 90 300 python "$SCRIPT" -c "$DIR/config.toml" --run-as nobody "$@" &
    wait $!
    if [ $? = 124 ]; then echo "stopped: the run took over 5 minutes"; fi
    sleep "$interval" & wait $!
done
