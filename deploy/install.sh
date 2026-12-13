#!/bin/sh
# Installs or updates unifi-opnsense-sync from a GitHub release, in one of
# three setups: lxc (systemd timer), docker (Compose folder), opnsense (cron).
#   curl -fsSLO https://github.com/hfustercabre/sync-opnsense-unifi/releases/latest/download/install.sh
#   sh install.sh lxc            (or docker, opnsense; -h for the options)
# Every file comes from one release and is checked against its SHA256SUMS
# before anything is installed. To update, download it again and run it:
# config.toml and sync.env are kept (docker: an edited compose.yaml as
# compose.yaml.bak). POSIX sh (dash, FreeBSD sh, bash).
# Tests: UNIFISYNC_BASE_URL (another server), UNIFISYNC_ROOT (a fake /).
set -eu

REPO_URL=https://github.com/hfustercabre/sync-opnsense-unifi
NAME=unifi-opnsense-sync
SCRIPT=unifi_opnsense_sync.py
IMAGE=python:3.15-slim
# Python: opens the script (in folder argv[3]; exit 4 when it can't), the config (argv[1]) and each
# CA file the script reads for it (its ca_file), under the root argv[2] ("" but in tests). Exit 3: a CA
# path the sandboxed service can't see (relative, or in a folder ProtectHome or
# PrivateTmp hides; as written or after its symlinks).
READ_CHECK='import importlib.util, os, sys, tomllib
try:                                                 # by its path: a folder it may only enter is no import error
    spec = importlib.util.spec_from_file_location("unifi_opnsense_sync", sys.argv[3] + "/unifi_opnsense_sync.py")
    s = sys.modules[spec.name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(s)
except OSError:
    sys.exit(4)
def ca_file(url, v): return v if isinstance(v, str) else None
ca_file = getattr(s, "ca_file", ca_file)             # a release before ca_file: the shim
try:
    c = tomllib.load(open(sys.argv[1], "rb"))
except OSError:                                      # the installer says what to do
    sys.exit(1)
cas = [f for f in (ca_file(str(c.get(s, {}).get("url", "")), c.get(s, {}).get("verify_tls"))
                   for s in ("opnsense", "unifi")) if f]
root = os.path.realpath(sys.argv[2] or "/")
hidden = ("/home/", "/root/", "/tmp/", "/var/tmp/", "/run/user/")
for v in cas:
    real = os.path.realpath(sys.argv[2] + v)
    if (real + "/").startswith(root.rstrip("/") + "/"):
        real = "/" + os.path.relpath(real, root)
    seen = (os.path.normpath("/" + v.lstrip("/")), real)
    if not os.path.isabs(v) or any((p + "/").startswith(h) for p in seen for h in hidden):
        sys.exit(3)
try:
    for v in cas:
        open(sys.argv[2] + v, "rb").close()
except OSError:
    sys.exit(1)'
# Python: exit 0 when the SYNC_ARGS of the env file argv[2] make the runs apply, as the script
# (in folder argv[1]) reads them; 3 when it refuses them (sync_args_refused: the runs would fail,
# only print or only check; its reason printed); 5 when it can't read the file (why printed);
# else (or a release without sync_args_apply) 1. A release without sync_args_refused: 0, 1 or 5.
# Printed in any locale: control characters as "?", what the locale can't encode escaped.
APPLY_CHECK='import sys
sys.path.insert(0, sys.argv[1])
import unifi_opnsense_sync as s
sys.stdout.reconfigure(errors="backslashreplace")
p = getattr(s, "printable", str)
try:
    a = s.read_env_file(sys.argv[2]).get("SYNC_ARGS", "")
except (OSError, s.ConfigError) as e:
    print(p(e)); sys.exit(5)
why = s.sync_args_refused(a) if hasattr(s, "sync_args_refused") else None
if why: print(p(why)); sys.exit(3)
sys.exit(not s.sync_args_apply(a))'
# The same in the container (the script in folder argv[1]), on SYNC_ARGS as Compose hands it to the runs;
# with argv[2] (a loop that checks it), 4 when the loop refuses SYNC_INTERVAL (compose.yaml's two case lines).
COMPOSE_APPLY_CHECK='import os, re, sys; sys.path.insert(0, sys.argv[1]); import unifi_opnsense_sync as s; a = os.environ.get("SYNC_ARGS", ""); why = s.sync_args_refused(a) if hasattr(s, "sync_args_refused") else None; why and print(s.printable(why)); i = os.environ.get("SYNC_INTERVAL") or "600"; sys.exit(3 if why else 4 if sys.argv[2:] and not re.fullmatch("[0-9]*[1-9][0-9]*", i) else not s.sync_args_apply(a))'

usage() {
    cat <<EOF
Usage: sh install.sh lxc|docker|opnsense [options]
Installs or updates unifi-opnsense-sync from a GitHub release.

  lxc               Debian with systemd: a timer (as root)
  docker            a Docker Compose folder
  opnsense          OPNsense: a cron job (as root)

  --release vX.Y.Z  that release (default: the latest)
  --dir DIR         docker: the folder (default: ./$NAME)
  --dry-run         show the steps, change nothing
  --no-setup        skip the guided setup
  -h, --help        this help
EOF
}

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
warn() { printf 'install.sh: warning: %s\n' "$*" >&2; }

# Prints the arguments as one shell command, quoted where needed.
quoted() {
    q_out=
    for q_arg in "$@"; do
        case $q_arg in
            '' | *[!A-Za-z0-9_./:=@%+,-]*)
                q_arg="'$(printf '%s' "$q_arg" | sed "s/'/'\\\\''/g")'" ;;
        esac
        q_out="$q_out${q_out:+ }$q_arg"
    done
    printf '%s\n' "$q_out"
}

# Prints a step and runs it, unless --dry-run.
run() {
    say "+ $(quoted "$@")"
    if [ "$DRY_RUN" = 0 ]; then "$@"; fi
}

cleanup() {
    if [ -n "${TMP:-}" ]; then rm -rf "${TMP:?}"; fi
}

need_root() {
    if [ "$DRY_RUN" = 1 ]; then return 0; fi
    [ "$(id -u)" = 0 ] || die "Run it as root: sudo sh install.sh $MODE"
}

# True when $1 is Python 3.11 or newer.
py_ok() {
    "$1" -c 'import sys; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1
}

pick_tools() {
    WGET_FOLLOWS=
    if command -v curl >/dev/null 2>&1; then DL=curl
    elif command -v wget >/dev/null 2>&1; then DL=wget
        # BusyBox wget has no --max-redirect: it follows the redirect.
        if ! wget --help 2>&1 | grep -q -e --max-redirect; then WGET_FOLLOWS=1; fi
    elif command -v fetch >/dev/null 2>&1; then DL=fetch
    else die "Needs curl, wget or fetch."
    fi
    if command -v sha256sum >/dev/null 2>&1; then SUM=sha256sum
    elif command -v sha256 >/dev/null 2>&1; then SUM=sha256
    elif command -v shasum >/dev/null 2>&1; then SUM=shasum
    else die "Needs sha256sum, sha256 or shasum."
    fi
    # curl: no step down from https on a redirect.
    case $BASE_URL in https://*) CURL_OPTS="--proto =https" ;; *) CURL_OPTS= ;; esac
}

# BusyBox wget's built-in TLS (no OpenSSL helper) says this and reads the page unchecked;
# SHA256SUMS comes the same way, so it would prove nothing.
NO_TLS_CHECK='certificate validation not implemented'
no_tls_check() { die "this BusyBox wget doesn't check TLS certificates: install curl, then run this again"; }

# download URL FILE
download() {
    # shellcheck disable=SC2086 # CURL_OPTS: zero or two words
    case $DL in
        curl) curl -fsSL $CURL_OPTS --connect-timeout 15 --max-time 120 -o "$2" "$1" ;;
        wget)
            dl_rc=0
            wget -q -T 30 -t 2 -O "$2" "$1" 2>"${2:?}.err" || dl_rc=$?
            if grep -q "$NO_TLS_CHECK" "${2:?}.err"; then no_tls_check; fi
            cat "${2:?}.err" >&2
            rm -f "${2:?}.err"
            return "$dl_rc" ;;
        fetch) fetch -q -T 30 -o "$2" "$1" ;;
    esac
}

# Prints the response headers of URL, redirects not followed (curl, wget);
# BusyBox wget follows them and prints each answer's headers.
# fetch -A prints no redirect, so fetch follows it: -v prints "302 redirect
# to URL" (FreeBSD lib/libfetch/http.c, http_request_body: hdr_location).
headers() {
    # shellcheck disable=SC2086 # CURL_OPTS: zero or two words
    case $DL in
        curl) curl -sS $CURL_OPTS --connect-timeout 15 --max-time 120 -o /dev/null -D - "$1" ;;
        wget)
            if [ -n "$WGET_FOLLOWS" ]; then wget -S -T 30 -O /dev/null "$1" 2>&1
            else wget -S -T 30 -t 2 --max-redirect=0 -O /dev/null "$1" 2>&1
            fi ;;
        fetch) fetch -v -T 30 -o /dev/null "$1" 2>&1 ;;
    esac
}

# GNU sha256sum and shasum start the line with "\" for a name with a backslash: not part of the hash.
sha256_of() {
    case $SUM in
        sha256sum) sha256sum "$1" | cut -d ' ' -f 1 | sed 's/^\\//' ;;
        sha256) sha256 -q "$1" ;;
        shasum) shasum -a 256 "$1" | cut -d ' ' -f 1 | sed 's/^\\//' ;;
    esac
}

# Sets TAG: --release, or where /releases/latest redirects to.
resolve_tag() {
    if [ -n "$RELEASE" ]; then TAG=$RELEASE; return 0; fi
    rt_url=$BASE_URL/releases/latest
    rt_rc=0
    rt_out=$(headers "$rt_url") || rt_rc=$?
    rt_out=$(printf '%s\n' "$rt_out" | tr -d '\r')
    case $rt_out in *"$NO_TLS_CHECK"*) no_tls_check ;; esac
    rt_codes=$(printf '%s\n' "$rt_out" | sed -n 's#^ *HTTP/[0-9.]* \([0-9][0-9][0-9]\).*#\1#p')
    # curl and wget: the last status line (after a proxy's) must be a redirect.
    rt_code=$(printf '%s\n' "$rt_codes" | tail -n 1)
    # BusyBox wget, which followed it: the first redirect's status and Location line.
    if [ -n "$WGET_FOLLOWS" ]; then
        rt_first=$(printf '%s\n' "$rt_codes" | grep '^3' | head -n 1)
        rt_code=${rt_first:-$rt_code}
        rt_out=$(printf '%s\n' "$rt_out" | grep -i '^ *location:' | head -n 1)
    fi
    case $rt_code in
        '' | 3??) ;;
        *) die "Download failed: $rt_url (HTTP $rt_code)" ;;
    esac
    TAG=$(printf '%s\n' "$rt_out" \
        | sed -n 's#.*/releases/tag/\([A-Za-z0-9._-][A-Za-z0-9._-]*\).*#\1#p' | head -n 1)
    if [ -n "$TAG" ]; then return 0; fi
    # wget fails on the redirect it doesn't follow: only no status means no answer.
    if [ -z "$rt_code" ] && [ "$rt_rc" != 0 ]; then die "Cannot reach $rt_url"; fi
    die "No release yet: $rt_url leads to none."
}

# Downloads SHA256SUMS and the named assets of release TAG into TMP and
# checks them; stops before anything is installed if one fails.
get_release() {
    pick_tools
    resolve_tag
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' HUP TERM
    TMP=$(mktemp -d) || die "Cannot make a temp folder."
    gr_base=$BASE_URL/releases/download/$TAG
    say "Release $TAG"
    for gr_f in SHA256SUMS "$@"; do
        download "$gr_base/$gr_f" "$TMP/$gr_f" || die "Download failed: $gr_base/$gr_f"
    done
    for gr_f in "$@"; do
        gr_want=$(awk -v n="$gr_f" '$2 == n || $2 == "*" n { print $1; exit }' "$TMP/SHA256SUMS")
        gr_got=$(sha256_of "$TMP/$gr_f")
        if [ -z "$gr_want" ] || [ "$gr_got" != "$gr_want" ]; then
            die "Checksum mismatch: $gr_f ($TAG). Nothing installed."
        fi
    done
}

# no_folders DEST...: stops, before anything is written, when one of the files put later is a folder.
no_folders() {
    for nf_d in "$@"; do
        if [ -d "$nf_d" ]; then die "$nf_d is a folder: move it away"; fi
    done
}

# put NAME DEST MODE: installs the downloaded file NAME as DEST.
put() {
    # mv would put the file inside it (Docker makes a folder for a missing bind-mount source).
    if [ -d "$2" ]; then die "$2 is a folder: move it away"; fi
    say "+ install $3 $2"
    if [ "$DRY_RUN" = 1 ]; then return 0; fi
    rm -f "$2.new"
    cp "$TMP/$1" "$2.new"
    chmod "$3" "$2.new"
    mv -f "$2.new" "$2"
}

# no_others_write DIR...: stops, before anything is written, when group or others can write one of the
# folders: they could plant files the installer writes through.
no_others_write() {
    for nw_d in "$@"; do
        if [ -d "$nw_d" ] && [ -n "$(find -H "$nw_d" -prune \( -perm -0020 -o -perm -0002 \))" ]; then
            die "$nw_d is writable by others: chmod go-w it."
        fi
    done
}

# make_dir DIR [MODE [own]]: creates DIR if missing, with MODE if given (own: root:root). An existing
# one keeps the mode and group an admin set, but with own an owner other than root becomes root
# (whoever owns it could replace what runs), then one group or others can write goes back to MODE:
# in this order, its old owner can't open it again after the check.
make_dir() {
    if [ ! -d "$1" ]; then
        run mkdir -p "$1"
        if [ -n "${2:-}" ]; then run chmod "$2" "$1"; fi
        if [ "${3:-}" = own ]; then run chown 0:0 "$1"; fi
        return 0
    fi
    if [ "${3:-}" = own ] && [ -n "$(find -H "$1" -prune ! -user 0)" ]; then run chown 0 "$1"; fi
    if [ -n "${2:-}" ] && [ -n "$(find -H "$1" -prune \( -perm -0020 -o -perm -0002 \))" ]; then
        run chmod "$2" "$1"
    fi
}

# not_roots DIR: warns about each file in DIR (a folder make_dir own keeps root's) that tells the runs what
# to do (config.toml, sync.env, ca.pem) and isn't root's: its owner could still change that.
not_roots() {
    for nr_f in "$1/config.toml" "$1/sync.env" "$1/ca.pem"; do
        if [ -e "$nr_f" ] && [ -n "$(find -H "$nr_f" -prune ! -user 0)" ]; then
            # shellcheck disable=SC2012 # one known file, only its owner column read (stat differs on FreeBSD)
            warn "$nr_f is owned by $(ls -dLl "$nr_f" | awk '{ print $3 }'), not root: chown root it."
        fi
    done
}

# setup COMMAND...: runs the guided setup when there is no config.toml yet
# and someone is at the keyboard (SETUP_RC: its exit code); else keeps the
# command for "Next".
setup() {
    SETUP_CMD='' SETUP_RC=''
    if [ -f "$CONFIG" ]; then return 0; fi
    if [ "$NO_SETUP" = 0 ] && [ -t 0 ]; then
        say "+ $(quoted "$@")"
        if [ "$DRY_RUN" = 1 ]; then return 0; fi
        # Ctrl-C stops the setup, not the installer (a handler, unlike '', is not inherited).
        trap : INT
        SETUP_RC=0
        # UNIFISYNC_INSTALLER: the setup leaves its "Next" lines to the installer.
        UNIFISYNC_INSTALLER=1 "$@" || SETUP_RC=$?
        trap 'exit 130' INT
        if [ "$SETUP_RC" != 0 ]; then say "Setup ended with exit $SETUP_RC."; fi
    fi
    if [ ! -f "$CONFIG" ]; then SETUP_CMD=$(quoted "$@"); fi
}

# runs_env COMMAND...: runs COMMAND in the environment the runs get (systemd, configd: sync.env alone):
# no secrets, proxies or CA settings from this shell, only PATH, HOME and the locale.
runs_env() {
    env -i PATH="$PATH" HOME="${HOME:-/}" ${LANG+"LANG=$LANG"} ${LC_ALL+"LC_ALL=$LC_ALL"} \
        ${LC_CTYPE+"LC_CTYPE=$LC_CTYPE"} "$@"
}

# shown COMMAND...: COMMAND quoted, without a leading runs_env.
shown() {
    if [ "$1" = runs_env ]; then shift; fi
    quoted "$@"
}

# ready CHECK...: true when the runs may start: there is a config and the
# setup just passed its checks, or CHECK (the --check command) passes.
ready() {
    READY=0
    [ -f "$CONFIG" ] || return 1
    if [ -n "$SETUP_RC" ]; then
        [ "$SETUP_RC" = 0 ] || return 1
    else
        say "+ $(shown "$@")"
        if [ "$DRY_RUN" = 0 ]; then "$@" || return 1; fi
    fi
    READY=1
}

# next_steps MODE EARLIER...: the first "Next" lines: a setup still to do, or
# runs not started. EARLIER: a command that is true when runs set up before exist.
next_steps() {
    ns_mode=$1; shift
    if [ -n "$SETUP_CMD" ]; then
        say "  Set up:       $SETUP_CMD"
        say "  then:         sh install.sh $ns_mode (checks, then starts the runs)"
    elif [ "$READY" = 0 ] && [ "$DRY_RUN" = 0 ] && [ -z "$NO_READ" ]; then
        if "$@" >/dev/null 2>&1; then
            # A running container keeps the script it started with; a restart mounts the new one.
            case $ns_mode in
                docker*) say "  Check failed: the running container keeps the version before; a restart starts this one." ;;
                *) say "  Check failed: runs set up before go on, with this version." ;;
            esac
            say "  Then:         fix the FAIL lines (Check below), then: sh install.sh $ns_mode"
        else
            say "  Not started:  fix what is reported above, then: sh install.sh $ns_mode"
        fi
    fi
}

# apply_line SHOWN HOWTO CHECK...: the last "Next" line: unknown when the script can't read the env file
# (ARGS_RC 5, ARGS_WHY: why); on, when the command CHECK says the SYNC_ARGS in SHOWN (that file) make the
# runs apply; else HOWTO.
apply_line() {
    al_shown=$1 al_howto=$2
    shift 2
    if [ "$ARGS_RC" = 5 ]; then
        say "  Apply:        unknown: $ARGS_WHY"
    elif "$@"; then
        say "  Apply:        on (SYNC_ARGS has --apply in $al_shown)"
    else
        say "  Apply:        $al_howto"
    fi
}

# ask_args ASK...: runs the command ASK, which says how the runs read SYNC_ARGS: ARGS_RC 0 when
# they apply, 3 when the script refuses them (ARGS_WHY: its reason), 5 when it can't read the env
# file (ARGS_WHY: why), else 1.
ask_args() {
    ARGS_RC=0
    ARGS_WHY=$("$@" 2>/dev/null) || ARGS_RC=$?
}

# args_ok ENVF: stops when the SYNC_ARGS in ENVF are refused: the runs would fail, only print or only check;
# docker: when the loop refuses its SYNC_INTERVAL (no run would start).
args_ok() {
    if [ "$ARGS_RC" = 3 ]; then die "SYNC_ARGS in $1 is refused: $ARGS_WHY"; fi
    if [ "$ARGS_RC" = 4 ]; then die "SYNC_INTERVAL in $1 must be a number of seconds over 0"; fi
}

# host_applies PYTHON ENVF: exit 0 when the SYNC_ARGS in ENVF make the runs apply, as the new
# script reads them (with PYTHON); 3 refused (the reason printed); 5 ENVF unreadable (why printed); else 1.
host_applies() {
    [ -f "$2" ] || return 1
    "$1" -I -B -c "$APPLY_CHECK" "$TMP" "$2"
}

# compose_applies COMPOSE...: the same answer from the new script in the container of the command
# COMPOSE (SYNC_ARGS as Compose reads env_file: " #" starts a comment); 4 when the new loop (one that
# checks it) refuses SYNC_INTERVAL; 1 in a dry run.
compose_applies() {
    [ "$DRY_RUN" = 0 ] || return 1
    ca_iv=
    if grep -q 'SYNC_INTERVAL must be a number of seconds' "$TMP/compose.yaml"; then ca_iv=SYNC_INTERVAL; fi
    "$@" run --rm -T --no-deps "$NAME" python -I -B -c "$COMPOSE_APPLY_CHECK" /app ${ca_iv:+"$ca_iv"} </dev/null
}

# compose_running COMPOSE...: true when the container of the command COMPOSE
# (docker compose and its options) runs.
compose_running() {
    [ -n "$("$@" ps -q 2>/dev/null)" ]
}

install_lxc() {
    need_root
    command -v systemctl >/dev/null 2>&1 || die "Needs systemd (no systemctl)."
    PY=$ROOT/usr/bin/python3
    py_ok "$PY" || die "Needs Python 3.11 or newer as /usr/bin/python3."
    APP=$ROOT/opt/$NAME
    ETC=$ROOT/etc/$NAME
    UNITS=$ROOT/etc/systemd/system
    CONFIG=$ETC/config.toml
    ENVF=$ETC/sync.env

    get_release "$SCRIPT" "$NAME.service" "$NAME.timer"
    no_folders "$APP/$SCRIPT" "$UNITS/$NAME.service" "$UNITS/$NAME.timer"
    # su without "-" keeps the caller's PATH, which may lack useradd and runuser.
    PATH=$PATH:/usr/sbin:/sbin
    if ! id unifisync >/dev/null 2>&1; then
        run useradd --system --no-create-home --shell /usr/sbin/nologin unifisync
    fi
    make_dir "$APP" 0755 own
    make_dir "$ETC" 0755 own
    not_roots "$ETC"
    make_dir "$UNITS"
    put "$SCRIPT" "$APP/$SCRIPT" 0644
    put "$NAME.service" "$UNITS/$NAME.service" 0644
    put "$NAME.timer" "$UNITS/$NAME.timer" 0644
    run chown 0:0 "$APP/$SCRIPT" "$UNITS/$NAME.service" "$UNITS/$NAME.timer"
    run systemctl daemon-reload
    setup "$PY" "$APP/$SCRIPT" --setup -c "$CONFIG" --env-file "$ENVF"
    # Its checks ran in this shell's environment: checked again in the service's.
    if [ "$SETUP_RC" = 0 ]; then SETUP_RC=; fi
    ask_args host_applies "$PY" "$ENVF"
    if ready runs_env "$PY" "$APP/$SCRIPT" --check -c "$CONFIG" --env-file "$ENVF"; then
        args_ok "$ENVF"
        # The check ran as root; the service runs as unifisync: it must open the script
        # and read the config and each CA file (verify_tls) it names.
        READ_RC=0
        say "+ check unifisync can read the config"
        if [ "$DRY_RUN" = 0 ]; then
            runuser -u unifisync -- "$PY" -I -B -c "$READ_CHECK" "$CONFIG" "$ROOT" "$APP" || READ_RC=$?
        fi
        if [ "$READ_RC" = 0 ]; then
            run systemctl enable --now "$NAME.timer"
        elif [ "$READ_RC" = 3 ]; then
            READY=0 NO_READ=1
            say "verify_tls: use a full path outside /home, /root, /tmp, /var/tmp and /run/user (symlinks too), e.g. $ETC/ca.pem; then: sh install.sh lxc"
            if systemctl is-enabled --quiet "$NAME.timer" 2>/dev/null; then
                say "Runs set up before fail until then."
            fi
        elif [ "$READ_RC" = 4 ]; then
            READY=0 NO_READ=1
            say "User unifisync can't open $APP/$SCRIPT: let it into $APP and the folders above it (chmod o+x); then: sh install.sh lxc"
        elif [ "$READ_RC" = 126 ] || [ "$READ_RC" = 127 ]; then
            READY=0 NO_READ=1
            say "The read check could not run (exit $READ_RC): fix what is reported above, then: sh install.sh lxc"
        else
            READY=0 NO_READ=1
            say "User unifisync can't read $CONFIG or a CA file it names: chgrp unifisync and chmod 640 them, and let it into their folders (chmod o+x); then: sh install.sh lxc"
        fi
    fi
    args_ok "$ENVF"                 # a failed check too: runs set up before would read them as well

    say ""
    say "Next:"
    next_steps lxc systemctl is-enabled --quiet "$NAME.timer"
    say "  Run one now:  systemctl start $NAME"
    say "  Logs:         journalctl -u $NAME"
    say "  Check:        $(quoted "$PY" "$APP/$SCRIPT" --check -c "$CONFIG" --env-file "$ENVF")"
    apply_line "$ENVF" "SYNC_ARGS=--apply in $ENVF" [ "$ARGS_RC" = 0 ]
}

install_docker() {
    # From the shell these would point Compose at other files ($DIR/.env still counts); the project
    # name is honoured, as by earlier releases and the user's own commands.
    COMPOSE_SET=
    for v in COMPOSE_FILE COMPOSE_ENV_FILES; do
        if [ -n "$(eval "printf %s \"\${$v:-}\"")" ]; then COMPOSE_SET="$COMPOSE_SET $v"; fi
    done
    unset COMPOSE_FILE COMPOSE_ENV_FILES
    docker compose version >/dev/null 2>&1 \
        || die "Needs Docker Compose: install it."
    DIR=${DIR:-$NAME}
    case $DIR in /*) ;; *) DIR=$(pwd)/${DIR#./} ;; esac
    DIR=${DIR%/}
    CONFIG=$DIR/config.toml
    ENVF=$DIR/sync.env

    get_release "$SCRIPT" compose.yaml
    no_folders "$DIR/$SCRIPT" "$DIR/compose.yaml" "$DIR/compose.yaml.sha256"
    make_dir "$DIR"
    no_others_write "$DIR"
    # The ca.pem mount is turned on at each install, as an update replaces compose.yaml.
    ca_line='^      # - \./ca\.pem:/app/ca\.pem:ro '
    # A mount turned on before whose file is gone, for a config that names it: the runs would fail.
    if [ ! -f "$DIR/ca.pem" ] && grep -q '^      - \./ca\.pem:/app/ca\.pem:ro' "$DIR/compose.yaml" 2>/dev/null \
            && grep -q '^[^#]*/app/ca\.pem' "$CONFIG" 2>/dev/null; then
        if [ -e "$DIR/ca.pem" ] || [ -L "$DIR/ca.pem" ]; then
            die "$DIR/ca.pem isn't a file: replace it with the CA file, or change verify_tls in config.toml"
        fi
        die "$DIR/ca.pem is missing: put it back, or change verify_tls in config.toml"
    fi
    CA_MOUNT=0
    if [ -f "$DIR/ca.pem" ]; then
        if grep -q "$ca_line" "$TMP/compose.yaml"; then
            sed "s|$ca_line.*\$|      - ./ca.pem:/app/ca.pem:ro|" "$TMP/compose.yaml" > "$TMP/compose.ca"
            mv -f "$TMP/compose.ca" "$TMP/compose.yaml"
            CA_MOUNT=1
            # The container's user (65534) reads it as "others".
            if [ -z "$(find -H "$DIR/ca.pem" -prune -perm -0004)" ]; then
                warn "$DIR/ca.pem isn't readable by all: chmod 644 it."
            fi
        else
            warn "$TAG can't mount $DIR/ca.pem: use a newer release."
        fi
    elif [ -e "$DIR/ca.pem" ] || [ -L "$DIR/ca.pem" ]; then
        warn "$DIR/ca.pem isn't a file: not mounted."
    fi
    put "$SCRIPT" "$DIR/$SCRIPT" 0644
    # An update keeps an edited compose.yaml as compose.yaml.bak, or with the date when that one
    # exists: no backup is ever replaced. compose.yaml.sha256 holds the hash of the file this
    # installer wrote: a file that still has it is no edit (no stamp: any difference is).
    # A file it can't read has no hash: kept too.
    cur=
    stamp=
    if [ -f "$DIR/compose.yaml" ]; then cur=$(sha256_of "$DIR/compose.yaml" 2>/dev/null) || cur=; fi
    if [ -f "$DIR/compose.yaml.sha256" ]; then stamp=$(head -n 1 "$DIR/compose.yaml.sha256") || stamp=; fi
    if [ -f "$DIR/compose.yaml" ] && { [ -z "$cur" ] \
            || { [ "$cur" != "$(sha256_of "$TMP/compose.yaml")" ] && [ "$cur" != "$stamp" ]; }; }; then
        bak="$DIR/compose.yaml.bak"
        if [ -e "$bak" ] || [ -L "$bak" ]; then
            day=$(date +%Y-%m-%d)
            bak="$DIR/compose.yaml.$day.bak"
            n=1
            while [ -e "$bak" ] || [ -L "$bak" ]; do
                n=$((n + 1))
                bak="$DIR/compose.yaml.$day-$n.bak"
            done
        fi
        run mv -f "$DIR/compose.yaml" "$bak"
    fi
    put compose.yaml "$DIR/compose.yaml" 0644
    sha256_of "$TMP/compose.yaml" > "$TMP/compose.yaml.sha256"
    put compose.yaml.sha256 "$DIR/compose.yaml.sha256" 0644
    # Compose finds its files in the folder, as the user's own commands do: the same override
    # (compose.override.yml, .yaml, docker-compose.override.yml, .yaml: the first found).
    set -- docker compose --project-directory "$DIR"
    if [ "$CA_MOUNT" = 1 ]; then say "+ mount $DIR/ca.pem as /app/ca.pem"; fi
    HOST_PY=
    if command -v python3 >/dev/null 2>&1 && py_ok python3; then HOST_PY=python3; fi
    if [ -n "$HOST_PY" ]; then
        setup python3 "$DIR/$SCRIPT" --setup -c "$CONFIG" --env-file "$ENVF"
        # Its checks ran on the host: the container (its names, its routes) is checked too.
        if [ "$SETUP_RC" = 0 ]; then SETUP_RC=; fi
    else
        setup docker run --rm -it -e UNIFISYNC_INSTALLER=1 -v "$DIR:/work" -w /work -u "$(id -u):$(id -g)" \
            "$IMAGE" python "$SCRIPT" --setup -c config.toml --env-file sync.env
    fi
    # The image again on each install and update, so its Python's fixes reach the runs.
    if [ -f "$CONFIG" ]; then
        run "$@" pull || warn "docker compose pull failed: the image already here is used."
    fi
    # Only with a config.toml: for a missing one, Docker would make a folder in its place.
    ARGS_RC=1
    if [ -f "$CONFIG" ] && [ -f "$ENVF" ]; then
        say "+ ask the container whether SYNC_ARGS applies"
        ask_args compose_applies "$@"
    fi
    # Recreated, so the container sees the new files (bind mounts keep the old ones).
    if ready "$@" run --rm "$NAME" python "/app/$SCRIPT" --check -c /app/config.toml; then
        args_ok "$ENVF"
        run "$@" up -d --force-recreate
    fi
    args_ok "$ENVF"                 # a failed check too: the container's next start would read them

    if [ -n "$COMPOSE_SET" ]; then
        COMPOSE_SET=${COMPOSE_SET# }
        case $COMPOSE_SET in *" "*) cs_them=them ;; *) cs_them=it ;; esac
        warn "$COMPOSE_SET set in this shell: unset $cs_them for the commands below"
    fi
    say ""
    say "Next (in $(quoted "$DIR")):"
    next_steps "docker --dir $(quoted "$DIR")" compose_running "$@"
    say "  Run one now:  docker compose restart"
    say "  Logs:         docker compose logs -f"
    say "  Check:        docker compose run --rm $NAME python /app/$SCRIPT --check -c /app/config.toml"
    apply_line sync.env "SYNC_ARGS=--apply in sync.env, then docker compose up -d --force-recreate" [ "$ARGS_RC" = 0 ]
    say "  Config edits: docker compose restart after changing config.toml"
}

install_opnsense() {
    need_root
    [ -d "$ROOT/usr/local/opnsense" ] || die "Not OPNsense (no /usr/local/opnsense)."
    PY=$ROOT/usr/local/bin/python3
    py_ok "$PY" || die "Needs Python 3.11 or newer as /usr/local/bin/python3."
    APP=$ROOT/usr/local/etc/$NAME
    ACTIONS=$ROOT/usr/local/opnsense/service/conf/actions.d
    PLUGINS=$ROOT/usr/local/etc/inc/plugins.inc.d
    CONFIG=$APP/config.toml
    ENVF=$APP/sync.env

    get_release "$SCRIPT" run.sh actions_unifisync.conf unifisync.inc
    no_folders "$APP/$SCRIPT" "$APP/run.sh" "$ACTIONS/actions_unifisync.conf" "$PLUGINS/unifisync.inc"
    make_dir "$APP" 0755 own
    not_roots "$APP"
    make_dir "$ACTIONS"
    make_dir "$PLUGINS"
    put "$SCRIPT" "$APP/$SCRIPT" 0644
    put run.sh "$APP/run.sh" 0755
    put actions_unifisync.conf "$ACTIONS/actions_unifisync.conf" 0644
    run chown 0:0 "$APP/$SCRIPT" "$APP/run.sh" "$ACTIONS/actions_unifisync.conf"
    setup "$PY" "$APP/$SCRIPT" --setup -c "$CONFIG" --env-file "$ENVF"
    # Its checks ran in this shell's environment: checked again in configd's.
    if [ "$SETUP_RC" = 0 ]; then SETUP_RC=; fi
    # The runs read the config and sync.env as root, then go on as nobody (run.sh): the check too,
    # with a script that can (releases before have no --run-as).
    if grep -q -e '"--run-as"' "$TMP/$SCRIPT"; then set -- --run-as nobody; else set --; fi
    # The 10-minute job only once the config and SYNC_ARGS pass the checks: else every run fails.
    ask_args host_applies "$PY" "$ENVF"
    if ready runs_env "$PY" "$APP/$SCRIPT" --check -c "$CONFIG" --env-file "$ENVF" "$@" \
            && [ "$ARGS_RC" != 3 ]; then
        put unifisync.inc "$PLUGINS/unifisync.inc" 0644
        run chown 0:0 "$PLUGINS/unifisync.inc"
    fi
    run service configd restart
    # configd's rc script waits at most 5 s for its socket; -w: up to 15 s more.
    run configctl -w 15 cron restart
    args_ok "$ENVF"                 # after the restart: configd reads the action file just put

    say ""
    say "Next:"
    next_steps opnsense test -f "$PLUGINS/unifisync.inc"
    say "  Run one now:  configctl unifisync run"
    say "  Logs:         System > Log Files > General, filter $NAME"
    say "  Check:        $(quoted "$PY" "$APP/$SCRIPT" --check -c "$CONFIG" --env-file "$ENVF" "$@")"
    apply_line "$ENVF" "SYNC_ARGS=--apply in $ENVF" [ "$ARGS_RC" = 0 ]
}

main() {
    MODE='' RELEASE='' DIR='' WGET_FOLLOWS='' DRY_RUN=0 NO_SETUP=0 TMP='' SETUP_RC='' SETUP_CMD='' READY=0 NO_READ='' READ_RC=0 ARGS_RC=1 ARGS_WHY=
    while [ $# -gt 0 ]; do
        case $1 in
            lxc | docker | opnsense)
                [ -z "$MODE" ] || die "One of lxc, docker, opnsense."
                MODE=$1 ;;
            --release | --version)                  # --version: the 0.1.0 name
                [ $# -ge 2 ] || die "--release needs a tag, like v0.1.0."
                RELEASE=$2; shift ;;
            --dir)
                [ $# -ge 2 ] || die "--dir needs a folder."
                DIR=$2; shift ;;
            --dry-run) DRY_RUN=1 ;;
            --no-setup) NO_SETUP=1 ;;
            -h | --help) usage; exit 0 ;;
            *) usage >&2; die "Unknown: $1" ;;
        esac
        shift
    done
    [ -n "$MODE" ] || { usage >&2; exit 1; }
    case $RELEASE in
        '') ;;
        *[!A-Za-z0-9._-]*) die "--release needs a tag, like v0.1.0." ;;
        v[0-9]*) ;;
        *) die "--release needs a tag, like v0.1.0." ;;
    esac
    [ -z "$DIR" ] || [ "$MODE" = docker ] || die "--dir is for docker only."
    BASE_URL=${UNIFISYNC_BASE_URL:-$REPO_URL}
    BASE_URL=${BASE_URL%/}
    ROOT=${UNIFISYNC_ROOT:-}
    ROOT=${ROOT%/}
    umask 022
    if [ "$DRY_RUN" = 1 ]; then say "Dry run: nothing is changed."; fi
    "install_$MODE"
}

main "$@"
