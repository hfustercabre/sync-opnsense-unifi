"""Tests for deploy/install.sh and tools/release-assets/make.sh.

A local HTTP server plays GitHub, serving release assets built by make.sh;
stub commands (systemctl, docker, service, ...) log their arguments; every
file installs under a temp folder (UNIFISYNC_ROOT). Runs under sh and dash.
"""

import hashlib
import http.server
import os
import pwd
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL = ROOT / "deploy" / "install.sh"
MAKE = ROOT / "tools" / "release-assets" / "make.sh"
SHELLS = ["sh"] + (["/bin/dash"] if os.path.exists("/bin/dash") else [])
SYS_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
TAG, OLD_TAG, BAD_TAG, NOSUM_TAG = "v9.9.9", "v1.2.3", "v6.6.6", "v5.5.5"
NOCA_TAG = "v4.4.4"                                       # compose.yaml without the ca.pem line
NOCAFN_TAG = "v3.3.3"                                     # a script before ca_file (0.1.2 and older)
NORUNAS_TAG = "v2.2.2"                                    # a script before --run-as (0.1.3 and older)
NOAPPLY_TAG = "v1.1.1"                                    # a script before sync_args_apply (0.1.3 and older)
NOREFUSE_TAG = "v1.1.2"                                   # a script before sync_args_refused (0.2.0)
ASSETS = [
    "install.sh", "unifi_opnsense_sync.py", "config.example.toml",
    "sync.env.example", "unifi-opnsense-sync.service",
    "unifi-opnsense-sync.timer", "compose.yaml", "actions_unifisync.conf",
    "run.sh", "unifisync.inc", "SHA256SUMS",
]
# Commands that change the system; the rest (id, docker compose version) only read.
ACTIONS = ("systemctl", "useradd", "chown", "service", "configctl",
           "docker compose --project-directory", "docker run", "python3 /")

# Each stub logs "name args" to $STUB_LOG; the extra line sets its answer.
STUBS = {
    "systemctl": 'case $1 in is-enabled) [ -n "${STUB_ENABLED:-}" ];; esac\n',
    "useradd": "",
    "chown": "",
    "service": "",
    "configctl": "",
    "id": 'case $1 in -u) echo "${STUB_UID:-0}"; exit 0;; -g) echo 0; exit 0;; esac\n'
          '[ -n "${STUB_USER_EXISTS:-}" ]\n',
    "docker": '[ -z "${STUB_NO_COMPOSE:-}" ] || exit 1\n'
              '[ -z "${COMPOSE_FILE:-}${COMPOSE_ENV_FILES:-}" ] || { echo "COMPOSE_*FILE* seen" >&2; exit 9; }\n'
              '[ -z "${COMPOSE_PROJECT_NAME:-}" ] || echo "project $COMPOSE_PROJECT_NAME" >&2\n'
              # The Apply line's question, as Compose hands the runs SYNC_ARGS from env_file (an
              # unquoted value cut at " #"); the real Python, with the folder's script for /app.
              'case $* in *" run --rm -T --no-deps "*)\n'
              '  d=$3; shift 9\n'
              '  SYNC_ARGS=$(sed -n "s/^SYNC_ARGS=//p" "$d/sync.env" | tail -n 1 | sed "s/ #.*//") \\\n'
              '  SYNC_INTERVAL=$(sed -n "s/^SYNC_INTERVAL=//p" "$d/sync.env" | tail -n 1) \\\n'
              f'    exec "{sys.executable}" "$1" "$2" "$3" "$4" "$d" ${{6+"$6"}};; esac\n'
              'case $* in *--check*) exit "${STUB_CHECK_RC:-0}";;\n'
              '  *" ps -q") [ -z "${STUB_RUNNING:-}" ] || echo 0123abcd;; esac\n',
    "python3": "exit 1\n",  # no host Python 3.11+ (docker mode)
    "runuser": '[ -z "${STUB_NO_READ:-}" ]\n',
}

# Python 3.11+ for the lxc/opnsense checks (-c, -I: the real one). Logged: a
# "--check" run (exit $STUB_CHECK_RC; its environment in $STUB_LOG.env) and a "--setup" run, which
# creates the files it was given (exit $STUB_SETUP_RC), or is stopped by Ctrl-C first ($STUB_SETUP_INT).
# Started with a clean environment, it reads the STUB_* values from $HOME/stub.env (run_install).
PY_STUB = f"""#!/bin/sh
case $1 in -c|-I) exec "{sys.executable}" "$@";; esac
[ -n "${{STUB_LOG:-}}" ] || . "$HOME/stub.env"
echo "python3 $*" >> "$STUB_LOG"
case $* in *--check*) env > "$STUB_LOG.env"; exit "${{STUB_CHECK_RC:-0}}";; esac
if [ -n "${{STUB_SETUP_INT:-}}" ]; then kill -INT 0; sleep 2; fi
while [ $# -gt 0 ]; do
  case $1 in -c|--env-file) shift; : > "$1";; esac
  shift
done
exit "${{STUB_SETUP_RC:-0}}"
"""

# What the Docker Apply line runs in the container (logged unquoted).
APPLY_IN = re.search(r"^COMPOSE_APPLY_CHECK='(.*)'$", INSTALL.read_text(), re.MULTILINE)


def apply_call(d: Path) -> str:
    assert APPLY_IN, "COMPOSE_APPLY_CHECK not found"
    return (f"docker compose --project-directory {d} run --rm -T --no-deps unifi-opnsense-sync "
            f"python -I -B -c {APPLY_IN[1]} /app SYNC_INTERVAL")


# Runs argv[1:] with SIGINT at its default (an ignored SIGINT is inherited).
DEFAULT_SIGINT = ("import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); "
                  "os.execvp(sys.argv[1], sys.argv[1:])")

# FreeBSD fetch as install.sh uses it: -v prints each redirect it follows
# (libfetch http.c), -A follows none; curl does the transfer.
FETCH_STUB = """#!/bin/sh
v= a= out=
while [ $# -gt 1 ]; do
  case $1 in -v) v=1;; -A) a=1;; -T) shift;; -o) shift; out=$1;; esac
  shift
done
if [ -n "$v" ] && [ -z "$a" ]; then
  loc=$(/usr/bin/curl -sS -o /dev/null -w '%{redirect_url}' "$1")
  [ -z "$loc" ] || echo "302 redirect to $loc" >&2
fi
exec /usr/bin/curl -fsSL -o "$out" "$1"
"""

# wget as install.sh uses it: -S prints the headers (to stderr), with no
# redirect followed (--max-redirect=0); else -O FILE gets the download.
WGET_STUB = """#!/bin/sh
case $1 in --help) echo "       --max-redirect=NUM          maximum redirections allowed per page"; exit 0;; esac
s= out=
while [ $# -gt 1 ]; do
  case $1 in -S) s=1;; -T|-t) shift;; -O) shift; out=$1;; esac
  shift
done
if [ -n "$s" ]; then /usr/bin/curl -sS -o /dev/null -D - "$1" >&2; exit 8; fi
exec /usr/bin/curl -fsS -o "$out" "$1"
"""

# BusyBox wget (Alpine): no --max-redirect (an unknown option: its usage, exit 1); -S follows the
# redirects and prints each answer's headers (to stderr, indented); exit 1 on an error status.
BUSYBOX_WGET_STUB = r"""#!/bin/sh
s= out= url=
# Its built-in TLS (no OpenSSL helper) says so on every https call, then reads the page unchecked.
if [ -n "$STUB_NO_TLS_CHECK" ]; then echo "wget: note: TLS certificate validation not implemented" >&2; fi
while [ $# -gt 0 ]; do
  case $1 in
    -S) s=1;; -q) ;; -T|-t) shift;; -O) shift; out=$1;;
    -*) echo "wget: unrecognized option '$1'" >&2; echo "Usage: wget [-cqS] [-O FILE] [-T SEC] URL..." >&2
        exit 1;;
    *) url=$1;;
  esac
  shift
done
if [ -n "$s" ]; then
  h=$(/usr/bin/curl -sS -L -o /dev/null -D - "$url" | tr -d '\r') || exit 1
  printf '%s\n' "$h" | sed 's/^/  /' >&2
  case $(printf '%s\n' "$h" | grep '^HTTP/' | tail -n 1) in "HTTP/"*" 2"*) exit 0;; esac
  echo "wget: server returned error" >&2
  exit 1
fi
exec /usr/bin/curl -fsS -o "$out" "$url"
"""

# BSD sha256 as install.sh uses it: sha256 -q FILE prints the digest only.
SHA256_STUB = f"""#!/bin/sh
echo "sha256 $*" >> "$STUB_LOG"
[ $# = 2 ] && [ "$1" = -q ] || exit 64
exec "{sys.executable}" -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$2"
"""


# GNU sha256sum: a file name with a backslash or line break is escaped, and its line starts with "\\".
GNU_SHA256SUM_STUB = f"""#!/bin/sh
exec "{sys.executable}" -I -c '
import hashlib, sys
for n in sys.argv[1:]:
    h = hashlib.sha256(open(n, "rb").read()).hexdigest()
    e = n.replace(chr(92), chr(92) * 2).replace(chr(10), chr(92) + "n")
    print((chr(92) if e != n else "") + h + "  " + e)
' "$@"
"""


def write_sums(folder: Path) -> None:
    lines = []
    for name in ASSETS[:-1]:
        digest = hashlib.sha256((folder / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}\n")
    (folder / "SHA256SUMS").write_text("".join(lines))


def write_exe(path: Path, text: str) -> None:
    """Writes an executable script as a new file, making its folder if needed (a link there is
    replaced, never written through: it may lead to a real tool)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def copy_release(src: Path, dst: Path, line: str) -> None:
    """A copy of release src whose script ends with line."""
    shutil.copytree(src, dst)
    with open(dst / "unifi_opnsense_sync.py", "a") as f:
        f.write(line)


def compose_command() -> str:
    """compose.yaml's loop, as the container's shell gets it."""
    lines = (ROOT / "deploy/docker/compose.yaml").read_text().splitlines()
    return lines[lines.index("      - -c") + 1].removeprefix("      - ").replace("$$", "$")


def tree(root: Path) -> list[tuple[str, int, bytes]]:
    """Every path under root, with its mode and content."""
    out = []
    for p in sorted(root.rglob("*")):
        data = p.read_bytes() if p.is_file() else b""
        out.append((str(p.relative_to(root)), p.stat().st_mode, data))
    return out


def without_owner_warnings(stderr: str) -> str:
    """stderr without the warnings that a file the runs read isn't root's (the tests' files are the user's)."""
    return re.sub(r"(?m)^install\.sh: warning: .* is owned by .*, not root: chown root it\.\n", "", stderr)


class FakeGitHub(http.server.BaseHTTPRequestHandler):
    server: "GitHubServer"

    def do_GET(self) -> None:
        srv = self.server
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        if self.path == "/releases/latest" and srv.latest_status:
            self.send_response(srv.latest_status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/releases/latest":
            where = f"/releases/tag/{srv.latest}" if srv.latest else "/releases"
            self.send_response(302)
            self.send_header("Location", base + where)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        parts = self.path.split("/")
        if len(parts) == 5 and parts[1:3] == ["releases", "download"]:
            folder = srv.releases.get(parts[3])
            if folder and (folder / parts[4]).is_file():
                body = (folder / parts[4]).read_bytes()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


class GitHubServer(http.server.ThreadingHTTPServer):
    latest: str | None = None
    latest_status = 0                                 # else /releases/latest answers this
    releases: dict[str, Path]


class InstallTest(unittest.TestCase):
    server: GitHubServer
    assets_dir: tempfile.TemporaryDirectory[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.assets_dir = tempfile.TemporaryDirectory()
        top = Path(cls.assets_dir.name)
        new = top / TAG
        r = subprocess.run(["sh", str(MAKE), str(new)], check=False, capture_output=True,
                           text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        old, bad = top / OLD_TAG, top / BAD_TAG
        copy_release(new, old, "# old release\n")
        write_sums(old)
        copy_release(new, bad, "# tampered\n")             # SHA256SUMS left as is
        nosum = top / NOSUM_TAG                           # SHA256SUMS without run.sh
        shutil.copytree(new, nosum)
        sums = (nosum / "SHA256SUMS").read_text().splitlines(keepends=True)
        (nosum / "SHA256SUMS").write_text("".join(ln for ln in sums if not ln.endswith("  run.sh\n")))
        noca = top / NOCA_TAG
        shutil.copytree(new, noca)
        compose = (noca / "compose.yaml").read_text().splitlines(keepends=True)
        (noca / "compose.yaml").write_text("".join(ln for ln in compose if "ca.pem" not in ln))
        write_sums(noca)
        nocafn = top / NOCAFN_TAG
        shutil.copytree(new, nocafn)
        script = (nocafn / "unifi_opnsense_sync.py").read_text()
        assert script.count("def ca_file(") == 1 and script.count(":= ca_file(") == 1
        (nocafn / "unifi_opnsense_sync.py").write_text(script.replace("def ca_file(", "def _old_ca(")
                                                       .replace(":= ca_file(", ":= _old_ca("))
        write_sums(nocafn)
        norunas = top / NORUNAS_TAG
        shutil.copytree(new, norunas)
        script = (norunas / "unifi_opnsense_sync.py").read_text()
        assert script.count('"--run-as"') == 1
        (norunas / "unifi_opnsense_sync.py").write_text(script.replace('"--run-as"', '"--old-option"'))
        write_sums(norunas)
        noapply = top / NOAPPLY_TAG
        shutil.copytree(new, noapply)
        script = (noapply / "unifi_opnsense_sync.py").read_text()
        assert script.count("sync_args_apply(") == 2 and script.count("def sync_args_refused(") == 1
        (noapply / "unifi_opnsense_sync.py").write_text(script.replace("sync_args_apply(", "_old_apply(")
                                                        .replace("def sync_args_refused(", "def _old_refused("))
        write_sums(noapply)
        norefuse = top / NOREFUSE_TAG
        shutil.copytree(new, norefuse)
        (norefuse / "unifi_opnsense_sync.py").write_text(script.replace("def sync_args_refused(", "def _old_refused("))
        write_sums(norefuse)
        cls.server = GitHubServer(("127.0.0.1", 0), FakeGitHub)
        cls.server.releases = {TAG: new, OLD_TAG: old, BAD_TAG: bad, NOSUM_TAG: nosum, NOCA_TAG: noca,
                               NOCAFN_TAG: nocafn, NORUNAS_TAG: norunas, NOAPPLY_TAG: noapply,
                               NOREFUSE_TAG: norefuse}
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.assets_dir.cleanup()

    def setUp(self) -> None:
        self.server.latest = TAG
        self.server.latest_status = 0
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "root"
        self.root.mkdir()
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.tmpdir = self.tmp / "t"
        self.tmpdir.mkdir()
        self.log = self.tmp / "log"
        for name, extra in STUBS.items():
            write_exe(self.bin / name, f'#!/bin/sh\necho "{name} $*" >> "$STUB_LOG"\n{extra}')

    def py_stub(self, where: str) -> None:
        write_exe(self.root / where, PY_STUB)

    def opnsense(self) -> None:
        (self.root / "usr/local/opnsense").mkdir(parents=True)
        self.py_stub("usr/local/bin/python3")

    def run_install(self, *args: str, shell: str = "sh", env: dict[str, str] | None = None,
                    stdin: int | None = subprocess.DEVNULL) -> subprocess.CompletedProcess[str]:
        e = {
            "PATH": f"{self.bin}:{SYS_PATH}",
            "HOME": str(self.tmp),
            "TMPDIR": str(self.tmpdir),
            "STUB_LOG": str(self.log),
            "UNIFISYNC_ROOT": str(self.root),
            "UNIFISYNC_BASE_URL": f"http://127.0.0.1:{self.server.server_address[1]}",
        }
        e.update(env or {})
        (self.tmp / "stub.env").write_text("".join(f"{k}={shlex.quote(v)}\n" for k, v in e.items()
                                                   if k.startswith("STUB_")))
        # Ctrl-C at its default, as at a terminal: a test run started with '&' by a
        # non-interactive shell ignores SIGINT, and sh can't undo that in the stub.
        r = subprocess.run([sys.executable, "-I", "-c", DEFAULT_SIGINT, shell, str(INSTALL), *args],
                           check=False, env=e, stdin=stdin,
                           capture_output=True, text=True, timeout=30, cwd=self.tmp,
                           start_new_session=True)            # a Ctrl-C test signals the group
        self.assertEqual(list(self.tmpdir.iterdir()), [], "temp folder left behind")
        return r

    def calls(self) -> list[str]:
        """The logged commands that change the system, in order."""
        if not self.log.exists():
            return []
        lines = self.log.read_text().splitlines()
        return [ln for ln in lines if ln.startswith(ACTIONS)]

    def mode(self, rel: str) -> int:
        return (self.root / rel).stat().st_mode & 0o777

    def reset(self) -> None:
        shutil.rmtree(self.root)
        self.root.mkdir()
        self.log.unlink(missing_ok=True)

    # ---- lxc ----

    def test_lxc_installs(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                self.py_stub("usr/bin/python3")
                r = self.run_install("lxc", shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                app = "opt/unifi-opnsense-sync/unifi_opnsense_sync.py"
                units = "etc/systemd/system/unifi-opnsense-sync"
                for rel, mode in [(app, 0o644), (units + ".service", 0o644),
                                  (units + ".timer", 0o644),
                                  ("opt/unifi-opnsense-sync", 0o755),
                                  ("etc/unifi-opnsense-sync", 0o755)]:
                    self.assertEqual(self.mode(rel), mode, rel)
                self.assertEqual((self.root / app).read_bytes(),
                                 (ROOT / "src/unifi_opnsense_sync.py").read_bytes())
                self.assertFalse((self.root / "etc/unifi-opnsense-sync/config.toml").exists())
                calls = self.calls()
                self.assertEqual(calls[0], "useradd --system --no-create-home "
                                           "--shell /usr/sbin/nologin unifisync")
                # The folders it made are root's, then the files.
                self.assertEqual(calls[1:3], [f"chown 0:0 {self.root / 'opt/unifi-opnsense-sync'}",
                                              f"chown 0:0 {self.root / 'etc/unifi-opnsense-sync'}"])
                self.assertTrue(calls[3].startswith("chown 0:0 "))
                self.assertIn(str(self.root / app), calls[3])
                self.assertEqual(calls[4:], ["systemctl daemon-reload"])
                cfg = self.root / "etc/unifi-opnsense-sync"
                self.assertIn(f"--setup -c {cfg}/config.toml --env-file {cfg}/sync.env",
                              r.stdout)
                self.assertIn("Next:", r.stdout)

    def test_lxc_rerun_keeps_config(self) -> None:
        self.py_stub("usr/bin/python3")
        r = self.run_install("lxc", "--no-setup")
        self.assertEqual(r.returncode, 0, r.stderr)
        etc = self.root / "etc/unifi-opnsense-sync"
        (etc / "config.toml").write_bytes(b"[opnsense]\nurl = 'x'\n")
        (etc / "sync.env").write_bytes(b"SYNC_ARGS=--apply\nOPN_KEY=k\n")
        (etc / "sync.env").chmod(0o600)
        self.log.unlink()
        r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        # The check's step line names the command, as the Check: line does, without its environment.
        self.assertRegex(r.stdout, r"\n\+ \S+/usr/bin/python3 \S+/unifi_opnsense_sync\.py --check -c ")
        self.assertNotIn("env -i", r.stdout)
        self.assertEqual((etc / "config.toml").read_bytes(), b"[opnsense]\nurl = 'x'\n")
        self.assertEqual((etc / "sync.env").read_bytes(), b"SYNC_ARGS=--apply\nOPN_KEY=k\n")
        self.assertEqual(self.mode("etc/unifi-opnsense-sync/sync.env"), 0o600)
        calls = self.calls()
        self.assertFalse(any(c.startswith("useradd") for c in calls))
        self.assertEqual(calls[-3], "systemctl daemon-reload")
        self.assertIn("--check -c", calls[-2])                           # checked first
        self.assertEqual(calls[-1], "systemctl enable --now unifi-opnsense-sync.timer")
        self.assertNotIn("--setup", r.stdout)

        self.log.unlink()
        r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1", "STUB_CHECK_RC": "1", "STUB_ENABLED": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(any(c.startswith("systemctl enable") for c in self.calls()))
        self.assertIn("Check failed: runs set up before go on, with this version.", r.stdout)
        self.assertNotIn("Not started:", r.stdout)

        # No timer enabled before: nothing keeps going.
        r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1", "STUB_CHECK_RC": "1"})
        self.assertIn("Not started:  fix what is reported above, then: sh install.sh lxc", r.stdout)
        self.assertNotIn("Check failed", r.stdout)

        r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1", "STUB_NO_READ": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"runuser -u unifisync -- {self.root}/usr/bin/python3 -I -B -c", self.log.read_text())
        self.assertIn("+ check unifisync can read the config\n", r.stdout)
        self.assertNotIn("import os", r.stdout)
        self.assertIn("User unifisync can't read", r.stdout)
        self.assertEqual(sum(c.startswith("systemctl enable") for c in self.calls()), 0)

    def test_update_keeps_the_folder_modes(self) -> None:
        # A mode and group the admin set on a folder the installer made are kept; one group or others
        # can write goes back to 0755, and an owner other than root becomes root (the group stays).
        self.opnsense()
        self.py_stub("usr/bin/python3")
        for mode, folder in (("lxc", "etc/unifi-opnsense-sync"), ("lxc", "opt/unifi-opnsense-sync"),
                             ("opnsense", "usr/local/etc/unifi-opnsense-sync")):
            d = self.root / folder
            for perm in (0o750, 0o711, 0o777, 0o775):
                with self.subTest(mode=mode, folder=folder, perm=oct(perm)):
                    if d.exists():
                        shutil.rmtree(d)
                    d.mkdir(parents=True)
                    d.chmod(perm)
                    self.log.unlink(missing_ok=True)
                    r = self.run_install(mode, "--no-setup")
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(self.mode(folder), 0o755 if perm & 0o022 else perm)
                    calls = self.calls()
                    if os.geteuid() != 0:                           # as root, the folder is root's already
                        self.assertIn(f"chown 0 {d}", calls)
                    self.assertFalse([c for c in calls if c.startswith("chown 0:0") and f"{d} " in c + " "], calls)
            shutil.rmtree(d)
        # A folder it makes: 0755, root:root.
        self.log.unlink(missing_ok=True)
        r = self.run_install("opnsense", "--no-setup")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = self.root / "usr/local/etc/unifi-opnsense-sync"
        self.assertEqual(self.mode("usr/local/etc/unifi-opnsense-sync"), 0o755)
        self.assertIn(f"chown 0:0 {d}", self.calls())
        # Root's first, then the mode: until then, its owner could open it again after the check.
        write_exe(self.bin / "chown", '#!/bin/sh\necho "chown $*" >> "$STUB_LOG"\n'
                                      'for a; do last=$a; done\nls -ld "$last" | cut -c1-10 >> "$STUB_LOG"\n')
        d.chmod(0o777)
        self.log.unlink(missing_ok=True)
        r = self.run_install("opnsense", "--no-setup")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = self.log.read_text().splitlines()
        if os.geteuid() != 0:
            self.assertEqual(lines[lines.index(f"chown 0 {d}") + 1], "drwxrwxrwx", lines)
        self.assertEqual(self.mode("usr/local/etc/unifi-opnsense-sync"), 0o755)

    @unittest.skipIf(os.geteuid() == 0, "the tests' files would be root's")
    def test_files_the_runs_read_that_arent_roots_warn(self) -> None:
        # The folder is made root's again; whoever owns a file in it could still change what the runs do.
        self.opnsense()
        self.py_stub("usr/bin/python3")
        user = pwd.getpwuid(os.getuid()).pw_name
        for mode, folder in (("lxc", "etc/unifi-opnsense-sync"), ("opnsense", "usr/local/etc/unifi-opnsense-sync")):
            with self.subTest(mode=mode):
                d = self.root / folder
                d.mkdir(parents=True, exist_ok=True)
                (d / "config.toml").write_text("x\n")
                (d / "ca.pem").write_text("x\n")
                (d / "sync.env").unlink(missing_ok=True)                   # none: nothing to say
                r = self.run_install(mode, "--dry-run")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stderr, "".join(f"install.sh: warning: {d}/{n} is owned by {user}, not root: "
                                                   "chown root it.\n" for n in ("config.toml", "ca.pem")))

    @unittest.skipIf(os.geteuid() == 0, "root reads any file")
    def test_lxc_service_user_must_read_the_ca_file(self) -> None:
        self.py_stub("usr/bin/python3")
        # runuser runs the command as this user, who can't read a mode-000 file.
        write_exe(self.bin / "runuser", '#!/bin/sh\necho "runuser $*" >> "$STUB_LOG"\nshift 3\nexec "$@"\n')
        etc = self.root / "etc/unifi-opnsense-sync"
        etc.mkdir(parents=True)
        ca = etc / "ca.pem"                                   # /etc/unifi-opnsense-sync/ca.pem under the fake /
        ca.write_text("x\n")
        (etc / "config.toml").write_text('[opnsense]\nverify_tls = "/etc/unifi-opnsense-sync/ca.pem"\n'
                                         '[unifi]\nverify_tls = false\n')
        for mode, enabled in ((0o000, False), (0o644, True)):
            with self.subTest(mode=oct(mode)):
                self.log.unlink(missing_ok=True)
                ca.chmod(mode)
                r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual("systemctl enable --now unifi-opnsense-sync.timer" in self.calls(), enabled)
                self.assertEqual(f"User unifisync can't read {etc}/config.toml or a CA file it names: "
                                 "chgrp unifisync and chmod 640 them, and let it into their folders (chmod o+x); "
                                 "then: sh install.sh lxc" in r.stdout, not enabled)
                self.assertNotIn("Traceback", r.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root opens any folder")
    def test_lxc_service_user_must_open_the_script(self) -> None:
        # A script folder kept 0700 or 0750 root:root: every run fails before the script starts. One it
        # can only enter (0711): the script's own ca_file still reads verify_tls (no CA for http://).
        self.py_stub("usr/bin/python3")
        app = self.root / "opt/unifi-opnsense-sync"
        etc = self.root / "etc/unifi-opnsense-sync"
        etc.mkdir(parents=True)
        (etc / "config.toml").write_text('[opnsense]\nurl = "http://opn"\nverify_tls = "/etc/unifi-opnsense-sync/x.pem"\n'
                                         '[unifi]\nurl = "https://unifi"\nverify_tls = false\n')
        for perm, enabled in ((0o000, False), (0o111, True)):
            with self.subTest(perm=oct(perm)):
                self.log.unlink(missing_ok=True)
                # runuser runs the check as this user, with the folder as unifisync would find it.
                write_exe(self.bin / "runuser", f'#!/bin/sh\necho "runuser $*" >> "$STUB_LOG"\nshift 3\n'
                                                f'chmod {perm:o} "{app}"\nrc=0\n"$@" || rc=$?\n'
                                                f'chmod 755 "{app}"\nexit $rc\n')
                r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual("systemctl enable --now unifi-opnsense-sync.timer" in self.calls(), enabled, r.stdout)
                self.assertEqual(f"User unifisync can't open {app}/unifi_opnsense_sync.py: let it into {app} "
                                 "and the folders above it (chmod o+x); then: sh install.sh lxc\n" in r.stdout, not enabled, r.stdout)
                self.assertNotIn("Traceback", r.stderr)

    def test_lxc_ca_file_path_the_service_can_use(self) -> None:
        # The service runs sandboxed (ProtectHome) from /: a CA under /home or /root, or a
        # relative one, passes a plain read check but fails on every run.
        self.py_stub("usr/bin/python3")
        write_exe(self.bin / "runuser", '#!/bin/sh\necho "runuser $*" >> "$STUB_LOG"\nshift 3\nexec "$@"\n')
        etc = self.root / "etc/unifi-opnsense-sync"
        etc.mkdir(parents=True)
        (etc / "ca-link.pem").symlink_to("/run/user/0/ca.pem")     # fine as written, hidden once followed
        (self.root / "run/user/0").mkdir(parents=True)
        (self.root / "run/user/0/ca.pem").write_text("x\n")
        (etc / "ca-rel-link.pem").symlink_to("../../run/user/0/ca.pem")
        for path in ("/home/admin/ca.pem", "/root/ca.pem", "certs/ca.pem", "/tmp/ca.pem", "/var/tmp/ca.pem",
                     "/run/user/0/ca.pem", "//home/a/ca.pem", "/etc/unifi-opnsense-sync/ca-link.pem",
                     "/etc/unifi-opnsense-sync/ca-rel-link.pem"):
            with self.subTest(path=path):
                self.log.unlink(missing_ok=True)
                (etc / "config.toml").write_text(f'[opnsense]\nverify_tls = "{path}"\n[unifi]\nverify_tls = false\n')
                r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn("systemctl enable --now unifi-opnsense-sync.timer", self.calls())
                self.assertIn("verify_tls: use a full path outside /home, /root, /tmp, /var/tmp and /run/user "
                              f"(symlinks too), e.g. {etc}/ca.pem; then: sh install.sh lxc", r.stdout)
                self.assertNotIn("Runs set up before fail", r.stdout)
        r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1", "STUB_ENABLED": "1"})
        self.assertIn("(symlinks too), e.g. ", r.stdout)
        self.assertIn("Runs set up before fail until then.\n", r.stdout)

    def test_lxc_read_check_reads_verify_tls_as_the_script_does(self) -> None:
        # Only a CA file the script opens is checked: none for "" (the system's CAs) or an http:// url.
        self.py_stub("usr/bin/python3")
        write_exe(self.bin / "runuser", '#!/bin/sh\necho "runuser $*" >> "$STUB_LOG"\nshift 3\nexec "$@"\n')
        etc = self.root / "etc/unifi-opnsense-sync"
        etc.mkdir(parents=True)
        for url, tls in (("https://opn", '""'), ("http://opn", '"/etc/unifi-opnsense-sync/missing.pem"'),
                         ("http://opn", '"certs/ca.pem"')):
            with self.subTest(url=url, tls=tls):
                self.log.unlink(missing_ok=True)
                (etc / "config.toml").write_text(f'[opnsense]\nurl = "{url}"\nverify_tls = {tls}\n'
                                                 '[unifi]\nurl = "https://unifi"\nverify_tls = false\n')
                r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("systemctl enable --now unifi-opnsense-sync.timer", self.calls(), r.stdout)

    def test_lxc_read_check_of_a_release_before_ca_file(self) -> None:
        # --release of 0.1.2 or older: the read check can't import ca_file and reads verify_tls itself.
        self.py_stub("usr/bin/python3")
        write_exe(self.bin / "runuser", '#!/bin/sh\necho "runuser $*" >> "$STUB_LOG"\nshift 3\nexec "$@"\n')
        etc = self.root / "etc/unifi-opnsense-sync"
        etc.mkdir(parents=True)
        (etc / "config.toml").write_text('[opnsense]\nurl = "https://opn"\nverify_tls = ""\n'
                                         '[unifi]\nurl = "https://unifi"\nverify_tls = false\n')
        r = self.run_install("lxc", "--release", NOCAFN_TAG, env={"STUB_USER_EXISTS": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("def ca_file(", (self.root / "opt/unifi-opnsense-sync/unifi_opnsense_sync.py").read_text())
        self.assertIn("systemctl enable --now unifi-opnsense-sync.timer", self.calls(), r.stdout)

    def test_lxc_adds_sbin_to_path(self) -> None:
        # su without "-" keeps the caller's PATH, often without /usr/sbin: useradd and runuser are there.
        self.py_stub("usr/bin/python3")
        for name in ("useradd", "runuser"):
            write_exe(self.bin / name, f'#!/bin/sh\necho "{name} PATH=$PATH" >> "$STUB_LOG"\n')
        etc = self.root / "etc/unifi-opnsense-sync"
        etc.mkdir(parents=True)
        (etc / "config.toml").write_text("x\n")
        path = f"{self.bin}:/usr/bin:/bin"
        r = self.run_install("lxc", env={"PATH": path})
        self.assertEqual(r.returncode, 0, r.stderr)
        for name in ("useradd", "runuser"):
            self.assertIn(f"{name} PATH={path}:/usr/sbin:/sbin\n", self.log.read_text())

    def test_lxc_read_check_that_cannot_run(self) -> None:
        # runuser or Python not found (127) or not runnable (126): not a file the user can't read.
        self.py_stub("usr/bin/python3")
        etc = self.root / "etc/unifi-opnsense-sync"
        etc.mkdir(parents=True)
        (etc / "config.toml").write_text("x\n")
        for rc in (126, 127):
            with self.subTest(rc=rc):
                self.log.unlink(missing_ok=True)
                write_exe(self.bin / "runuser", f'#!/bin/sh\necho "runuser $*" >> "$STUB_LOG"\nexit {rc}\n')
                r = self.run_install("lxc", env={"STUB_USER_EXISTS": "1"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"The read check could not run (exit {rc}): fix what is reported above, "
                              "then: sh install.sh lxc\n", r.stdout)
                self.assertNotIn("can't read", r.stdout)
                self.assertNotIn("systemctl enable --now unifi-opnsense-sync.timer", self.calls())

    def test_lxc_setup_at_a_terminal(self) -> None:
        self.py_stub("usr/bin/python3")
        main_fd, term_fd = os.openpty()
        try:
            r = self.run_install("lxc", stdin=term_fd)
        finally:
            os.close(term_fd)
            os.close(main_fd)
        self.assertEqual(r.returncode, 0, r.stderr)
        etc = self.root / "etc/unifi-opnsense-sync"
        py = self.root / "usr/bin/python3"
        app = self.root / "opt/unifi-opnsense-sync/unifi_opnsense_sync.py"
        self.assertEqual(self.calls()[-4:], [
            "systemctl daemon-reload",
            f"python3 {app} --setup -c {etc}/config.toml --env-file {etc}/sync.env",
            f"python3 {app} --check -c {etc}/config.toml --env-file {etc}/sync.env",   # as the runs get it
            "systemctl enable --now unifi-opnsense-sync.timer",
        ])
        self.assertIn(str(py), r.stdout)

    def setup_at_a_terminal(self, mode: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        main_fd, term_fd = os.openpty()
        try:
            return self.run_install(mode, stdin=term_fd, env=env)
        finally:
            os.close(term_fd)
            os.close(main_fd)

    def test_setup_leaves_next_to_the_installer(self) -> None:
        # Run by hand, the setup ends with its own "Next" lines; the installer prints its own.
        write_exe(self.root / "usr/bin/python3", PY_STUB.replace(
            'echo "python3 $*" >> "$STUB_LOG"\n',
            'echo "python3 $*" >> "$STUB_LOG"\necho "UNIFISYNC_INSTALLER=${UNIFISYNC_INSTALLER:-}" >> "$STUB_LOG"\n'))
        r = self.setup_at_a_terminal("lxc", {})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("UNIFISYNC_INSTALLER=1", self.log.read_text().splitlines())

    def test_lxc_failed_setup_starts_no_runs(self) -> None:
        self.py_stub("usr/bin/python3")
        r = self.setup_at_a_terminal("lxc", {"STUB_SETUP_RC": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Setup ended with exit 1.", r.stdout)
        self.assertFalse(any(c.startswith("systemctl enable") or "--check" in c for c in self.calls()))
        self.assertIn("Not started:", r.stdout)

    def test_ctrl_c_in_setup_still_prints_next(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                self.py_stub("usr/bin/python3")
                main_fd, term_fd = os.openpty()
                try:
                    r = self.run_install("lxc", stdin=term_fd, shell=shell, env={"STUB_SETUP_INT": "1"})
                finally:
                    os.close(term_fd)
                    os.close(main_fd)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("Set up:", r.stdout)

    def test_lxc_needs_root(self) -> None:
        self.py_stub("usr/bin/python3")
        before = tree(self.root)
        r = self.run_install("lxc", env={"STUB_UID": "1000"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("root", r.stderr)
        self.assertEqual(tree(self.root), before)
        self.assertEqual(self.calls(), [])

    def test_lxc_needs_python_311(self) -> None:
        write_exe(self.root / "usr/bin/python3", "#!/bin/sh\nexit 1\n")
        before = tree(self.root)
        r = self.run_install("lxc")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Python 3.11", r.stderr)
        self.assertEqual(tree(self.root), before)
        self.assertEqual(self.calls(), [])

    # ---- docker ----

    def test_docker_installs(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                d = self.root / "srv" / "sync"
                r = self.run_install("docker", "--dir", str(d), shell=shell,
                                     env={"STUB_UID": "1000"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(sorted(p.name for p in d.iterdir()),
                                 ["compose.yaml", "compose.yaml.sha256", "unifi_opnsense_sync.py"])
                self.assertEqual((d / "compose.yaml.sha256").read_text().strip(),
                                 hashlib.sha256((d / "compose.yaml").read_bytes()).hexdigest())
                self.assertEqual(self.mode("srv/sync/compose.yaml"), 0o644)
                self.assertEqual(self.mode("srv/sync/unifi_opnsense_sync.py"), 0o644)
                self.assertEqual(self.calls(), [])
                # No host Python 3.11+: the setup runs in a throwaway container.
                self.assertIn(f"docker run --rm -it -e UNIFISYNC_INSTALLER=1 -v {d}:/work -w /work -u 1000:0 "
                              "python:3.15-slim python unifi_opnsense_sync.py --setup "
                              "-c config.toml --env-file sync.env", r.stdout)
                # The container keeps the config.toml it started with (a bind mount of one file).
                self.assertIn("\n  Config edits: docker compose restart after changing config.toml\n", r.stdout)

                (d / "config.toml").write_text("x\n")
                (d / "sync.env").write_text("SYNC_ARGS=\n")
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual((d / "config.toml").read_text(), "x\n")
                self.assertEqual(self.calls(), [
                    f"docker compose --project-directory {d} pull",                # each update: a newer image
                    apply_call(d),                                      # SYNC_ARGS first: refused stops
                    (f"docker compose --project-directory {d} run --rm unifi-opnsense-sync python "
                     "/app/unifi_opnsense_sync.py --check -c /app/config.toml"),
                    f"docker compose --project-directory {d} up -d --force-recreate"])
                self.assertFalse((d / "compose.yaml.bak").exists())            # the same compose.yaml

    def test_docker_default_dir(self) -> None:
        r = self.run_install("docker")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue((self.tmp / "unifi-opnsense-sync" / "compose.yaml").is_file())

    def test_docker_needs_compose(self) -> None:
        d = self.tmp / "d"
        r = self.run_install("docker", "--dir", str(d), env={"STUB_NO_COMPOSE": "1"})
        self.assertEqual(r.returncode, 1)
        self.assertIn("Needs Docker Compose: install it.", r.stderr)
        self.assertFalse(d.exists())

    def plant_link(self, d: Path, mode: int) -> Path:
        """d (mode) holding the script's .new as a link to a victim file; returns the victim."""
        d.mkdir()
        d.chmod(mode)
        victim = self.tmp / "victim"
        victim.write_text("mine\n")
        (d / "unifi_opnsense_sync.py.new").symlink_to(victim)
        return victim

    def test_docker_refuses_a_dir_others_can_write(self) -> None:
        for mode in (0o777, 0o775):
            with self.subTest(mode=oct(mode)):
                d = self.tmp / f"shared{mode:o}"
                victim = self.plant_link(d, mode)
                r = self.run_install("docker", "--dir", str(d))
                self.assertEqual(r.returncode, 1)
                self.assertIn(f"{d} is writable by others: chmod go-w it.", r.stderr)
                self.assertEqual(victim.read_text(), "mine\n")
                self.assertEqual(self.calls(), [])

    def test_docker_replaces_a_planted_link(self) -> None:
        d = self.tmp / "mine"
        victim = self.plant_link(d, 0o755)
        r = self.run_install("docker", "--dir", str(d))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(victim.read_text(), "mine\n")
        script = d / "unifi_opnsense_sync.py"
        self.assertFalse(script.is_symlink())
        self.assertEqual(script.read_bytes(), (ROOT / "src/unifi_opnsense_sync.py").read_bytes())

    def test_a_folder_where_a_file_goes_stops(self) -> None:
        # Docker makes a folder for a missing bind-mount source: mv would put the file inside it.
        # Every target is looked at before the first is written: nothing is half replaced.
        d, units = self.tmp / "d", self.root / "etc/systemd/system"
        app = self.root / "usr/local/etc/unifi-opnsense-sync"
        targets = [("docker", d / n) for n in ("unifi_opnsense_sync.py", "compose.yaml", "compose.yaml.sha256")] \
            + [("lxc", self.root / "opt/unifi-opnsense-sync/unifi_opnsense_sync.py")] \
            + [("lxc", units / f"unifi-opnsense-sync.{n}") for n in ("service", "timer")] \
            + [("opnsense", app / n) for n in ("unifi_opnsense_sync.py", "run.sh")] \
            + [("opnsense", self.root / "usr/local/opnsense/service/conf/actions.d/actions_unifisync.conf"),
               ("opnsense", self.root / "usr/local/etc/inc/plugins.inc.d/unifisync.inc")]
        for mode, target in targets:
            for link in (False, True):
                with self.subTest(mode=mode, target=target.name, link=link):
                    shutil.rmtree(d, ignore_errors=True)
                    self.reset()
                    self.py_stub("usr/bin/python3")
                    if mode == "opnsense":
                        self.opnsense()
                    if link:
                        (self.tmp / "elsewhere").mkdir(exist_ok=True)
                        target.parent.mkdir(parents=True)
                        target.symlink_to(self.tmp / "elsewhere")
                    else:
                        target.mkdir(parents=True)
                    r = self.run_install(mode, *(["--dir", str(d)] if mode == "docker" else []))
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertEqual(r.stderr, f"install.sh: {target} is a folder: move it away\n")
                    self.assertEqual(list(target.iterdir()), [])
                    self.assertNotIn("+ install", r.stdout)
                    self.assertEqual(self.calls(), [])

    def test_docker_failed_check_starts_nothing(self) -> None:
        d = self.tmp / "d"
        d.mkdir()
        (d / "config.toml").write_text("x\n")
        (d / "sync.env").write_text("SYNC_ARGS=\n")
        # The running container keeps the script it started with; a restart mounts the new one.
        for running, line in (("1", ("Check failed: the running container keeps the version before; "
                                     "a restart starts this one.")),
                              ("", "Not started:  fix what is reported above")):
            with self.subTest(running=running):
                self.log.unlink(missing_ok=True)
                r = self.run_install("docker", "--dir", str(d), env={"STUB_CHECK_RC": "1", "STUB_RUNNING": running})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(line, r.stdout)
                self.assertFalse(any("up -d" in c for c in self.calls()))

    def test_docker_host_setup_is_checked_in_the_container(self) -> None:
        # The setup's checks ran on the host, whose names and routes the container may not have.
        write_exe(self.bin / "python3", PY_STUB)                   # host Python 3.11+
        d = self.tmp / "d"
        setup = f"python3 {d}/unifi_opnsense_sync.py --setup -c {d}/config.toml --env-file {d}/sync.env"
        check = (f"docker compose --project-directory {d} run --rm unifi-opnsense-sync python "
                 "/app/unifi_opnsense_sync.py --check -c /app/config.toml")
        up = f"docker compose --project-directory {d} up -d --force-recreate"
        pull = f"docker compose --project-directory {d} pull"
        for check_rc, calls in (("1", [setup, pull, apply_call(d), check]),
                                ("0", [setup, pull, apply_call(d), check, up])):
            with self.subTest(check_rc=check_rc):
                shutil.rmtree(d, ignore_errors=True)
                self.log.unlink(missing_ok=True)
                main_fd, term_fd = os.openpty()
                try:
                    r = self.run_install("docker", "--dir", str(d), stdin=term_fd, env={"STUB_CHECK_RC": check_rc})
                finally:
                    os.close(term_fd)
                    os.close(main_fd)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual([c for c in self.calls() if not c.endswith(" ps -q")], calls)
                self.assertEqual("Not started:" in r.stdout, check_rc == "1")

    def test_docker_pull_that_fails_warns_and_goes_on(self) -> None:
        d = self.tmp / "d"
        d.mkdir()
        (d / "config.toml").write_text("x\n")
        (d / "sync.env").write_text("SYNC_ARGS=\n")
        write_exe(self.bin / "docker", '#!/bin/sh\necho "docker $*" >> "$STUB_LOG"\n'
                                       'case $* in *" pull") exit 1;; esac\n')
        r = self.run_install("docker", "--dir", str(d))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("install.sh: warning: docker compose pull failed: the image already here is used.\n",
                      r.stderr)
        self.assertEqual(self.calls()[-1], f"docker compose --project-directory {d} up -d --force-recreate")

    def test_docker_keeps_a_changed_compose_yaml_and_reads_the_override(self) -> None:
        # An update replaces compose.yaml: the user's edits go to compose.yaml.bak; additions
        # belong in compose.override.yaml, which the installer's commands read too.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                # One day for the dated backups, so a run across midnight can't change it.
                day = "2026-01-02"
                write_exe(self.bin / "date", f'#!/bin/sh\n[ "$1" = +%Y-%m-%d ] && echo {day} && exit\n'
                                             'exec /bin/date "$@"\n')
                d = self.root / "srv" / "sync"
                d.mkdir(parents=True)
                (d / "config.toml").write_text("x\n")
                (d / "sync.env").write_text("SYNC_ARGS=\n")
                (d / "compose.yaml").write_text("my edits\n")
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual((d / "compose.yaml.bak").read_text(), "my edits\n")
                self.assertEqual((d / "compose.yaml").read_bytes(), (ROOT / "deploy/docker/compose.yaml").read_bytes())
                self.assertIn(f"+ mv -f {d}/compose.yaml {d}/compose.yaml.bak\n", r.stdout)
                (d / "compose.yaml.bak").write_text("older\n")              # unchanged: no new backup
                (d / "compose.override.yaml").write_text("services: {}\n")
                self.log.unlink()
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual((d / "compose.yaml.bak").read_text(), "older\n")
                self.assertNotIn("+ mv", r.stdout)
                (d / "compose.yaml").write_text("newer edits\n")       # changed again: an older backup stays
                self.log.unlink()
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual((d / "compose.yaml.bak").read_text(), "older\n")
                (d / "compose.yaml").write_text("newest edits\n")      # the same day: a second dated one
                self.log.unlink()
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual({p.name: p.read_text() for p in d.glob("compose.yaml.*-*-*.bak")},
                                 {f"compose.yaml.{day}.bak": "newer edits\n",
                                  f"compose.yaml.{day}-2.bak": "newest edits\n"}, r.stdout)
                # A file as an older release installed it (its hash in the stamp) is no edit: replaced.
                (d / "compose.yaml").write_text("an older release's\n")
                (d / "compose.yaml.sha256").write_text(hashlib.sha256(b"an older release's\n").hexdigest() + "\n")
                backups = sorted(p.name for p in d.glob("compose.yaml*.bak"))
                self.log.unlink()
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(sorted(p.name for p in d.glob("compose.yaml*.bak")), backups)
                self.assertNotIn("+ mv", r.stdout)
                self.assertEqual((d / "compose.yaml.sha256").read_text().strip(),
                                 hashlib.sha256((d / "compose.yaml").read_bytes()).hexdigest())
                # A file it can't read, with no stamp, can't be told from an edit: kept.
                (d / "compose.yaml.sha256").unlink()
                (d / "compose.yaml").write_text("unreadable edits\n")
                (d / "compose.yaml").chmod(0)
                self.log.unlink()
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                kept = [p for p in d.glob("compose.yaml*.bak") if p.name not in backups]
                self.assertEqual(len(kept), 1, r.stdout)
                kept[0].chmod(0o644)
                self.assertEqual(kept[0].read_text(), "unreadable edits\n")
                both = f"docker compose --project-directory {d}"           # Compose finds the override
                self.assertEqual(self.calls(), [
                    f"{both} pull",
                    apply_call(d),
                    (f"{both} run --rm unifi-opnsense-sync python /app/unifi_opnsense_sync.py --check "
                     "-c /app/config.toml"),
                    f"{both} up -d --force-recreate"])
                self.assertIn("docker compose restart after changing config.toml", r.stdout)

    def test_docker_reads_the_override_compose_reads(self) -> None:
        # Compose takes the first of compose.override.yml, .yaml, docker-compose.override.yml, .yaml:
        # run in the folder, the installer's calls read the one the user's own commands read.
        d = self.tmp / "d"
        d.mkdir()
        (d / "config.toml").write_text("x\n")
        (d / "sync.env").write_text("SYNC_ARGS=\n")
        (d / "compose.override.yml").write_text("services: {}\n")
        # COMPOSE_FILE and COMPOSE_ENV_FILES from the shell would point Compose at other files: not
        # passed on, and a warning says the printed commands need them unset. The project name is
        # honoured, as 0.1.3 did (else an update would start a second project beside the old one).
        shell_env = {"COMPOSE_FILE": "/srv/other/compose.yaml", "COMPOSE_ENV_FILES": "/srv/other/.env",
                     "COMPOSE_PROJECT_NAME": "other"}
        r = self.run_install("docker", "--dir", str(d), env=shell_env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("install.sh: warning: COMPOSE_FILE COMPOSE_ENV_FILES set in this shell: "
                      "unset them for the commands below\n", r.stderr)
        self.assertIn("project other\n", r.stderr)
        compose = f"docker compose --project-directory {d}"
        self.assertEqual(self.calls(), [
            f"{compose} pull",
            apply_call(d),
            f"{compose} run --rm unifi-opnsense-sync python /app/unifi_opnsense_sync.py --check -c /app/config.toml",
            f"{compose} up -d --force-recreate"])
        self.assertNotIn(" -f ", self.log.read_text())
        # One of them set: "it".
        r = self.run_install("docker", "--dir", str(d), env={"COMPOSE_FILE": "/srv/other/compose.yaml"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("install.sh: warning: COMPOSE_FILE set in this shell: unset it for the commands below\n",
                      r.stderr)

    def test_docker_mount_whose_ca_pem_is_gone_stops(self) -> None:
        # Mounted by an earlier install, then deleted (or a folder Docker made in its place), with a
        # config that names it: the runs would fail. Stops before anything changes.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                d = self.root / "d"
                d.mkdir()
                (d / "config.toml").write_text('[opnsense]\nverify_tls = "/app/ca.pem"\n')
                (d / "sync.env").write_text("SYNC_ARGS=\n")
                (d / "ca.pem").write_text("x\n")
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                compose = (d / "compose.yaml").read_bytes()
                self.assertIn(b"\n      - ./ca.pem:/app/ca.pem:ro\n", compose)
                for gone, why, dry in (("deleted", "is missing: put it back", []),
                                       ("deleted", "is missing: put it back", ["--dry-run"]),
                                       ("a broken link", "isn't a file: replace it with the CA file", []),
                                       ("a folder", "isn't a file: replace it with the CA file", [])):
                    (d / "ca.pem").unlink(missing_ok=True)
                    if gone == "a folder":
                        (d / "ca.pem").mkdir()
                    elif gone == "a broken link":
                        (d / "ca.pem").symlink_to(self.tmp / "moved.pem")
                    self.log.unlink(missing_ok=True)
                    r = self.run_install("docker", *dry, "--dir", str(d), shell=shell)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn(f"install.sh: {d}/ca.pem {why}, or change verify_tls in config.toml\n", r.stderr)
                    self.assertEqual(self.calls(), [])
                    self.assertEqual((d / "compose.yaml").read_bytes(), compose)
                # verify_tls changed: no longer needed, so the update goes on without the mount.
                (d / "config.toml").write_text("[opnsense]\nverify_tls = false # was /app/ca.pem\n")
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertNotIn(b"\n      - ./ca.pem:/app/ca.pem:ro\n", (d / "compose.yaml").read_bytes())

    def test_apply_line_says_when_sync_args_apply(self) -> None:
        # SYNC_ARGS read as the new script reads it: "--appl" counts. Docker asks the container: Compose
        # cuts an inline comment, which the other runs keep (and refuse: a release before
        # sync_args_refused shows the how-to; the others stop, test_sync_args_the_runs_refuse_stop_the_install).
        self.opnsense()
        self.py_stub("usr/bin/python3")
        write_exe(self.bin / "python3", PY_STUB)                   # docker: host Python 3.11+
        etc, app, d = (self.root / "etc/unifi-opnsense-sync", self.root / "usr/local/etc/unifi-opnsense-sync",
                       self.tmp / "d")
        d.mkdir()
        (d / "config.toml").write_text("x\n")
        modes = (("lxc", [], etc / "sync.env", f"{etc}/sync.env", f"SYNC_ARGS=--apply in {etc}/sync.env"),
                 ("opnsense", [], app / "sync.env", f"{app}/sync.env", f"SYNC_ARGS=--apply in {app}/sync.env"),
                 ("docker", ["--dir", str(d)], d / "sync.env", "sync.env",
                  "SYNC_ARGS=--apply in sync.env, then docker compose up -d --force-recreate"))
        for mode, extra, envf, shown, howto in modes:
            envf.parent.mkdir(parents=True, exist_ok=True)
            for args, tag, on in (("--apply", TAG, True), ("--only vlans --appl", TAG, True), ("", TAG, False),
                                  ("--apply # note", TAG if mode == "docker" else NOREFUSE_TAG, mode == "docker"),
                                  ("--aply", NOREFUSE_TAG, False), ("--apply", NOREFUSE_TAG, True),
                                  ("--apply", NOAPPLY_TAG, False)):    # a release without sync_args_apply
                with self.subTest(mode=mode, args=args, tag=tag):
                    envf.write_text(f"SYNC_ARGS={args}\n")
                    r = self.run_install(mode, *extra, "--release", tag)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    line = f"on (SYNC_ARGS has --apply in {shown})" if on else howto
                    self.assertIn(f"\n  Apply:        {line}\n", r.stdout)
        # Docker without a host Python 3.11+: the container answers all the same.
        write_exe(self.bin / "python3", "#!/bin/sh\nexit 1\n")
        (d / "sync.env").write_text("SYNC_ARGS=--apply\n")
        r = self.run_install("docker", "--dir", str(d))
        self.assertIn("\n  Apply:        on (SYNC_ARGS has --apply in sync.env)\n", r.stdout)
        # A dry run only says what it would ask.
        self.log.unlink()
        r = self.run_install("docker", "--dry-run", "--dir", str(d))
        self.assertEqual(r.returncode, 0, r.stderr)
        assert APPLY_IN
        self.assertIn("\n+ ask the container whether SYNC_ARGS applies\n", r.stdout)
        self.assertIn(f"\n  Apply:        {modes[2][4]}\n", r.stdout)
        self.assertEqual(self.calls(), [])

    def test_apply_line_when_the_script_cannot_read_sync_env(self) -> None:
        # A sync.env the script refuses (here a backslash): whether the runs apply is unknown, and why is said.
        self.opnsense()
        self.py_stub("usr/bin/python3")
        for mode, folder in (("lxc", "etc/unifi-opnsense-sync"), ("opnsense", "usr/local/etc/unifi-opnsense-sync")):
            with self.subTest(mode=mode):
                d = self.root / folder
                d.mkdir(parents=True, exist_ok=True)
                (d / "config.toml").write_text("x\n")
                (d / "sync.env").write_text("SYNC_ARGS=--apply\nUNIFI_PASS=ab\\cd\n")
                r = self.run_install(mode, env={"STUB_CHECK_RC": "1"})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"\n  Apply:        unknown: {d}/sync.env, line 2: UNIFI_PASS: no backslashes; "
                              "systemd and Compose read them differently\n", r.stdout)
                self.assertNotIn("SYNC_ARGS=--apply in", r.stdout)

    def test_sync_args_the_runs_refuse_stop_the_install(self) -> None:
        # A typo, or an inline comment systemd and run.sh keep: every run would stop at its options
        # (exit 64, no alert), so no runs start. Docker asks the container, whose Compose cuts the comment.
        self.opnsense()
        self.py_stub("usr/bin/python3")
        etc, app, d = (self.root / "etc/unifi-opnsense-sync", self.root / "usr/local/etc/unifi-opnsense-sync",
                       self.tmp / "d")
        modes = (("lxc", [], etc, "systemctl enable"), ("opnsense", [], app, "unifisync.inc"),
                 ("docker", ["--dir", str(d)], d, " up -d"))
        for mode, extra, folder, start in modes:
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "config.toml").write_text("x\n")
            envf = folder / "sync.env"
            for args, why in (("--aply", "unrecognized arguments: --aply"),
                              ("--apply # note", "unrecognized arguments: # note"),
                              ("--only", "argument --only: expected one argument")):
                if mode == "docker" and "#" in args:
                    continue
                with self.subTest(mode=mode, args=args):
                    self.log.unlink(missing_ok=True)
                    envf.write_text(f"SYNC_ARGS={args}\n")
                    r = self.run_install(mode, *extra)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertEqual(without_owner_warnings(r.stderr), f"install.sh: SYNC_ARGS in {envf} is refused: {why}\n")
                    self.assertFalse(any(start in c for c in self.calls()), self.calls())
                    if mode == "opnsense":          # the new action file is in place: configd reads it
                        self.assertEqual(self.calls()[-2:], ["service configd restart", "configctl -w 15 cron restart"])
            # Refused while the check fails too: the runs set up before would read them as well.
            with self.subTest(mode=mode, args="--aply", check="fails"):
                self.log.unlink(missing_ok=True)
                envf.write_text("SYNC_ARGS=--aply\n")
                r = self.run_install(mode, *extra, env={"STUB_CHECK_RC": "1"})
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertEqual(without_owner_warnings(r.stderr),
                                 f"install.sh: SYNC_ARGS in {envf} is refused: unrecognized arguments: --aply\n")
            # The same with no --apply: the runs start, as dry runs.
            with self.subTest(mode=mode, args="--only names"):
                self.log.unlink(missing_ok=True)
                envf.write_text("SYNC_ARGS=--only names\n")
                r = self.run_install(mode, *extra)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(any(start in c for c in self.calls()), self.calls())

    def test_refused_sync_args_reason_is_printable(self) -> None:
        # The reason quotes SYNC_ARGS: control characters as "?" (no escape sequence reaches the terminal),
        # and a character the locale can't encode escaped, still refused (not read as "no --apply"; Python
        # 3.15's UTF-8 mode prints it as it is).
        self.opnsense()
        self.py_stub("usr/bin/python3")
        etc, app, d = (self.root / "etc/unifi-opnsense-sync", self.root / "usr/local/etc/unifi-opnsense-sync",
                       self.tmp / "d")
        cases = (("--apply --bad\x1b[31mX", {}, ["--bad?[31mX"]),
                 ("—apply", {"LC_ALL": "en_US.ISO8859-1"}, ["\\u2014apply", "—apply"]))
        for mode, extra, folder in (("lxc", [], etc), ("opnsense", [], app), ("docker", ["--dir", str(d)], d)):
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "config.toml").write_text("x\n")
            for args, env, why in cases:
                if mode == "docker" and env:                    # the container's locale is UTF-8
                    continue
                with self.subTest(mode=mode, args=args):
                    (folder / "sync.env").write_text(f"SYNC_ARGS={args}\n", encoding="utf-8")
                    r = self.run_install(mode, *extra, env=env)
                    self.assertEqual(r.returncode, 1, r.stdout)
                    self.assertIn(without_owner_warnings(r.stderr), [
                        f"install.sh: SYNC_ARGS in {folder}/sync.env is refused: unrecognized arguments: {w}\n"
                        for w in why])

    def test_apply_check_reason_in_a_latin1_locale(self) -> None:
        # Without UTF-8 mode (3.15's default, and CPython's for the C locale) a reason the locale can't
        # encode is escaped, and SYNC_ARGS still refused (exit 3, not 1: "no --apply").
        code = re.search(r"^APPLY_CHECK='(.*?)'$", INSTALL.read_text(), re.MULTILINE | re.DOTALL)
        assert code, "APPLY_CHECK not found"
        env = dict(os.environ, LC_ALL="en_US.ISO8859-1")           # -I: no PYTHON* variable counts
        py = [sys.executable, "-I", "-B", "-X", "utf8=0", "-c"]     # as the installer runs it, UTF-8 mode off
        enc = subprocess.run([*py, "import sys; print(sys.stdout.encoding)"],
                             env=env, capture_output=True, text=True, check=False).stdout.strip().lower()
        if enc.replace("-", "").replace("_", "") not in ("iso88591", "latin1"):
            self.skipTest(f"no en_US.ISO8859-1 locale here (stdout: {enc})")
        envf = self.tmp / "sync.env"
        envf.write_text("SYNC_ARGS=\u2014apply\n", encoding="utf-8")
        r = subprocess.run([*py, code[1], str(ROOT / "src"), str(envf)],
                           env=env, capture_output=True, check=False)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertEqual(r.stdout, b"unrecognized arguments: \\u2014apply\n")

    def test_docker_sync_interval_the_loop_refuses_stops_the_install(self) -> None:
        # The loop would exit at once, and Docker restart it for good: no runs start.
        d = self.tmp / "d"
        d.mkdir()
        (d / "config.toml").write_text("x\n")
        envf = d / "sync.env"
        for interval, ok in (("10min", False), ("0", False), ("5 m", False), ("", True), ("300", True)):
            with self.subTest(interval=interval):
                self.log.unlink(missing_ok=True)
                envf.write_text(f"SYNC_ARGS=\nSYNC_INTERVAL={interval}\n")
                r = self.run_install("docker", "--dir", str(d))
                self.assertEqual(r.returncode, 0 if ok else 1, r.stdout)
                if not ok:
                    self.assertEqual(r.stderr, f"install.sh: SYNC_INTERVAL in {envf} must be a number of seconds over 0\n")
                self.assertEqual(any(" up -d" in c for c in self.calls()), ok, self.calls())
        # A release whose loop doesn't check it: as before.
        top = Path(self.assets_dir.name)
        old = top / "v0.0.9"
        shutil.copytree(top / TAG, old)
        self.addCleanup(shutil.rmtree, old)
        compose = (old / "compose.yaml").read_text()
        assert compose.count("SYNC_INTERVAL must be a number of seconds") == 1
        (old / "compose.yaml").write_text(compose.replace("SYNC_INTERVAL must be a number of seconds", "no"))
        write_sums(old)
        self.server.releases["v0.0.9"] = old
        self.addCleanup(self.server.releases.pop, "v0.0.9")
        self.log.unlink(missing_ok=True)
        envf.write_text("SYNC_ARGS=\nSYNC_INTERVAL=10min\n")
        r = self.run_install("docker", "--dir", str(d), "--release", "v0.0.9")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(any(" up -d" in c for c in self.calls()), self.calls())

    # ---- opnsense ----

    def test_opnsense_installs(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                self.opnsense()
                r = self.run_install("opnsense", shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                app = "usr/local/etc/unifi-opnsense-sync/"
                for rel, mode in [
                    (app + "unifi_opnsense_sync.py", 0o644),
                    (app + "run.sh", 0o755),
                    ("usr/local/opnsense/service/conf/actions.d/actions_unifisync.conf",
                     0o644),
                ]:
                    self.assertEqual(self.mode(rel), mode, rel)
                # No config yet: no 10-minute job, which would only fail.
                inc = self.root / "usr/local/etc/inc/plugins.inc.d/unifisync.inc"
                self.assertFalse(inc.exists())
                calls = self.calls()
                self.assertEqual(calls[0], f"chown 0:0 {self.root / app}")      # the folder it made
                self.assertTrue(calls[1].startswith("chown 0:0 "))
                self.assertEqual(calls[2:], ["service configd restart",
                                             "configctl -w 15 cron restart"])
                self.assertIn("configctl unifisync run", r.stdout)
                self.assertIn("then:", r.stdout)

                (self.root / app / "config.toml").write_text("x\n")
                r = self.run_install("opnsense", shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(self.mode("usr/local/etc/inc/plugins.inc.d/unifisync.inc"), 0o644)
                self.assertEqual(inc.read_bytes(), (ROOT / "deploy/opnsense/unifisync.inc").read_bytes())
                calls = self.calls()
                self.assertIn("--check -c", calls[-4])
                self.assertIn(str(inc), calls[-3])
                self.assertEqual(calls[-2:], ["service configd restart", "configctl -w 15 cron restart"])

    def test_opnsense_failed_check_keeps_the_job(self) -> None:
        self.opnsense()
        app = self.root / "usr/local/etc/unifi-opnsense-sync"
        app.mkdir(parents=True)
        (app / "config.toml").write_text("x\n")
        inc = self.root / "usr/local/etc/inc/plugins.inc.d/unifisync.inc"
        inc.parent.mkdir(parents=True)
        inc.write_text("<?php // set up before\n")
        r = self.run_install("opnsense", env={"STUB_CHECK_RC": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Check failed: runs set up before go on, with this version.", r.stdout)
        self.assertRegex(r.stdout, r"\n\+ \S+/usr/local/bin/python3 \S+/unifi_opnsense_sync\.py --check -c ")
        self.assertNotIn("env -i", r.stdout)
        self.assertEqual(inc.read_text(), "<?php // set up before\n")
        self.assertFalse(any(str(inc) in c for c in self.calls()))

    def test_opnsense_check_runs_as_the_runs_do(self) -> None:
        # run.sh's runs go on as nobody once sync.env is read: the check too, with a script that can.
        app = self.root / "usr/local/etc/unifi-opnsense-sync"
        for tag, extra in ((TAG, " --run-as nobody"), (NORUNAS_TAG, "")):
            with self.subTest(tag=tag):
                self.reset()
                self.opnsense()
                app.mkdir(parents=True)
                (app / "config.toml").write_text("x\n")
                r = self.run_install("opnsense", "--release", tag)
                self.assertEqual(r.returncode, 0, r.stderr)
                check = f"{app}/unifi_opnsense_sync.py --check -c {app}/config.toml --env-file {app}/sync.env{extra}"
                self.assertIn(f"python3 {check}", self.calls())
                self.assertIn(f"\n  Check:        {self.root}/usr/local/bin/python3 {check}\n", r.stdout)

    def test_check_gets_the_environment_the_runs_get(self) -> None:
        # The runs get only sync.env (systemd, configd): variables exported in the installer's shell
        # would win over it, or change the proxy and the CA files, for the check alone.
        shell = {"OPN_KEY": "from-shell", "UNIFI_API_KEY": "from-shell", "HC_URL": "https://hc.invalid/x",
                 "NTFY_TOKEN": "t", "https_proxy": "http://127.0.0.1:9", "SSL_CERT_FILE": "/nowhere.pem",
                 "LANG": "C.UTF-8", "LC_CTYPE": "C.UTF-8"}
        for mode, folder in (("lxc", "etc/unifi-opnsense-sync"), ("opnsense", "usr/local/etc/unifi-opnsense-sync")):
            with self.subTest(mode=mode):
                self.reset()
                self.opnsense()
                self.py_stub("usr/bin/python3")
                (self.root / folder).mkdir(parents=True)
                (self.root / folder / "config.toml").write_text("x\n")
                r = self.run_install(mode, env=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                seen = dict(ln.split("=", 1) for ln in Path(f"{self.log}.env").read_text().splitlines())
                for name in ("OPN_KEY", "UNIFI_API_KEY", "HC_URL", "NTFY_TOKEN", "https_proxy", "SSL_CERT_FILE",
                             "UNIFISYNC_ROOT", "STUB_LOG"):
                    self.assertNotIn(name, seen)
                self.assertEqual((seen["LANG"], seen["LC_CTYPE"], seen["HOME"]), ("C.UTF-8", "C.UTF-8", str(self.tmp)))
                self.assertIn(str(self.bin), seen["PATH"])

    def test_check_after_the_setup_gets_the_environment_the_runs_get(self) -> None:
        # The setup's own check ran in this shell's environment: a passing one is checked again as the runs get it.
        shell = {"HC_URL": "https://hc.invalid/x", "https_proxy": "http://127.0.0.1:9", "SSL_CERT_FILE": "/nowhere.pem"}
        for mode, start in (("lxc", "systemctl enable"), ("opnsense", "unifisync.inc")):
            for check_rc in ("0", "1"):
                with self.subTest(mode=mode, check_rc=check_rc):
                    self.reset()
                    self.opnsense()
                    self.py_stub("usr/bin/python3")
                    r = self.setup_at_a_terminal(mode, {**shell, "STUB_CHECK_RC": check_rc})
                    self.assertEqual(r.returncode, 0, r.stderr)
                    calls = self.calls()
                    setup = next(i for i, c in enumerate(calls) if "--setup" in c)
                    self.assertIn("--check -c", calls[setup + 1])
                    seen = dict(ln.split("=", 1) for ln in Path(f"{self.log}.env").read_text().splitlines())
                    self.assertFalse(set(shell) & set(seen), seen)
                    self.assertEqual(any(start in c for c in calls), check_rc == "0", calls)
                    self.assertEqual("Not started:" in r.stdout, check_rc == "1", r.stdout)

    def test_opnsense_needs_opnsense(self) -> None:
        r = self.run_install("opnsense")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Not OPNsense", r.stderr)

    # ---- releases ----

    def test_release_picks_that_release(self) -> None:
        for option in ("--release", "--version"):                # --version: the 0.1.0 name
            with self.subTest(option=option):
                self.reset()
                self.opnsense()
                r = self.run_install("opnsense", option, OLD_TAG)
                self.assertEqual(r.returncode, 0, r.stderr)
                script = self.root / "usr/local/etc/unifi-opnsense-sync/unifi_opnsense_sync.py"
                self.assertTrue(script.read_text().endswith("# old release\n"))
        r = self.run_install("opnsense", "--release")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--release needs a tag, like v0.1.0.", r.stderr)

    def test_tampered_asset_installs_nothing(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                self.opnsense()
                before = tree(self.root)
                r = self.run_install("opnsense", "--release", BAD_TAG, shell=shell)
                self.assertEqual(r.returncode, 1)
                self.assertIn("Checksum mismatch: unifi_opnsense_sync.py", r.stderr)
                self.assertEqual(tree(self.root), before)
                self.assertEqual(self.calls(), [])

    def test_no_release(self) -> None:
        self.server.latest = None
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                self.py_stub("usr/bin/python3")
                r = self.run_install("lxc", shell=shell)
                self.assertEqual(r.returncode, 1)
                self.assertIn("No release yet", r.stderr)
                self.assertEqual(self.calls(), [])

    def test_github_error_is_not_no_release(self) -> None:
        for status in (503, 429):
            self.server.latest_status = status
            for shell in SHELLS:
                with self.subTest(status=status, shell=shell):
                    self.reset()
                    self.py_stub("usr/bin/python3")
                    r = self.run_install("lxc", shell=shell)
                    self.assertEqual(r.returncode, 1)
                    self.assertIn("Download failed: ", r.stderr)
                    self.assertIn(f"(HTTP {status})", r.stderr)
                    self.assertEqual(self.calls(), [])

    def path_without(self, *names: str) -> str:
        """A PATH of the stubs and the system's commands, without names."""
        sysbin = Path(tempfile.mkdtemp(dir=self.tmp))
        for d in SYS_PATH.split(":"):
            if not os.path.isdir(d):
                continue
            for name in os.listdir(d):
                if name not in names and not (sysbin / name).exists():
                    (sysbin / name).symlink_to(os.path.join(d, name))
        return f"{self.bin}:{sysbin}"

    def no_curl_path(self) -> str:
        """A PATH of the stubs and the system's commands, without curl, wget and fetch."""
        return self.path_without("curl", "wget", "fetch")

    def test_wget_downloads_the_release(self) -> None:
        write_exe(self.bin / "wget", WGET_STUB)
        self.py_stub("usr/bin/python3")
        r = self.run_install("lxc", env={"PATH": self.no_curl_path()})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"Release {TAG}", r.stdout)
        self.assertEqual((self.root / "opt/unifi-opnsense-sync/unifi_opnsense_sync.py").read_bytes(),
                         (ROOT / "src/unifi_opnsense_sync.py").read_bytes())

    def test_busybox_wget_finds_the_latest_release(self) -> None:
        # No --max-redirect: it follows the redirect; the tag comes from the first Location line.
        write_exe(self.bin / "wget", BUSYBOX_WGET_STUB)
        self.py_stub("usr/bin/python3")
        path = self.no_curl_path()
        r = self.run_install("lxc", env={"PATH": path})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"Release {TAG}", r.stdout)
        self.assertEqual((self.root / "opt/unifi-opnsense-sync/unifi_opnsense_sync.py").read_bytes(),
                         (ROOT / "src/unifi_opnsense_sync.py").read_bytes())
        # One that doesn't check certificates: refused before anything is installed, with or without --release.
        for args in ((), ("--release", TAG)):
            with self.subTest(args=args):
                self.reset()
                write_exe(self.bin / "wget", BUSYBOX_WGET_STUB)
                self.py_stub("usr/bin/python3")
                r = self.run_install("lxc", *args, env={"PATH": path, "STUB_NO_TLS_CHECK": "1"})
                self.assertEqual(r.returncode, 1, r.stdout)
                self.assertIn("install.sh: this BusyBox wget doesn't check TLS certificates: install curl, "
                              "then run this again", r.stderr)
                self.assertFalse((self.root / "opt/unifi-opnsense-sync").exists())
        self.server.latest = None
        r = self.run_install("lxc", env={"PATH": path})
        self.assertEqual(r.returncode, 1)
        self.assertIn("No release yet", r.stderr)
        self.server.latest_status = 503
        r = self.run_install("lxc", env={"PATH": path})
        self.assertEqual(r.returncode, 1)
        self.assertIn("/releases/latest (HTTP 503)", r.stderr)

    def test_sha256_and_shasum_check_the_release(self) -> None:
        shasum = shutil.which("shasum", path=SYS_PATH)
        stubs = {"sha256": SHA256_STUB}
        if shasum:
            stubs["shasum"] = f'#!/bin/sh\necho "shasum $*" >> "$STUB_LOG"\nexec {shasum} "$@"\n'
        for name, text in stubs.items():
            with self.subTest(tool=name):
                self.reset()
                for other in stubs:
                    (self.bin / other).unlink(missing_ok=True)
                write_exe(self.bin / name, text)
                self.py_stub("usr/bin/python3")
                r = self.run_install("lxc", env={"PATH": self.path_without("sha256sum", "sha256", "shasum")})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn({"sha256": "sha256 -q ", "shasum": "shasum -a 256 "}[name], self.log.read_text())
                self.assertTrue((self.root / "opt/unifi-opnsense-sync/unifi_opnsense_sync.py").is_file())

    def test_gnu_sha256sum_escaped_names(self) -> None:
        # GNU sha256sum starts the line with "\\" for a name with a backslash: the hash is the same.
        write_exe(self.bin / "sha256sum", GNU_SHA256SUM_STUB)
        d = self.tmp / "a\\b"
        for _ in range(2):
            r = self.run_install("docker", "--dir", str(d))
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(p.name for p in d.iterdir()),
                         ["compose.yaml", "compose.yaml.sha256", "unifi_opnsense_sync.py"])
        self.assertEqual((d / "compose.yaml.sha256").read_text().strip(),
                         hashlib.sha256((d / "compose.yaml").read_bytes()).hexdigest())
        tmpdir = self.tmp / "t\\x"
        tmpdir.mkdir()
        r = self.run_install("docker", "--dir", str(d), env={"TMPDIR": str(tmpdir)})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(list(tmpdir.iterdir()), [])

    def test_wget_failure_is_reported(self) -> None:
        write_exe(self.bin / "wget", '#!/bin/sh\necho "failed: Connection refused." >&2\nexit 4\n')
        self.py_stub("usr/bin/python3")
        r = self.run_install("lxc", env={"PATH": self.no_curl_path()})
        self.assertEqual(r.returncode, 1)
        self.assertIn("Cannot reach", r.stderr)
        self.assertEqual(self.calls(), [])

    def test_fetch_finds_the_latest_release(self) -> None:
        self.opnsense()
        write_exe(self.bin / "fetch", FETCH_STUB)
        r = self.run_install("opnsense", env={"PATH": self.no_curl_path()})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"Release {TAG}", r.stdout)
        self.assertTrue((self.root / "usr/local/etc/unifi-opnsense-sync/run.sh").is_file())

    def test_asset_not_in_sha256sums_installs_nothing(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                self.opnsense()
                before = tree(self.root)
                r = self.run_install("opnsense", "--release", NOSUM_TAG, shell=shell)
                self.assertEqual(r.returncode, 1)
                self.assertIn("Checksum mismatch: run.sh", r.stderr)
                self.assertEqual(tree(self.root), before)
                self.assertEqual(self.calls(), [])

    def test_missing_release(self) -> None:
        self.py_stub("usr/bin/python3")
        r = self.run_install("lxc", "--release", "v0.0.1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Download failed", r.stderr)

    def test_dry_run_changes_nothing(self) -> None:
        self.opnsense()
        self.py_stub("usr/bin/python3")
        d = self.tmp / "d"
        for mode, extra in [("lxc", []), ("opnsense", []), ("docker", ["--dir", str(d)])]:
            for shell in SHELLS:
                with self.subTest(mode=mode, shell=shell):
                    before = tree(self.root)
                    r = self.run_install(mode, "--dry-run", *extra, shell=shell,
                                         env={"STUB_UID": "1000"})
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIn("Dry run", r.stdout)
                    self.assertIn("+ install 0644", r.stdout)
                    self.assertEqual(tree(self.root), before)
                    self.assertEqual(self.calls(), [])
                    self.assertFalse(d.exists())

    # ---- OPNsense run.sh ----

    def run_sh(self, env_file: str, shell: str, rc: int = 0, logger_rc: int = 0,
               locked: bool = False, timed_out: bool = False) -> subprocess.CompletedProcess[str]:
        """deploy/opnsense/run.sh with its paths moved under self.tmp: a stub Python (the real one
        reads sync.env) that logs its arguments and environment, a stub logger, and a stub lockf
        that logs its arguments and runs the command, or finds the lock held (locked), and a stub
        timeout that runs it, or ends it as timeout(1) does at the time limit (timed_out)."""
        app = self.tmp / "app"
        app.mkdir(exist_ok=True)
        shutil.copy(ROOT / "src/unifi_opnsense_sync.py", app)
        (app / "sync.env").write_text(env_file)
        py, logger = self.tmp / "py", self.tmp / "logger"
        write_exe(py, f'#!/bin/sh\ncase $1 in -I) exec "{sys.executable}" "$@";; esac\n'
                      'for a in "$@"; do echo "$a"; done > args\nenv > env\n'
                      'echo "sync out"; echo "sync err" >&2; exit "$STUB_RC"\n')
        write_exe(logger, '#!/bin/sh\n{ echo "logger $*"; cat; } > logged\nexit "$STUB_LOGGER_RC"\n')
        lockf = self.tmp / "lockf"
        write_exe(lockf, '#!/bin/sh\necho "$*" > lockf_args\n[ -z "$STUB_LOCKED" ] || exit 75\n'
                         'shift 4\nexec "$@"\n')
        timeout = self.tmp / "timeout"
        write_exe(timeout, '#!/bin/sh\n[ -z "$STUB_TIMED_OUT" ] || exit 124\nshift 3\nexec "$@"\n')
        text = (ROOT / "deploy/opnsense/run.sh").read_text()
        for real, fake in (("/usr/local/etc/unifi-opnsense-sync", app), ("/usr/local/bin/python3", py),
                           ("/usr/bin/logger", logger), ("/usr/bin/lockf", lockf),
                           ("/usr/bin/timeout", timeout)):
            self.assertEqual(text.count(real), 1, real)
            text = text.replace(real, str(fake))
        write_exe(self.tmp / "run.sh", text)
        for name in ("args", "env", "logged", "lockf_args"):
            (self.tmp / name).unlink(missing_ok=True)
        return subprocess.run([shell, str(self.tmp / "run.sh")], check=False, capture_output=True, text=True,
                              timeout=30, cwd=self.tmp, env={"PATH": SYS_PATH, "STUB_RC": str(rc),
                                                                     "STUB_LOGGER_RC": str(logger_rc),
                                                                     "STUB_LOCKED": "1" if locked else "",
                                                                     "STUB_TIMED_OUT": "1" if timed_out else ""})

    def test_run_sh_runs_one_at_a_time(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                r = self.run_sh("SYNC_ARGS=\n", shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual((self.tmp / "lockf_args").read_text(),
                                 f"-s -t 0 /var/run/unifi-opnsense-sync.lock {self.tmp / 'timeout'} -k 90 300 "
                                 f"{self.tmp / 'py'} "
                                 f"{self.tmp / 'app/unifi_opnsense_sync.py'} -c {self.tmp / 'app/config.toml'} "
                                 f"--env-file {self.tmp / 'app/sync.env'} --run-as nobody\n")
                # The last run still holds the lock: this one says so and ends as done.
                r = self.run_sh("SYNC_ARGS=\n", shell, rc=1, locked=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertFalse((self.tmp / "args").exists())
                self.assertEqual((self.tmp / "logged").read_text(),
                                 "logger -t unifi-opnsense-sync\nskipped: the last run is still going\n")

    def test_run_sh_stops_a_run_after_5_minutes(self) -> None:
        # A hung run would hold the lock: every later run skipped, no alert. Stopped as on LXC.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                r = self.run_sh("SYNC_ARGS=\n", shell, timed_out=True)
                self.assertEqual(r.returncode, 124, r.stderr)
                self.assertEqual((self.tmp / "logged").read_text(),
                                 "logger -t unifi-opnsense-sync\nstopped: the run took over 5 minutes\n")

    def test_run_sh_reads_sync_env_as_check_does(self) -> None:
        app = self.tmp / "app"
        base = ["-c", f"{app}/config.toml", "--env-file", f"{app}/sync.env", "--run-as", "nobody"]
        for shell in SHELLS:
            with self.subTest(shell=shell):
                r = self.run_sh("SYNC_ARGS=--apply --only vlans\nUNIFI_PASS=x:~;$$\n", shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                args = (self.tmp / "args").read_text().splitlines()
                self.assertEqual(args, [str(app / "unifi_opnsense_sync.py"), *base, "--apply", "--only", "vlans"])
                self.assertNotIn("UNIFI_PASS", (self.tmp / "env").read_text())  # the script reads the file
                self.assertEqual((self.tmp / "logged").read_text(),
                                 "logger -t unifi-opnsense-sync\nsync out\nsync err\n")
                # A file the reader refuses: the run still starts, and its error goes to the log.
                self.run_sh("export SYNC_ARGS=--apply\n", shell, rc=1)
                self.assertEqual((self.tmp / "args").read_text().splitlines()[1:], base)

    def test_run_sh_returns_the_sync_status(self) -> None:
        for shell in SHELLS:
            for rc in (0, 1, 2):
                with self.subTest(shell=shell, rc=rc):
                    r = self.run_sh("SYNC_ARGS=\n", shell, rc)
                    self.assertEqual(r.returncode, rc, r.stderr)
                    self.assertEqual(r.stdout, "")
                with self.subTest(shell=shell, rc=rc, logger="fails"):
                    r = self.run_sh("SYNC_ARGS=\n", shell, rc, logger_rc=1)    # the sync's status still
                    self.assertEqual(r.returncode, rc, r.stderr)

    # ---- the Docker loop and the systemd unit ----

    def start_compose_loop(self, shell: str, interval: str, limit: str = "300") -> subprocess.Popen[bytes]:
        """compose.yaml's command under shell, with a stub python that logs to out: start; on
        TERM, TERM and (a second later) done; end when it ends by itself (STUB_FAST). timeout
        logs its arguments to timeout_args and runs the system's timeout, limit seconds: that sends
        TERM to the run and to its group, so twice; the stub ignores the second, as the script does."""
        real_timeout = shutil.which("timeout", path=SYS_PATH)
        if real_timeout is None:
            self.skipTest("no timeout command")
        command = compose_command()
        write_exe(self.bin / "timeout", '#!/bin/sh\necho "$*" > timeout_args\n'
                  f'[ "$1 $2 $3" = "-k 90 300" ] || exit 99\nshift 3\nexec {real_timeout} -k 5 {limit} "$@"\n')
        (self.tmp / "timeout_args").unlink(missing_ok=True)
        write_exe(self.bin / "python", '#!/bin/sh\n'
                  'trap \'trap "" TERM; echo TERM >> out; kill $! 2>/dev/null; sleep 1; echo done >> out; exit 143\' TERM\n'
                  'echo start >> out\n'
                  'if [ -n "$STUB_FAST" ]; then echo end >> out; exit 0; fi\n'
                  'sleep 20 & wait $!\n')
        (self.tmp / "out").unlink(missing_ok=True)
        proc = subprocess.Popen([shell, "-c", command], cwd=self.tmp, start_new_session=True,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH": f"{self.bin}:{SYS_PATH}", "SYNC_ARGS": "",
                                     "SYNC_INTERVAL": interval, "STUB_FAST": "1" if interval != "600" else ""})

        def stop() -> None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
        self.addCleanup(stop)
        return proc

    @staticmethod
    def processes(root: int, groups: set[int] | None = None) -> tuple[set[int], str]:
        """ps lines of root's descendants (and of every process in groups: those orphaned since), with
        their process groups. For a failure that is hard to reproduce: where a signal went."""
        rows = subprocess.run(["ps", "-A", "-o", "pid=,ppid=,pgid=,stat=,etime=,command="], capture_output=True,
                              text=True, check=False).stdout.splitlines()
        kids: dict[int, list[str]] = {}
        for row in rows:
            kids.setdefault(int(row.split()[1]), []).append(row)
        found, todo = [], [root]
        while todo:
            for row in kids.get(todo.pop(), []):
                found.append(row)
                todo.append(int(row.split()[0]))
        found += [r for r in rows if r not in found and groups and int(r.split()[2]) in groups]
        return {int(r.split()[2]) for r in found}, "\n".join(found) or "(none)"

    def wait_for(self, text: str) -> None:
        out = self.tmp / "out"
        deadline = time.monotonic() + 10
        while not (out.exists() and text in out.read_text()):
            self.assertLess(time.monotonic(), deadline, f"no {text!r} in out")
            time.sleep(0.05)

    def test_docker_stop_lets_a_run_finish(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell, phase="run"):
                proc = self.start_compose_loop(shell, "600")
                self.wait_for("start")
                groups, before = self.processes(proc.pid)
                started = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=10), 143)
                took = time.monotonic() - started
                out = (self.tmp / "out").read_text()
                if out != "start\nTERM\ndone\n":              # fails very rarely: say where the TERM went
                    _, after = self.processes(proc.pid, groups)
                    self.fail(f"out {out!r}, the loop ended {took:.2f} s after TERM\nbefore TERM:\n{before}\n"
                              f"after the loop ended:\n{after}")
            with self.subTest(shell=shell, phase="sleep"):
                proc = self.start_compose_loop(shell, "30")
                self.wait_for("end")
                time.sleep(0.3)
                started = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)
                self.assertLess(time.monotonic() - started, 3)
        # Time for a run's reloads, after the TERM.
        self.assertIn("    stop_grace_period: 90s\n", (ROOT / "deploy/docker/compose.yaml").read_text())

    def test_docker_run_is_stopped_after_5_minutes(self) -> None:
        # A hung run would hold the loop for good: no later run, no alert. Stopped as on LXC and OPNsense.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                proc = self.start_compose_loop(shell, "600", limit="1")
                self.wait_for("done")
                self.assertEqual((self.tmp / "out").read_text(), "start\nTERM\ndone\n")
                self.assertEqual((self.tmp / "timeout_args").read_text(),
                                 "-k 90 300 python /app/unifi_opnsense_sync.py -c /app/config.toml\n")
                self.assertIsNone(proc.poll())                      # the loop goes on

    def test_docker_bad_interval_stops_the_loop(self) -> None:
        # A value sleep refuses made the runs follow each other with no pause.
        write_exe(self.bin / "python", '#!/bin/sh\necho start >> out\n')
        for shell in SHELLS:
            for interval in ("abc", "10min", "5 m", "-5", "1.5", "0", "00"):
                with self.subTest(shell=shell, interval=interval):
                    (self.tmp / "out").unlink(missing_ok=True)
                    r = subprocess.run([shell, "-c", compose_command()], check=False, cwd=self.tmp,
                                       capture_output=True, text=True, timeout=10, env={"PATH": f"{self.bin}:{SYS_PATH}",
                                                                   "SYNC_ARGS": "", "SYNC_INTERVAL": interval})
                    self.assertEqual(r.returncode, 1)
                    self.assertEqual(r.stderr, "SYNC_INTERVAL must be a number of seconds\n")
                    self.assertFalse((self.tmp / "out").exists())

    def test_docker_loop_does_not_glob_sync_args(self) -> None:
        # As run.sh: "*" in SYNC_ARGS reaches the script as it is, not as the container's file names.
        write_exe(self.bin / "timeout", '#!/bin/sh\nshift 3\nexec "$@"\n')
        write_exe(self.bin / "python", '#!/bin/sh\nshift 3\nprintf "%s\\n" "$@" > args.new\nmv args.new args\n')
        (self.tmp / "match1").write_text("")
        for shell in SHELLS:
            with self.subTest(shell=shell):
                (self.tmp / "args").unlink(missing_ok=True)
                proc = subprocess.Popen([shell, "-c", compose_command()], cwd=self.tmp, start_new_session=True,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        env={"PATH": f"{self.bin}:{SYS_PATH}", "SYNC_ARGS": "--only match?",
                                             "SYNC_INTERVAL": "600"})
                try:
                    deadline = time.monotonic() + 10
                    while not (self.tmp / "args").exists():
                        self.assertLess(time.monotonic(), deadline, "no run")
                        time.sleep(0.05)
                finally:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                self.assertEqual((self.tmp / "args").read_text(), "--only\nmatch?\n")

    def test_compose_shows_how_to_mount_a_ca_file(self) -> None:
        # Only the script and config.toml are in the container: a verify_tls CA file needs its own mount.
        compose = (ROOT / "deploy/docker/compose.yaml").read_text()
        self.assertIn("      # - ./ca.pem:/app/ca.pem:ro          # uncomment when ca.pem is here (install.sh does it)\n",
                      compose)
        self.assertIn("A CA file for `verify_tls` goes next to `compose.yaml` as `ca.pem`",
                      (ROOT / "docs/install.md").read_text())

    def test_docs_say_to_restart_after_a_config_change(self) -> None:
        self.assertIn("- After changing `config.toml`, run `docker compose restart`",
                      (ROOT / "docs/install.md").read_text())

    def test_docker_mounts_a_ca_file_on_every_install(self) -> None:
        # The installer replaces compose.yaml on each update: it turns the mount on itself.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                d = self.root / "srv" / "sync"
                d.mkdir(parents=True)
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("      # - ./ca.pem:", (d / "compose.yaml").read_text())
                self.assertNotIn("ca.pem as /app/ca.pem", r.stdout)
                (d / "ca.pem").write_text("x\n")
                for _ in range(2):                              # the install, then an update
                    r = self.run_install("docker", "--dir", str(d), shell=shell)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIn(f"+ mount {d}/ca.pem as /app/ca.pem\n", r.stdout)
                    compose = (d / "compose.yaml").read_text()
                    self.assertIn("\n      - ./ca.pem:/app/ca.pem:ro\n", compose)
                    self.assertNotIn("# - ./ca.pem", compose)
                    self.assertNotIn("readable", r.stderr)
                (d / "compose.yaml").write_text("an older one\n")       # a dry run only says it
                before, calls = tree(self.root), self.calls()
                r = self.run_install("docker", "--dry-run", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"+ mount {d}/ca.pem as /app/ca.pem\n", r.stdout)
                self.assertEqual((tree(self.root), self.calls()), (before, calls))

    def test_docker_ca_pem_others_cant_read_warns(self) -> None:
        # The container runs as user 65534: it reads the file as "others".
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                d = self.root / "srv" / "sync"
                d.mkdir(parents=True)
                (d / "ca.pem").write_text("x\n")
                (d / "ca.pem").chmod(0o600)
                r = self.run_install("docker", "--dir", str(d), shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"install.sh: warning: {d}/ca.pem isn't readable by all: chmod 644 it.\n", r.stderr)
                self.assertIn(f"+ mount {d}/ca.pem as /app/ca.pem\n", r.stdout)

    def test_docker_ca_pem_that_isnt_a_file_warns(self) -> None:
        for shell in SHELLS:
            for kind in ("folder", "broken link"):
                with self.subTest(shell=shell, kind=kind):
                    self.reset()
                    d = self.root / "srv" / "sync"
                    d.mkdir(parents=True)
                    if kind == "folder":
                        (d / "ca.pem").mkdir()
                    else:
                        (d / "ca.pem").symlink_to(self.tmp / "missing.pem")
                    r = self.run_install("docker", "--dir", str(d), shell=shell)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIn(f"install.sh: warning: {d}/ca.pem isn't a file: not mounted.\n", r.stderr)
                    self.assertNotIn("+ mount", r.stdout)
                    self.assertIn("      # - ./ca.pem:", (d / "compose.yaml").read_text())

    def test_docker_ca_file_with_an_older_release_warns_and_installs(self) -> None:
        # Releases before the mount line: install them whole, say the file isn't mounted.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                d = self.root / "srv" / "sync"
                d.mkdir(parents=True)
                (d / "ca.pem").write_text("x\n")
                r = self.run_install("docker", "--dir", str(d), "--release", NOCA_TAG, shell=shell)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(f"install.sh: warning: {NOCA_TAG} can't mount {d}/ca.pem: "
                              "use a newer release.\n", r.stderr)
                self.assertNotIn("+ mount", r.stdout)
                self.assertEqual(sorted(p.name for p in d.iterdir()),
                                 ["ca.pem", "compose.yaml", "compose.yaml.sha256", "unifi_opnsense_sync.py"])
                self.assertNotIn("ca.pem", (d / "compose.yaml").read_text())

    def test_unit_is_sandboxed(self) -> None:
        unit = (ROOT / "deploy/lxc/unifi-opnsense-sync.service").read_text().splitlines()
        for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes",
                     "PrivateDevices=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
                     "CapabilityBoundingSet="):
            self.assertIn(line, unit)

    # ---- release assets and the OPNsense hook ----

    def test_make_assets(self) -> None:
        out = Path(self.assets_dir.name) / TAG
        self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(ASSETS))
        sums = (out / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(sums), len(ASSETS) - 1)
        for line in sums:
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((out / name).read_bytes()).hexdigest(), digest)

    def test_make_refuses_a_non_empty_folder(self) -> None:
        out = self.tmp / "out"
        out.mkdir()
        (out / "keep").write_text("mine")
        r = subprocess.run(["sh", str(MAKE), str(out)], check=False, capture_output=True, text=True,
                           timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("not empty", r.stderr)
        self.assertEqual([p.name for p in out.iterdir()], ["keep"])

    def test_make_ignores_cdpath(self) -> None:
        # An exported CDPATH would send make.sh's cd commands to its folders (and print their names).
        repo, decoy = self.tmp / "repo", self.tmp / "decoy"
        shutil.copytree(ROOT / "deploy", repo / "deploy")
        shutil.copytree(ROOT / "tools", repo / "tools")
        (repo / "src").mkdir()
        for name in ("src/unifi_opnsense_sync.py", "config.example.toml"):
            shutil.copy(ROOT / name, repo / name)
        (decoy / "tools/release-assets").mkdir(parents=True)
        (decoy / "out").mkdir()
        r = subprocess.run(["sh", "tools/release-assets/make.sh", "out"], check=False, capture_output=True,
                           text=True, cwd=repo, env={**os.environ, "CDPATH": f"{decoy}:."}, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(p.name for p in (repo / "out").iterdir()), sorted(ASSETS))
        self.assertEqual(list((decoy / "out").iterdir()), [])
        self.assertNotIn(str(decoy), r.stdout)

    @unittest.skipUnless(shutil.which("git"), "no git")
    def test_make_packs_only_the_tag(self) -> None:
        # A copy of the shipped files in a git repo, tagged v<__version__>.
        repo = self.tmp / "repo"
        for src in ("tools/release-assets/make.sh", "deploy/install.sh", "src/unifi_opnsense_sync.py",
                    "config.example.toml", "deploy/sync.env.example",
                    "deploy/lxc/unifi-opnsense-sync.service",
                    "deploy/lxc/unifi-opnsense-sync.timer", "deploy/docker/compose.yaml",
                    "deploy/opnsense/actions_unifisync.conf", "deploy/opnsense/run.sh",
                    "deploy/opnsense/unifisync.inc"):
            (repo / src).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / src, repo / src)
        # No inherited GIT_DIR and the like (a hook's): git must act on this repo only.
        env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@t"}

        def git(*args: str) -> None:
            subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                           env=env, timeout=30)

        def make(tag: str) -> subprocess.CompletedProcess[str]:
            out = self.tmp / "out"
            if out.exists():
                shutil.rmtree(out)
            r = subprocess.run(["sh", str(repo / "tools/release-assets/make.sh"), str(out), tag],
                               check=False, capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(out.exists(), r.returncode == 0, r.stderr)
            return r

        script = (repo / "src/unifi_opnsense_sync.py").read_text()
        version = script.split('__version__ = "', 1)[1].split('"', 1)[0]
        tag = f"v{version}"
        git("init", "-q")
        git("add", ".")
        git("commit", "-qm", "release")
        git("tag", tag)
        self.assertEqual(make(tag).returncode, 0)
        cases = {"an edited file": ("config.example.toml", "Uncommitted changes"),
                 "an untracked file": ("deploy/stray.txt", "Uncommitted changes")}
        for case, (name, err) in cases.items():
            with self.subTest(case):
                path = repo / name
                old = path.read_bytes() if path.exists() else None
                path.write_text("# not in the tag\n")
                r = make(tag)
                self.assertEqual(r.returncode, 1)
                self.assertIn(err, r.stderr)
                if old is None:
                    path.unlink()
                else:
                    path.write_bytes(old)
        self.assertEqual(make(tag).returncode, 0)
        with self.subTest("a tag with another version"):
            git("tag", "v9.9.9")
            r = make("v9.9.9")
            self.assertEqual(r.returncode, 1)
            self.assertIn(f"__version__ is {version}, not 9.9.9.", r.stderr)
        with self.subTest("no such tag"):
            r = make("v8.8.8")
            self.assertEqual(r.returncode, 1)
            self.assertIn("No tag v8.8.8.", r.stderr)
        with self.subTest("a commit after the tag"):
            (repo / "README.md").write_text("later\n")
            git("add", "README.md")
            git("commit", "-qm", "later")
            r = make(tag)
            self.assertEqual(r.returncode, 1)
            self.assertIn(f"HEAD is not at {tag}.", r.stderr)

    def test_unifisync_inc(self) -> None:
        inc = ROOT / "deploy/opnsense/unifisync.inc"
        text = inc.read_text()
        self.assertTrue(text.startswith("<?php\n"))
        self.assertIn("function unifisync_cron()", text)
        self.assertIn("return [['autocron' => "
                      "['/usr/local/sbin/configctl -d unifisync run', '*/10']]];", text)

    def test_unifisync_inc_php_syntax(self) -> None:
        # CI's image has php: missing there is a failure, not a pass.
        php = shutil.which("php")
        if not php:
            if os.environ.get("CI") == "true":
                self.fail("no php in CI")
            self.skipTest("no php")
        inc = ROOT / "deploy/opnsense/unifisync.inc"
        r = subprocess.run([php, "-l", str(inc)], check=False, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
