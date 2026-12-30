"""Tests for the container image: deploy/oci/ (its panel: test_panel.py) and tools/oci-image/tags.sh.

The start script runs under sh and dash with a stub python and timeout, in a
temp folder (UNIFISYNC_ROOT). ImageTest runs a built image against
test_sync.py's fake servers; it needs Docker, and is skipped unless
UNIFISYNC_TEST_IMAGE names the image:

    docker build -f deploy/oci/Dockerfile -t unifi-opnsense-sync:test .
    UNIFISYNC_TEST_IMAGE=unifi-opnsense-sync:test python3 -m unittest -v test_image.py
"""

import contextlib
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import test_sync

HERE = Path(__file__).resolve().parent
ENTRYPOINT = HERE / "deploy" / "oci" / "entrypoint.sh"
PANEL = [ENTRYPOINT.with_name(name) for name in ("panel.py", "panel.html", "panel.svg")]
DOCKERFILE = HERE / "deploy" / "oci" / "Dockerfile"
TAGS = HERE / "tools" / "oci-image" / "tags.sh"
SCRIPT = HERE / "unifi_opnsense_sync.py"
SHELLS = ["sh"] + (["/bin/dash"] if os.path.exists("/bin/dash") else [])
SYS_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
IMAGE = os.environ.get("UNIFISYNC_TEST_IMAGE", "")
PORT = 18443                                                       # on Linux the host's: not one it uses
LISTENS = f"import socket; print(socket.socket().connect_ex(('127.0.0.1', {PORT})) == 0)"

# The start script's question about sync.env goes to the real Python; a run logs its options to
# out, on TERM also TERM and (a second later) done; a second TERM is ignored, as the script does
# (timeout sends it to the run and to its group). $STUB_RC: how it ends; $STUB_HANG: not by itself.
PYTHON_STUB = f"""#!/bin/sh
case $1 in -I) exec "{sys.executable}" "$@";; esac
shift
trap 'trap "" TERM; echo TERM >> out; kill $! 2>/dev/null; sleep 1; echo done >> out; exit 143' TERM
echo "run${{UNIFISYNC_INSTALLER:+ by the installer}} $*" >> out
if [ -n "${{STUB_HANG:-}}" ]; then sleep 20 & wait $!; fi
exit "${{STUB_RC:-0}}"
"""

# Runs argv[1:] with SIGINT at its default (an ignored SIGINT is inherited, and sh can't undo it).
DEFAULT_SIGINT = ("import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); "
                  "os.execvp(sys.argv[1], sys.argv[1:])")


def write_exe(path: Path, text: str) -> None:
    path.write_text(text)
    path.chmod(0o755)


class EntrypointTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin, self.config = self.tmp / "bin", self.tmp / "config"
        for d in (self.bin, self.config, self.tmp / "app"):
            d.mkdir()
        shutil.copy(SCRIPT, self.tmp / "app")
        write_exe(self.bin / "python", PYTHON_STUB)
        write_exe(self.bin / "timeout", '#!/bin/sh\n[ "$1 $2 $3" = "-k 90 300" ] || exit 99\nshift 3\nexec "$@"\n')
        write_exe(self.bin / "date", '#!/bin/sh\necho "the time"\n')
        self.env = {"PATH": f"{self.bin}:{SYS_PATH}", "UNIFISYNC_ROOT": str(self.tmp)}
        self.options = f"-c {self.config}/config.toml --run-as nobody"
        self.with_env_file = f"{self.options} --env-file {self.config}/sync.env"
        self.loop: subprocess.Popen[str] | None = None
        self.addCleanup(self.end)

    def end(self) -> None:
        if self.loop:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.loop.pid, signal.SIGKILL)
            self.loop.wait()

    def start(self, shell: str, **env: str) -> subprocess.Popen[str]:
        """The start script's loop (the one before it ends), from a folder with a file that "match?" could match."""
        self.end()
        (self.tmp / "out").unlink(missing_ok=True)
        (self.tmp / "match1").touch()
        with open(self.tmp / "log", "w") as log:
            self.loop = subprocess.Popen([sys.executable, "-c", DEFAULT_SIGINT, shell, str(ENTRYPOINT)], cwd=self.tmp,
                                         start_new_session=True, text=True, stdout=log, stderr=log, env={**self.env, **env})
        return self.loop

    def read(self, name: str) -> str:
        path = self.tmp / name
        return path.read_text() if path.exists() else ""

    def wait_for(self, text: str, name: str = "out", times: int = 1) -> None:
        deadline = time.monotonic() + 15
        while self.read(name).count(text) < times:
            self.assertLess(time.monotonic(), deadline, f"no {text!r} in {name}: {self.read(name)!r}")
            time.sleep(0.05)

    def short_sleep(self, long: str = "10") -> None:
        """This sleep of the loop's is written down and lasts a moment."""
        write_exe(self.bin / "sleep", f'#!/bin/sh\nif [ "$1" = {long} ]; then echo {long} >> slept; set -- 0.1; fi\nexec /bin/sleep "$1"\n')

    def test_each_run_reads_sync_env_again(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                (self.config / "config.toml").touch()
                (self.config / "sync.env").write_text("# mine\nSYNC_ARGS=--apply --only match?\nSYNC_INTERVAL=1\n")
                proc = self.start(shell)
                self.wait_for(f"run {self.with_env_file} --apply --only match?\n")
                (self.config / "sync.env").write_text("SYNC_ARGS=--only vlans\nSYNC_INTERVAL=1\n")
                self.wait_for(f"run {self.with_env_file} --only vlans\n")
                self.assertTrue(self.read("log").startswith("the time\n"), self.read("log"))
                self.assertIsNone(proc.poll())

    def test_the_panel_does_the_runs_while_it_is_wanted(self) -> None:
        # A stand-in for panel.py; the stub python would log its start as a run.
        (self.tmp / "app" / "panel.py").touch()
        write_exe(self.bin / "python", PYTHON_STUB.replace("shift\n", """case $2 in */panel.py)
    if [ "$3" = --wanted ]; then echo "$3 ${4:-}" >> asked; test -e wanted; exit; fi
    trap 'echo TERM >> out; exit 143' TERM
    echo panel >> out
    while [ -e wanted ]; do /bin/sleep 0.1 & wait $!; done
    exit "${PANEL_RC:-0}" ;;
esac
shift
""", 1))
        self.short_sleep("300")
        for shell in SHELLS:
            for rc in "0", "1", "143", "137":
                with self.subTest(shell=shell, rc=rc):
                    (self.config / "config.toml").unlink(missing_ok=True)       # neither of these is the loop's to say
                    (self.config / "paused").touch()
                    (self.tmp / "slept").unlink(missing_ok=True)
                    (self.tmp / "wanted").touch()
                    (self.tmp / "asked").unlink(missing_ok=True)
                    self.start(shell, PANEL_RC=rc, SYNC_INTERVAL="1")
                    self.wait_for("panel\n")
                    (self.config / "config.toml").touch()
                    (self.config / "paused").unlink()
                    time.sleep(0.5)
                    self.assertEqual(self.read("out"), "panel\n")         # no run beside it
                    (self.tmp / "wanted").unlink()
                    self.wait_for(f"run {self.options}\n", times=2)        # gone or broken: the runs go on
                    self.assertEqual(self.read("log").count("The panel has stopped"), int(rc != "0"))
                    self.assertEqual(self.read("slept"), "300\n" if rc == "137" else "")        # killed: its run may still be going
                    (self.tmp / "wanted").touch()
                    if rc == "0":
                        self.wait_for("panel\n", times=2)                  # wanted again
                        asked = self.read("asked").splitlines()           # --say: at the start and right after the panel leaves, not from then on
                        self.assertEqual((asked[:2], asked[-1]), (["--wanted --say"] * 2, "--wanted "))
                        assert self.loop
                        self.loop.send_signal(signal.SIGTERM)
                        self.assertEqual(self.loop.wait(timeout=10), 143)
                        self.assertTrue(self.read("out").endswith("panel\nTERM\n"))
                    else:
                        self.wait_for("run ", times=self.read("out").count("run ") + 2)
                        self.assertEqual(self.read("out").count("panel\n"), 1)    # no broken one started over and over

    def test_the_containers_variables_win(self) -> None:
        (self.config / "config.toml").touch()
        for lines, want in ("SYNC_ARGS=--only vlans\nSYNC_INTERVAL=x\n", self.with_env_file), (None, self.options):
            for shell in SHELLS:
                with self.subTest(shell=shell, lines=lines):
                    (self.config / "sync.env").unlink(missing_ok=True)
                    if lines:
                        (self.config / "sync.env").write_text(lines)
                    self.start(shell, SYNC_ARGS="--apply", SYNC_INTERVAL="600")
                    self.wait_for("\n")
                    self.assertEqual(self.read("out"), f"run {want} --apply\n")

    def test_a_pause_of_the_panel_holds_without_it(self) -> None:
        (self.config / "config.toml").touch()
        self.short_sleep()
        for shell in SHELLS:
            with self.subTest(shell=shell):
                (self.tmp / "slept").unlink(missing_ok=True)
                (self.config / "paused").touch()
                self.start(shell, SYNC_INTERVAL="1")
                self.wait_for("10\n", "slept", times=3)                   # looked at again and again
                self.assertEqual(self.read("out"), "")
                self.assertEqual(self.read("log").count("Runs are paused: delete /config/paused to go on\n"), 1)
                (self.config / "paused").unlink()
                self.wait_for(f"run {self.options}\n")

    def test_a_sync_env_it_cannot_read_is_left_to_the_run(self) -> None:
        # The run's own message says which line is wrong; the loop goes on, every 10 minutes.
        (self.config / "config.toml").touch()
        (self.config / "sync.env").write_text("SYNC_ARGS=--apply\nexport OPN_KEY=x\n")
        write_exe(self.bin / "sleep", '#!/bin/sh\necho "$1" >> slept\nexec /bin/sleep "$1"\n')
        for shell in SHELLS:
            with self.subTest(shell=shell):
                (self.tmp / "slept").unlink(missing_ok=True)
                proc = self.start(shell, STUB_RC="1")
                self.wait_for("\n")
                time.sleep(0.5)
                self.assertEqual([self.read(n) for n in ("out", "slept", "log")],
                                 [f"run {self.with_env_file}\n", "600\n", "the time\n"])
                self.assertIsNone(proc.poll())

    def test_waits_for_what_a_run_needs(self) -> None:
        # Said once: no container that ends and starts over, nor a log that fills up.
        self.short_sleep()
        no_config, wrong = "No config.toml in /config yet.", "SYNC_INTERVAL must be a number of seconds over 0"
        for shell in SHELLS:
            for interval in "10min", "5 m", "0":
                with self.subTest(shell=shell, interval=interval):
                    for path in self.config / "config.toml", self.config / "sync.env", self.tmp / "slept":
                        path.unlink(missing_ok=True)
                    self.start(shell)
                    self.wait_for(no_config, "log")
                    (self.config / "sync.env").write_text(f"SYNC_INTERVAL={interval}\n")
                    (self.config / "config.toml").touch()
                    self.wait_for(wrong, "log")
                    time.sleep(0.5)
                    self.assertEqual([self.read("log").count(t) for t in (no_config, wrong)], [1, 1])
                    self.assertEqual(self.read("out"), "")
                    self.assertIn("10\n", self.read("slept"))           # not a loop without a pause
                    (self.config / "sync.env").write_text("SYNC_INTERVAL=01\n")
                    for n in 1, 2:                                      # gone again: said again
                        (self.config / "config.toml").touch()
                        self.wait_for("run ", times=self.read("out").count("run ") + 1)
                        (self.config / "config.toml").unlink()
                        self.wait_for(no_config, "log", times=n + 1)

    def test_a_stop_lets_a_run_finish(self) -> None:
        (self.config / "config.toml").touch()
        for shell in SHELLS:
            for sig in signal.SIGTERM, signal.SIGINT:
                with self.subTest(shell=shell, sig=sig, phase="run"):
                    proc = self.start(shell, STUB_HANG="1")
                    self.wait_for("run ")
                    proc.send_signal(sig)
                    self.assertEqual(proc.wait(timeout=10), 143)
                    self.assertEqual(self.read("out"), f"run {self.options}\nTERM\ndone\n")
            for phase, config in ("sleep", True), ("no config", False):
                with self.subTest(shell=shell, phase=phase):
                    if not config:
                        (self.config / "config.toml").unlink()
                    proc = self.start(shell)
                    self.wait_for("run " if config else "No config.toml", "out" if config else "log")
                    time.sleep(0.3)
                    started = time.monotonic()
                    proc.send_signal(signal.SIGTERM)
                    self.assertEqual(proc.wait(timeout=10), 143)
                    self.assertLess(time.monotonic() - started, 3)
                    (self.config / "config.toml").touch()

    def test_a_run_is_stopped_after_5_minutes(self) -> None:
        real = shutil.which("timeout", path=SYS_PATH)
        if real is None:
            self.skipTest("no timeout command")
        write_exe(self.bin / "timeout", f'#!/bin/sh\n[ "$1 $2 $3" = "-k 90 300" ] || exit 99\nshift 3\nexec {real} -k 5 1 "$@"\n')
        (self.config / "config.toml").touch()
        for shell in SHELLS:
            with self.subTest(shell=shell):
                proc = self.start(shell, STUB_HANG="1")
                self.wait_for("stopped: the run took over 5 minutes\n", "log")
                self.assertEqual(self.read("out"), f"run {self.options}\nTERM\ndone\n")
                self.assertIsNone(proc.poll())                      # the loop goes on

    def once(self, shell: str, *args: str, **env: str) -> "subprocess.CompletedProcess[str]":
        (self.tmp / "out").unlink(missing_ok=True)
        return subprocess.run([shell, str(ENTRYPOINT), *args], cwd=self.tmp, env={**self.env, **env}, timeout=20,
                              capture_output=True, text=True, check=False)

    def test_with_options_one_run(self) -> None:
        # Their own ones: SYNC_ARGS' --apply is the loop's.
        for shell in SHELLS:
            for lines, want in (None, self.options), ("SYNC_ARGS=--apply\n", self.with_env_file):
                with self.subTest(shell=shell, lines=lines):
                    (self.config / "sync.env").unlink(missing_ok=True)
                    if lines:
                        (self.config / "sync.env").write_text(lines)
                    r = self.once(shell, "--check", "--only", "names, vlans", STUB_RC="7")
                    self.assertEqual((r.returncode, r.stdout, r.stderr), (7, "", ""))
                    self.assertEqual(self.read("out"), f"run {want} --check --only names, vlans\n")

    def test_setup(self) -> None:
        note = "They only log the plan\nuntil SYNC_ARGS=--apply is set in sync.env.\n"
        run = f"run by the installer -c {self.config}/config.toml --env-file {self.config}/sync.env --setup\n"
        for shell in SHELLS:
            for lines, rc, said in (None, 0, True), ("SYNC_ARGS=\n", 0, True), ("SYNC_ARGS=--apply\n", 0, False), (None, 130, False):
                with self.subTest(shell=shell, lines=lines, rc=rc):
                    (self.config / "sync.env").unlink(missing_ok=True)
                    if lines:
                        (self.config / "sync.env").write_text(lines)
                    r = self.once(shell, "--setup", STUB_RC=str(rc))
                    self.assertEqual((r.returncode, r.stdout.endswith(note), bool(r.stdout), r.stderr), (rc, said, said, ""))
                    self.assertEqual(self.read("out"), run)

    def test_a_setup_that_fails_does_not_say_the_runs_stopped(self) -> None:
        # The setup's own last line can be "the runs are not started": true for the installer only.
        note = "The container's runs go on with the settings now in /config.\n"
        for shell in SHELLS:
            for config, rc, said in (True, 1, note), (False, 1, ""), (True, 130, ""):
                with self.subTest(shell=shell, config=config, rc=rc):
                    (self.config / "config.toml").unlink(missing_ok=True)
                    if config:
                        (self.config / "config.toml").touch()
                    r = self.once(shell, "--setup", STUB_RC=str(rc))
                    self.assertEqual((r.returncode, r.stdout, r.stderr), (rc, said, ""))

    def test_setup_as_root_writes_as_the_runs_user(self) -> None:
        write_exe(self.bin / "id", "#!/bin/sh\necho 0\n")
        write_exe(self.bin / "chown", '#!/bin/sh\necho "chown $*" >> out\n')
        write_exe(self.bin / "setpriv", '#!/bin/sh\necho "$1 $2 $3" >> out\nshift 3\n'
                  'if [ "$1" = test ] && [ -n "$STUB_NOT_ITS" ]; then exit 1; fi\nexec "$@"\n')
        drop = "--reuid=65534 --regid=65534 --clear-groups\n"
        run = f"run by the installer -c {self.config}/config.toml --env-file {self.config}/sync.env --setup\n"
        for shell in SHELLS:
            for not_its, chown in ("", ""), ("1", f"chown 65534:65534 {self.config}\n"):
                with self.subTest(shell=shell, not_its=not_its):
                    r = self.once(shell, "--setup", STUB_NOT_ITS=not_its)
                    self.assertEqual((r.returncode, r.stderr), (0, ""))
                    self.assertEqual(self.read("out"), drop + chown + drop + run)


class FilesTest(unittest.TestCase):
    def test_the_same_python_as_the_docker_setup(self) -> None:
        image = re.search(r"^FROM (\S+)@sha256:[0-9a-f]{64}$", DOCKERFILE.read_text(), re.MULTILINE)
        assert image
        self.assertIn(f"    image: {image[1]}\n", (HERE / "deploy/docker/compose.yaml").read_text())

    def test_the_image_holds_only_its_files(self) -> None:
        # Settings and keys can lie in the folder: the build doesn't get to see them.
        ignore = DOCKERFILE.with_name("Dockerfile.dockerignore").read_text().splitlines()
        rules = [line for line in ignore if not line.startswith("#")]
        copies = re.findall(r"^COPY (.*)$", DOCKERFILE.read_text(), re.MULTILINE)
        self.assertEqual(copies, ["--chmod=0755 unifi_opnsense_sync.py deploy/oci/entrypoint.sh "
                                  + "deploy/oci/panel.py deploy/oci/panel.html deploy/oci/panel.svg /app/"])
        self.assertEqual(rules, ["*", *(f"!{path}" for path in copies[0].split()[1:-1])])
        self.assertNotRegex(DOCKERFILE.read_text(), r"(?m)^(RUN|ADD) ")     # RUN: emulation for the other processor


class TagsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        (self.repo / "tools" / "oci-image").mkdir(parents=True)
        shutil.copy(TAGS, self.repo / "tools" / "oci-image")
        self.git("init", "-q", "-b", "dev")

    def git(self, *args: str) -> str:
        env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "GIT_CONFIG_NOSYSTEM": "1"}
        for who in "AUTHOR", "COMMITTER":
            env |= {f"GIT_{who}_NAME": "Test", f"GIT_{who}_EMAIL": "test@example.com"}
        return subprocess.run(["git", *args], cwd=self.repo, env=env, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, version: str, *branches: str, tag: str | None = None) -> str:
        """A commit with this __version__, where origin's branches now are, and its tag (default: the version's)."""
        (self.repo / SCRIPT.name).write_text(f'__version__ = "{version}"                 # set by each release commit\n')
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", version)
        for branch in branches:
            self.git("update-ref", f"refs/remotes/origin/{branch}", "HEAD")
        self.git("tag", tag or f"v{version}")
        return self.git("rev-parse", "HEAD")

    def tags(self, ref: str, shell: str = "sh") -> tuple[int, list[str], str]:
        r = subprocess.run([shell, str(self.repo / "tools/oci-image/tags.sh"), ref], cwd=self.tmp, capture_output=True,
                           text=True, check=False)
        return r.returncode, r.stdout.split(), r.stderr.strip()

    def test_branches(self) -> None:
        old = self.commit("1.0.0", "dev", "stg", "main")
        for shell in SHELLS:
            for branch in "dev", "stg":
                with self.subTest(shell=shell, branch=branch):
                    self.assertEqual(self.tags(f"refs/heads/{branch}", shell), (0, [branch], ""))
        self.assertEqual(self.tags("refs/heads/main"), (1, [], "tags.sh: No image for refs/heads/main."))
        # An older commit's run, started again: dev's image stays the newer one's.
        self.commit("1.1.0", "dev")
        self.git("checkout", "-q", old)
        self.assertEqual(self.tags("refs/heads/dev"), (0, [], "tags.sh: HEAD is not dev's newest commit: no image for it"))
        self.assertEqual(self.tags("refs/heads/stg"), (0, ["stg"], ""))

    def test_releases(self) -> None:
        first = self.commit("1.9.0", "stg", "main")
        self.assertEqual(self.tags("refs/tags/v1.9.0"), (0, ["1.9.0", "1.9", "latest"], ""))
        self.commit("1.10.0-rc.1", "stg")
        self.assertEqual(self.tags("refs/tags/v1.10.0-rc.1"), (0, ["1.10.0-rc.1"], ""))
        self.commit("1.10.0-beta.2", "stg")
        self.assertEqual(self.tags("refs/tags/v1.10.0-beta.2"), (0, ["1.10.0-beta.2"], ""))
        # 1.10 is higher than 1.9; a candidate isn't a release.
        self.commit("1.10.0", "stg", "main")
        self.git("tag", "-f", "-a", "-m", "annotated", "v1.10.0")
        self.commit("1.11.0-rc.1", "stg")
        self.git("checkout", "-q", "v1.10.0")
        self.assertEqual(self.tags("refs/tags/v1.10.0"), (0, ["1.10.0", "1.10", "latest"], ""))
        self.git("checkout", "-q", first)
        self.assertEqual(self.tags("refs/tags/v1.9.0"), (0, ["1.9.0", "1.9"], ""))
        self.git("tag", "v1.9.1", "v1.10.0")
        self.assertEqual(self.tags("refs/tags/v1.9.0"), (0, ["1.9.0"], ""))

    def test_refused(self) -> None:
        self.commit("1.0.0", "stg", "main")
        self.commit("1.1.0-rc.1", "dev")
        self.assertEqual(self.tags("refs/tags/v1.1.0-rc.1"), (1, [], "tags.sh: v1.1.0-rc.1 is not on stg."))
        self.assertEqual(self.tags("refs/tags/v1.0.0"), (1, [], "tags.sh: HEAD is not at v1.0.0."))
        self.assertEqual(self.tags("refs/tags/v3.0.0"), (1, [], "tags.sh: No tag v3.0.0."))
        self.commit("1.1.0", "stg")
        self.assertEqual(self.tags("refs/tags/v1.1.0"), (1, [], "tags.sh: v1.1.0 is not on main."))
        self.commit("1.1.0", "stg", "main", tag="v1.2.0")
        self.assertEqual(self.tags("refs/tags/v1.2.0"), (1, [], "tags.sh: __version__ is 1.1.0, not 1.2.0."))
        for tag in "v1.2", "v1.2.0-RC.1", "v1.2.0-rc", "v1.2.0-rc.0", "v1.2.0-alpha.1", "v01.2.0", "v1.2.0.1", "v1x2.0":
            with self.subTest(tag=tag):
                self.git("tag", tag)
                self.assertEqual(self.tags(f"refs/tags/{tag}"),
                                 (1, [], f"tags.sh: {tag} is not vX.Y.Z, vX.Y.Z-beta.N or vX.Y.Z-rc.N."))


@unittest.skipUnless(IMAGE, "UNIFISYNC_TEST_IMAGE names no image")
class ImageTest(test_sync.FakeServers):
    """The built image against the fake servers, its settings in a volume."""

    def setUp(self) -> None:
        super().setUp()
        # The fakes listen on this machine's loopback: Linux shares it, Docker Desktop has a name for it.
        linux = sys.platform == "linux"
        self.network = ["--network", "host"] if linux else []
        self.volume = self.docker("volume", "create")
        self.addCleanup(self.docker, "volume", "rm", self.volume)
        cfg = {name: dict(self.cfg[name]) for name in self.cfg}
        for server in "opnsense", "unifi":
            if not linux:
                cfg[server]["url"] = cfg[server]["url"].replace("127.0.0.1", "host.docker.internal")
        self.urls = cfg["opnsense"]["url"], cfg["unifi"]["url"]
        cfg["opnsense"] |= {"key": "env:OPN_KEY", "secret": "env:OPN_SECRET"}
        cfg["unifi"]["api_key"] = "env:UNIFI_API_KEY"
        self.toml = test_sync.to_toml(cfg)

    def docker(self, *args: str, given: str = "", rc: int = 0) -> str:
        r = subprocess.run(["docker", *args], input=given, capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
        return (r.stdout + r.stderr).strip()

    def once(self, *args: str, options: tuple[str, ...] = (), given: str = "", rc: int = 0) -> str:
        return self.docker("run", "--rm", "-i", *self.network, "-v", f"{self.volume}:/config", *options, IMAGE, *args,
                           given=given, rc=rc)

    def write(self, name: str, text: str) -> None:
        """Into the volume, as the image's own user: its folder is its."""
        self.once("-c", f"umask 077; cat > /config/{name}", options=("--entrypoint", "sh"), given=text)

    def test_what_is_in_it(self) -> None:
        self.assertEqual(self.once("-c", "id -u; ls -A /app; ls -A /config", options=("--entrypoint", "sh")).split(),
                         ["65534", "entrypoint.sh", "panel.html", "panel.py", "panel.svg", SCRIPT.name])
        for path in SCRIPT, ENTRYPOINT, *PANEL:
            self.assertEqual(self.once(f"/app/{path.name}", options=("--entrypoint", "cat")), path.read_text().strip())
        self.assertRegex(self.once("--version"), r"^unifi-opnsense-sync \d")

    def start_box(self, name: str) -> str:
        # As locked down as compose.yaml's: nothing but /config is written.
        locked = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"]
        box = f"{name}-{self.volume[:12]}"
        self.addCleanup(self.docker, "rm", "-f", box)               # also one that was made but didn't start
        self.docker("run", "-d", "--name", box, *self.network, "-v", f"{self.volume}:/config", "-e", f"PANEL_PORT={PORT}",
                    *locked, IMAGE)
        return box

    def wait_for(self, box: str, text: str) -> None:
        deadline = time.monotonic() + 60
        while text not in self.docker("logs", box):
            self.assertLess(time.monotonic(), deadline, self.docker("logs", box))
            time.sleep(0.2)

    def stop_box(self, box: str) -> None:
        started = time.monotonic()
        self.docker("stop", "-t", "60", box)
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(self.docker("inspect", "-f", "{{.State.ExitCode}}", box), "143")

    def test_the_loop(self) -> None:
        box = self.start_box("box")
        self.wait_for(box, "Set it up in the panel")
        self.assertEqual(self.docker("exec", box, "python", "-c", LISTENS), "True")
        self.write("sync.env", "OPN_KEY=k\nOPN_SECRET=s\nUNIFI_API_KEY=key\nSYNC_ARGS=--apply --only vlans\nSYNC_INTERVAL=2\n")
        self.write("config.toml", self.toml)
        self.wait_for(box, "Everything is in sync")                           # the second run
        self.assertEqual(self.docker("exec", box, "python", "-c", LISTENS), "False")    # set up without the panel: no page
        self.assertIn("The panel is off", self.docker("logs", box))     # it was there, and left
        self.assertIn("Displays", [n["name"] for n in test_sync.FakeUniFi.state["onets"]])
        self.assertIn("Dry run", self.docker("exec", box, "/app/entrypoint.sh", "--only", "names"))
        self.assertNotIn("FAIL", self.docker("exec", box, "/app/entrypoint.sh", "--check", "--only", "vlans"))
        self.stop_box(box)

    def test_the_panel(self) -> None:
        # Its certificate needs the base image's openssl; the page answers, the runs are its own, and it stops with the container.
        self.write("sync.env", "OPN_KEY=k\nOPN_SECRET=s\nUNIFI_API_KEY=key\nPANEL=on\n")
        self.write("config.toml", self.toml)
        box = self.start_box("panel")
        self.wait_for(box, "Code to set the panel's password")
        self.wait_for(box, "Dry run")
        self.assertIn("Panel: https://", self.docker("logs", box))
        page = self.docker("exec", box, "python", "-c", "import ssl, urllib.request as u; print(u.urlopen("
                           f"'https://127.0.0.1:{PORT}/', context=ssl._create_unverified_context()).read().decode())")
        self.assertEqual(page, PANEL[1].read_text().strip())
        self.stop_box(box)

    def test_as_root(self) -> None:
        # A host's console can be root's, and a new volume too: the files are written as the runs' user.
        self.once("root:root", "/config", options=("--user", "0", "--entrypoint", "chown"))
        self.once("--setup", options=("--user", "0"), rc=130)
        self.assertEqual(self.once("-c", "%u:%g", "/config", options=("--entrypoint", "stat")), "65534:65534")
        # The guided setup to its end: the addresses and keys, Enter for the rest.
        answers = "\n".join([self.urls[0], "k", "s", self.urls[1], "key"]) + "\n" * 40
        out = self.once("--setup", options=("--user", "0"), given=answers)
        self.assertIn("Dry run", out)
        self.assertTrue(out.endswith("until SYNC_ARGS=--apply is set in sync.env."), out)
        self.assertEqual(self.once("-c", "%u:%g %a", "/config/sync.env", "/config/config.toml",
                                   options=("--entrypoint", "stat")).split("\n"), ["65534:65534 600", "65534:65534 644"])
        self.assertNotIn("FAIL", self.once("--check", options=("--user", "0")))


if __name__ == "__main__":
    unittest.main()
