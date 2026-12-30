"""The machine being scanned, as checks see it: where system files are, whose home it is, the
environment, and how commands are run. Checks never touch the filesystem or subprocess
directly, so tests can point them at a fixture home, a fake /etc tree and captured command
output instead of the developer's real system."""

from __future__ import annotations

import contextlib
import os
import re
import selectors
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Collection, Mapping, Sequence

from .hostenv import host_env, user_env

if TYPE_CHECKING:
    from .privileged import Privileged

DEFAULT_TIMEOUT = 15.0
NOT_FOUND = 127                 # the program isn't installed (as a shell says it)
CANT_RUN = 126                  # it is there but couldn't be started: not executable, a wrong format, its input unopenable
TIMED_OUT = 124
TOO_LONG = 125                  # it said more than the caller would keep (`most`), and was ended: nothing of it is given
# How long a program killed (at its timeout, or by a Stop) is waited for before it is let go: one waiting on a network
# share that has gone (a hard NFS mount, a FUSE filesystem whose program died) can't end until the share answers, and
# subprocess.run, or `with Popen(...)`, waited for it with no limit after the kill, so a "15 second timeout" became a
# wait for good (rule: never wait without a limit). One that hasn't gone by then is left to end when it can.
END_WAIT = 2.0
STOP_POLL = 0.2                 # how often a command's Stop is looked at while it runs


class Stopped(Exception):
    """The work a command was run for was stopped (the user's Stop, quitting): the command was ended, and what it
    would have answered isn't wanted. Raised, never returned as a result: a result would be taken for the program's own
    answer (a failure, retried one file at a time, or a pass)."""


def descendants(pid: int, limit: int = 256) -> list[int]:
    """The processes `pid` started, and the ones they started (the kernel's /proc/PID/task/TID/children, which never
    waits on a share), at most `limit`."""
    out: list[int] = []
    todo = [pid]
    while todo and len(out) < limit:
        p = todo.pop()
        try:
            tids = os.listdir(f"/proc/{p}/task")
        except OSError:
            continue
        for tid in tids:
            try:
                with open(f"/proc/{p}/task/{tid}/children", encoding="ascii") as f:
                    kids = [int(x) for x in f.read().split()]
            except (OSError, ValueError):
                continue
            for k in kids:
                if k not in out and k != pid:
                    out.append(k)
                    todo.append(k)
    return out[:limit]


def end_process(p: subprocess.Popen, close: bool = True) -> bool:
    """Kills `p`, and what it started, and waits END_WAIT seconds at most for it to go; its pipes are closed (unless
    `close` is false: a pipe another thread is still reading). Whether it went. One that hasn't is let go of: Popen
    reaps it once it does. What it started is killed too: a sandbox's (bwrap's) own child, stuck in its set-up on a
    network share that had gone, has no parent-death signal yet and a session of its own (--new-session), and it
    stayed until the share came back when only bwrap was killed (Remove metadata's Stop, lab's CachyOS VM)."""
    kids = descendants(p.pid) if p.poll() is None else []
    try:
        p.kill()
    except OSError:
        pass
    for k in kids:
        try:
            os.kill(k, 9)
        except OSError:                         # gone already, or not ours to signal (a setuid program's)
            pass
    try:
        p.wait(END_WAIT)
        ended = True
    except subprocess.TimeoutExpired:
        ended = False
    for stream in (p.stdin, p.stdout, p.stderr) if close else ():
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    return ended


class NoAnswer(Exception):
    """What a check asked didn't answer (a program that timed out, a share that has gone, systemd not reachable over
    D-Bus), so it couldn't tell: the runner reports the check as couldn't check, never a pass (a systemctl that timed
    out read as "not active", and Bluetooth passed). The message says what didn't answer."""


class _TimedOut(Exception):
    pass


class _TooLong(Exception):
    pass


def run_process(argv: Sequence[str], timeout: float, **popen: Any) -> subprocess.CompletedProcess:
    """subprocess.run for the app's own uses beyond host.run (its stdin, stdout and stderr as given, PIPE to capture),
    except that a program killed at its timeout is waited for END_WAIT seconds at most (end_process), then
    subprocess.TimeoutExpired is raised: subprocess.run waited for it with no limit."""
    p = subprocess.Popen(list(argv), **popen)
    try:
        out, err = p.communicate(timeout=timeout)
    except BaseException:
        end_process(p)
        raise
    return subprocess.CompletedProcess(list(argv), p.returncode, out, err)


def _communicate_most(p: subprocess.Popen, timeout: float | None, stop: Callable[[], bool] | None,
                      most: int) -> tuple[str, str]:
    """_communicate, for a program whose answer can be of any length: _TooLong once it has said more than `most` bytes,
    which are all that is kept of it in memory."""
    deadline = None if timeout is None else time.monotonic() + timeout
    said: dict[int, bytearray] = {}
    with selectors.DefaultSelector() as sel:
        for stream in (p.stdout, p.stderr):
            assert stream is not None
            said[stream.fileno()] = bytearray()
            sel.register(stream.fileno(), selectors.EVENT_READ)
        out, err = said.values()
        while sel.get_map() or p.poll() is None:
            left = None if deadline is None else deadline - time.monotonic()
            if stop is not None and stop():
                raise Stopped()
            if left is not None and left <= 0:
                raise _TimedOut()
            step = STOP_POLL if left is None else min(left, STOP_POLL)
            if not sel.get_map():                       # it has closed them, and is ending
                with contextlib.suppress(subprocess.TimeoutExpired):
                    p.wait(step)
                continue
            for key, _ in sel.select(step):
                piece = os.read(key.fd, 1 << 16)
                if not piece:
                    sel.unregister(key.fd)
                said[key.fd] += piece
                if len(out) + len(err) > most:
                    raise _TooLong()
    return out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def _communicate(p: subprocess.Popen, timeout: float | None, stop: Callable[[], bool] | None) -> tuple[str, str]:
    """p.communicate(), ended at `timeout` (_TimedOut) or as soon as `stop()` says so (Stopped), looked at every
    STOP_POLL seconds: a program reading a share that has stalled prints nothing, so a Stop can't wait for its output.
    communicate() may be called again after its TimeoutExpired without losing output."""
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        left = None if deadline is None else max(0.0, deadline - time.monotonic())
        step = left if stop is None else STOP_POLL if left is None else min(left, STOP_POLL)
        try:
            out, err = p.communicate(timeout=step)
            return out or "", err or ""
        except subprocess.TimeoutExpired:
            if stop is not None and stop():
                raise Stopped() from None
            if deadline is not None and time.monotonic() >= deadline:
                raise _TimedOut() from None


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    @property
    def missing(self) -> bool:
        """The program isn't installed. Only that: one that is there but couldn't be started is `cant_run`, a failure
        like any other (never "not installed", which checks take for "not on this machine")."""
        return self.returncode == NOT_FOUND

    @property
    def cant_run(self) -> bool:
        """The program is there but couldn't be started (permission denied, a wrong format, its input unopenable)."""
        return self.returncode == CANT_RUN


class CommandRunner:
    """Runs a program without a shell, with C locale output so parsers see one format."""

    def run(self, argv: Sequence[str], timeout: float = DEFAULT_TIMEOUT, stdin: Path | None = None,
            env: Mapping[str, str] | None = None, stop: Callable[[], bool] | None = None,
            for_user: bool = False, most: int | None = None) -> CommandResult:
        """`stdin`: a file the program reads as its standard input (default: none). `env`: variables added to its
        environment (mat2's TMPDIR). `stop`: asked while the program runs; once it says so, the program is ended and
        Stopped raised (the user's Stop, quitting). `for_user`: a program the app merely opens for the user (their
        file manager on a folder): the user's own environment (hostenv.user_env), their locale too, never the app's
        sealed one with its off switches and LC_ALL=C. `most`: how many bytes of output are kept, for a program whose
        answer can be of any length: one that says more is ended (TOO_LONG)."""
        raise NotImplementedError

    def which(self, name: str) -> bool:
        raise NotImplementedError


_RUNNING: set[subprocess.Popen] = set()       # the commands SystemRunner is running now, for end_commands
_RUNNING_LOCK = threading.Lock()


def end_commands(programs: Collection[str]) -> int:
    """Ends the commands running now whose program is one of `programs` (by name: a file chooser, zenity or kdialog,
    left open when the app quits, which waited up to an hour otherwise). How many were told to end."""
    with _RUNNING_LOCK:
        procs = [p for p in _RUNNING
                 if isinstance(p.args, (list, tuple)) and os.path.basename(str(p.args[0])) in programs]
    for p in procs:
        try:
            p.terminate()
        except OSError:
            pass
    return len(procs)


class SystemRunner(CommandRunner):
    def __init__(self, environ: Mapping[str, str] | None = None):
        env = host_env(environ, LC_ALL="C", LANG="C")
        self._env = env

    def run(self, argv: Sequence[str], timeout: float = DEFAULT_TIMEOUT, stdin: Path | None = None,
            env: Mapping[str, str] | None = None, stop: Callable[[], bool] | None = None,
            for_user: bool = False, most: int | None = None) -> CommandResult:
        argv = tuple(argv)
        if not self.which(argv[0]):
            return CommandResult(argv, NOT_FOUND, "", f"{argv[0]}: not found")
        if stop is not None and stop():
            raise Stopped()
        # every other failure is said as such: any OSError used to read as "not installed" (a program that may not be
        # run, a wrong format, an input that couldn't be opened), and checks took that for "not on this machine"
        try:
            source = open(stdin, "rb") if stdin is not None else open(os.devnull, "rb")
        except OSError as e:
            return CommandResult(argv, CANT_RUN, "", f"{argv[0]}: its input couldn't be opened ({e.strerror or e})")
        if for_user:
            base = user_env()
        else:
            base = self._env
        # never `with Popen(...)`: its exit waits for the program with no limit, after a kill too (END_WAIT)
        try:
            with source:
                p = subprocess.Popen(argv, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                     errors="replace", env={**base, **env} if env else base)
        except FileNotFoundError as e:          # gone since `which` looked, or a script whose interpreter isn't there
            return CommandResult(argv, NOT_FOUND, "", f"{argv[0]}: not found ({e.strerror or e})")
        except OSError as e:
            return CommandResult(argv, CANT_RUN, "", f"{argv[0]} couldn't be started ({e.strerror or e})")
        with _RUNNING_LOCK:
            _RUNNING.add(p)
        try:
            out, err = _communicate(p, timeout, stop) if most is None else _communicate_most(p, timeout, stop, most)
        except _TooLong:
            end_process(p)
            return CommandResult(argv, TOO_LONG, "", f"{argv[0]} said more than {most} bytes")
        except _TimedOut:
            # a child it started, still holding the pipes, mustn't hold the scan either: the pipes are closed, unread
            end_process(p)
            return CommandResult(argv, TIMED_OUT, "", f"timed out after {timeout:g} s")
        except BaseException:
            end_process(p)
            raise
        finally:
            with _RUNNING_LOCK:
                _RUNNING.discard(p)
        return CommandResult(argv, p.returncode if p.returncode is not None else TIMED_OUT, out, err)

    def which(self, name: str) -> bool:
        return shutil.which(name, path=self._env.get("PATH")) is not None


class FakeRunner(CommandRunner):
    """Replays captured output. `outputs` maps an argv (tuple, or a string split on spaces) to
    its stdout, or to a CommandResult. Commands not listed behave as not installed, unless
    their program is in `installed` (then they fail with exit status 1)."""

    def __init__(self, outputs: Mapping[Sequence[str] | str, str | CommandResult] | None = None,
                 installed: Sequence[str] = (),
                 handlers: Mapping[str, Callable[[tuple[str, ...]], CommandResult | None]] | None = None):
        self.outputs: dict[tuple[str, ...], CommandResult] = {}
        for argv, out in (outputs or {}).items():
            key = tuple(argv.split(" ")) if isinstance(argv, str) else tuple(argv)
            self.outputs[key] = out if isinstance(out, CommandResult) else CommandResult(key, 0, out)
        # program -> callable(argv) returning a CommandResult (or None to fall through): stateful fakes
        self.handlers = dict(handlers or {})
        self.installed = set(installed) | {k[0] for k in self.outputs} | set(self.handlers)
        self.calls: list[tuple[str, ...]] = []
        self.envs: list[dict[str, str]] = []           # what each call added to the environment, in step with calls
        self.for_user: list[bool] = []                  # and whether it was opened for the user (the user's own)

    def run(self, argv: Sequence[str], timeout: float = DEFAULT_TIMEOUT, stdin: Path | None = None,
            env: Mapping[str, str] | None = None, stop: Callable[[], bool] | None = None,
            for_user: bool = False, most: int | None = None) -> CommandResult:
        argv = tuple(argv)
        if stop is not None and stop():         # as SystemRunner: a stopped command answers nothing
            raise Stopped()
        self.calls.append(argv)
        self.envs.append(dict(env or {}))
        self.for_user.append(for_user)
        if argv[0] in self.handlers:
            result = self.handlers[argv[0]](argv)
            if result is not None:
                return result
        if argv in self.outputs:
            return self.outputs[argv]
        if argv[0] == "systemctl" and argv[0] in self.installed:        # as systemd 255 says of a unit there isn't
            verb = next((a for a in argv[1:] if a.startswith("is-")), "")
            if verb:
                return CommandResult(argv, 4, "not-found\n" if verb == "is-enabled" else "inactive\n")
        if argv[0] in self.installed:
            return CommandResult(argv, 1, "", "no captured output for this command")
        return CommandResult(argv, NOT_FOUND, "", f"{argv[0]}: not found")

    def which(self, name: str) -> bool:
        return name in self.installed or name in self.handlers


def unescape_mount(field: str) -> str:
    """A path from /proc/mounts, /proc/swaps or mountinfo: the kernel writes space, tab, newline and backslash in it as
    \\ooo. Only the space was undone, so a folder mounted at a path with one of the others (or a RAM disk in a home
    folder whose path has a space, where nothing was undone) wasn't recognised as mounted, and a whole folder's
    deletion went on into a filesystem mounted there."""
    return _OCTAL.sub(lambda m: chr(int(m.group(1), 8)), field)


_OCTAL = re.compile(r"\\([0-7]{3})")


class Unreadable(Exception):
    """A file exists but this process may not read it (typically needs root)."""


class FormatChanged(Exception):
    """A file exists and was read, but isn't in the form a check expects (a database without the table it reads, a
    JSON file that doesn't parse): damaged, or its program now keeps it differently. The runner reports the check as
    couldn't check, never as a pass."""

    def __init__(self, path, what: str):
        super().__init__(f"{path}: {what}")
        self.path = path
        self.what = what


@dataclass
class Host:
    home: Path
    environ: Mapping[str, str]
    runner: CommandRunner
    root: Path = Path("/")              # prefix for absolute system paths: /etc, /proc, /sys, /run
    uid: int = field(default_factory=os.getuid)
    # the privileged helper, when the user granted administrator access for this scan
    privileged: "Privileged | None" = None
    # the Stop of the work this host is for (a scan, the online tests' Stop now, Remove metadata): asked while each
    # command runs, which is ended once it says so (host.Stopped is raised). None: commands run to their timeout.
    stop: Callable[[], bool] | None = field(default=None, repr=False, compare=False)
    # the user's own environment, where it isn't `environ`: that is this process's, sealed (no_telemetry.seal sets
    # telemetry opt-outs in it that the user never made). user_environ() reads it.
    session: Mapping[str, str] | None = field(default=None, repr=False)

    @classmethod
    def local(cls) -> "Host":
        env = dict(os.environ)
        return cls(home=Path(env.get("HOME") or os.path.expanduser("~")), environ=env, runner=SystemRunner(env),
                   session=user_env())

    def user_environ(self) -> Mapping[str, str]:
        """The environment the user's own programs get, as it was before the app sealed its own: what a check of the
        user's settings reads (tel.devtools). `environ` is what the app and the programs it runs work with."""
        return self.environ if self.session is None else self.session

    def sys_path(self, path: str | os.PathLike) -> Path:
        """A system path (/etc/..., /proc/...) on the host being scanned."""
        p = Path(path)
        if not p.is_absolute():
            raise ValueError(f"system paths are absolute: {path}")
        return self.root / p.relative_to("/")

    def read_sys(self, path: str | os.PathLike) -> str | None:
        """A system file's text (`path` as on the scanned host, e.g. "/etc/crypttab"), or None
        if it doesn't exist. A file only root can read is read through the privileged helper
        when it is running and the file is on its list; otherwise this raises Unreadable."""
        try:
            return self.read_file(self.sys_path(path))
        except Unreadable:
            if self.privileged is None or not self.privileged.can_read(str(path)):
                raise
            from .privileged import HelperError

            try:
                return self.privileged.read_file(str(path))
            except HelperError:
                raise Unreadable(str(self.sys_path(path))) from None

    @staticmethod
    def read_file(p: Path) -> str | None:
        """Like read_sys, for a path already resolved (sys_path, or the path resolver)."""
        try:
            return p.read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            return None
        except PermissionError as e:
            raise Unreadable(str(p)) from e

    @staticmethod
    def read_head(p: Path, n: int = 4096) -> bytes | None:
        """The first `n` bytes of a file (magic numbers, PNG chunks, key headers), or None if it
        doesn't exist. Raises Unreadable."""
        try:
            with open(p, "rb") as f:
                return f.read(n)
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            return None
        except PermissionError as e:
            raise Unreadable(str(p)) from e

    def display(self, path: Path) -> str:
        """How a path is shown in evidence: as on the scanned host, with ~ for home."""
        if path == self.home:
            return "~"
        if path.is_relative_to(self.home):
            return "~/" + str(path.relative_to(self.home))
        if self.root != Path("/") and path.is_relative_to(self.root):
            return str(Path("/") / path.relative_to(self.root))
        return str(path)

    def run(self, *argv: str, timeout: float = DEFAULT_TIMEOUT, stdin: Path | None = None,
            env: Mapping[str, str] | None = None, stop: Callable[[], bool] | None = None,
            for_user: bool = False, most: int | None = None) -> CommandResult:
        """`stop`: this command's Stop, else the host's (Host.stop). `for_user`, `most`: CommandRunner.run's."""
        stop = stop if stop is not None else self.stop
        # only what is given: a runner tests put in place may take none of them
        extra: dict[str, Any] = {**({"stdin": stdin} if stdin is not None else {}), **({"env": env} if env else {}),
                                 **({"stop": stop} if stop is not None else {}), **({"for_user": True} if for_user else {}),
                                 **({"most": most} if most is not None else {})}
        return self.runner.run(argv, timeout=timeout, **extra)

    def stopped(self) -> bool:
        """Whether the work this host is for has been stopped (Host.stop)."""
        return self.stop is not None and bool(self.stop())

    def run_flatpak(self, *args: str, timeout: float = DEFAULT_TIMEOUT,
                    stop: Callable[[], bool] | None = None) -> CommandResult:
        """flatpak, run as a user who has no Flatpak installation of their own, makes one: an empty repository in
        ~/.local/share/flatpak and a cache in ~/.cache/flatpak (seen on Fedora 44 with an empty home folder). A scan
        never writes (rule 4), and there is nothing of the user's to list then: flatpak gets data and cache folders of
        its own for the call, in the runtime folder where there is one, removed at once."""
        data = Path(self.environ.get("XDG_DATA_HOME") or self.home / ".local" / "share")
        if (data / "flatpak").is_dir():
            return self.run("flatpak", *args, timeout=timeout, stop=stop)
        import tempfile
        runtime = self.environ.get("XDG_RUNTIME_DIR") or ""
        tmp = tempfile.mkdtemp(prefix="daprivacyscanner-flatpak.", dir=runtime if os.path.isdir(runtime) else None)
        try:
            return self.run("flatpak", *args, timeout=timeout, stop=stop,
                            env={"XDG_DATA_HOME": f"{tmp}/data", "XDG_CACHE_HOME": f"{tmp}/cache"})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
