"""Execute one input against a target and classify what happened.

Two kinds of target are supported:

* ``ExternalTarget`` runs any command line program. The input goes to the
  program on stdin, or into a temporary file whose path replaces ``@@`` in the
  command (the AFL convention). This is black box: there is no coverage, only
  the exit status, the output and the run time.
* ``PythonTarget`` calls a Python function in process and records line to line
  edges with ``sys.settrace``. This gives real grey box feedback without a C
  compiler or any instrumentation tooling.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

OK = "ok"
CRASH = "crash"
HANG = "hang"

# NTSTATUS codes at or above 0xC0000000 are errors. A process killed by an
# access violation exits with 0xC0000005, a stack overflow with 0xC00000FD...
_WIN_ERROR_BASE = 0xC0000000
_WIN_NAMES = {
    0xC0000005: "ACCESS_VIOLATION",
    0xC000001D: "ILLEGAL_INSTRUCTION",
    0xC0000094: "INTEGER_DIVIDE_BY_ZERO",
    0xC00000FD: "STACK_OVERFLOW",
    0xC0000409: "STACK_BUFFER_OVERRUN",
    0xC0000374: "HEAP_CORRUPTION",
}

_SANITIZER_RE = re.compile(rb"ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|MemorySanitizer|LeakSanitizer)[^\n]*")
_FRAME_RE = re.compile(rb"#\d+ 0x[0-9a-fA-F]+ in (\S+)")


@dataclass
class Outcome:
    kind: str  # OK, CRASH or HANG
    returncode: Optional[int] = None
    stdout: bytes = b""
    stderr: bytes = b""
    elapsed: float = 0.0
    signature: str = ""
    coverage: Optional[frozenset] = None
    detail: str = ""

    @property
    def is_failure(self) -> bool:
        return self.kind in (CRASH, HANG)


def describe_returncode(rc: Optional[int]) -> str:
    if rc is None:
        return "none"
    if rc < 0:
        try:
            import signal

            return f"signal {signal.Signals(-rc).name}"
        except (ValueError, ImportError):
            return f"signal {-rc}"
    if rc >= _WIN_ERROR_BASE:
        return f"0x{rc:08X} {_WIN_NAMES.get(rc, 'NTSTATUS')}"
    return f"exit {rc}"


def is_crash_returncode(rc: Optional[int]) -> bool:
    """POSIX: killed by a signal (negative). Windows: an NTSTATUS error code."""
    if rc is None:
        return False
    if rc < 0:
        return True
    return rc >= _WIN_ERROR_BASE


def classify_process(rc: Optional[int], stdout: bytes, stderr: bytes, timed_out: bool) -> Outcome:
    if timed_out:
        return Outcome(HANG, rc, stdout, stderr, signature="hang", detail="timeout")
    san = _SANITIZER_RE.search(stderr or b"")
    if san:
        frame = _FRAME_RE.search(stderr, san.end())
        top = frame.group(1).decode("utf-8", "replace") if frame else "?"
        kind = san.group(0).decode("utf-8", "replace")
        # "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x..." -> bug class
        bug = kind.split(":", 2)[-1].strip().split(" ")[0] if kind.count(":") >= 2 else kind
        return Outcome(CRASH, rc, stdout, stderr, signature=f"sanitizer:{bug}@{top}", detail=kind)
    if is_crash_returncode(rc):
        return Outcome(CRASH, rc, stdout, stderr, signature=f"rc:{describe_returncode(rc)}", detail=describe_returncode(rc))
    return Outcome(OK, rc, stdout, stderr)


def _quiet_windows_error_dialogs() -> None:
    """Stop Windows Error Reporting from opening a dialog for every crashing child.

    Children inherit the error mode of their parent, so setting it once here
    covers every target process we start.
    """
    if sys.platform != "win32":
        return
    try:
        import ctypes

        SEM_FAILCRITICALERRORS = 0x0001
        SEM_NOGPFAULTERRORBOX = 0x0002
        SEM_NOOPENFILEERRORBOX = 0x8000
        ctypes.windll.kernel32.SetErrorMode(
            SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
        )
    except Exception:  # pragma: no cover - best effort only
        pass


_quiet_windows_error_dialogs()


class Target:
    name = "target"
    has_coverage = False

    def run(self, data: bytes) -> Outcome:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:
        pass


class ExternalTarget(Target):
    """Black box target: any program on disk."""

    def __init__(self, argv: list[str], timeout: float = 5.0, env: Optional[dict] = None, cwd: Optional[str] = None):
        if not argv:
            raise ValueError("empty command")
        self.argv = list(argv)
        self.timeout = timeout
        self.env = env
        self.cwd = cwd
        self.file_mode = any("@@" in a for a in self.argv)
        self.name = os.path.basename(self.argv[0])
        self._tmpdir = tempfile.mkdtemp(prefix="greyfuzz_") if self.file_mode else None
        self._creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

    def run(self, data: bytes) -> Outcome:
        argv = self.argv
        stdin_data: Optional[bytes] = data
        if self.file_mode:
            path = os.path.join(self._tmpdir, "cur_input")
            with open(path, "wb") as f:
                f.write(data)
            argv = [a.replace("@@", path) for a in self.argv]
            stdin_data = b""
        start = time.perf_counter()
        try:
            p = subprocess.run(
                argv,
                input=stdin_data,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout,
                env=self.env,
                cwd=self.cwd,
                creationflags=self._creationflags,
            )
            out = classify_process(p.returncode, p.stdout, p.stderr, timed_out=False)
        except subprocess.TimeoutExpired as e:
            # The course harness referenced an unassigned variable here and
            # raised NameError on every hang. We record the hang properly.
            out = classify_process(None, e.stdout or b"", e.stderr or b"", timed_out=True)
        out.elapsed = time.perf_counter() - start
        return out

    def close(self) -> None:
        if self._tmpdir:
            import shutil

            shutil.rmtree(self._tmpdir, ignore_errors=True)


class _BudgetExceeded(BaseException):
    """Raised from the tracer when a Python target runs too many lines (a hang)."""


@dataclass
class PythonTarget(Target):
    """Grey box target: a Python callable taking ``bytes``.

    Exceptions listed in ``expected`` are treated as a normal rejection of the
    input (a parser saying "syntax error" is not a bug). Every other exception
    is a crash, keyed by exception type and the innermost frame in the target.
    """

    func: Callable[[bytes], object]
    name: str = "python-target"
    expected: tuple = ()
    trace_files: Optional[Iterable[str]] = None
    line_budget: int = 50_000
    collect_coverage: bool = True
    has_coverage: bool = field(default=True, init=False)

    def __post_init__(self) -> None:
        files = set(self.trace_files or ())
        code = getattr(self.func, "__code__", None)
        if code is not None:
            files.add(code.co_filename)
        self._files = frozenset(os.path.normcase(os.path.abspath(f)) for f in files)
        self._file_cache: dict[str, bool] = {}
        self.has_coverage = self.collect_coverage

    def _wanted(self, filename: str) -> bool:
        hit = self._file_cache.get(filename)
        if hit is None:
            hit = os.path.normcase(os.path.abspath(filename)) in self._files
            self._file_cache[filename] = hit
        return hit

    def run(self, data: bytes) -> Outcome:
        edges: set = set()
        budget = [self.line_budget]
        wanted = self._wanted

        def local(frame, event, arg):
            if event == "line":
                budget[0] -= 1
                if budget[0] <= 0:
                    raise _BudgetExceeded()
                code = frame.f_code
                ln = frame.f_lineno
                fid = id(frame)
                # An edge is (function, previous line, current line). Pairs of
                # lines approximate branch coverage, which is what AFL tracks.
                edges.add((code.co_filename, code.co_firstlineno, last_line.get(fid), ln))
                last_line[fid] = ln
            elif event == "return":
                # forget the frame so a later frame reusing the same id starts fresh
                last_line.pop(id(frame), None)
            return local

        last_line: dict = {}

        def global_trace(frame, event, arg):
            if event == "call" and wanted(frame.f_code.co_filename):
                return local
            return None

        start = time.perf_counter()
        old = sys.gettrace()
        if self.collect_coverage or self.line_budget:
            sys.settrace(global_trace)
        try:
            self.func(data)
            out = Outcome(OK)
        except _BudgetExceeded as e:
            out = self._crash(e)
            out.kind = HANG
            # Group hangs by function, not line: the budget runs out on any line of the loop.
            out.signature = "hang@" + self._where(e, by_function=True)
            out.detail = f"exceeded {self.line_budget} traced lines (infinite loop?)"
        except RecursionError as e:
            out = self._crash(e)
        except self.expected if self.expected else () as e:  # type: ignore[misc]
            out = Outcome(OK, detail=f"rejected: {type(e).__name__}")
        except Exception as e:
            out = self._crash(e)
        finally:
            sys.settrace(old)
        out.elapsed = time.perf_counter() - start
        if self.collect_coverage:
            out.coverage = frozenset(edges)
        return out

    def _where(self, e: BaseException, by_function: bool = False) -> str:
        tb = traceback.extract_tb(e.__traceback__)
        frame = None
        for fr in reversed(tb):
            if self._wanted(fr.filename):
                frame = fr
                break
        if frame is None and tb:
            frame = tb[-1]
        if frame is None:
            return "?"
        return f"{os.path.basename(frame.filename)}:{frame.name if by_function else frame.lineno}"

    def _crash(self, e: BaseException) -> Outcome:
        where = self._where(e)
        text = "".join(traceback.format_exception(type(e), e, e.__traceback__))
        return Outcome(
            CRASH,
            stderr=text.encode("utf-8", "replace"),
            signature=f"{type(e).__name__}@{where}",
            detail=f"{type(e).__name__}: {e}"[:300],
        )


def input_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
