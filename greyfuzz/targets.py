"""Build a ``Target`` from what the user typed in the GUI or on the command line."""

from __future__ import annotations

import builtins
import importlib.util
import os
import shlex
import sys
from typing import Optional

from . import demo_targets
from .runner import ExternalTarget, PythonTarget


def demo(name: str, line_budget: int = 50_000) -> PythonTarget:
    try:
        func, expected, *_ = demo_targets.DEMOS[name]
    except KeyError:
        raise ValueError(f"unknown demo {name!r}; choose from {', '.join(demo_targets.DEMOS)}") from None
    return PythonTarget(func, name=f"demo:{name}", expected=expected, line_budget=line_budget)


def demo_defaults(name: str) -> dict:
    func, expected, gen, dictionary, seeds = demo_targets.DEMOS[name]
    return {"generator": gen, "dictionary": dictionary, "seeds": list(seeds)}


def command(cmdline: str, timeout: float = 5.0, cwd: Optional[str] = None) -> ExternalTarget:
    argv = split_command(cmdline)
    return ExternalTarget(argv, timeout=timeout, cwd=cwd)


def split_command(cmdline: str) -> list[str]:
    if sys.platform == "win32":
        # shlex in POSIX mode eats backslashes in Windows paths.
        argv = shlex.split(cmdline, posix=False)
        return [a[1:-1] if len(a) >= 2 and a[0] == a[-1] == '"' else a for a in argv]
    return shlex.split(cmdline)


def trace_files(paths) -> list[str]:
    """Expand files and folders into the .py files whose lines should be traced."""
    out = []
    for p in paths or []:
        p = os.path.abspath(p)
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                out += [os.path.join(root, f) for f in files if f.endswith(".py")]
        elif os.path.isfile(p):
            out.append(p)
        else:
            raise ValueError(f"trace path not found: {p}")
    return out


def python_function(spec: str, expected_names: str = "", line_budget: int = 50_000,
                    trace: list | None = None) -> PythonTarget:
    """``spec`` is ``path/to/file.py:function``. The function receives ``bytes``.

    ``trace`` lists extra files or folders to collect coverage from, for when
    the function calls into a library (for example a parser package). Without
    it only the target file itself gives feedback.
    """
    path, sep, func_name = spec.rpartition(":")
    if not sep or not path or not func_name:
        raise ValueError("use the form path/to/module.py:function")
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise ValueError(f"no such file: {path}")
    mod_name = "greyfuzz_user_" + os.path.splitext(os.path.basename(path))[0]
    spec_obj = importlib.util.spec_from_file_location(mod_name, path)
    module = importlib.util.module_from_spec(spec_obj)
    sys.modules[mod_name] = module
    spec_obj.loader.exec_module(module)
    func = getattr(module, func_name, None)
    if not callable(func):
        raise ValueError(f"{func_name} is not a function in {path}")
    expected = []
    for name in filter(None, (n.strip() for n in expected_names.split(","))):
        exc = getattr(module, name, None) or getattr(builtins, name, None)
        if not (isinstance(exc, type) and issubclass(exc, BaseException)):
            raise ValueError(f"{name} is not an exception class")
        expected.append(exc)
    return PythonTarget(func, name=f"py:{os.path.basename(path)}:{func_name}", expected=tuple(expected),
                        trace_files=[path, *trace_files(trace)], line_budget=line_budget)
