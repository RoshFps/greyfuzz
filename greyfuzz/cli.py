"""Command line interface. Running with no arguments opens the GUI."""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import threading

from . import __version__, generators, targets
from .demo_targets import DEMOS
from .engine import STRATEGIES, FuzzConfig, Fuzzer
from .minimize import ddmin, replay, same_failure
from .mutators import DICTIONARIES


def _load_seeds(path: str | None) -> list[bytes]:
    if not path:
        return []
    if os.path.isfile(path):
        files = [path]
    else:
        files = sorted(f for f in glob.glob(os.path.join(path, "**", "*"), recursive=True) if os.path.isfile(f))
    out = []
    for f in files:
        with open(f, "rb") as fh:
            out.append(fh.read())
    return out


def load_tokens(path: str | None) -> list[bytes]:
    """One token per line, AFL style. Lines may be quoted ("...") and use backslash-x escapes."""
    if not path:
        return []
    out = []
    with open(path, "rb") as fh:
        for line in fh.read().splitlines():
            line = line.strip()
            if not line or line.startswith(b"#"):
                continue
            if b'"' in line:
                line = line[line.index(b'"') + 1 : line.rindex(b'"')]
                line = line.decode("latin-1").encode("latin-1").decode("unicode_escape").encode("latin-1")
            out.append(line)
    return out


def _target_from_args(a):
    if a.demo:
        return targets.demo(a.demo)
    if a.py:
        return targets.python_function(a.py, a.expected or "", trace=a.trace)
    if a.cmd:
        return targets.command(a.cmd, timeout=a.timeout)
    raise SystemExit("choose a target with --demo, --cmd or --py")


def _add_target_args(p):
    g = p.add_argument_group("target (pick one)")
    g.add_argument("--demo", choices=sorted(DEMOS), help="built-in Python demo target with planted bugs")
    g.add_argument("--cmd", help='program to fuzz, e.g. "tcc -o out.exe -" (stdin) or "xmllint @@" (file)')
    g.add_argument("--py", help="Python function to fuzz: path/to/file.py:function")
    g.add_argument("--expected", help="comma separated exception names that mean 'input rejected' (with --py)")
    g.add_argument("--trace", action="append", default=[],
                   help="extra file or folder to collect coverage from (with --py, repeatable)")
    g.add_argument("--timeout", type=float, default=5.0, help="seconds before a run counts as a hang (with --cmd)")


def cmd_run(a) -> int:
    target = _target_from_args(a)
    seeds = _load_seeds(a.seeds)
    cfg = FuzzConfig(strategy=a.strategy, generator=a.generator, dictionary=a.dictionary, seeds=seeds,
                     max_len=a.max_len, rng_seed=a.rng_seed, max_execs=a.execs, max_time=a.time,
                     coverage_guided=not a.no_feedback, output_dir=a.out, extra_tokens=load_tokens(a.tokens))
    if a.demo:
        d = targets.demo_defaults(a.demo)
        if a.generator == "auto":
            cfg.generator = d["generator"]
        if a.dictionary == "auto":
            cfg.dictionary = d["dictionary"]
        if not seeds and not a.no_demo_seeds:
            cfg.seeds = d["seeds"]
    if cfg.generator == "auto":
        cfg.generator = "printable"
    if cfg.dictionary == "auto":
        cfg.dictionary = "none"
    if not cfg.max_execs and not cfg.max_time:
        cfg.max_time = 60
    fz = Fuzzer(target, cfg, log=lambda m: print(m, flush=True))

    def progress(st):
        if not a.quiet:
            print(f"\r{st['elapsed']:7.1f}s  execs {st['execs']:>8}  {st['execs_per_sec']:7.0f}/s  "
                  f"{st['feedback']} {st['edges']:>6}  corpus {st['corpus']:>5}  "
                  f"failures {st['unique_crashes']}", end="", flush=True)

    stop = threading.Event()
    try:
        st = fz.run(stop, progress, interval=1.0)
    except KeyboardInterrupt:
        stop.set()
        st = fz.stats()
    finally:
        target.close()
    print()
    for rec in fz.crashes.values():
        print(f"  {rec.kind:5} x{rec.count:<5} {rec.signature}  ({len(rec.data)} bytes)"
              + (f"  -> {rec.path}" if rec.path else ""))
    if a.json:
        print(json.dumps({k: v for k, v in st.items()}, indent=2))
    return 0


def cmd_replay(a) -> int:
    target = _target_from_args(a)
    files = [f for f in (glob.glob(os.path.join(a.path, "*.bin")) if os.path.isdir(a.path) else [a.path])]
    reproduced = 0
    for f in sorted(files):
        meta_path = os.path.splitext(f)[0] + ".json"
        sig = None
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as fh:
                sig = json.load(fh).get("signature")
        with open(f, "rb") as fh:
            ok, out = replay(target, fh.read(), sig)
        reproduced += ok
        print(f"{'REPRODUCED' if ok else 'not reproduced':15} {os.path.basename(f)}  ->  {out.kind} {out.signature}")
    target.close()
    print(f"{reproduced}/{len(files)} reproduced")
    return 0 if reproduced == len(files) else 1


def cmd_minimize(a) -> int:
    target = _target_from_args(a)
    with open(a.input, "rb") as fh:
        data = fh.read()
    ok, out = replay(target, data)
    if not ok:
        print("input does not fail; nothing to minimise")
        return 1
    small = ddmin(data, same_failure(target, out.signature), max_tests=a.max_tests)
    target.close()
    dest = a.output or os.path.splitext(a.input)[0] + ".min"
    with open(dest, "wb") as fh:
        fh.write(small)
    print(f"{out.signature}: {len(data)} -> {len(small)} bytes, saved to {dest}")
    print(repr(small[:200]))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="greyfuzz", description="Grey box fuzzer with a desktop GUI. No Docker needed.")
    p.add_argument("--version", action="version", version=f"greyfuzz {__version__}")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("gui", help="open the desktop app (default)")

    r = sub.add_parser("run", help="fuzz a target from the terminal")
    _add_target_args(r)
    r.add_argument("--strategy", choices=STRATEGIES, default="hybrid")
    r.add_argument("--generator", choices=["auto", *generators.GENERATORS], default="auto")
    r.add_argument("--dictionary", choices=["auto", *DICTIONARIES], default="auto")
    r.add_argument("--seeds", help="file or folder of seed inputs")
    r.add_argument("--tokens", help="dictionary file, one token per line (AFL .dict format works)")
    r.add_argument("--no-demo-seeds", action="store_true", help="start a demo target without its sample seed")
    r.add_argument("--time", type=float, default=0, help="seconds to run (default 60 if --execs not set)")
    r.add_argument("--execs", type=int, default=0, help="stop after this many executions")
    r.add_argument("--max-len", type=int, default=4096)
    r.add_argument("--rng-seed", type=int, help="fix the random seed for a repeatable run")
    r.add_argument("--no-feedback", action="store_true", help="disable feedback (keep random inputs, like the original)")
    r.add_argument("--out", help="folder to save crashes/ and corpus/")
    r.add_argument("--json", action="store_true", help="print final stats as JSON")
    r.add_argument("--quiet", action="store_true")
    r.set_defaults(func=cmd_run)

    rp = sub.add_parser("replay", help="re-run saved crashes and check they still fail")
    _add_target_args(rp)
    rp.add_argument("path", help="a .bin file or a crashes/ folder")
    rp.set_defaults(func=cmd_replay)

    m = sub.add_parser("minimize", help="shrink a failing input (delta debugging)")
    _add_target_args(m)
    m.add_argument("input")
    m.add_argument("-o", "--output")
    m.add_argument("--max-tests", type=int, default=5000)
    m.set_defaults(func=cmd_minimize)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.command in (None, "gui"):
        from .gui import main as gui_main

        return gui_main()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
