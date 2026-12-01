"""Compare coverage-guided fuzzing with the original random-corpus approach.

Two scenarios:
  A. mutation only, starting from the one byte seed "a". This isolates the
     effect of feedback, because the fuzzer has no grammar to lean on.
  B. the default hybrid mode with the demo's generator and sample seed.

Both modes run the same number of executions on each demo target with the same
random seeds. Edges are counted by replaying each final corpus, so both are
measured with the same yardstick.

    python examples/benchmark.py [execs] [runs]
"""
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from greyfuzz import targets  # noqa: E402
from greyfuzz.engine import FuzzConfig, Fuzzer  # noqa: E402


def measure(name, guided, seed, execs, scenario):
    d = targets.demo_defaults(name)
    if scenario == "A":
        cfg = FuzzConfig(strategy="mutation", generator="printable", dictionary=d["dictionary"], seeds=[b"a"],
                         rng_seed=seed, max_execs=execs, coverage_guided=guided)
    else:
        cfg = FuzzConfig(generator=d["generator"], dictionary=d["dictionary"], seeds=d["seeds"],
                         rng_seed=seed, max_execs=execs, coverage_guided=guided)
    fz = Fuzzer(targets.demo(name), cfg)
    t0 = time.time()
    fz.run()
    dt = time.time() - t0
    t = targets.demo(name)
    edges = set()
    for e in fz.corpus:
        edges |= t.run(e.data).coverage or set()
    return len(edges), len(fz.crashes), execs / dt


def main():
    execs = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    runs = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    print(f"{execs} execs per run, median of {runs} runs")
    for scenario, title in (("A", "mutation only, seed 'a'"), ("B", "hybrid, generator + sample seed")):
        print(f"\nScenario {scenario}: {title}")
        print(f"{'target':8} {'mode':10} {'edges':>6} {'unique failures':>16} {'execs/s':>8}")
        for name in ("xml", "regex", "calc"):
            for guided in (False, True):
                res = [measure(name, guided, s, execs, scenario) for s in range(1, runs + 1)]
                med = lambda i: statistics.median(r[i] for r in res)  # noqa: E731
                mode = "coverage" if guided else "random"
                print(f"{name:8} {mode:10} {med(0):6.0f} {med(1):16.0f} {med(2):8.0f}")


if __name__ == "__main__":
    main()
