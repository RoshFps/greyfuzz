"""The fuzzing loop: pick or generate an input, run it, keep what is new, record failures."""

from __future__ import annotations

import json
import os
import random
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import generators
from .mutators import DICTIONARIES, Mutator
from .runner import CRASH, HANG, Outcome, Target, input_hash

STRATEGIES = ("hybrid", "mutation", "generation")


@dataclass
class FuzzConfig:
    strategy: str = "hybrid"
    generator: str = "printable"
    dictionary: str = "none"
    seeds: list = field(default_factory=list)
    max_len: int = 4096
    rng_seed: Optional[int] = None
    max_execs: int = 0  # 0 means no limit
    max_time: float = 0.0  # seconds, 0 means no limit
    coverage_guided: bool = True
    gen_ratio: float = 0.2  # share of fresh generator inputs in hybrid mode
    corpus_max: int = 5000
    output_dir: Optional[str] = None
    extra_tokens: list = field(default_factory=list)  # user dictionary, added to the built-in one

    def validate(self) -> None:
        if self.strategy not in STRATEGIES:
            raise ValueError(f"strategy must be one of {STRATEGIES}")
        generators.get(self.generator)
        if self.dictionary not in DICTIONARIES:
            raise ValueError(f"dictionary must be one of {tuple(DICTIONARIES)}")
        if self.max_len <= 0:
            raise ValueError("max_len must be positive")


@dataclass
class CorpusEntry:
    data: bytes
    found_at: float
    new_edges: int = 0
    chosen: int = 0


@dataclass
class CrashRecord:
    signature: str
    kind: str
    data: bytes
    detail: str
    stderr: bytes
    first_seen: float
    count: int = 1
    path: Optional[str] = None


_DIGITS = re.compile(rb"\d+")


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:60]


class Fuzzer:
    def __init__(self, target: Target, config: FuzzConfig, log: Optional[Callable[[str], None]] = None):
        config.validate()
        self.target = target
        self.cfg = config
        self.log = log or (lambda msg: None)
        self.r = random.Random(config.rng_seed)
        tokens = DICTIONARIES[config.dictionary] + [t.encode() if isinstance(t, str) else bytes(t) for t in config.extra_tokens if t]
        self.mut = Mutator(self.r, tokens, config.max_len)
        self.gen = generators.get(config.generator)
        self.corpus: list[CorpusEntry] = []
        self._corpus_hashes: set[str] = set()
        self.edges: set = set()
        self._behaviours: set = set()
        self.crashes: dict[str, CrashRecord] = {}
        self.execs = 0
        self.hangs = 0
        self.total_failures = 0
        self.start_time = time.time()
        self.last_new = 0.0
        self.history: list[tuple] = []  # (elapsed, execs, edges, corpus, unique crashes)
        self._lock = threading.Lock()
        self._bootstrapped = False
        if config.output_dir:
            os.makedirs(os.path.join(config.output_dir, "crashes"), exist_ok=True)
            os.makedirs(os.path.join(config.output_dir, "corpus"), exist_ok=True)

    # -- feedback ---------------------------------------------------------
    @property
    def coverage_feedback(self) -> bool:
        return self.cfg.coverage_guided and self.target.has_coverage

    def _is_interesting(self, out: Outcome) -> int:
        """Return how many new things this run showed (0 = nothing new)."""
        if self.coverage_feedback and out.coverage is not None:
            new = out.coverage - self.edges
            if new:
                self.edges |= new
            return len(new)
        if not self.cfg.coverage_guided:
            # Feedback is off: keep a random share of inputs, like the original fuzzer did.
            return 1 if self.r.random() < 0.12 else 0
        # Black box targets have no coverage data, so look at what they did instead:
        # exit status plus the shape of the error output (digits removed so line
        # numbers do not make every message unique).
        key = (out.kind, out.returncode, _DIGITS.sub(b"#", out.stderr[:160]))
        if key not in self._behaviours:
            self._behaviours.add(key)
            return 1
        return 0

    def _add_corpus(self, data: bytes, new: int) -> None:
        h = input_hash(data)
        if h in self._corpus_hashes:
            return
        self._corpus_hashes.add(h)
        self.corpus.append(CorpusEntry(data, time.time() - self.start_time, new))
        if len(self.corpus) > self.cfg.corpus_max:
            old = self.corpus.pop(self.r.randrange(len(self.corpus) // 2))
            self._corpus_hashes.discard(input_hash(old.data))
        if self.cfg.output_dir:
            with open(os.path.join(self.cfg.output_dir, "corpus", h[:16]), "wb") as f:
                f.write(data)

    def _record_failure(self, data: bytes, out: Outcome) -> None:
        self.total_failures += 1
        if out.kind == HANG:
            self.hangs += 1
        rec = self.crashes.get(out.signature)
        if rec:
            rec.count += 1
            # keep the smallest reproducer seen so far
            if len(data) < len(rec.data):
                rec.data = data
            return
        rec = CrashRecord(out.signature, out.kind, data, out.detail, out.stderr[:8000], time.time() - self.start_time)
        self.crashes[out.signature] = rec
        self.log(f"[{out.kind}] new: {out.signature} ({out.detail})")
        if self.cfg.output_dir:
            base = os.path.join(self.cfg.output_dir, "crashes", f"{_safe(out.signature)}_{input_hash(data)[:8]}")
            with open(base + ".bin", "wb") as f:
                f.write(data)
            with open(base + ".json", "w", encoding="utf-8") as f:
                json.dump({"signature": out.signature, "kind": out.kind, "detail": out.detail,
                           "returncode": out.returncode,
                           "stderr": out.stderr[:4000].decode("utf-8", "replace")}, f, indent=2)
            rec.path = base + ".bin"

    # -- input scheduling -------------------------------------------------
    def _bootstrap(self) -> None:
        self._bootstrapped = True
        seeds = [s.encode() if isinstance(s, str) else bytes(s) for s in self.cfg.seeds]
        if not seeds:
            seeds = [self.gen(self.r) for _ in range(8)]
            self.log(f"no seeds given, generated {len(seeds)} with '{self.cfg.generator}'")
        for s in seeds:
            s = s[: self.cfg.max_len]
            out = self.execute(s)
            if out.kind in (CRASH, HANG):
                continue
            new = self._is_interesting(out) if self.cfg.coverage_guided else 0
            self._add_corpus(s, new)
        if not self.corpus:
            self._add_corpus(b"", 0)
        self.log(f"corpus initialised with {len(self.corpus)} inputs, {len(self.edges)} edges")

    def _pick(self) -> CorpusEntry:
        n = len(self.corpus)
        if n > 8 and self.r.random() < 0.35:
            e = self.corpus[n - 1 - self.r.randrange(min(32, n))]  # recently found inputs
        else:
            e = self.corpus[self.r.randrange(n)]
        e.chosen += 1
        return e

    def next_input(self) -> bytes:
        s = self.cfg.strategy
        if s == "generation" or not self.corpus or (s == "hybrid" and self.r.random() < self.cfg.gen_ratio):
            data = self.gen(self.r)
            if s != "generation" and self.r.random() < 0.3:
                data = self.mut.mutate(data, rounds=self.r.randint(1, 4))
            return data[: self.cfg.max_len]
        base = self._pick().data
        if len(self.corpus) > 1 and self.r.random() < 0.15:
            base = self.mut.splice(base, self._pick().data)
        return self.mut.mutate(base)

    # -- running ----------------------------------------------------------
    def execute(self, data: bytes) -> Outcome:
        out = self.target.run(data)
        with self._lock:
            self.execs += 1
            if out.kind in (CRASH, HANG):
                self._record_failure(data, out)
        return out

    def step(self) -> Outcome:
        if not self._bootstrapped:
            self._bootstrap()
        data = self.next_input()
        out = self.execute(data)
        if out.kind not in (CRASH, HANG):
            new = self._is_interesting(out)
            if new:
                with self._lock:
                    self._add_corpus(data, new)
                    self.last_new = time.time() - self.start_time
        return out

    def run(self, stop: Optional[threading.Event] = None,
            on_progress: Optional[Callable[[dict], None]] = None, interval: float = 0.5) -> dict:
        self.start_time = time.time()
        next_report = 0.0
        if not self._bootstrapped:
            self._bootstrap()
        while True:
            if stop is not None and stop.is_set():
                break
            elapsed = time.time() - self.start_time
            if self.cfg.max_time and elapsed >= self.cfg.max_time:
                break
            if self.cfg.max_execs and self.execs >= self.cfg.max_execs:
                break
            self.step()
            if elapsed >= next_report:
                next_report = elapsed + interval
                st = self.stats()
                self.history.append((st["elapsed"], st["execs"], st["edges"], st["corpus"], st["unique_crashes"]))
                if on_progress:
                    on_progress(st)
        st = self.stats()
        self.history.append((st["elapsed"], st["execs"], st["edges"], st["corpus"], st["unique_crashes"]))
        if on_progress:
            on_progress(st)
        self.log(f"stopped after {st['execs']} execs, {st['unique_crashes']} unique failures")
        return st

    def stats(self) -> dict:
        elapsed = max(1e-9, time.time() - self.start_time)
        with self._lock:
            return {
                "elapsed": elapsed,
                "execs": self.execs,
                "execs_per_sec": self.execs / elapsed,
                "corpus": len(self.corpus),
                "edges": len(self.edges) if self.coverage_feedback else len(self._behaviours),
                "feedback": "coverage" if self.coverage_feedback else ("behaviour" if self.cfg.coverage_guided else "random"),
                "unique_crashes": len(self.crashes),
                "total_failures": self.total_failures,
                "hangs": self.hangs,
                "last_new": self.last_new,
            }
