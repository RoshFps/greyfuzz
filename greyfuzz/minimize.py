"""Shrink a failing input while it still fails the same way, and replay saved failures."""

from __future__ import annotations

from typing import Callable, Optional

from .runner import Outcome, Target


def ddmin(data: bytes, still_fails: Callable[[bytes], bool], max_tests: int = 5000,
          on_progress: Optional[Callable[[int, int], None]] = None) -> bytes:
    """Delta debugging (Zeller and Hildebrandt) over bytes.

    First tries to drop whole lines, which is fast for text formats such as C
    or XML, then works at the byte level.
    """
    tests = [0]

    def check(candidate: bytes) -> bool:
        tests[0] += 1
        if on_progress:
            on_progress(tests[0], len(candidate))
        return still_fails(candidate)

    def reduce(items: list[bytes], joiner: bytes) -> list[bytes]:
        n = 2
        while len(items) >= 2 and tests[0] < max_tests:
            size = max(1, len(items) // n)
            chunks = [items[i : i + size] for i in range(0, len(items), size)]
            reduced = False
            for i in range(len(chunks)):
                complement = [x for j, c in enumerate(chunks) if j != i for x in c]
                if complement and check(joiner.join(complement)):
                    items = complement
                    n = max(n - 1, 2)
                    reduced = True
                    break
                if tests[0] >= max_tests:
                    break
            if not reduced:
                if n >= len(items):
                    break
                n = min(len(items), n * 2)
        return items

    if b"\n" in data:
        lines = reduce(data.split(b"\n"), b"\n")
        data = b"\n".join(lines)
    chars = reduce([bytes([c]) for c in data], b"")
    return b"".join(chars)


def same_failure(target: Target, signature: str) -> Callable[[bytes], bool]:
    def pred(data: bytes) -> bool:
        out = target.run(data)
        return out.is_failure and out.signature == signature

    return pred


def replay(target: Target, data: bytes, signature: Optional[str] = None) -> tuple[bool, Outcome]:
    """Run ``data`` again. Reproduced means it fails, and with the same signature if one is given."""
    out = target.run(data)
    ok = out.is_failure and (signature is None or out.signature == signature)
    return ok, out
