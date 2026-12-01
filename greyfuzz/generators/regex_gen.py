"""Generator for regular expressions, matching the ``xmlRegexpCompile`` harness of assignment 07."""

from __future__ import annotations

import random

_ATOMS = ["a", "b", "z", "0", "9", ".", "\\d", "\\w", "\\s", "\\.", "\\-", "\\\\"]


def _class(r: random.Random) -> str:
    items = []
    for _ in range(r.randint(1, 3)):
        lo = r.choice("aA0")
        hi = chr(ord(lo) + r.randint(0, 25 if lo != "0" else 9))
        items.append(f"{lo}-{hi}" if r.random() < 0.6 else r.choice("xyz_"))
    return "[" + ("^" if r.random() < 0.2 else "") + "".join(items) + "]"


def _quant(r: random.Random) -> str:
    roll = r.random()
    if roll < 0.5:
        return ""
    if roll < 0.8:
        return r.choice(["*", "+", "?"])
    lo = r.randint(0, 5)
    return r.choice([f"{{{lo}}}", f"{{{lo},}}", f"{{{lo},{lo + r.randint(0, 5)}}}"])


def _regex(r: random.Random, depth: int) -> str:
    out = []
    for _ in range(r.randint(1, 4)):
        roll = r.random()
        if roll < 0.55 or depth > 3:
            atom = r.choice(_ATOMS)
        elif roll < 0.8:
            atom = _class(r)
        else:
            atom = "(" + "|".join(_regex(r, depth + 1) for _ in range(r.randint(1, 3))) + ")"
        out.append(atom + _quant(r))
    return "".join(out)


def generate(r: random.Random) -> bytes:
    return _regex(r, 0).encode()
