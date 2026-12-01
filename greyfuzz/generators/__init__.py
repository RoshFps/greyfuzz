"""Input generators. Each takes a ``random.Random`` and returns ``bytes``."""

from __future__ import annotations

import random
from typing import Callable

from . import c_gen, regex_gen, xml_gen


def _random_bytes(r: random.Random) -> bytes:
    return bytes(r.randrange(256) for _ in range(r.randint(1, 64)))


def _printable(r: random.Random) -> bytes:
    return bytes(r.randrange(32, 127) for _ in range(r.randint(1, 64)))


def _expr(r: random.Random, depth: int = 0) -> bytes:
    if depth > 4 or r.random() < 0.3:
        return str(r.choice([0, 1, 2, 7, 10, 255, r.randint(0, 99999)])).encode()
    if r.random() < 0.2:
        return b"(" + _expr(r, depth + 1) + b")"
    if r.random() < 0.1:
        return b"-" + _expr(r, depth + 1)
    return _expr(r, depth + 1) + r.choice([b" + ", b" - ", b" * ", b" / ", b" % "]) + _expr(r, depth + 1)


GENERATORS: dict[str, Callable[[random.Random], bytes]] = {
    "c": c_gen.generate,
    "xml": xml_gen.generate,
    "regex": regex_gen.generate,
    "expr": _expr,
    "printable": _printable,
    "bytes": _random_bytes,
}


def get(name: str) -> Callable[[random.Random], bytes]:
    try:
        return GENERATORS[name]
    except KeyError:
        raise ValueError(f"unknown generator {name!r}; choose from {', '.join(GENERATORS)}") from None
