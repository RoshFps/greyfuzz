"""Byte level mutation operators (AFL "havoc" style) plus dictionary tokens and splicing.

Unlike the original project, inputs are no longer forced to 7 bit ASCII. That
workaround existed only because the course harness decoded stderr as ASCII.
The runner now decodes with ``errors="replace"``, so every byte value can be
explored.
"""

from __future__ import annotations

import random
from typing import Sequence

INTERESTING_8 = [0, 1, 0x7F, 0x80, 0xFF, 0x20, 0x40, 0x10]
INTERESTING_NUMS = [b"0", b"-1", b"1", b"255", b"256", b"65535", b"65536", b"2147483647",
                    b"-2147483648", b"4294967295", b"18446744073709551615", b"1e308", b"0x7fffffff"]

DICTIONARIES: dict[str, list[bytes]] = {
    "none": [],
    "c": [
        b"int ", b"long ", b"unsigned ", b"char ", b"short ", b"float ", b"double ", b"void ",
        b"volatile ", b"const ", b"static ", b"inline ", b"extern ", b"register ", b"_Bool ",
        b"if(", b"else ", b"for(", b"while(", b"do ", b"switch(", b"case ", b"default:",
        b"goto ", b"return ", b"break;", b"continue;", b"sizeof(", b"_Alignof(",
        b"struct ", b"union ", b"enum ", b"typedef ", b"__attribute__((packed))",
        b"<<", b">>", b"&&", b"||", b"==", b"!=", b"<=", b">=", b"->", b"++", b"--", b"...",
        b"{", b"}", b"(", b")", b"[", b"]", b";", b",", b"?", b":", b"*", b"&",
        b"#define ", b"#if ", b"#ifdef ", b"#else\n", b"#endif\n", b"#include <stddef.h>\n",
        b"##", b"#x", b"__LINE__", b"__FILE__", b"0x", b"'\\0'", b"\"\\n\"", b"L\"\"",
    ],
    "xml": [
        b"<", b">", b"</", b"/>", b"<?xml version=\"1.0\"?>", b"<!DOCTYPE ", b"<!ENTITY ",
        b"<![CDATA[", b"]]>", b"<!--", b"-->", b"&amp;", b"&lt;", b"&#", b"&#x", b";",
        b"=\"", b"\"", b"'", b"xmlns:", b"standalone=\"yes\"", b"encoding=\"UTF-8\"",
        b"<!ELEMENT ", b"<!ATTLIST ", b"#PCDATA", b"SYSTEM ", b"PUBLIC ", b"%", b"&",
    ],
    "regex": [
        b"(", b")", b"[", b"]", b"{", b"}", b"*", b"+", b"?", b"|", b".", b"^", b"$",
        b"\\", b"\\d", b"\\w", b"\\s", b"\\p{L}", b"[^", b"-", b"{0,", b"{1}", b"{2,5}",
        b"(?:", b"(?=", b"a-z", b"0-9",
    ],
    "expr": [b"(", b")", b"+", b"-", b"*", b"/", b"%", b"**", b"0", b"1", b"9", b".", b" "],
}


class Mutator:
    def __init__(self, rng: random.Random, tokens: Sequence[bytes] = (), max_len: int = 4096):
        self.r = rng
        self.tokens = list(tokens)
        self.max_len = max_len

    # -- single operators ---------------------------------------------------
    def bit_flip(self, b: bytearray) -> None:
        if b:
            i = self.r.randrange(len(b))
            b[i] ^= 1 << self.r.randrange(8)

    def byte_set(self, b: bytearray) -> None:
        if b:
            b[self.r.randrange(len(b))] = self.r.choice(INTERESTING_8) if self.r.random() < 0.5 else self.r.randrange(256)

    def arith(self, b: bytearray) -> None:
        if b:
            i = self.r.randrange(len(b))
            b[i] = (b[i] + self.r.randint(-35, 35)) & 0xFF

    def delete(self, b: bytearray) -> None:
        if len(b) > 1:
            s = self.r.randrange(len(b))
            del b[s : s + self.r.randint(1, min(32, len(b) - s))]

    def clone(self, b: bytearray) -> None:
        if b:
            s = self.r.randrange(len(b))
            chunk = b[s : s + self.r.randint(1, 32)]
            p = self.r.randint(0, len(b))
            b[p:p] = chunk * (self.r.choice((1, 1, 1, 2, 4, 8)))

    def insert_token(self, b: bytearray) -> None:
        tok = self.r.choice(self.tokens) if self.tokens and self.r.random() < 0.8 else self.r.choice(INTERESTING_NUMS)
        p = self.r.randint(0, len(b))
        b[p:p] = tok

    def overwrite_token(self, b: bytearray) -> None:
        if not b:
            return self.insert_token(b)
        tok = self.r.choice(self.tokens) if self.tokens else self.r.choice(INTERESTING_NUMS)
        p = self.r.randrange(len(b))
        b[p : p + len(tok)] = tok

    def swap_chunks(self, b: bytearray) -> None:
        if len(b) > 4:
            n = self.r.randint(1, max(1, len(b) // 4))
            i = self.r.randrange(len(b) - n + 1)
            j = self.r.randrange(len(b) - n + 1)
            b[i : i + n], b[j : j + n] = b[j : j + n], b[i : i + n]

    def mutate(self, data: bytes, rounds: int | None = None) -> bytes:
        b = bytearray(data)
        ops = (
            (self.bit_flip, 2), (self.byte_set, 2), (self.arith, 1), (self.delete, 3),
            (self.clone, 2), (self.insert_token, 3 if self.tokens else 1),
            (self.overwrite_token, 2 if self.tokens else 1), (self.swap_chunks, 1),
        )
        funcs = [f for f, _ in ops]
        weights = [w for _, w in ops]
        for _ in range(rounds if rounds is not None else 1 << self.r.randint(0, 4)):
            self.r.choices(funcs, weights)[0](b)
        if len(b) > self.max_len:
            del b[self.max_len :]
        return bytes(b)

    def splice(self, a: bytes, b: bytes) -> bytes:
        """Join a prefix of ``a`` to a suffix of ``b``, preferring statement or tag boundaries."""
        if not a or not b:
            return (a + b)[: self.max_len]
        cuts = b";{}()<>\n"
        ap = [i for i, c in enumerate(a) if c in cuts] or [self.r.randint(0, len(a))]
        bp = [i for i, c in enumerate(b) if c in cuts] or [self.r.randint(0, len(b))]
        return (a[: self.r.choice(ap)] + b[self.r.choice(bp) :])[: self.max_len]
