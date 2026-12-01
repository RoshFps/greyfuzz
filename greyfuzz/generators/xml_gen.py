"""Grammar style generator for well formed XML documents.

The libxml2 assignment fuzzed ``xmlReadMemory`` from a one line seed and a
token dictionary. Starting from structurally valid documents gets past the
tokenizer straight away, so mutations land in deeper parser states.
"""

from __future__ import annotations

import random
import string


def _name(r: random.Random) -> str:
    return r.choice(string.ascii_letters + "_") + "".join(
        r.choice(string.ascii_letters + string.digits + "-_.") for _ in range(r.randint(0, 6)))


def _text(r: random.Random) -> str:
    pieces = []
    for _ in range(r.randint(0, 4)):
        roll = r.random()
        if roll < 0.6:
            pieces.append("".join(r.choice(string.ascii_letters + " ") for _ in range(r.randint(1, 10))))
        elif roll < 0.8:
            pieces.append(r.choice(["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]))
        else:
            pieces.append(f"&#{r.randint(32, 126)};" if r.random() < 0.5 else f"&#x{r.randint(32, 0x2FFF):x};")
    return "".join(pieces)


def _element(r: random.Random, depth: int) -> str:
    tag = _name(r)
    attrs = "".join(f' {_name(r)}="{_text(r).replace(chr(34), "")}"' for _ in range(r.randint(0, 3)))
    if depth > 4 or r.random() < 0.25:
        return f"<{tag}{attrs}/>"
    children = []
    for _ in range(r.randint(0, 4)):
        roll = r.random()
        if roll < 0.5:
            children.append(_element(r, depth + 1))
        elif roll < 0.75:
            children.append(_text(r))
        elif roll < 0.87:
            children.append(f"<![CDATA[{_text(r)}]]>")
        elif roll < 0.95:
            children.append(f"<!--{_text(r).replace('--', '')}-->")
        else:
            children.append(f"<?{_name(r)} data?>")
    return f"<{tag}{attrs}>{''.join(children)}</{tag}>"


def generate(r: random.Random) -> bytes:
    prolog = '<?xml version="1.0" encoding="UTF-8"?>\n' if r.random() < 0.6 else ""
    return (prolog + _element(r, 0)).encode()
