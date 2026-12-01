"""Small parsers with planted bugs, used for demos and tests.

Each one mirrors a target from the original coursework in miniature: an XML
reader (libxml2 ``xmlReadMemory``), a regular expression compiler (libxml2
``xmlRegexpCompile``) and an expression evaluator (a compiler front end like
TinyCC). Each raises its own ``*Error`` for input it rejects on purpose.
Anything else that escapes is a bug for the fuzzer to find.
"""

from __future__ import annotations


# ---------------------------------------------------------------- mini XML
class XMLSyntaxError(Exception):
    pass


def parse_xml(data: bytes):
    s = data.decode("latin-1")
    p = _XML(s)
    p.skip_ws()
    if s.startswith("<?xml", p.i):
        end = s.find("?>", p.i)
        if end < 0:
            raise XMLSyntaxError("unterminated declaration")
        p.i = end + 2
    p.skip_ws()
    root = p.element()
    p.skip_ws()
    if p.i != len(s):
        raise XMLSyntaxError("junk after root")
    return root


class _XML:
    def __init__(self, s: str):
        self.s = s
        self.i = 0

    def skip_ws(self):
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n":
            self.i += 1

    def expect(self, ch: str):
        if not self.s.startswith(ch, self.i):
            raise XMLSyntaxError(f"expected {ch!r} at {self.i}")
        self.i += len(ch)

    def name(self) -> str:
        start = self.i
        while self.i < len(self.s) and (self.s[self.i].isalnum() or self.s[self.i] in "_-.:"):
            self.i += 1
        if start == self.i:
            raise XMLSyntaxError("expected name")
        return self.s[start : self.i]

    def text(self, stop: str) -> str:
        out = []
        while self.i < len(self.s) and self.s[self.i] not in stop:
            if self.s[self.i] == "&":
                out.append(self.entity())
            else:
                out.append(self.s[self.i])
                self.i += 1
        return "".join(out)

    def entity(self) -> str:
        end = self.s.find(";", self.i)
        if end < 0:
            raise XMLSyntaxError("unterminated entity")
        body = self.s[self.i + 1 : end]
        self.i = end + 1
        if body.startswith("#x"):
            # BUG: no check that the code point is in range or that digits exist.
            return chr(int(body[2:], 16))
        if body.startswith("#"):
            if not body[1:].isdigit():
                raise XMLSyntaxError("bad char ref")
            return chr(min(int(body[1:]), 0x10FFFF))
        named = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}
        if body not in named:
            raise XMLSyntaxError(f"unknown entity {body}")
        return named[body]

    def element(self):
        self.expect("<")
        tag = self.name()
        attrs = {}
        while True:
            self.skip_ws()
            if self.s.startswith("/>", self.i):
                self.i += 2
                return (tag, attrs, [])
            if self.s.startswith(">", self.i):
                self.i += 1
                break
            key = self.name()
            self.expect("=")
            q = self.s[self.i : self.i + 1]
            if q not in ("'", '"'):
                raise XMLSyntaxError("expected quote")
            self.i += 1
            attrs[key] = self.text(q + "<")
            self.expect(q)
        children = []
        while True:
            if self.i >= len(self.s):
                raise XMLSyntaxError("unexpected end")
            if self.s.startswith("</", self.i):
                self.i += 2
                if self.name() != tag:
                    raise XMLSyntaxError("mismatched tag")
                self.skip_ws()
                self.expect(">")
                return (tag, attrs, children)
            if self.s.startswith("<![CDATA[", self.i):
                # BUG: index() raises ValueError when the section is never closed.
                end = self.s.index("]]>", self.i)
                children.append(self.s[self.i + 9 : end])
                self.i = end + 3
            elif self.s.startswith("<!--", self.i):
                end = self.s.find("-->", self.i)
                if end < 0:
                    raise XMLSyntaxError("unterminated comment")
                self.i = end + 3
            elif self.s.startswith("<?", self.i):
                end = self.s.find("?>", self.i)
                if end < 0:
                    raise XMLSyntaxError("unterminated PI")
                self.i = end + 2
            elif self.s.startswith("<", self.i):
                children.append(self.element())
            else:
                children.append(self.text("<"))


# ---------------------------------------------------------------- mini regex
class RegexError(Exception):
    pass


def compile_regex(data: bytes):
    p = _Regex(data.decode("latin-1"))
    node = p.alt()
    if p.i != len(p.s):
        raise RegexError(f"unexpected {p.s[p.i]!r}")
    return node


class _Regex:
    def __init__(self, s: str):
        self.s = s
        self.i = 0

    def peek(self):
        return self.s[self.i] if self.i < len(self.s) else ""

    def alt(self):
        branches = [self.seq()]
        while self.peek() == "|":
            self.i += 1
            branches.append(self.seq())
        return ("alt", branches) if len(branches) > 1 else branches[0]

    def seq(self):
        items = []
        while self.peek() and self.peek() not in "|)":
            items.append(self.quantified())
        return ("seq", items)

    def quantified(self):
        atom = self.atom()
        while True:
            c = self.peek()
            if c in ("*", "+", "?"):
                self.i += 1
                atom = ("rep", c, atom)
            elif c == "{":
                atom = self.counted(atom)
            else:
                return atom

    def number(self) -> int:
        start = self.i
        while self.peek().isdigit():
            self.i += 1
        if start == self.i:
            raise RegexError("expected number")
        return int(self.s[start : self.i])

    def counted(self, atom):
        self.i += 1
        lo = self.number()
        hi = lo
        if self.peek() == ",":
            self.i += 1
            hi = self.number() if self.peek().isdigit() else lo + 8
        if self.peek() != "}":
            raise RegexError("expected }")
        self.i += 1
        # BUG: {5,2} gives a negative size, so the table is empty and [0] fails.
        table = [atom] * (hi - lo + 1)
        table[0] = ("min", lo, atom)
        return ("count", table)

    def atom(self):
        c = self.peek()
        if c == "(":
            self.i += 1
            inner = self.alt()
            if self.peek() != ")":
                raise RegexError("missing )")
            self.i += 1
            return ("group", inner)
        if c == "[":
            return self.char_class()
        if c == "\\":
            # BUG: a trailing backslash reads past the end of the pattern.
            esc = self.s[self.i + 1]
            self.i += 2
            return ("esc", esc)
        if c in "*+?{":
            raise RegexError("nothing to repeat")
        self.i += 1
        return ("lit", c)

    def char_class(self):
        self.i += 1
        negate = self.peek() == "^"
        if negate:
            self.i += 1
        chars = set()
        while self.peek() and self.peek() != "]":
            lo = self.peek()
            self.i += 1
            if self.peek() == "-" and self.i + 1 < len(self.s) and self.s[self.i + 1] != "]":
                hi = self.s[self.i + 1]
                self.i += 2
                # BUG: a reversed range such as [z-a] never reaches hi (a hang).
                c = ord(lo)
                while c != ord(hi):
                    chars.add(chr(c % 0x110000))
                    c += 1
                chars.add(hi)
            else:
                chars.add(lo)
        if self.peek() != "]":
            raise RegexError("missing ]")
        self.i += 1
        return ("class", negate, frozenset(chars))


# ---------------------------------------------------------------- calculator
class CalcError(Exception):
    pass


def evaluate(data: bytes):
    p = _Calc(data.decode("latin-1"))
    v = p.expr()
    p.ws()
    if p.i != len(p.s):
        raise CalcError("trailing input")
    return v


class _Calc:
    def __init__(self, s: str):
        self.s = s
        self.i = 0

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] == " ":
            self.i += 1

    def peek(self):
        self.ws()
        return self.s[self.i] if self.i < len(self.s) else ""

    def expr(self):
        v = self.term()
        while self.peek() in ("+", "-") and self.peek():
            op = self.s[self.i]
            self.i += 1
            r = self.term()
            v = v + r if op == "+" else v - r
        return v

    def term(self):
        v = self.factor()
        while self.peek() in ("*", "/", "%") and self.peek():
            op = self.s[self.i]
            self.i += 1
            r = self.factor()
            if op == "*":
                if abs(v) > 10**12 or abs(r) > 10**12:
                    raise CalcError("overflow")
                v = v * r
            elif op == "/":
                v = v // r  # BUG: no check for division by zero
            else:
                if r == 0:
                    raise CalcError("modulo by zero")
                v = v % r
        return v

    def factor(self):
        c = self.peek()
        if c == "-":
            self.i += 1
            return -self.factor()
        if c == "(":
            self.i += 1
            v = self.expr()
            if self.peek() != ")":
                raise CalcError("missing )")
            self.i += 1
            return v
        start = self.i
        while self.i < len(self.s) and self.s[self.i].isdigit():
            self.i += 1
        if start == self.i:
            raise CalcError("expected number")
        return int(self.s[start : self.i])


# name -> (function, expected exceptions, generator, dictionary, seeds)
DEMOS = {
    "xml": (parse_xml, (XMLSyntaxError,), "xml", "xml", [b"<a><b x='1'>hi &amp; bye</b></a>"]),
    "regex": (compile_regex, (RegexError,), "regex", "regex", [b"a(b|c)*[a-z]{1,3}"]),
    "calc": (evaluate, (CalcError,), "expr", "expr", [b"1 + 2 * (3 - 4) % 5"]),
}
