"""Random generator for C translation units.

Written from scratch for this project. It produces "valid-ish" C with
pointers, arrays, structs, calls between generated functions, string
literals and preprocessor directives, so that most programs get past the
parser and reach the type checker and code generator.
"""

from __future__ import annotations

import random
import string

TYPES = ["int", "unsigned", "long", "unsigned long", "char", "signed char", "short",
         "unsigned short", "long long", "_Bool", "float", "double"]
INT_TYPES = TYPES[:10]


class CGen:
    def __init__(self, r: random.Random):
        self.r = r
        self.funcs: list[str] = []

    def ident(self, lo: int = 1, hi: int = 8) -> str:
        r = self.r
        n = r.randint(lo, hi)
        return r.choice(string.ascii_letters + "_") + "".join(
            r.choice(string.ascii_letters + string.digits + "_") for _ in range(n - 1))

    def int_lit(self) -> str:
        r = self.r
        return r.choice([
            "0", "1", "-1", "2", "7", "8", "15", "16", "31", "32", "63", "64", "255",
            str(2**31 - 1), str(-(2**31)), "4294967295u", "0x7fffffffffffffffLL", "1ull",
            hex(r.getrandbits(r.choice([8, 16, 24, 32]))), oct(r.getrandbits(12)).replace("0o", "0"),
            "'a'", "'\\n'", "'\\x7f'", "1.5", "1e10", "0.0f",
        ])

    def expr(self, vars_: list[str], depth: int = 0) -> str:
        r = self.r
        if depth > 3 or r.random() < 0.2:
            return r.choice(vars_) if vars_ and r.random() < 0.6 else self.int_lit()
        roll = r.random()
        if roll < 0.35:
            op = r.choice(["+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "&&", "||",
                           "==", "!=", "<", ">", "<=", ">=", ","])
            return f"({self.expr(vars_, depth + 1)} {op} {self.expr(vars_, depth + 1)})"
        if roll < 0.5:
            return f"({r.choice(['!', '~', '-', '+'])}{self.expr(vars_, depth + 1)})"
        if roll < 0.6:
            return f"(({r.choice(TYPES)})({self.expr(vars_, depth + 1)}))"
        if roll < 0.7:
            return f"({self.expr(vars_, depth + 1)} ? {self.expr(vars_, depth + 1)} : {self.expr(vars_, depth + 1)})"
        if roll < 0.78:
            return f"sizeof({r.choice(TYPES)})"
        if roll < 0.88 and self.funcs:
            return f"{r.choice(self.funcs)}()"
        if roll < 0.94:
            return r.choice(['"hello"[1]', '"\\x41\\101"[0]', "(&g_arr[1])[0]", "g_s.a", "(*&g_s).b"])
        return self.int_lit()

    def stmt(self, vars_: list[str], depth: int = 0) -> str:
        r = self.r
        if depth > 3:
            return f"{r.choice(vars_)} = {self.expr(vars_)};" if vars_ else f"(void)({self.expr(vars_)});"
        p = r.random()
        if p < 0.18:
            return f"if ({self.expr(vars_)}) {{\n{self.stmt(vars_, depth + 1)}\n}} else {{\n{self.stmt(vars_, depth + 1)}\n}}"
        if p < 0.30:
            v = self.ident()
            return f"for (int {v} = 0; {v} < {r.randint(1, 9)}; {v}++) {{\n{self.stmt(vars_ + [v], depth + 1)}\n}}"
        if p < 0.38:
            return f"while ({self.expr(vars_)}) {{\n{self.stmt(vars_, depth + 1)}\nbreak;\n}}"
        if p < 0.44:
            return f"do {{\n{self.stmt(vars_, depth + 1)}\n}} while (0);"
        if p < 0.54:
            cases = "\n".join(f"case {i}: {self.stmt(vars_, depth + 1)} break;" for i in range(r.randint(1, 4)))
            return f"switch ((int)({self.expr(vars_)})) {{\n{cases}\ndefault: break;\n}}"
        if p < 0.60:
            lab = f"L{r.randint(0, 99)}_{depth}"
            return f"goto {lab};\n{lab}: ;"
        if p < 0.70:
            t = r.choice(INT_TYPES)
            v = self.ident()
            vars_.append(v)
            return f"{t} {v} = {self.expr(vars_)};"
        if p < 0.76:
            v = self.ident()
            vars_.append(v + "[0]")
            return f"int {v}[{r.randint(1, 8)}] = {{ {self.int_lit()}, {self.int_lit()} }};"
        if p < 0.82 and vars_:
            v = self.ident()
            return f"int *{v} = (int*)&{vars_[0].split('[')[0]}; (void)*{v};"
        if p < 0.90:
            inner = "\n".join(self.stmt(vars_, depth + 1) for _ in range(r.randint(1, 3)))
            return "{\n" + inner + "\n}"
        return f"return {self.expr(vars_)};"

    def function(self) -> str:
        r = self.r
        name = "f_" + self.ident()
        ret = r.choice(["int", "long", "unsigned", "char", "long long"])
        storage = r.choice(["", "static ", "inline ", "static inline "])
        vars_: list[str] = ["g_x"]
        body = [self.stmt(vars_) for _ in range(r.randint(2, 8))]
        body.append(f"return {self.expr(vars_)};")
        self.funcs.append(name)
        return f"{storage}{ret} {name}(void) {{\n" + "\n".join(body) + "\n}"

    def unit(self) -> bytes:
        r = self.r
        self.funcs = []
        parts = []
        if r.random() < 0.5:
            parts.append("#define X(x) ((x) + 1)\n#define CAT(a, b) a##b\n#define STR(a) #a")
        if r.random() < 0.3:
            parts.append(f"#if {r.randint(0, 1)}\n#define Y 3\n#elif defined(X)\n#define Y 4\n#else\n#define Y 5\n#endif")
        parts.append("struct S { int a; unsigned b : 3; char c[4]; };")
        if r.random() < 0.3:
            parts.append("typedef union { int a; char b[4]; float f; } U;")
        if r.random() < 0.3:
            parts.append("enum E { E0, E1 = 5, E2 };")
        parts.append(f"static int g_x = {self.int_lit()};")
        parts.append("static int g_arr[4] = { 1, 2, 3, 4 };")
        parts.append("static struct S g_s = { 1, 2, \"ab\" };")
        for _ in range(r.randint(1, 5)):
            parts.append(self.function())
        calls = " ".join(f"(void){f}();" for f in self.funcs)
        parts.append(f"int main(void) {{\n  {calls}\n  return 0;\n}}\n")
        return "\n".join(parts).encode()


def generate(r: random.Random) -> bytes:
    return CGen(r).unit()
