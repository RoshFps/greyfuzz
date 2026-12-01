"""Real parsers from the Python standard library, as fuzzing targets.

Used to check that greyfuzz finds things in code it did not write.
    python -m greyfuzz run --py examples/stdlib_targets.py:toml_parse --expected TOMLDecodeError --time 60
"""
import tomllib
from tomllib import TOMLDecodeError  # noqa: F401 - named in --expected


def toml_parse(data: bytes):
    tomllib.loads(data.decode("utf-8"))
