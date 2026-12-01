"""Example of fuzzing your own Python code with coverage feedback.

GUI: choose "Python function", enter  examples/my_parser.py:parse_record
and set expected errors to  ValueError.
CLI: python -m greyfuzz run --py examples/my_parser.py:parse_record --expected ValueError --time 20
"""


def parse_record(data: bytes):
    text = data.decode("utf-8")  # UnicodeDecodeError is a ValueError, so it counts as rejected
    if not text.startswith("REC"):
        raise ValueError("bad magic")
    fields = text[3:].split(";")
    if len(fields) < 2:
        raise ValueError("need at least two fields")
    name, size = fields[0], fields[1]
    if not size.isdigit():
        raise ValueError("size must be a number")
    payload = fields[2:]
    # BUG: trusts the declared size
    return name, [payload[i] for i in range(int(size))]
