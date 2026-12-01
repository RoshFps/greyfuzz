"""A stand-in for a native program, to try the "Program" target type.

It reads stdin and fails in the three ways a real C program can:
  * input containing "BUG"  -> dies like a segfault: SIGSEGV on Linux/macOS,
                               exit code 0xC0000005 (access violation) on Windows
  * input containing "LOOP" -> hangs forever (caught by the timeout)
  * input containing "ASAN" -> prints an AddressSanitizer style report

Try:  python -m greyfuzz run --cmd "python examples/native_crasher.py" --generator printable --time 30
"""
import os
import signal
import sys


def die_like_a_segfault():
    sys.stdout.flush()
    if sys.platform == "win32":
        import ctypes

        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.TerminateProcess.argtypes = (ctypes.c_void_p, ctypes.c_uint)
        k32.TerminateProcess(k32.GetCurrentProcess(), 0xC0000005)
    os.kill(os.getpid(), signal.SIGSEGV)


data = sys.stdin.buffer.read()
if b"BUG" in data:
    die_like_a_segfault()
if b"LOOP" in data:
    while True:
        pass
if b"ASAN" in data:
    sys.stderr.write("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011\n"
                     "    #0 0x4c5a in parse_header /src/demo.c:42\n")
    sys.exit(1)
if data[:1] == b"<" and data.count(b"<") > 3:
    sys.stderr.write("warning: deeply nested\n")
sys.exit(0)
