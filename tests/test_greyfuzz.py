"""Test suite. Uses only the standard library: run with ``python -m unittest`` (pytest also works)."""

from __future__ import annotations

import json
import os
import random
import shutil
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from greyfuzz import cli, demo_targets, generators, targets  # noqa: E402
from greyfuzz.engine import FuzzConfig, Fuzzer  # noqa: E402
from greyfuzz.minimize import ddmin, replay, same_failure  # noqa: E402
from greyfuzz.mutators import Mutator  # noqa: E402
from greyfuzz.runner import CRASH, HANG, OK, PythonTarget, classify_process, describe_returncode  # noqa: E402

PY = sys.executable
CRASHER = os.path.join(ROOT, "examples", "native_crasher.py")


def demo_fuzzer(name: str, rng_seed: int = 1, **kw) -> Fuzzer:
    d = targets.demo_defaults(name)
    cfg = FuzzConfig(generator=d["generator"], dictionary=d["dictionary"], seeds=d["seeds"], rng_seed=rng_seed, **kw)
    return Fuzzer(targets.demo(name), cfg)


class ClassifierTests(unittest.TestCase):
    def test_posix_signal_is_crash(self):
        out = classify_process(-11, b"", b"", timed_out=False)
        self.assertEqual(out.kind, CRASH)

    def test_windows_access_violation_is_crash(self):
        out = classify_process(0xC0000005, b"", b"", timed_out=False)
        self.assertEqual(out.kind, CRASH)
        self.assertIn("ACCESS_VIOLATION", out.signature)

    def test_normal_error_exit_is_not_crash(self):
        # A compiler rejecting bad code exits with 1. That is not a bug.
        self.assertEqual(classify_process(1, b"", b"error: syntax", timed_out=False).kind, OK)

    def test_sanitizer_report_is_crash_with_bug_class(self):
        err = b"==7==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n    #0 0x1 in tccpp_next /x.c:1\n"
        out = classify_process(1, b"", err, timed_out=False)
        self.assertEqual(out.kind, CRASH)
        self.assertEqual(out.signature, "sanitizer:stack-buffer-overflow@tccpp_next")

    def test_non_ascii_stderr_does_not_raise(self):
        # The course harness used .decode("ascii") and died on such output.
        out = classify_process(1, b"", b"\xff\xfe error \x80", timed_out=False)
        self.assertEqual(out.kind, OK)

    def test_timeout_is_hang(self):
        self.assertEqual(classify_process(None, b"", b"", timed_out=True).kind, HANG)

    def test_describe_returncode(self):
        self.assertEqual(describe_returncode(0), "exit 0")
        self.assertIn("C0000005", describe_returncode(0xC0000005))


class ExternalTargetTests(unittest.TestCase):
    """Real child processes, covering the black box path end to end."""

    @classmethod
    def setUpClass(cls):
        cls.t = targets.command(f'"{PY}" "{CRASHER}"', timeout=1.0)

    @classmethod
    def tearDownClass(cls):
        cls.t.close()

    def test_ok(self):
        self.assertEqual(self.t.run(b"hello").kind, OK)

    def test_segfault_like_exit(self):
        out = self.t.run(b"xxBUGxx")
        self.assertEqual(out.kind, CRASH)
        self.assertTrue(out.signature.startswith("rc:"))

    def test_hang_is_logged_not_raised(self):
        out = self.t.run(b"LOOP")
        self.assertEqual(out.kind, HANG)

    def test_sanitizer_output(self):
        out = self.t.run(b"ASAN")
        self.assertEqual(out.signature, "sanitizer:heap-buffer-overflow@parse_header")

    def test_file_mode_replaces_placeholder(self):
        script = os.path.join(tempfile.mkdtemp(), "readfile.py")
        with open(script, "w") as f:
            f.write("import sys\nd=open(sys.argv[1],'rb').read()\nsys.exit(0xC0000005 if d==b'X' else 0)\n"
                    if sys.platform == "win32" else
                    "import os,sys,signal\nd=open(sys.argv[1],'rb').read()\nd==b'X' and os.kill(os.getpid(),signal.SIGSEGV)\n")
        t = targets.command(f'"{PY}" "{script}" @@', timeout=2)
        try:
            self.assertTrue(t.file_mode)
            self.assertEqual(t.run(b"Y").kind, OK)
            self.assertEqual(t.run(b"X").kind, CRASH)
        finally:
            t.close()


class PythonTargetTests(unittest.TestCase):
    def test_coverage_differs_by_path(self):
        t = targets.demo("calc")
        a = t.run(b"1+2").coverage
        b = t.run(b"(1)").coverage
        self.assertTrue(a and b)
        self.assertNotEqual(a, b)

    def test_expected_exception_is_ok(self):
        self.assertEqual(targets.demo("calc").run(b"1 +").kind, OK)

    def test_unexpected_exception_is_crash_with_location(self):
        out = targets.demo("calc").run(b"1/0")
        self.assertEqual(out.kind, CRASH)
        self.assertTrue(out.signature.startswith("ZeroDivisionError@demo_targets.py:"))

    def test_infinite_loop_is_hang_and_stoppable(self):
        out = targets.demo("regex").run(b"[z-a]")
        self.assertEqual(out.kind, HANG)
        self.assertEqual(out.signature, "hang@demo_targets.py:char_class")
        self.assertLess(out.elapsed, 10)

    def test_tracer_is_restored(self):
        before = sys.gettrace()
        targets.demo("xml").run(b"<a/>")
        self.assertIs(sys.gettrace(), before)

    def test_user_python_function(self):
        t = targets.python_function(os.path.join(ROOT, "examples", "my_parser.py") + ":parse_record", "ValueError")
        self.assertEqual(t.run(b"nope").kind, OK)
        self.assertEqual(t.run(b"RECa;1;x").kind, OK)
        self.assertEqual(t.run(b"RECa;5;x").kind, CRASH)

    def test_bad_spec_rejected(self):
        with self.assertRaises(ValueError):
            targets.python_function("no_colon_here")


class GeneratorTests(unittest.TestCase):
    def test_xml_generator_is_well_formed(self):
        r = random.Random(0)
        for _ in range(200):
            ET.fromstring(generators.get("xml")(r))  # raises if malformed

    def test_xml_generator_passes_demo_parser(self):
        r = random.Random(1)
        for _ in range(200):
            demo_targets.parse_xml(generators.get("xml")(r))

    def test_regex_generator_valid_for_python_re(self):
        import re

        r = random.Random(2)
        for _ in range(300):
            re.compile(generators.get("regex")(r).decode())

    def test_c_generator_looks_like_c(self):
        r = random.Random(3)
        for _ in range(50):
            src = generators.get("c")(r).decode()
            self.assertIn("int main(void)", src)
            self.assertEqual(src.count("{"), src.count("}"))

    def test_all_generators_deterministic(self):
        for name, g in generators.GENERATORS.items():
            self.assertEqual(g(random.Random(9)), g(random.Random(9)), name)

    def test_unknown_generator(self):
        with self.assertRaises(ValueError):
            generators.get("nope")


class MutatorTests(unittest.TestCase):
    def test_respects_max_len(self):
        m = Mutator(random.Random(0), [b"TOKEN" * 50], max_len=64)
        data = b"A" * 60
        for _ in range(500):
            data = m.mutate(data)
            self.assertLessEqual(len(data), 64)

    def test_mutation_changes_input_and_can_emit_any_byte(self):
        m = Mutator(random.Random(1))
        seen = set()
        for _ in range(3000):
            seen.update(m.mutate(b"hello world"))
        self.assertTrue(any(b >= 128 for b in seen), "non ASCII bytes should be reachable now")

    def test_splice_uses_both_parents(self):
        m = Mutator(random.Random(2))
        out = {m.splice(b"aaaa;aaaa", b"bbbb;bbbb") for _ in range(50)}
        self.assertTrue(any(b"a" in o and b"b" in o for o in out))


class EngineTests(unittest.TestCase):
    def test_finds_every_planted_bug_class(self):
        expected = {
            "xml": {"ValueError"},
            "regex": {"IndexError", "hang"},
            "calc": {"ZeroDivisionError"},
        }
        for name, kinds in expected.items():
            fz = demo_fuzzer(name, rng_seed=1, max_execs=6000)
            fz.run()
            found = {sig.split("@")[0] for sig in fz.crashes}
            self.assertTrue(kinds <= found, f"{name}: expected {kinds}, found {found}")

    def test_reproducible_with_rng_seed(self):
        a = demo_fuzzer("calc", rng_seed=42, max_execs=1500)
        b = demo_fuzzer("calc", rng_seed=42, max_execs=1500)
        a.run()
        b.run()
        self.assertEqual([e.data for e in a.corpus], [e.data for e in b.corpus])
        self.assertEqual(set(a.crashes), set(b.crashes))

    def test_coverage_feedback_beats_random_baseline(self):
        """The improvement over the original: keep inputs that reach new edges."""
        totals = {True: 0, False: 0}
        for guided in (True, False):
            for seed in (1, 2, 3):
                fz = demo_fuzzer("xml", rng_seed=seed, max_execs=2500, coverage_guided=guided)
                fz.run()
                # measure both runs with the same yardstick: edges reached by their corpus
                t = targets.demo("xml")
                edges = set()
                for e in fz.corpus:
                    edges |= t.run(e.data).coverage or set()
                totals[guided] += len(edges)
        self.assertGreater(totals[True], totals[False])

    def test_corpus_only_grows_on_new_coverage(self):
        fz = demo_fuzzer("calc", rng_seed=5, max_execs=1000)
        fz.run()
        self.assertTrue(all(e.new_edges > 0 for e in fz.corpus[1:]))

    def test_crash_dedup_and_smallest_reproducer(self):
        fz = demo_fuzzer("calc", rng_seed=1, max_execs=3000)
        fz.run()
        rec = next(r for s, r in fz.crashes.items() if s.startswith("ZeroDivisionError"))
        self.assertGreater(rec.count, 1)
        self.assertEqual(targets.demo("calc").run(rec.data).signature, rec.signature)

    def test_stop_event_and_time_limit(self):
        fz = demo_fuzzer("xml", max_time=30)
        stop = threading.Event()
        threading.Timer(0.5, stop.set).start()
        t0 = time.time()
        fz.run(stop)
        self.assertLess(time.time() - t0, 10)

    def test_output_dir_and_replay_cli(self):
        out = tempfile.mkdtemp()
        try:
            fz = demo_fuzzer("calc", rng_seed=1, max_execs=3000, output_dir=out)
            fz.run()
            files = os.listdir(os.path.join(out, "crashes"))
            self.assertTrue(any(f.endswith(".bin") for f in files))
            with open(os.path.join(out, "crashes", next(f for f in files if f.endswith(".json"))), encoding="utf-8") as fh:
                meta = json.load(fh)
            self.assertIn("signature", meta)
            self.assertEqual(cli.main(["replay", "--demo", "calc", os.path.join(out, "crashes")]), 0)
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_bad_config_rejected(self):
        with self.assertRaises(ValueError):
            FuzzConfig(strategy="magic").validate()
        with self.assertRaises(ValueError):
            FuzzConfig(dictionary="nope").validate()

    def test_generation_only_strategy(self):
        fz = demo_fuzzer("xml", strategy="generation", max_execs=300)
        st = fz.run()
        self.assertEqual(st["execs"], 300)  # the seed run counts too

    def test_external_target_behaviour_feedback(self):
        t = targets.command(f'"{PY}" "{CRASHER}"', timeout=1.0)
        cfg = FuzzConfig(generator="printable", seeds=[b"xxBUGxx", b"hello"], max_execs=6, rng_seed=0)
        fz = Fuzzer(t, cfg)
        st = fz.run()
        t.close()
        self.assertEqual(st["feedback"], "behaviour")
        self.assertGreaterEqual(st["corpus"], 1)


class MinimizeTests(unittest.TestCase):
    def test_ddmin_finds_minimal_trigger(self):
        data = b"lots of noise here ... /0 ... and more noise\nsecond line"
        small = ddmin(data, lambda d: b"/0" in d)
        self.assertEqual(small, b"/0")

    def test_ddmin_on_real_target(self):
        t = targets.demo("calc")
        big = b"(1 + 22) * 3 - 4 / (5 - 5) + 7"
        out = t.run(big)
        self.assertEqual(out.kind, CRASH)
        small = ddmin(big, same_failure(t, out.signature))
        self.assertLess(len(small), len(big))
        self.assertEqual(t.run(small).signature, out.signature)

    def test_replay(self):
        ok, _ = replay(targets.demo("calc"), b"1/0")
        self.assertTrue(ok)
        ok, _ = replay(targets.demo("calc"), b"1/1")
        self.assertFalse(ok)


class CliTests(unittest.TestCase):
    def test_run_demo(self):
        out = tempfile.mkdtemp()
        try:
            rc = cli.main(["run", "--demo", "calc", "--execs", "2000", "--rng-seed", "1", "--quiet", "--out", out])
            self.assertEqual(rc, 0)
            self.assertTrue(os.listdir(os.path.join(out, "crashes")))
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_minimize_command(self):
        d = tempfile.mkdtemp()
        try:
            src = os.path.join(d, "crash.bin")
            with open(src, "wb") as f:
                f.write(b"12 + 3 * (4 / 0) - 9")
            self.assertEqual(cli.main(["minimize", "--demo", "calc", src]), 0)
            with open(src[:-4] + ".min", "rb") as f:
                self.assertLessEqual(len(f.read()), 5)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_token_file(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "t.dict")
            with open(p, "w") as f:
                f.write('# comment\nkw1="BUG"\n"\\x41B"\nplain\n')
            self.assertEqual(cli.load_tokens(p), [b"BUG", b"AB", b"plain"])
        finally:
            shutil.rmtree(d, ignore_errors=True)


@unittest.skipUnless(os.environ.get("GREYFUZZ_GUI_TESTS", "1") == "1", "GUI tests disabled")
class GuiTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk

            self.root = tk.Tk()
        except Exception as e:  # no display (headless CI)
            self.skipTest(f"no display: {e}")
        self.root.withdraw()
        from greyfuzz.gui import App

        self.app = App(self.root)

    def tearDown(self):
        self.app.stop_event.set()
        self.root.destroy()

    def _pump(self, until, timeout=30):
        end = time.time() + timeout
        while time.time() < end and not until():
            self.root.update()
            time.sleep(0.02)

    def test_full_run_from_gui(self):
        app = self.app
        app.demo.set("calc")
        app._on_demo()
        app.max_execs.set(3000)
        app.max_time.set(0)
        app.rng_seed.set("1")
        app.out_dir.set("")
        app.start()
        self._pump(lambda: app.thread and not app.thread.is_alive())
        self._pump(lambda: str(app.start_btn["state"]) == "normal", 5)
        self.assertGreater(len(app.crash_tree.get_children()), 0)
        self.assertNotEqual(app.t_execs.get(), "-")
        # select a failure and minimise it through the GUI
        first = app.crash_tree.get_children()[0]
        app.crash_tree.selection_set(first)
        self.root.update()
        app._minimize()
        self._pump(lambda: app.status.get().startswith("Minimized"))
        self.assertTrue(app.status.get().startswith("Minimized"))

    def test_target_kind_switch_and_errors(self):
        app = self.app
        app.kind.set("cmd")
        app._on_target_kind()
        self.assertEqual(str(app.cmd_entry["state"]), "normal")
        self.assertEqual(str(app.demo_box["state"]), "disabled")
        with self.assertRaises(ValueError):
            app.build_target()  # empty command


if __name__ == "__main__":
    unittest.main(verbosity=2)
