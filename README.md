# greyfuzz

A grey box fuzzer with a desktop GUI. It runs natively on Windows, macOS and Linux with only Python installed. No Docker, no compiler toolchain and no third-party packages are needed.

It started as a rebuild of a coursework project (fuzzing the Tiny C Compiler from inside Docker). The goal was to keep the useful parts of that work (coverage-aware input generation, token dictionaries, crash deduplication, reproduction and minimisation) and make them usable without Docker and without a terminal.

## Use case

Fuzzing finds bugs by feeding a program large numbers of generated inputs and watching for crashes, hangs and sanitizer reports. greyfuzz is for someone who wants to:

- Test a parser, interpreter or compiler front end they are writing in Python, with coverage feedback.
- Throw a generated or mutated input set at any command line program, using stdin or an `@@` file path, and collect the failures.
- Keep the failures in a usable form: deduplicated, replayable, and shrunk to a small trigger.
- Do this from a GUI, watching coverage and crashes update while the run goes.

## Quick start

Requires Python 3.10 or newer. Developed and tested on Python 3.15 on Windows 11.

```powershell
cd greyfuzz
python -m greyfuzz            # opens the desktop app
```

Terminal use:

```powershell
python -m greyfuzz run --demo xml --time 30 --out results
python -m greyfuzz replay --demo xml results\crashes
python -m greyfuzz minimize --demo xml results\crashes\<file>.bin
python -m greyfuzz run --py examples\my_parser.py:parse_record --expected ValueError --time 20
python -m greyfuzz run --cmd "python examples\native_crasher.py" --timeout 2 --tokens examples\crasher.dict --time 30
python examples\benchmark.py 3000 5
python -m unittest tests.test_greyfuzz -v
```

## Targets

| Type | What it fuzzes | Feedback |
|---|---|---|
| Built-in demo | Three small parsers with planted bugs: an XML reader, a regex compiler and an arithmetic evaluator. They mirror the libxml2 and compiler targets of the coursework. | Line-pair coverage (grey box) |
| Python function | Any `file.py:function` that takes `bytes`. Exceptions you list are treated as "input rejected", and anything else is a crash. | Line-pair coverage (grey box) |
| Program | Any command line program. Input goes to stdin, or to a temp file that replaces `@@`. | Behaviour only (exit status and error text) |

For a program, a run that exceeds the timeout is recorded as a hang. A native crash is recognised from a negative POSIX signal or a Windows NTSTATUS error code (0xC0000000 and above), and an AddressSanitizer report on stderr is classified by bug type and top frame.

## How it works

1. Seeds come from the demo, from a folder, or from a generator (if no seeds are given).
2. Each step either generates a fresh input (C, XML, regex, expression or raw bytes), mutates a corpus entry (AFL style havoc, dictionary tokens, chunk clone and delete), or splices two entries.
3. The input runs against the target. If it reaches an edge (or, for a program, shows a new exit and error signature) that the fuzzer has not seen, it joins the corpus.
4. Failures are deduplicated by signature (exception type and location, or sanitizer class and frame). The smallest reproducer for each signature is kept.
5. Delta debugging (ddmin) shrinks a failure to a minimal trigger, first by lines and then by bytes.

Stop conditions are a time limit, an execution limit, or the Stop button. Every run can be repeated exactly with a fixed random seed.

## Layout

```
greyfuzz/
  gui.py            desktop app (Tkinter, standard library)
  cli.py            command line: run, replay, minimize
  engine.py         scheduling, corpus, feedback, crash store
  runner.py         target runners and outcome classification
  mutators.py       byte operators, dictionaries, splicing
  minimize.py       ddmin and replay
  targets.py        builds targets from GUI or CLI input
  demo_targets.py   three parsers with planted bugs
  generators/       C, XML, regex, expression and raw-byte generators
examples/           native_crasher.py, my_parser.py, crasher.dict, benchmark.py
tests/              unittest suite (46 tests, includes GUI tests)
```

Output from a run (when a save folder is set) goes to `crashes/` (a `.bin` input, a `.json` with the signature and error text, and the minimised `.min.bin` once shrunk) and `corpus/`.

## Tests

```powershell
python -m unittest tests.test_greyfuzz -v
```

The suite covers the classifier (signals, Windows codes, sanitizer output, non-ASCII stderr, timeouts), real child processes (stdin and `@@` modes), Python coverage and hang detection, generators (XML checked with `xml.etree` and against the demo parser, regex checked with `re`), mutators, the engine (each planted bug class is found, runs are reproducible, coverage feedback beats random, crash dedup), ddmin, the CLI and the GUI. GUI tests are skipped when no display is available, or set `GREYFUZZ_GUI_TESTS=0`.

## Benchmark

`python examples/benchmark.py 3000 5` compares coverage feedback with the original random-corpus behaviour. Both use the same random seeds, and edges are counted by replaying each final corpus so the two are measured the same way. Results are medians of 5 runs on Python 3.15.

Scenario A, mutation only, starting from the single byte `a`:

| Target | Mode | Edges reached | Unique failures | Execs/s |
|---|---|---|---|---|
| xml | random | 29 | 0 | 8887 |
| xml | coverage | 96 | 2 | 6426 |
| regex | random | 91 | 3 | 1438 |
| regex | coverage | 93 | 2 | 724 |
| calc | random | 50 | 2 | 8155 |
| calc | coverage | 56 | 2 | 5834 |

Scenario B, the default hybrid mode with the demo generator and sample seed, gives much closer numbers (xml 104 vs 107 edges, regex 93 vs 93, calc 56 vs 57). The generators already do most of the work on these small targets, so feedback adds little there. The honest summary is that feedback matters most when the fuzzer starts with no grammar, and the benchmark shows that.

## Pros and cons

### Pros

- **Zero setup.** Python only, with a GUI that opens with one command. It works on a locked-down Windows machine where Docker or WSL is not available. The coursework needed Docker, a multi-gigabyte base image and roughly an hour of build time.
- **Works on native programs, not just Python.** Any executable can be fuzzed in black box mode. A Windows access violation (0xC0000005) and a POSIX SIGSEGV are both recognised as crashes, and hangs are caught by the timeout.
- **Reproducible.** Fixed random seeds give the same corpus and the same crashes. Replay confirms that a saved failure still fails with the same signature.
- **Useful output.** Failures are deduplicated by signature, saved with their error text, and can be shrunk with ddmin. The GUI shows coverage and failures as they happen.
- **Tested.** 46 unit and integration tests run with the standard library only, using real child processes and the GUI.
- **Fixes problems in the original.** The coursework harness raised `NameError` on every hang because `result` was unassigned at the time of the log call. It also decoded stderr as ASCII, which crashed on any non-ASCII byte and forced all inputs to 7-bit ASCII. The rebuild records hangs correctly, decodes with `errors="replace"`, and mutates over the full byte range. The original claimed grey box fuzzing but added random inputs to its corpus with a fixed 12% probability; here, an input is kept only when it reaches something new.

### Cons and limits

- **Python is slow.** Throughput is roughly 1k to 9k execs/s in-process, depending on target, and far below AFL++. For reference, the course's AFL++ run on libxml2 (`exercise_1d_afl.txt`) reports about 11.8k execs/s, and AFL++ runs a native binary with compile-time instrumentation. greyfuzz is not a replacement for AFL++ on large C targets.
- **Native targets get black box feedback only.** Without compiler instrumentation there is no coverage map for an arbitrary binary. The fuzzer uses exit status and error text to tell behaviours apart, which finds fewer paths than real edge coverage. Coverage-guided fuzzing of C needs a compiler toolchain (the course uses AFL++ with ASan in Linux Docker), and that is outside this project.
- **Coverage is an approximation.** Python feedback uses line pairs (previous line, current line) per function, which is not the same as AFL's hashed edge bitmap or branch coverage as measured by gcov.
- **In-process Python targets share the interpreter.** A target that corrupts global state, calls `os._exit`, or blocks in C code cannot be stopped by the line budget. Use a program target for untrusted or unstable code.
- **Time limits are soft.** A single long program run can overrun the time limit by up to the per-run timeout.
- **Windows-first testing.** The POSIX code paths (signals, `/dev/null` handling) are implemented but were exercised only through Python's own signal delivery on Windows and through reasoning. Please run the test suite on Linux or macOS before relying on those paths.
- **The GUI is Tkinter.** It is dependency free and reliable for this job, but it is plainer than a web UI and not designed for many concurrent runs.
- **No distributed or resumable runs.** A run lives in one process. Corpus files can be reused as seeds, but there is no checkpoint format.

## Relation to the coursework

The C, XML and regex generators, the token dictionaries and the grammar-plus-mutation idea follow the ideas taught in the course. The code is new, and no course seeds, binaries or harness files are included. The three demo parsers are small stand-ins for libxml2 and TinyCC, written so the planted bugs can be found in seconds. The project rules for the coursework forbid publishing its binaries and seeds, so none are included here.

## License

MIT. See [LICENSE](LICENSE).
