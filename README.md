# greyfuzz - a coursework project

greyfuzz is a fuzzer you can use from a window. It feeds a program lots of strange inputs, keeps the ones that reach new code, and saves the ones that make it crash or hang. It runs on plain Python, so there's no Docker to set up.

It began as a rebuild of a university project that fuzzed the Tiny C Compiler inside Docker. I kept the ideas that worked (coverage-guided inputs, token dictionaries, de-duplicating crashes, replaying and shrinking them) and made them easy to run on an ordinary Windows, macOS or Linux machine.

Use it only on code you own or have permission to test. Fuzzing can be hard on a machine, so keep runs time-limited when you're trying something new.

## What it's for

- Testing a parser or small interpreter you wrote in Python, with feedback about which code paths your inputs reach.
- Throwing generated or mutated inputs at any command-line program, through stdin or a file path.
- Keeping the results tidy: one entry per kind of failure, a way to run them again, and a way to shrink them to a small example.
- Watching coverage and crashes update live in the window.

## Getting started

You need Python 3.10 or newer. I've been testing it on Python 3.15 on Windows 11.

```powershell
cd greyfuzz
python -m greyfuzz
```

That opens the window. The same things work from the terminal:

```powershell
python -m greyfuzz run --demo xml --time 30 --out results
python -m greyfuzz replay --demo xml results\crashes
python -m greyfuzz minimize --demo xml results\crashes\<file>.bin
python -m greyfuzz run --py examples\my_parser.py:parse_record --expected ValueError --time 20
python -m greyfuzz run --cmd "python examples\native_crasher.py" --timeout 2 --tokens examples\crasher.dict --time 30
python -m greyfuzz run --py examples\stdlib_targets.py:toml_parse --expected TOMLDecodeError --trace C:\Python315\Lib\tomllib --time 60
python -m unittest tests.test_greyfuzz -v
```

## What you can point it at

| Target | What it is | How much it can see |
|---|---|---|
| Built-in demo | Three small parsers (XML, regex, arithmetic) with bugs planted on purpose, so you can see the tool work in seconds. | Which lines ran |
| Python function | Any `file.py:function` that takes bytes. Errors you list count as "input rejected"; anything else is a crash. | Which lines ran, in that file and any folders you add with `--trace` |
| Program | Any command-line program. Input goes to stdin, or into a temp file that replaces `@@`. | Only exit codes and error text |

For programs, a run that goes past the timeout is recorded as a hang. A crash is spotted from a Unix signal, or from the Windows error code for things like an access violation. AddressSanitizer reports are sorted by bug type and the function they point at.

## How a run works

1. The fuzzer starts from seed inputs. You can give it a folder of them, use the demo's sample, or let it generate some.
2. Each step either makes a new input from a generator (C, XML, regex, arithmetic or random bytes), changes an input it already kept, or joins two kept inputs together.
3. It runs the input. If the input reaches something it hasn't seen before, the input is kept for future changes.
4. Crashes are grouped by where they happen, so you see one entry per bug rather than thousands of copies. The smallest input for each group is kept.
5. You can shrink any crash with a delta-debugging pass. It tries removing lines first, then single bytes.

A run stops on a time limit, an execution limit, or when you press Stop. Give it a fixed random seed and you get the same run again.

## Files

```
greyfuzz/
  gui.py            the window (Tkinter)
  cli.py            the command line: run, replay, minimize
  engine.py         picks inputs, keeps the corpus, records failures
  runner.py         runs targets and works out what happened
  mutators.py       byte changes, dictionary tokens, splicing
  minimize.py       shrinking and replay
  targets.py        builds a target from the window or command line
  demo_targets.py   three small parsers with planted bugs
  generators/       C, XML, regex, arithmetic and random-byte generators
examples/           a native crasher, a sample parser, a token file, a benchmark
tests/              the test suite (46 tests, including window tests)
```

If you choose a save folder, runs write `crashes/` (the input, a JSON file with the error text, and a smaller `.min.bin` once you shrink it) and `corpus/`.

## Tests

```powershell
python -m unittest tests.test_greyfuzz -v
```

The tests check the things that tend to break: telling crashes from ordinary errors, handling non-ASCII error text, timeouts, real child processes, coverage for Python code, the generators, the mutators, the engine, shrinking, the command line and the window. The window tests are skipped when there's no display. You can also turn them off with `GREYFUZZ_GUI_TESTS=0`.

## Benchmark

`python examples/benchmark.py 3000 5` compares coverage-guided runs with the old random approach, using the same seeds and measuring both the same way. These are medians of five runs on Python 3.15.

Mutation only, starting from the single byte `a`:

| Target | Mode | Edges reached | Unique failures | Execs/s |
|---|---|---|---|---|
| xml | random | 29 | 0 | 8887 |
| xml | coverage | 96 | 2 | 6426 |
| regex | random | 91 | 3 | 1438 |
| regex | coverage | 93 | 2 | 724 |
| calc | random | 50 | 2 | 8155 |
| calc | coverage | 56 | 2 | 5834 |

With the default setup (generator plus sample seed), the two modes are close: xml 104 against 107 edges, regex 93 against 93, calc 56 against 57. The generators already do most of the work on these small targets. Coverage matters most when the fuzzer starts with nothing to go on, which is what the first table shows.

## Pros and cons

### What's good about it

- **Easy to run.** It needs only Python. You don't need Docker, WSL or a compiler to start, and the coursework version needed all three.
- **Works on any program.** Native programs can be fuzzed as black boxes. Windows access violations and Unix segfaults both count as crashes, and hangs are caught by the timeout.
- **Repeatable.** The same seed gives the same run, and replay tells you whether a saved crash still happens.
- **Readable results.** Crashes are grouped, saved with their error text, and can be shrunk. The window updates while the run goes on.
- **Tested.** 46 tests run on the standard library alone.
- **Fixes a few things from the original.** The old hang logger referred to a variable before it was set, so every hang crashed the logger instead of being recorded. The old code also forced every input to plain ASCII to avoid a decoding error. Here the decoding is tolerant, so the fuzzer can use any byte. And the old version added random inputs to its corpus 12% of the time. Here an input is kept only when it reaches something new.

### What's not good about it

- **It's slow compared with dedicated tools.** Python runs at roughly 1,000 to 9,000 executions a second, depending on the target. The coursework's AFL++ run reported about 11,800. For big C programs, use AFL++ or libFuzzer.
- **Native programs get little feedback.** Without compiler help, a black-box run can only tell results apart by exit code and error text, so it sees far fewer paths than real coverage would.
- **The coverage measure is rough.** For Python code it counts pairs of consecutive lines. That isn't the same as AFL's edge map or gcov branch coverage.
- **Python targets share one process.** If a target breaks the interpreter, or gets stuck in C code, the line limit can't stop it. Run untrusted code as a program target.
- **The time limit is approximate.** A single slow program run can go past the limit by up to its timeout.
- **Only lightly tested on Linux and macOS.** The Unix code paths have not been run on a real Unix machine yet.
- **The window is basic.** Tkinter is reliable and has no extra dependencies, but it's plainer than a web interface.
- **Runs don't resume.** A run lives in one process, and there's no saved checkpoint to pick up later.

## Where the ideas came from

The generators, the token dictionaries and the mix of grammar-based and mutation-based inputs come from ideas taught in the coursework. The code here is new. The demo parsers are small stand-ins for libxml2 and TinyCC, written so their bugs show up in seconds. No coursework seeds, binaries or harness files are included.

## Licence

MIT. See [LICENSE](LICENSE).
