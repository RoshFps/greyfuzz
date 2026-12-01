"""Desktop window for greyfuzz, built with Tkinter from the standard library."""

from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__, generators, targets
from .cli import _load_seeds, load_tokens
from .demo_targets import DEMOS
from .engine import STRATEGIES, FuzzConfig, Fuzzer
from .minimize import ddmin, replay, same_failure
from .mutators import DICTIONARIES

ACCENT = "#c2185b"
BG = "#f6f6f8"
TILE_BG = "#ffffff"
MUTED = "#666a73"


def _preview(data: bytes, limit: int = 4000) -> str:
    text = data[:limit].decode("utf-8", "replace")
    printable = sum(c.isprintable() or c in "\r\n\t" for c in text) / max(1, len(text))
    if printable > 0.9:
        return text + ("\n... (truncated)" if len(data) > limit else "")
    lines = []
    for off in range(0, min(len(data), 512), 16):
        chunk = data[off : off + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:06x}  {hexs:<48}  {asc}")
    return "\n".join(lines)


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(f"greyfuzz {__version__}")
        root.geometry("1180x760")
        root.minsize(980, 640)
        root.configure(bg=BG)
        self.q: queue.Queue = queue.Queue()
        self.fuzzer: Fuzzer | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self._crash_rows: dict[str, str] = {}
        self._corpus_count = 0
        self._style()
        self._build()
        self._on_target_kind()
        self._on_demo()
        root.after(200, self._poll)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------- layout
    def _style(self):
        s = ttk.Style(self.root)
        if "clam" in s.theme_names():
            s.theme_use("clam")
        s.configure(".", background=BG, font=("Segoe UI", 10))
        s.configure("TLabelframe", background=BG)
        s.configure("TLabelframe.Label", background=BG, foreground=ACCENT, font=("Segoe UI", 10, "bold"))
        s.configure("Tile.TFrame", background=TILE_BG, relief="flat")
        s.configure("TileValue.TLabel", background=TILE_BG, font=("Segoe UI", 18, "bold"))
        s.configure("TileName.TLabel", background=TILE_BG, foreground=MUTED, font=("Segoe UI", 9))
        s.configure("Muted.TLabel", foreground=MUTED, font=("Segoe UI", 9))
        s.configure("Accent.TButton", foreground="white", background=ACCENT, font=("Segoe UI", 10, "bold"))
        s.map("Accent.TButton", background=[("disabled", "#d9a3bb"), ("active", "#9c124a")])
        s.configure("Treeview", rowheight=22)

    def _build(self):
        paned = ttk.PanedWindow(self.root, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=8, pady=8)
        left = ttk.Frame(paned, padding=(4, 0))
        right = ttk.Frame(paned)
        paned.add(left, weight=0)
        paned.add(right, weight=1)
        self._build_config(left)
        self._build_tabs(right)
        self.status = tk.StringVar(value="Ready. Pick a target and press Start.")
        ttk.Label(self.root, textvariable=self.status, style="Muted.TLabel", anchor="w").pack(fill="x", padx=10, pady=(0, 6))

    def _row(self, parent, r, label, widget, **grid):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="w", pady=2)
        widget.grid(row=r, column=1, sticky="ew", pady=2, **grid)

    def _build_config(self, f):
        # target
        tf = ttk.LabelFrame(f, text="Target", padding=8)
        tf.pack(fill="x", pady=(0, 8))
        tf.columnconfigure(1, weight=1)
        self.kind = tk.StringVar(value="demo")
        kinds = ttk.Frame(tf)
        kinds.grid(row=0, column=0, columnspan=3, sticky="w")
        for val, txt in (("demo", "Built-in demo"), ("cmd", "Program"), ("py", "Python function")):
            ttk.Radiobutton(kinds, text=txt, value=val, variable=self.kind, command=self._on_target_kind).pack(side="left", padx=(0, 8))

        self.demo = tk.StringVar(value="xml")
        self.demo_box = ttk.Combobox(tf, textvariable=self.demo, values=sorted(DEMOS), state="readonly", width=28)
        self.demo_box.bind("<<ComboboxSelected>>", lambda e: self._on_demo())
        self._row(tf, 1, "Demo", self.demo_box)

        self.cmd = tk.StringVar()
        cmd_row = ttk.Frame(tf)
        self.cmd_entry = ttk.Entry(cmd_row, textvariable=self.cmd, width=30)
        self.cmd_entry.pack(side="left", fill="x", expand=True)
        self.cmd_browse = ttk.Button(cmd_row, text="...", width=3, command=self._browse_cmd)
        self.cmd_browse.pack(side="left", padx=(4, 0))
        self._row(tf, 2, "Command", cmd_row)
        ttk.Label(tf, text="Input goes to stdin, or put @@ where the file path goes.",
                  style="Muted.TLabel").grid(row=3, column=0, columnspan=2, sticky="w")
        self.timeout = tk.DoubleVar(value=5.0)
        self.timeout_spin = ttk.Spinbox(tf, from_=0.1, to=600, increment=0.5, textvariable=self.timeout, width=8)
        self._row(tf, 4, "Timeout (s)", self.timeout_spin, )

        self.py = tk.StringVar()
        py_row = ttk.Frame(tf)
        self.py_entry = ttk.Entry(py_row, textvariable=self.py, width=30)
        self.py_entry.pack(side="left", fill="x", expand=True)
        self.py_browse = ttk.Button(py_row, text="...", width=3, command=self._browse_py)
        self.py_browse.pack(side="left", padx=(4, 0))
        self._row(tf, 5, "file.py:func", py_row)
        self.expected = tk.StringVar(value="ValueError")
        self.expected_entry = ttk.Entry(tf, textvariable=self.expected)
        self._row(tf, 6, "Expected errors", self.expected_entry)

        # strategy
        sf = ttk.LabelFrame(f, text="Strategy", padding=8)
        sf.pack(fill="x", pady=(0, 8))
        sf.columnconfigure(1, weight=1)
        self.strategy = tk.StringVar(value="hybrid")
        self._row(sf, 0, "Mode", ttk.Combobox(sf, textvariable=self.strategy, values=STRATEGIES, state="readonly"))
        self.generator = tk.StringVar(value="xml")
        self._row(sf, 1, "Generator", ttk.Combobox(sf, textvariable=self.generator, values=list(generators.GENERATORS), state="readonly"))
        self.dictionary = tk.StringVar(value="xml")
        self._row(sf, 2, "Dictionary", ttk.Combobox(sf, textvariable=self.dictionary, values=list(DICTIONARIES), state="readonly"))
        self.feedback = tk.BooleanVar(value=True)
        ttk.Checkbutton(sf, text="Use feedback (coverage or behaviour)", variable=self.feedback).grid(row=3, column=0, columnspan=2, sticky="w", pady=2)
        self.seeds = tk.StringVar()
        seed_row = ttk.Frame(sf)
        ttk.Entry(seed_row, textvariable=self.seeds, width=24).pack(side="left", fill="x", expand=True)
        ttk.Button(seed_row, text="...", width=3, command=lambda: self._browse_dir(self.seeds)).pack(side="left", padx=(4, 0))
        self._row(sf, 4, "Seeds folder", seed_row)
        self.tokens = tk.StringVar()
        tok_row = ttk.Frame(sf)
        ttk.Entry(tok_row, textvariable=self.tokens, width=24).pack(side="left", fill="x", expand=True)
        ttk.Button(tok_row, text="...", width=3, command=self._browse_tokens).pack(side="left", padx=(4, 0))
        self._row(sf, 6, "Tokens file", tok_row)
        self.use_demo_seed = tk.BooleanVar(value=True)
        self.demo_seed_check = ttk.Checkbutton(sf, text="Use the demo's sample seed", variable=self.use_demo_seed)
        self.demo_seed_check.grid(row=5, column=0, columnspan=2, sticky="w")

        lf = ttk.LabelFrame(f, text="Limits and output", padding=8)
        lf.pack(fill="x", pady=(0, 8))
        lf.columnconfigure(1, weight=1)
        self.max_time = tk.DoubleVar(value=60)
        self._row(lf, 0, "Time limit (s, 0 = none)", ttk.Spinbox(lf, from_=0, to=86400, increment=10, textvariable=self.max_time, width=8))
        self.max_execs = tk.IntVar(value=0)
        self._row(lf, 1, "Exec limit (0 = none)", ttk.Spinbox(lf, from_=0, to=10**9, increment=1000, textvariable=self.max_execs, width=8))
        self.max_len = tk.IntVar(value=4096)
        self._row(lf, 2, "Max input bytes", ttk.Spinbox(lf, from_=1, to=10**6, increment=256, textvariable=self.max_len, width=8))
        self.rng_seed = tk.StringVar()
        self._row(lf, 3, "Random seed", ttk.Entry(lf, textvariable=self.rng_seed, width=10))
        self.out_dir = tk.StringVar(value=os.path.abspath("greyfuzz-out"))
        out_row = ttk.Frame(lf)
        ttk.Entry(out_row, textvariable=self.out_dir, width=24).pack(side="left", fill="x", expand=True)
        ttk.Button(out_row, text="...", width=3, command=lambda: self._browse_dir(self.out_dir)).pack(side="left", padx=(4, 0))
        self._row(lf, 4, "Save to", out_row)

        bf = ttk.Frame(f)
        bf.pack(fill="x", pady=4)
        self.start_btn = ttk.Button(bf, text="Start fuzzing", style="Accent.TButton", command=self.start)
        self.start_btn.pack(side="left", fill="x", expand=True)
        self.stop_btn = ttk.Button(bf, text="Stop", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=(6, 0))

    def _tile(self, parent, name, col, row):
        fr = ttk.Frame(parent, style="Tile.TFrame", padding=(12, 8))
        fr.grid(row=row, column=col, sticky="nsew", padx=4, pady=4)
        var = tk.StringVar(value="-")
        ttk.Label(fr, textvariable=var, style="TileValue.TLabel").pack(anchor="w")
        ttk.Label(fr, text=name, style="TileName.TLabel").pack(anchor="w")
        return var

    def _build_tabs(self, f):
        nb = ttk.Notebook(f)
        nb.pack(fill="both", expand=True)
        self.nb = nb

        dash = ttk.Frame(nb, padding=6)
        nb.add(dash, text="Dashboard")
        tiles = ttk.Frame(dash)
        tiles.pack(fill="x")
        for c in range(4):
            tiles.columnconfigure(c, weight=1)
        self.t_execs = self._tile(tiles, "executions", 0, 0)
        self.t_speed = self._tile(tiles, "execs / second", 1, 0)
        self.t_cov = self._tile(tiles, "coverage edges", 2, 0)
        self.t_corpus = self._tile(tiles, "corpus inputs", 3, 0)
        self.t_crashes = self._tile(tiles, "unique failures", 0, 1)
        self.t_hangs = self._tile(tiles, "hangs (total)", 1, 1)
        self.t_time = self._tile(tiles, "run time", 2, 1)
        self.t_last = self._tile(tiles, "last new path", 3, 1)
        ttk.Label(dash, text="Coverage over time (pink) and unique failures (dark)", style="Muted.TLabel").pack(anchor="w", pady=(8, 0))
        self.chart = tk.Canvas(dash, bg="white", highlightthickness=0, height=260)
        self.chart.pack(fill="both", expand=True, pady=(2, 0))
        self.chart.bind("<Configure>", lambda e: self._draw_chart())

        # failures tab
        cr = ttk.Frame(nb, padding=6)
        nb.add(cr, text="Failures")
        cols = ("kind", "signature", "hits", "size", "found")
        self.crash_tree = ttk.Treeview(cr, columns=cols, show="headings", height=9, selectmode="browse")
        for c, w in zip(cols, (60, 420, 60, 70, 80)):
            self.crash_tree.heading(c, text=c.capitalize())
            self.crash_tree.column(c, width=w, anchor="w" if c == "signature" else "center")
        self.crash_tree.pack(fill="x")
        self.crash_tree.bind("<<TreeviewSelect>>", lambda e: self._show_crash())
        btns = ttk.Frame(cr)
        btns.pack(fill="x", pady=6)
        ttk.Button(btns, text="Replay", command=self._replay).pack(side="left")
        ttk.Button(btns, text="Minimize", command=self._minimize).pack(side="left", padx=6)
        ttk.Button(btns, text="Save input...", command=self._save_crash).pack(side="left")
        self.crash_text = tk.Text(cr, wrap="none", font=("Consolas", 9), height=14)
        self.crash_text.pack(fill="both", expand=True)

        # corpus tab
        co = ttk.Frame(nb, padding=6)
        nb.add(co, text="Corpus")
        ccols = ("size", "new", "picked", "found", "preview")
        self.corpus_tree = ttk.Treeview(co, columns=ccols, show="headings", height=10, selectmode="browse")
        for c, w in zip(ccols, (60, 60, 60, 70, 520)):
            self.corpus_tree.heading(c, text={"new": "New edges"}.get(c, c.capitalize()))
            self.corpus_tree.column(c, width=w, anchor="w" if c == "preview" else "center")
        self.corpus_tree.pack(fill="x")
        self.corpus_tree.bind("<<TreeviewSelect>>", lambda e: self._show_corpus())
        self.corpus_text = tk.Text(co, wrap="none", font=("Consolas", 9), height=14)
        self.corpus_text.pack(fill="both", expand=True, pady=(6, 0))

        lg = ttk.Frame(nb, padding=6)
        nb.add(lg, text="Log")
        self.log_text = tk.Text(lg, wrap="word", font=("Consolas", 9), state="disabled")
        self.log_text.pack(fill="both", expand=True)

    # ------------------------------------------------------------ helpers
    def _on_target_kind(self):
        k = self.kind.get()
        self.demo_box.configure(state="readonly" if k == "demo" else "disabled")
        for w in (self.cmd_entry, self.cmd_browse, self.timeout_spin):
            w.configure(state="normal" if k == "cmd" else "disabled")
        for w in (self.py_entry, self.py_browse, self.expected_entry):
            w.configure(state="normal" if k == "py" else "disabled")
        self.demo_seed_check.configure(state="normal" if k == "demo" else "disabled")

    def _on_demo(self):
        d = targets.demo_defaults(self.demo.get())
        self.generator.set(d["generator"])
        self.dictionary.set(d["dictionary"])

    def _browse_cmd(self):
        path = filedialog.askopenfilename(title="Program to fuzz")
        if path:
            self.cmd.set(f'"{os.path.normpath(path)}"' if " " in path else os.path.normpath(path))

    def _browse_py(self):
        path = filedialog.askopenfilename(title="Python file", filetypes=[("Python", "*.py"), ("All", "*.*")])
        if path:
            self.py.set(os.path.normpath(path) + ":")
            self.py_entry.focus_set()
            self.py_entry.icursor("end")

    def _browse_tokens(self):
        path = filedialog.askopenfilename(title="Dictionary file", filetypes=[("Dictionary", "*.dict *.txt"), ("All", "*.*")])
        if path:
            self.tokens.set(os.path.normpath(path))

    def _browse_dir(self, var):
        path = filedialog.askdirectory()
        if path:
            var.set(os.path.normpath(path))

    def log(self, msg: str):
        self.q.put(("log", msg))

    def _append_log(self, msg: str):
        self.log_text.configure(state="normal")
        self.log_text.insert("end", time.strftime("%H:%M:%S ") + msg + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def build_target(self):
        k = self.kind.get()
        if k == "demo":
            return targets.demo(self.demo.get())
        if k == "cmd":
            if not self.cmd.get().strip():
                raise ValueError("enter a command line to fuzz")
            return targets.command(self.cmd.get(), timeout=float(self.timeout.get()))
        return targets.python_function(self.py.get(), self.expected.get())

    def build_config(self) -> FuzzConfig:
        seeds = _load_seeds(self.seeds.get().strip() or None)
        if not seeds and self.kind.get() == "demo" and self.use_demo_seed.get():
            seeds = targets.demo_defaults(self.demo.get())["seeds"]
        rs = self.rng_seed.get().strip()
        return FuzzConfig(
            strategy=self.strategy.get(), generator=self.generator.get(), dictionary=self.dictionary.get(),
            seeds=seeds, max_len=int(self.max_len.get()), rng_seed=int(rs) if rs else None,
            max_execs=int(self.max_execs.get()), max_time=float(self.max_time.get()),
            coverage_guided=self.feedback.get(), output_dir=self.out_dir.get().strip() or None,
            extra_tokens=load_tokens(self.tokens.get().strip() or None),
        )

    # ------------------------------------------------------------ actions
    def start(self):
        if self.thread and self.thread.is_alive():
            return
        try:
            target = self.build_target()
            cfg = self.build_config()
            cfg.validate()
        except Exception as e:
            messagebox.showerror("Cannot start", str(e))
            return
        self.crash_tree.delete(*self.crash_tree.get_children())
        self.corpus_tree.delete(*self.corpus_tree.get_children())
        self._crash_rows.clear()
        self._corpus_count = 0
        self.crash_text.delete("1.0", "end")
        self.stop_event.clear()
        self.fuzzer = Fuzzer(target, cfg, log=self.log)
        self.log(f"target {target.name}, strategy {cfg.strategy}, generator {cfg.generator}, "
                 f"dictionary {cfg.dictionary}, {len(cfg.seeds)} seeds")
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status.set(f"Fuzzing {target.name}...")
        self.nb.select(0)

        def work():
            try:
                self.fuzzer.run(self.stop_event, lambda st: self.q.put(("stats", st)), interval=0.25)
            except Exception as e:  # surface engine errors instead of dying silently
                self.q.put(("error", f"{type(e).__name__}: {e}"))
            finally:
                target.close()
                self.q.put(("done", None))

        self.thread = threading.Thread(target=work, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        self.status.set("Stopping...")

    def _on_close(self):
        self.stop_event.set()
        self.root.after(150, self.root.destroy)

    # ------------------------------------------------------------ polling
    def _poll(self):
        latest = None
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._append_log(payload)
                elif kind == "stats":
                    latest = payload
                elif kind == "error":
                    self._append_log("ERROR " + payload)
                    messagebox.showerror("Fuzzer error", payload)
                elif kind == "done":
                    self.start_btn.configure(state="normal")
                    self.stop_btn.configure(state="disabled")
                    if self.fuzzer:
                        st = self.fuzzer.stats()
                        self.status.set(f"Finished: {st['execs']} execs, {st['unique_crashes']} unique failures."
                                        + (f" Saved to {self.fuzzer.cfg.output_dir}" if self.fuzzer.cfg.output_dir else ""))
                elif kind == "info":
                    self.status.set(payload)
                elif kind == "minimized":
                    sig, data = payload
                    self._minimized_done(sig, data)
        except queue.Empty:
            pass
        if latest:
            self._update_stats(latest)
        self.root.after(200, self._poll)

    def _update_stats(self, st):
        self.t_execs.set(f"{st['execs']:,}")
        self.t_speed.set(f"{st['execs_per_sec']:,.0f}")
        self.t_cov.set(f"{st['edges']:,}")
        self.t_corpus.set(f"{st['corpus']:,}")
        self.t_crashes.set(str(st["unique_crashes"]))
        self.t_hangs.set(str(st["hangs"]))
        self.t_time.set(f"{st['elapsed']:.0f}s")
        self.t_last.set(f"{st['last_new']:.0f}s")
        self._refresh_crashes()
        self._refresh_corpus()
        self._draw_chart()

    def _refresh_crashes(self):
        fz = self.fuzzer
        if not fz:
            return
        with fz._lock:
            recs = list(fz.crashes.values())
        for rec in recs:
            vals = (rec.kind, rec.signature, rec.count, len(rec.data), f"{rec.first_seen:.1f}s")
            iid = self._crash_rows.get(rec.signature)
            if iid is None:
                self._crash_rows[rec.signature] = self.crash_tree.insert("", "end", values=vals)
                self.nb.tab(1, text=f"Failures ({len(self._crash_rows)})")
            else:
                self.crash_tree.item(iid, values=vals)

    def _refresh_corpus(self):
        fz = self.fuzzer
        if not fz:
            return
        with fz._lock:
            new = fz.corpus[self._corpus_count :]
        for e in new[:500]:
            prev = e.data[:80].decode("latin-1").encode("unicode_escape").decode("ascii")
            self.corpus_tree.insert("", "end", values=(len(e.data), e.new_edges, e.chosen, f"{e.found_at:.1f}s", prev))
        self._corpus_count += len(new)

    def _draw_chart(self):
        c = self.chart
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        pad = 40
        hist = list(self.fuzzer.history) if self.fuzzer else []
        c.create_line(pad, h - pad, w - 10, h - pad, fill="#bbb")
        c.create_line(pad, 10, pad, h - pad, fill="#bbb")
        if len(hist) < 2:
            c.create_text(w / 2, h / 2, text="Start a run to see coverage grow", fill=MUTED)
            return
        tmax = max(hist[-1][0], 1e-6)
        emax = max(1, max(x[2] for x in hist))
        cmax = max(1, max(x[4] for x in hist))
        pts = []
        for t, _, e, _, _ in hist:
            pts += [pad + (w - pad - 10) * t / tmax, h - pad - (h - pad - 10) * e / emax]
        c.create_line(*pts, fill=ACCENT, width=2)
        pts = []
        for t, _, _, _, k in hist:
            pts += [pad + (w - pad - 10) * t / tmax, h - pad - (h - pad - 10) * 0.5 * k / cmax]
        c.create_line(*pts, fill="#333", width=1, dash=(3, 2))
        c.create_text(pad - 4, 12, text=str(emax), anchor="e", fill=ACCENT, font=("Segoe UI", 8))
        c.create_text(w - 12, h - pad + 12, text=f"{tmax:.0f}s", anchor="e", fill=MUTED, font=("Segoe UI", 8))
        c.create_text(pad, h - pad + 12, text="0", anchor="w", fill=MUTED, font=("Segoe UI", 8))

    # ------------------------------------------------------------ failures
    def _selected_crash(self):
        sel = self.crash_tree.selection()
        if not sel or not self.fuzzer:
            return None
        sig = self.crash_tree.item(sel[0], "values")[1]
        return self.fuzzer.crashes.get(sig)

    def _show_crash(self):
        rec = self._selected_crash()
        if not rec:
            return
        t = self.crash_text
        t.delete("1.0", "end")
        t.insert("end", f"{rec.kind.upper()}  {rec.signature}\n{rec.detail}\n")
        if rec.path:
            t.insert("end", f"saved: {rec.path}\n")
        t.insert("end", f"\n--- input ({len(rec.data)} bytes) ---\n{_preview(rec.data)}\n")
        if rec.stderr:
            t.insert("end", "\n--- error output ---\n" + rec.stderr.decode("utf-8", "replace")[-4000:])

    def _replay(self):
        rec = self._selected_crash()
        if not rec:
            return messagebox.showinfo("Replay", "Select a failure first.")
        try:
            target = self.build_target()
        except Exception as e:
            return messagebox.showerror("Replay", str(e))

        def work():
            ok, out = replay(target, rec.data, rec.signature)
            target.close()
            self.q.put(("log", f"replay {rec.signature}: {'reproduced' if ok else 'NOT reproduced'} ({out.kind} {out.signature})"))
            self.q.put(("info", f"Replay: {'reproduced' if ok else 'not reproduced'} - {out.signature or out.kind}"))

        threading.Thread(target=work, daemon=True).start()

    def _minimize(self):
        rec = self._selected_crash()
        if not rec:
            return messagebox.showinfo("Minimize", "Select a failure first.")
        try:
            target = self.build_target()
        except Exception as e:
            return messagebox.showerror("Minimize", str(e))
        self.status.set(f"Minimizing {rec.signature} ({len(rec.data)} bytes)...")

        def work():
            small = ddmin(rec.data, same_failure(target, rec.signature), max_tests=3000)
            target.close()
            self.q.put(("minimized", (rec.signature, small)))

        threading.Thread(target=work, daemon=True).start()

    def _minimized_done(self, sig, data):
        rec = self.fuzzer.crashes.get(sig) if self.fuzzer else None
        if rec:
            before = len(rec.data)
            rec.data = data
            if rec.path:
                with open(os.path.splitext(rec.path)[0] + ".min.bin", "wb") as f:
                    f.write(data)
            self._append_log(f"minimized {sig}: {before} -> {len(data)} bytes: {data[:80]!r}")
            self.status.set(f"Minimized {sig}: {before} -> {len(data)} bytes")
            self._refresh_crashes()
            self._show_crash()

    def _save_crash(self):
        rec = self._selected_crash()
        if not rec:
            return messagebox.showinfo("Save", "Select a failure first.")
        path = filedialog.asksaveasfilename(defaultextension=".bin", initialfile="crash.bin")
        if path:
            with open(path, "wb") as f:
                f.write(rec.data)
            self.status.set(f"Saved {len(rec.data)} bytes to {path}")

    def _show_corpus(self):
        sel = self.corpus_tree.selection()
        if not sel or not self.fuzzer:
            return
        idx = self.corpus_tree.index(sel[0])
        if idx < len(self.fuzzer.corpus):
            self.corpus_text.delete("1.0", "end")
            self.corpus_text.insert("end", _preview(self.fuzzer.corpus[idx].data))


def main() -> int:
    root = tk.Tk()
    try:
        from ctypes import windll  # sharper text on high DPI Windows screens

        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    App(root)
    root.mainloop()
    return 0
