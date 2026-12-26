"""Small native desktop interface, backed by the same scanner as the CLI."""
from __future__ import annotations

import json
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Event, Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .core import Report, scan

BG = "#111724"
PANEL = "#1a2433"
FIELD = "#111927"
TEXT = "#eef3fa"
MUTED = "#a0b2c8"
ACCENT = "#5cd0c1"
LINE = "#2c3b50"
FONT = "Segoe UI"


class MoveGuardWindow:
    def __init__(self, window: tk.Tk):
        self.window = window
        self.window.title("MoveGuard")
        self.window.geometry("1040x690")
        self.window.minsize(720, 535)
        self.window.configure(bg=BG)
        self.queue = SimpleQueue()
        self.stop = Event()
        self.report: Report | None = None
        self.running = False
        self.row_values = {}
        self.target = tk.StringVar()
        self.scope = tk.StringVar()
        self.status = tk.StringVar(value="Choose a folder and a search area.")
        self.summary = tk.StringVar(value="—")
        self.detail = tk.StringVar(value="Select an evidence row to inspect the full paths.")
        self.filter = tk.StringVar(value="")

        style = ttk.Style(window)
        style.theme_use("clam")
        style.configure(".", font=(FONT, 10), background=BG, foreground=TEXT,
                        fieldbackground=FIELD, bordercolor=LINE, lightcolor=LINE, darkcolor=LINE)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Card.TLabel", background=PANEL, foreground=TEXT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED)
        style.configure("CardMuted.TLabel", background=PANEL, foreground=MUTED)
        style.configure("TEntry", padding=8, foreground=TEXT, insertcolor=TEXT)
        style.configure("TButton", padding=(12, 9), background=LINE, foreground=TEXT, borderwidth=0)
        style.map("TButton", background=[("active", "#3b4e64"), ("disabled", PANEL)],
                  foreground=[("disabled", "#748296")])
        style.configure("Primary.TButton", background=ACCENT, foreground="#10232b", font=(FONT, 10, "bold"))
        style.map("Primary.TButton", background=[("active", "#8ce1d7"), ("disabled", LINE)],
                  foreground=[("disabled", MUTED)])
        style.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=TEXT,
                        bordercolor=LINE, rowheight=31, font=(FONT, 10))
        style.configure("Treeview.Heading", background=PANEL, foreground=MUTED,
                        font=(FONT, 9, "bold"), padding=(8, 8), relief="flat")
        style.map("Treeview", background=[("selected", "#274e58")])
        style.configure("Horizontal.TProgressbar", troughcolor=FIELD, background=ACCENT, bordercolor=LINE)

        main = ttk.Frame(window, padding=(22, 18))
        main.pack(fill="both", expand=True)
        header = ttk.Frame(main)
        header.pack(fill="x")
        ttk.Label(header, text="MoveGuard", font=(FONT, 25, "bold")).pack(side="left")
        ttk.Label(header, text="REFERENCE AUDIT   /   0.1", style="Muted.TLabel",
                  font=(FONT, 9, "bold")).pack(side="right", pady=(9, 0))
        ttk.Label(main, text="Find possible dependencies before changing a folder.",
                  style="Muted.TLabel", font=(FONT, 11)).pack(anchor="w", pady=(0, 18))

        controls = ttk.Frame(main, style="Card.TFrame", padding=(14, 12))
        controls.pack(fill="x")
        controls.columnconfigure(1, weight=1)
        self.entries = []
        for i, (label, var) in enumerate([("Target folder", self.target), ("Search root", self.scope)]):
            ttk.Label(controls, text=label, style="Card.TLabel", font=(FONT, 10, "bold")).grid(
                row=i, column=0, sticky="w", padx=(0, 12), pady=4)
            entry = ttk.Entry(controls, textvariable=var)
            entry.grid(row=i, column=1, sticky="ew", pady=4)
            self.entries.append(entry)
            browse = ttk.Button(controls, text="Browse…", command=lambda v=var: self.browse(v))
            browse.grid(row=i, column=2, padx=(8, 0), pady=4)
            self.entries.append(browse)

        actions = ttk.Frame(main)
        actions.pack(fill="x", pady=11)
        self.run_button = ttk.Button(actions, text="Scan references", style="Primary.TButton", command=self.start)
        self.run_button.pack(side="left")
        self.cancel_button = ttk.Button(actions, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=8)
        self.export_button = ttk.Button(actions, text="Export JSON", command=self.export, state="disabled")
        self.export_button.pack(side="right")
        self.progress = ttk.Progressbar(actions, mode="indeterminate", length=90)
        self.progress.pack(side="right", padx=(8, 12))

        results_head = ttk.Frame(main)
        results_head.pack(fill="x", pady=(2, 6))
        ttk.Label(results_head, textvariable=self.summary, font=(FONT, 15, "bold")).pack(side="left")
        filter_box = ttk.Entry(results_head, textvariable=self.filter, width=20)
        filter_box.pack(side="right")
        ttk.Label(results_head, text="Filter", style="Muted.TLabel").pack(side="right", padx=7)
        self.filter.trace_add("write", lambda *_: self.render_rows())

        table_frame = ttk.Frame(main)
        table_frame.pack(fill="both", expand=True)
        self.table = ttk.Treeview(table_frame, height=6, show="headings", columns=("kind", "source", "target"), selectmode="browse")
        for key, title, width in [("kind", "Kind", 145), ("source", "Source", 340), ("target", "Referenced path", 320)]:
            self.table.heading(key, text=title)
            self.table.column(key, width=width, minwidth=85, anchor="w", stretch=(key != "kind"))
        scroll_y = ttk.Scrollbar(table_frame, orient="vertical", command=self.table.yview)
        scroll_x = ttk.Scrollbar(table_frame, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        scroll_y.grid(row=0, column=1, sticky="ns")
        scroll_x.grid(row=1, column=0, sticky="ew")
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)
        self.table.tag_configure("odd", background="#141f2e")
        self.table.bind("<<TreeviewSelect>>", self.inspect)
        self.table.bind("<Control-c>", self.copy_selection)

        details = ttk.Frame(main, style="Card.TFrame", padding=(12, 8))
        details.pack(fill="x", pady=(10, 4))
        label = ttk.Label(details, textvariable=self.detail, style="CardMuted.TLabel", wraplength=950)
        label.pack(fill="x")
        details.bind("<Configure>", lambda e: label.configure(wraplength=max(200, e.width - 30)))

        ttk.Label(main, textvariable=self.status, style="Muted.TLabel", wraplength=950).pack(anchor="w", pady=(4, 0))
        window.bind("<Escape>", lambda _: self.cancel())
        window.protocol("WM_DELETE_WINDOW", self.close)

    def browse(self, variable):
        chosen = filedialog.askdirectory(parent=self.window)
        if chosen:
            variable.set(chosen)

    def start(self):
        target, scope = self.target.get().strip(), self.scope.get().strip()
        if not target or not scope:
            messagebox.showwarning("MoveGuard", "Select both folders.", parent=self.window)
            return
        self.running = True
        self.stop.clear()
        self.report = None
        self.summary.set("Scanning…")
        self.detail.set("Waiting for references.")
        self.render_rows()
        self.run_button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.export_button.configure(state="disabled")
        for entry in self.entries:
            entry.configure(state="disabled")
        self.progress.start(12)
        self.status.set("Inspecting the selected search root…")

        def worker():
            try:
                result = scan(Path(target), [Path(scope)], cancelled=self.stop.is_set,
                              progress=lambda count: self.queue.put(("progress", count)))
                self.queue.put(("done", result))
            except Exception as error:
                self.queue.put(("error", error))

        Thread(target=worker, daemon=True).start()
        self.window.after(80, self.poll)

    def cancel(self):
        if self.running:
            self.stop.set()
            self.cancel_button.configure(state="disabled")
            self.status.set("Stopping…")

    def poll(self):
        while True:
            try:
                event, value = self.queue.get_nowait()
            except Empty:
                break
            if event == "progress":
                self.status.set(f"Inspected {value:,} entries…")
                continue
            self.running = False
            self.progress.stop()
            self.run_button.configure(state="normal")
            self.cancel_button.configure(state="disabled")
            for entry in self.entries:
                entry.configure(state="normal")
            if event == "error":
                self.summary.set("Scan could not finish")
                self.status.set(str(value))
                messagebox.showerror("MoveGuard", str(value), parent=self.window)
            else:
                self.report = value
                self.export_button.configure(state="normal")
                self.render_rows()
                self.detail.set("Select an evidence row. Ctrl+C copies the selected paths.")
                result = value
                partial = "Partial results · " if result.cancelled or result.truncated else ""
                self.status.set(f"{partial}{result.examined:,} files read · {result.skipped_large:,} large · "
                                f"{result.skipped_unreadable:,} unreadable · {result.skipped_excluded:,} excluded")
            return
        if self.running:
            self.window.after(80, self.poll)

    def render_rows(self):
        children = self.table.get_children()
        if children:
            self.table.delete(*children)
        self.row_values.clear()
        if self.report is None:
            return
        query = self.filter.get().strip().casefold()
        matches = [f for f in self.report.findings if not query or query in
                   (f.kind + " " + f.source + " " + f.target).casefold()]
        suffix = " (showing first 2,000)" if len(matches) > 2000 else ""
        self.summary.set(f"{len(matches):,} / {len(self.report.findings):,} references" + suffix)
        for i, finding in enumerate(matches[:2000]):
            source = finding.source + (f":{finding.line}" if finding.line is not None else "")
            row = self.table.insert("", "end", values=(finding.kind, source, finding.target), tags=("odd",) if i % 2 else ())
            self.row_values[row] = finding

    def inspect(self, _event=None):
        selection = self.table.selection()
        if selection and selection[0] in self.row_values:
            finding = self.row_values[selection[0]]
            self.detail.set(f"Source: {finding.source}\nTarget: {finding.target}")

    def copy_selection(self, _event=None):
        selection = self.table.selection()
        if selection and selection[0] in self.row_values:
            finding = self.row_values[selection[0]]
            self.window.clipboard_clear()
            self.window.clipboard_append(f"{finding.source}\n{finding.target}")

    def export(self):
        if self.report is None:
            return
        path = filedialog.asksaveasfilename(parent=self.window, defaultextension=".json",
                                          filetypes=[("JSON report", "*.json")])
        if path:
            try:
                Path(path).write_text(json.dumps(self.report.as_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
                self.status.set("JSON report exported.")
            except OSError as error:
                messagebox.showerror("MoveGuard", str(error), parent=self.window)

    def close(self):
        self.stop.set()
        self.window.destroy()


def run():
    window = tk.Tk()
    MoveGuardWindow(window)
    window.mainloop()
