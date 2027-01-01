"""Searchable local Nmap and NSE reference tab."""

import tkinter as tk
from tkinter import ttk

from ...paths import PROJECT_ROOT


class ReferenceMixin:
    """Build a searchable NSE and Nmap cheat sheet."""

    def build_reference(self, tab):
        search = tk.StringVar()
        tk.Label(tab, text="NMAP / NSE REFERENCE", bg=self.BG, fg=self.MUTED,
                 font=("Consolas", 9, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        entry = tk.Entry(tab, textvariable=search, bg=self.PANEL, fg=self.FG,
                         insertbackground=self.FG, relief=tk.FLAT)
        entry.pack(fill=tk.X, padx=12, pady=(0, 8), ipady=6)

        text = tk.Text(tab, bg=self.PANEL, fg=self.FG, wrap=tk.WORD,
                       insertbackground=self.FG, relief=tk.FLAT, font=("Consolas", 9))
        text.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))
        scroll = ttk.Scrollbar(text, command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        path = PROJECT_ROOT / "assets" / "nmap_reference.txt"
        try:
            content = path.read_text(encoding="utf-8")
        except OSError:
            content = "Nmap reference file not found."
        text.insert("1.0", content)
        text.configure(state=tk.DISABLED)

        def filter_reference(*_args):
            needle = search.get().casefold()
            text.configure(state=tk.NORMAL)
            text.delete("1.0", tk.END)
            lines = content.splitlines()
            shown = [line for line in lines if not needle or needle in line.casefold()]
            text.insert("1.0", "\n".join(shown))
            text.configure(state=tk.DISABLED)

        search.trace_add("write", filter_reference)
