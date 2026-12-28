"""The small windows of tools/sign_patterns.py: what only the person at the PC may see and decide.

A secret is shown here and never printed, because whoever started the tool can
read what it prints: a log, a terminal, an AI that helps with the project. The
yes to new patterns is a click here and not a typed word, for the same reason.

That is a bump in the road and no wall. A program that runs under the same
Windows account can click too, and can use the key without asking anybody.
"""
from __future__ import annotations

import contextlib
import time
from collections.abc import Callable
from typing import Any

LOOK_FIRST_MS = 2000            # a click meant for the window that was there a moment ago signs nothing
WIDTH, HEIGHT = 760, 620
PAUSES = (0.1, 0.3, 1.0)        # seconds before the next try to open one


class NoWindow(Exception):
    """There is no desktop to show a window on."""


def _opened(tk: Any) -> Any:
    """A new window. It reads many small files of Python for that. On a computer of GitHub one of them could not be read
    for a moment, twice in a few seconds, and why is not known: so it is tried again before it is given up."""
    for pause in PAUSES:
        try:
            return tk.Tk()
        except tk.TclError:
            time.sleep(pause)
    return tk.Tk()


class Window:
    """One question. `result` is what came of it; closing the window in any way is a no.

    `drive` is for the tests: it gets the window when it is up, does what a person would do, and the
    window stays off the screen. `height`: of a window with a long text; the others are as high as what
    they hold."""

    def __init__(self, title: str, words: str, drive: Callable[[Window], object] | None = None, height: int = 0):
        try:
            import tkinter as tk
            from tkinter import ttk
            self.root = _opened(tk)
        except Exception as exc:                # a Python without tkinter, or Tcl without a desktop
            raise NoWindow(f"no window can be shown here ({exc})") from None
        self.tk, self.ttk = tk, ttk
        self.result: Any = None
        self.parts: dict[str, Any] = {}         # what a person uses here, by name
        self._drive, self._open = drive, True
        self.root.title(title)
        self.root.minsize(WIDTH, height)
        if drive:
            self.root.geometry("+-4000+-4000")
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.bind("<Escape>", lambda _event: self.close())
        self.frame = ttk.Frame(self.root, padding=16)
        self.frame.pack(fill="both", expand=True)
        self.label(words)
        self.buttons = ttk.Frame(self.frame)
        self.buttons.pack(side="bottom", fill="x", pady=(12, 0))

    def label(self, words: str) -> Any:
        made = self.ttk.Label(self.frame, text=words, wraplength=WIDTH - 48, justify="left", font=("Segoe UI", 11))
        made.pack(fill="x", pady=(0, 10))
        return made

    def button(self, words: str, does: Callable[[], object]) -> Any:
        """Reached with the mouse only: a key pressed a moment too late decides nothing."""
        made = self.ttk.Button(self.buttons, text=words, command=does, takefocus=False)
        made.pack(side="right", padx=(8, 0))
        return made

    def close(self, result: Any = None) -> None:
        self.result, self._open = result, False
        self.root.destroy()

    def wait(self) -> Any:
        faults: list[BaseException] = []
        drive = self._drive
        if drive:
            def driven() -> None:
                try:
                    drive(self)
                    if self._open:
                        raise RuntimeError("the window was left open")
                except BaseException as exc:        # Tk would print it and wait for ever
                    faults.append(exc)
                    if self._open:
                        self.close()
            self.root.update()
            self.root.after(0, driven)
        else:
            self.root.attributes("-topmost", True)
            self.root.after(1500, lambda: self.root.attributes("-topmost", False))
            self.root.focus_force()
        self.root.mainloop()
        if faults:
            raise faults[0]
        return self.result


def approve(title: str, words: str, lines: list[str], drive: Callable[[Window], object] | None = None,
            look_first: int = LOOK_FIRST_MS) -> bool:
    """Show the lines. True only after a click on "Sign this", which is there once the last line was in view."""
    window = Window(title, words, drive, HEIGHT)
    window.button("Do not sign", window.close)
    sign = window.button("Sign this", lambda: window.close(True))
    sign.state(["disabled"])
    seen = {"end": False, "time": False}

    def look(what: str) -> None:
        seen[what] = True
        if all(seen.values()):
            sign.state(["!disabled"])

    bar = window.ttk.Scrollbar(window.frame)
    text = window.tk.Text(window.frame, wrap="word", font=("Segoe UI", 10), padx=10, pady=8, relief="solid", bd=1)
    text.insert("1.0", "\n".join(lines))

    def moved(first: str, last: str) -> None:
        bar.set(first, last)
        if float(last) >= 1.0 and text.winfo_height() > 1:
            look("end")

    text.configure(yscrollcommand=moved, state="disabled")
    bar.configure(command=text.yview)
    bar.pack(side="right", fill="y")
    text.pack(fill="both", expand=True)
    window.parts = {"sign": sign, "text": text}
    window.root.after(look_first, look, "time")
    return window.wait() is True


def keep(title: str, words: str, secret: str, same: Callable[[str], bool],
         drive: Callable[[Window], object] | None = None) -> bool:
    """Show a secret, take it away again, and ask for it: True once it was typed or pasted from where the
    person kept it."""
    window = Window(title, words, drive)
    shown = window.ttk.Entry(window.frame, font=("Consolas", 18), justify="center")
    shown.insert(0, secret)
    shown.configure(state="readonly")
    shown.pack(fill="x", pady=(4, 14))
    again = window.label("")
    typed = window.ttk.Entry(window.frame, font=("Consolas", 18), justify="center")
    said = window.label("")

    def hide() -> None:
        shown.pack_forget()
        kept.pack_forget()
        again.configure(text="Now type or paste it here, from the place where you kept it:")
        typed.pack(fill="x", pady=(4, 14), after=again)
        typed.focus_set()
        check.pack(side="right", padx=(8, 0))
        back.pack(side="right", padx=(8, 0))

    def show() -> None:
        typed.delete(0, "end")
        for widget in (typed, check, back):
            widget.pack_forget()
        again.configure(text="")
        said.configure(text="")
        shown.pack(fill="x", pady=(4, 14), before=again)
        kept.pack(side="right", padx=(8, 0))

    def compare() -> None:
        if same(typed.get()):
            # What was copied here is not left for the next program that pastes.
            with contextlib.suppress(window.tk.TclError):
                if same(window.root.clipboard_get()):
                    window.root.clipboard_clear()
                    window.root.update()
            window.close(True)
        else:
            said.configure(text="That is not it. Look once more, or have it shown again.")

    window.button("Stop, make nothing", window.close)
    kept = window.button("I have kept it", hide)
    check = window.button("This is it", compare)
    back = window.button("Show it again", show)
    check.pack_forget()
    back.pack_forget()
    window.parts = {"shown": shown, "typed": typed, "said": said, "kept": kept, "check": check, "back": back}
    return window.wait() is True


def ask(title: str, words: str, good: Callable[[str], bool],
        drive: Callable[[Window], object] | None = None) -> str | None:
    """Ask for a secret that was kept before. What was typed, once it is the right one; None if the person stopped."""
    window = Window(title, words, drive)
    typed = window.ttk.Entry(window.frame, font=("Consolas", 18), justify="center")
    typed.pack(fill="x", pady=(4, 14))
    typed.focus_set()
    said = window.label("")

    def compare() -> None:
        text = typed.get()
        if good(text):
            window.close(text)
        else:
            said.configure(text="That is not it. Look once more.")

    window.button("Stop", window.close)
    window.parts = {"typed": typed, "said": said, "check": window.button("Go on", compare)}
    return window.wait()
