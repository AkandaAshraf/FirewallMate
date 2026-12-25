"""Stands in for the windows on the screen (ztmon/window.py), so that no test looks at a real one or closes it."""
import contextlib
import threading

BRAVE = r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"


class PretendDesktop:
    """`programs` are process -> (file, profile folder or None), `shown` are window -> [process, title].
    A browser runs as long as it has a window, and those in `staying` longer.
    What is done to a window is written down in `did`, together with whatever a test adds to it."""

    def __init__(self):
        self.programs, self.shown, self.did = {}, {}, []
        self.hanging, self.stubborn, self.staying = set(), set(), set()
        self.lock = threading.Lock()

    def browser(self, folder, program=BRAVE):
        """A browser that runs with this profile folder; None: a program that says nothing about one."""
        process = 100 + len(self.programs)
        self.programs[process] = (program, None if folder is None else str(folder))
        return process

    def open(self, process, title):
        handle = 1000 + len(self.did) + len(self.shown)
        while handle in self.shown:
            handle += 1
        self.shown[handle] = [process, title]
        return handle

    def titles(self):
        return [title for _, title in self.shown.values()]

    # ---- what ztmon/window.py asks
    def browsers(self):
        running = {process for process, _ in list(self.shown.values())} | self.staying
        return [(process, folder) for process, (_, folder) in self.programs.items()
                if folder is not None and process in running]

    def windows(self):
        return [(handle, process, title) for handle, (process, title) in list(self.shown.items())]

    def program(self, process):
        return self.programs[process][0]

    def hangs(self, handle):
        return handle in self.hanging

    def front(self, handle):
        self.did.append(("front", handle))

    def close(self, handle):
        self.did.append(("close", handle))
        if handle not in self.stubborn:
            self.shown.pop(handle, None)

    @contextlib.contextmanager
    def turn(self, name):
        with self.lock:
            yield True
