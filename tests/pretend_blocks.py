"""A stand-in for ztmon/wfp.py that never touches the real firewall."""
from ztmon.wfp import WfpError


class PretendBlocks:
    """Temporary blocks that never leave this process (see ztmon/wfp.py)."""

    def __init__(self):
        self.held, self.error, self.problem = {}, None, ""

    def add(self, ip, seconds):
        if self.error:
            raise WfpError(self.error)
        self.held[ip] = seconds
        return seconds

    def remove(self, ip):
        return self.held.pop(ip, None) is not None

    def active(self):
        return dict(self.held)

    def check(self):
        pass

    def waiting(self):
        return []

    def restored(self):
        return []

    def close(self):
        self.held.clear()
