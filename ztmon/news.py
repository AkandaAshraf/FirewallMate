"""What is new in this version, for the part About of the page.

It comes with the program, so that it can be read without the internet. A new
version needs its own entry here: tests/test_about.py fails without one. The
page says it in a few words; the whole notes are on GitHub with each release.
"""
from __future__ import annotations

NEWS: dict[str, tuple[str, ...]] = {
    "2.3.1": (
        "In a network that Windows has as a public one, such as in a cafe, the other devices count as strangers: you "
        "are told when one opens a session here without an account, and sooner when several guess passwords.",
        "When this PC may have opened a connection itself, the AI firewall on Automatic asks you first, now also after "
        "the first days. 2.3.0 stopped doing so then.",
        "A firewall rule that lets in a very large part of the internet counts as open, also when it has a limit.",
        "Several trusted devices with a mistyped password each are one warning a day that says so, and no longer "
        "\"guessing from many sources\".",
        "A PC with a program that meets many addresses of the threat lists keeps its lists up to date.",
        "If a renewed file of detection patterns is out of date already, the page says so, and FirewallMate looks "
        "again after two hours.",
    ),
    "2.3.0": (
        "An update that is cut off or fails leaves the version before whole, and FirewallMate goes on watching or says "
        "that it does not.",
        "The AI firewall on Automatic asks you first when this PC may have opened the connection itself.",
        "Your own firewall rules stay as they are, also when one of them has the same name as a block of FirewallMate.",
        "After a block the page says only what is certain: that a rule was added. Another rule or address may still "
        "let somebody in.",
        "Each page shows the version beside the name, and this part About.",
    ),
    "2.2.0": (
        "It tells you when an address on your ZeroTier network belongs to another device than before, when a device or "
        "a network is new, and when the settings of a network change.",
        "Detection patterns are renewed once a day, without a new version. You can switch that off in the card "
        "Detection patterns.",
        "A connection names the program that had its number at that moment, and says what started it. Where that is "
        "not certain, the page says so.",
        "The history is in the order in which things happened, and an alert with a time that cannot be right stays "
        "in the list.",
    ),
}


def of(version: str) -> tuple[str, ...]:
    return NEWS.get(version, ())
