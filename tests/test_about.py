"""The version beside the name, and the part About: true, complete and readable without the internet."""
import html
import re
from pathlib import Path

import pytest

import sentinel_app
import sessions_app
from ztmon import __version__, news

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def about(sentinel):
    client, headers = sentinel
    whole = client.get("/", headers=headers).get_data(as_text=True)
    part = re.search(r'<section class="card about" id="about".*?</section>', whole, re.DOTALL)
    return whole, part[0]


def words(markup: str) -> str:
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", markup)).split())


def test_a_new_version_says_what_is_new_in_it():
    """Whoever raises the version writes an entry in ztmon/news.py too."""
    lines = news.of(__version__)
    assert lines and next(iter(news.NEWS)) == __version__, "ztmon/news.py has no entry for this version at its top"
    assert all(40 < len(line) < 300 and line.endswith(".") and "\n" not in line for line in lines)
    assert news.of("0.0.0") == ()


def test_the_version_stands_beside_the_name(about):
    whole, _ = about
    head = whole[whole.index("<header"):whole.index("</header>")]
    assert f"version {__version__}" in words(head)


def test_about_says_who_which_version_what_is_new_and_the_licence(about):
    _, part = about
    said = words(part)
    readme = words((ROOT / "README.md").read_text(encoding="utf-8").replace("[", "").replace("](LICENSE)", ""))
    licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "made by Akanda Wahid-Ul-Ashraf" in said and "Akanda Wahid-Ul-Ashraf" in licence
    assert f"New in version {__version__}" in said and all(line in said for line in news.of(__version__))
    # what it says of the licence is what the README says, word for word
    for sentence in ("rivate use on your own computer is free under The Robot Shrug License 1.2. Every company, public "
                     "office or other organisation needs written permission first.",):
        assert sentence in said and sentence in readme
    assert "Section 5A" in readme and "section 5A" in said
    assert re.findall(r'href="([^"]+)"', part) == [
        "https://firewallmate.com", "https://github.com/AkandaAshraf/FirewallMate/releases"]
    assert part.count('rel="noopener noreferrer"') == part.count("<a ")


def test_about_needs_no_internet(about):
    """Nothing in it is loaded from anywhere."""
    _, part = about
    assert not re.search(r"\bsrc=|<img|<iframe|<script|url\(", part)


def test_the_page_of_the_sessions_says_it_too():
    with sessions_app.app.test_request_context("/"):
        whole = sessions_app.index()
    assert f"FirewallMate {__version__}" in words(whole[whole.index("<header"):whole.index("</header>")])


def test_what_it_says_is_text(sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.news, "of", lambda version: ("<b>x</b> & y",))
    assert "&lt;b&gt;x&lt;/b&gt; &amp; y" in client.get("/", headers=headers).get_data(as_text=True)
