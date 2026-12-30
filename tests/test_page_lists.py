"""The card Threat lists, its question and its findings, in a real browser with a real mouse."""
import time

import pytest
from test_lists import whole
from test_page_buttons import says
from test_page_clicks import CONTRAST, drawn_anew, line  # noqa: F401

import sentinel_app as app
from ztmon import core

# ruff: noqa: F811 - `line` is the fixture from test_page_clicks
pytestmark = pytest.mark.integration
VIEWER = ("tcp", "out", 7, "192.168.50.20", 50000, "20.5.8.77", 443)


@pytest.fixture
def started(line, monkeypatch):
    """How often a download was started. None really is."""
    times = []
    monkeypatch.setattr(app, "_patterns_daily", False)          # they have a card and a switch of their own
    monkeypatch.setattr(app, "_start_fetching", lambda: times.append(1) or "")
    monkeypatch.setattr(app.hits, "_program", lambda pid: ("viewer", "program folder"))
    assert not line.page.text("#lists-ask")         # not asked before it is known whether they answered already
    app._read_lists_choice()
    line.page.until("!!document.querySelector('[data-lists]')")
    return times


def test_it_asks_once_and_the_answer_counts(line, started):
    page = line.page
    said = page.text("#lists-ask")
    assert "It blocks nothing by itself" in said and "that FirewallMate is asking" in said
    assert page.text("#lists-state").startswith("off") and page.value("document.getElementById('lists-now').hidden")
    app._keep_lists()
    assert started == []
    page.click('[data-lists="no"]')
    says(page, "Off. No list is downloaded.")
    page.until("!document.getElementById('lists-ask').textContent.trim()")
    assert core.load_settings()["lists"] == {"on": False, "at": "12:00"}
    page.click("#lists-toggle")
    says(page, "On. The first download starts")
    page.until("!document.getElementById('lists-now').hidden")
    assert core.load_settings()["lists"]["on"] is True and page.text("#lists-state") == "on, no list yet"
    app._keep_lists()
    page.until("document.getElementById('lists-state').textContent === 'downloading…'")
    assert started == [1] and page.value("document.getElementById('lists-now').disabled")


def test_yes_a_time_a_download_a_warning_and_off_again(line, started):
    page = line.page
    page.click('[data-lists="yes"]')
    says(page, "On. The first download starts")
    page.until("!document.getElementById('lists-at').disabled")
    page.value("(() => { const e = document.getElementById('lists-at'); e.focus(); e.value = '07:00'; "
               "e.dispatchEvent(new Event('change', { bubbles: true })); e.blur(); })()")
    says(page, "From now on at 07:00.")
    assert core.load_settings()["lists"] == {"on": True, "at": "07:00"}
    page.click("#lists-now")
    says(page, "The download has started.")
    assert started == [1]
    app.threat_lists._run = None                    # the one just started: this test hands the lists over itself
    whole(app.threat_lists)
    page.until("document.getElementById('lists-state').textContent === 'on'")
    assert page.text("#lists-count").lower() == "640 in use"
    assert "Spamhaus DROP" in page.text("#lists-rows") and "in use" in page.text("#lists-rows")
    assert page.value("document.getElementById('lists-at').value") == "07:00"
    assert "minutes left" in page.value("document.getElementById('lists-now').title")
    app._heard(*VIEWER)
    app._on_listed()
    page.until("document.body.innerText.includes('viewer contacted an address on a threat list')")
    # a block stops who comes in, and this one was called from here: no button that would do nothing
    row = ("[...document.querySelectorAll('.alert')].find((a) => a.textContent.includes('viewer contacted'))")
    assert not page.value(f"!!{row}.querySelector('[data-block]')")
    page.click("#lists-toggle")
    says(page, "Off. No list is downloaded or compared any more.")
    page.until("!document.body.innerText.includes('viewer contacted an address on a threat list')")


def test_what_went_wrong_and_a_newer_version_are_said(line, started, monkeypatch):
    page = line.page
    page.click('[data-lists="yes"]')
    says(page, "On. The first download starts")
    held = app.threat_lists
    held.begin()
    job = held.job()
    held.release(job["run"], "9.1.0")
    held.failed(job["run"], "drop4", "proof")
    held.failed(job["run"], "drop6", "offline")
    held.failed(job["run"], "hosts", "large")
    page.until("document.getElementById('lists-rows').textContent.includes('could not prove who it is')")
    assert "it is larger than it can be" in page.text("#lists-rows")
    assert "FirewallMate 9.1.0 is out" in page.text("#lists-ask")
    link = page.value("document.querySelector('#lists-ask a').href")
    assert link == "https://github.com/AkandaAshraf/FirewallMate/releases/latest"
    monkeypatch.setattr(app, "_start_fetching", lambda: "the task 'FirewallMate Lists' could not be started")
    held._tries = []
    held._not_before = 0.0
    drawn_anew(line)
    page.click("#lists-now")
    says(page, "could not be started")
    drawn_anew(line)
    assert "downloading" not in page.text("#lists-state")


def test_a_window_left_open_during_an_update_says_nothing_of_versions_any_more(line, started):
    """It went on saying that the new version is out, on a PC that had it."""
    page = line.page
    whole_now(page)
    assert page.text("#mast-version").strip() and "New in version" in page.text("#about")
    line.down = 401
    page.until("document.getElementById('headline').textContent === 'Locked'")
    assert not page.text("#lists-ask").strip()
    shown = "[...document.querySelectorAll('#mast-version, #about')].filter((e) => e.offsetParent).length"
    assert page.value(shown) == 0
    line.down = False
    page.until("document.getElementById('headline').textContent !== 'Locked'")
    page.until("document.getElementById('lists-ask').textContent.includes('9.1.0')")
    assert page.value(shown) == 2


@pytest.mark.parametrize("wide", [360, 1400])
def test_it_can_be_read_and_nothing_is_cut_off(line, started, wide):
    page = line.page
    whole_now(page)
    page.width(wide)
    page.until(f"innerWidth === {wide}")
    time.sleep(1.5)                                 # colours fade in
    cut = page.value("[...document.querySelectorAll('#lists-ask *, #lists-card *')].filter((e) => e.offsetParent && "
                     "e.getBoundingClientRect().right > innerWidth + 1).map((e) => e.tagName + '#' + e.id).join(' ')")
    assert cut == ""
    got = page.value(CONTRAST)
    assert got["seen"] and got["bad"] == []


def whole_now(page):
    """Lists in use, with the question and word of a newer version still on the page."""
    app._lists_choice, app._lists_choice_read = {"on": True, "at": "12:00"}, True
    whole(app.threat_lists)
    app.threat_lists._release["version"] = "9.1.0"
    page.until("document.getElementById('lists-ask').textContent.includes('9.1.0')")
