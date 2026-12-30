"""The card Detection patterns in a real browser with a real mouse. Nothing goes online."""
import pytest
from pretend_patterns import KEYS, NOW, STRANGER, Clock, came_with, database, day, signed
from test_page_buttons import says
from test_page_clicks import line  # noqa: F401

import sentinel_app as app
from ztmon import core, patterns

# ruff: noqa: F811 - `line` is the fixture from test_page_clicks
pytestmark = pytest.mark.integration
HIDDEN = "document.getElementById('{}').hidden"


def hand_over(data: bytes) -> None:
    """What fetch_lists.py does with a file, without it."""
    run, text = app.pattern_set.job(), data.decode("ascii")
    assert run
    for at in range(0, len(text), patterns.PART_CHARS):
        app.pattern_set.part(run, text[at:at + patterns.PART_CHARS])
    try:
        app.pattern_set.done(run, len(text))
    except patterns.PatternError:
        pass                                        # the page says why


@pytest.fixture
def started(line, monkeypatch, tmp_path):
    """How often a download was started, with keys of the tests. None really is."""
    times = []
    monkeypatch.setattr(app, "_start_fetching", lambda: times.append(1) or "")
    monkeypatch.setattr(app, "pattern_set", patterns.Patterns(app._patterns_wanted, KEYS, Clock(), came_with(tmp_path)))
    # The button is there with the real list too, so the page is waited for by the date that only this one has.
    line.page.until("document.getElementById('patterns-result').textContent"
                    f".includes('Version 1 of {day(NOW - 86400)}')")
    assert not line.page.value(HIDDEN.format("patterns-now"))
    return times


def test_without_a_key_the_card_says_that_nothing_is_fetched_and_offers_no_button(line, monkeypatch):
    page = line.page
    monkeypatch.setattr(app, "pattern_set", patterns.Patterns(app._patterns_wanted, ()))
    page.until("document.getElementById('patterns-result').textContent.includes('not set up')")
    assert "Nothing is downloaded" in page.text("#patterns-result") and "Version " in page.text("#patterns-result")
    assert page.value(HIDDEN.format("patterns-now")) and page.value(HIDDEN.format("patterns-daily"))
    assert not page.value(HIDDEN.format("patterns-card"))
    assert page.text("#patterns-state").lower() == "as it came with the program"


def test_update_now_says_from_which_version_to_which_and_then_that_it_is_the_newest(line, started):
    page = line.page
    said = page.text("#patterns-result")
    assert "Version 1 of" in said and "No check has been made yet" in said
    page.click("#patterns-now")
    says(page, "Looking for newer detection patterns.")
    page.until("document.getElementById('patterns-state').textContent.startsWith('looking')")
    assert started == [1] and page.value("document.getElementById('patterns-now').disabled")
    hand_over(signed(database(3)))
    page.until("document.getElementById('patterns-result').textContent.includes('Updated from version 1 of')")
    assert "to version 3 of" in page.text("#patterns-result") and "In use: version 3" in page.text("#patterns-help")
    assert "What the last update changed: The same patterns with a newer date." in page.text("#patterns-help")
    assert page.text("#patterns-state").lower() == "up to date as far as known"
    assert "seconds left" in page.value("document.getElementById('patterns-now').title")
    app.pattern_set._clock.now += 2 * patterns.BY_HAND
    page.until("!document.getElementById('patterns-now').disabled")
    page.click("#patterns-now")
    says(page, "Looking for newer detection patterns.")
    hand_over(signed(database(3)))
    page.until("document.getElementById('patterns-result').textContent"
               ".includes('Already up to date: nothing newer than version 3')")


def test_a_file_of_somebody_else_and_a_failed_download_are_said_and_the_old_one_stays(line, started):
    page = line.page
    page.click("#patterns-now")
    says(page, "Looking for newer detection patterns.")
    hand_over(signed(database(9), STRANGER))
    page.until("document.getElementById('patterns-result').textContent.includes('the update failed')")
    said = page.text("#patterns-result")
    assert "signature is not that of FirewallMate's maker" in said and "Version 1 of" in said and "stays in use" in said
    assert page.text("#patterns-state").lower() == "last check failed"
    assert "In use: version 1" in page.text("#patterns-help")
    app.pattern_set._clock.now += 2 * patterns.BY_HAND
    page.until("!document.getElementById('patterns-now').disabled")
    page.click("#patterns-now")
    says(page, "Looking for newer detection patterns.")
    app.pattern_set.failed(app.pattern_set.job(), "offline")
    page.until("document.getElementById('patterns-result').textContent.includes('could not be reached')")
    assert "the update failed" in page.text("#patterns-result") and "stays in use" in page.text("#patterns-result")


def test_the_daily_check_is_switched_with_the_keyboard_and_says_what_it_is(line, started):
    page = line.page
    # both are real buttons, in the order of the page, and reached with Tab
    assert page.value("['patterns-now', 'patterns-daily'].every((id) => { const e = document.getElementById(id); "
                      "e.focus(); return e.tagName === 'BUTTON' && e.tabIndex === 0 && "
                      "document.activeElement === e; })")
    assert page.value("document.getElementById('patterns-result').getAttribute('role')") == "status"
    assert page.text("#patterns-daily").lower() == "daily check: on"
    assert page.value("document.getElementById('patterns-daily').getAttribute('aria-pressed')") == "true"
    page.value("document.getElementById('patterns-daily').click()")         # what Enter and Space do on a button
    says(page, "Off. A newer pattern database comes only when you press Update now.")
    page.until("document.getElementById('patterns-daily').getAttribute('aria-pressed') === 'false'")
    assert core.load_settings()["patternsDaily"] is False
    assert page.text("#patterns-daily").lower() == "daily check: off"
    assert "The daily check is off" in page.text("#patterns-help")
    app._keep_lists()
    assert started == []                            # and nothing is fetched by itself
    page.click("#patterns-daily")
    says(page, "On. A newer pattern database is looked for once a day.")
    page.until("document.getElementById('patterns-daily').getAttribute('aria-pressed') === 'true'")
    assert core.load_settings()["patternsDaily"] is True


def test_a_database_that_needs_a_newer_firewallmate_says_update_the_program(line, started):
    page = line.page
    page.click("#patterns-now")
    says(page, "Looking for newer detection patterns.")
    hand_over(signed(database(5, needs="9.9.0")))
    page.until("document.getElementById('patterns-state').textContent.toLowerCase() === 'needs a newer firewallmate'")
    said = page.text("#patterns-result")
    assert "Update FirewallMate to get it" in said and "the update failed" not in said and "Version 1 of" in said


def test_a_newer_file_that_is_out_of_date_already_is_called_that(line, started):
    page = line.page
    assert "looked for once a day" in page.text("#patterns-help")
    page.click("#patterns-now")
    says(page, "Looking for newer detection patterns.")
    hand_over(signed(database(3, made=day(NOW - 20 * 86400), expires=day(NOW - 86400))))
    page.until("document.getElementById('patterns-result').textContent.includes('so it is out of date already')")
    said = page.text("#patterns-help")
    assert "The last check brought a newer one, and that is out of date too" in said
    assert "found no newer one" not in said
    assert "looked for every two hours" in said and "once a day" not in said
