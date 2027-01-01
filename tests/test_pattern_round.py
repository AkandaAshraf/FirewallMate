"""tools/pattern_round.py: from what public sources name to a batch that waits for a signature. No test reads the
internet: the sources are played here. Keys are thrown away. The signature itself is in test_sign_patterns.py."""
import json
import re
import sys

import pytest
from pretend_patterns import KEYS, NOW, ROOT, WORKING, Clock, database, day, signed, written
from test_patterns_only import Repo

from ztmon import patterns
from ztmon.remote import Facts

sys.path.insert(0, str(ROOT / "tools"))
import pattern_round as rounds
import patterns_only as only

TODAY, DAY = day(NOW), 86400
ENTRY = {"id": "tool-example", "kind": "program", "severity": "warning", "name": "Example tool",
         "text": "A program with the name of Extool runs. Find out who started it.", "files": ["extool"]}
CISA = {"url": "https://www.cisa.gov/news-events/cybersecurity-advisories/aa27-001a", "read": TODAY}
MAKER = {"url": "https://extool.example/download", "read": TODAY}
MITRE = {"url": "https://attack.mitre.org/software/S9999/", "read": TODAY}
LOLRMM = {"url": "https://lolrmm.io/tools/extool", "read": TODAY}


def row(sources=(CISA, MAKER), why="named in a report on break-ins", **changed):
    return {"entry": {**ENTRY, **changed}, "why": why, "sources": list(sources)}


def doubts(one, here=frozenset(), common=frozenset({"notepad", "7z"}), **more):
    return " | ".join(rounds.doubts(one, patterns.read(written(database(**more))), common, here, NOW))


# ------------------------------------------------------------------------- doubts
def test_a_good_entry_raises_no_doubt():
    assert doubts(row()) == ""
    assert doubts(row([MITRE, MAKER])) == doubts(row([LOLRMM, MAKER], severity="info")) == ""
    assert doubts({**row(), "entry": {**ENTRY, "id": "tunnel-example", "files": ["extunnel"]}}) == ""   # in its place


@pytest.mark.parametrize(("sources", "said"), [
    ([], "needs 2 sources"), ([CISA], "needs 2 sources"), ([CISA, CISA], "needs 2 sources"),
    ([CISA, {**CISA, "url": "https://cisa.gov/other"}], "needs 2 sources"),
    ([MAKER, {**MAKER, "url": "https://blog.example/x"}], "none of its sources is on the list"),
    ([LOLRMM, MAKER], "a warning needs a source that says who misuses it"),
    ([CISA, {**MAKER, "read": day(NOW - 32 * DAY)}], "was not read in the last 30 days"),
    ([CISA, {**MAKER, "read": day(NOW + 3 * DAY)}], "was not read in the last 30 days"),
    ([CISA, {**MAKER, "read": "2027-02-31"}], "was not read in the last 30 days"),
    ([CISA, {**MAKER, "read": "today"}], "is not a plain https link"),
    ([CISA, {**MAKER, "url": "http://extool.example/"}], "is not a plain https link"),
    ([CISA, {**MAKER, "url": "https://extool.example/a b"}], "is not a plain https link"),
    ([CISA, MAKER, {**MAKER, "url": "https://github.com/SigmaHQ/sigma/x"}], "a licence that does not suit us"),
    ([CISA, MAKER, {**MAKER, "url": "https://lolbas-project.github.io/lolbas/x"}], "a licence that does not suit us"),
    ([CISA, {"url": MAKER["url"]}], "not a list of url and read"), ("x", "not a list of url and read")])
def test_an_entry_without_good_sources_is_doubted(sources, said):
    assert said in doubts({**row(), "sources": sources})


def test_no_address_goes_out_yet():
    address = next(entry for entry in database()["entries"] if entry["kind"] == "address")
    assert "no address goes out" in doubts({**row(), "entry": {**address, "id": "another-example"}})


def test_a_site_that_only_looks_like_a_listed_one_is_not_listed():
    for url in ("https://www.cisa.gov.example.com/a", "https://attack.mitre.org.example/x", "https://lolrmm.io.example/",
                "https://github.com/magicsword-io/LOLRMM-copy", "https://example.com/www.cisa.gov/"):
        assert rounds.source_of(url) is None, url
    assert rounds.source_of("https://github.com/magicsword-io/LOLRMM/blob/main/x").name == "LOLRMM"
    assert rounds.source_of("https://www.cisa.gov").reports and not rounds.source_of("https://lolrmm.io/x").reports


@pytest.mark.parametrize(("changed", "said"), [
    ({"files": ["agent"]}, "agent could be the name of anybody's program"),
    ({"files": ["remote-support64"]}, "could be the name of anybody's program"),
    ({"files": ["abc"]}, "abc could be the name of anybody's program"),
    ({"files": ["netscan"]}, "netscan could be the name of anybody's program: match its product or its signer"),
    ({"files": ["NetScan64".casefold()]}, "netscan64 could be the name of anybody's program"),
    ({"files": [], "starts": ["server-"]}, "server- could begin anybody's name"),
    ({"files": [], "starts": ["netscan"]}, "netscan could begin anybody's name"),
    ({"files": [], "products": ["network scanner"]}, "network scanner could be what anybody's program says it is"),
    ({"files": [], "kind": "path", "contains": ["\\remote access\\"]}, "could be anybody's folder"),
    ({"files": [], "kind": "path", "contains": ["\\remoteaccess\\client64\\"]}, "could be anybody's folder"),
    ({"files": ["anydesk"]}, "the program knows it as"), ({"files": ["extunnel"]}, "the entry tunnel-example names it"),
    ({"files": [], "products": ["teamviewer"]}, "the program knows it as"),
    ({"files": ["notepad"]}, "many people have a program named notepad"),
    ({"files": [], "starts": ["notep"]}, "many people have a program named notepad"),
    ({"files": ["on-this-one"]}, "a program on this PC is named on-this-one"),
    ({"files": [], "kind": "port", "ports": [4567]}, "4567 is in another entry already"),
    ({"files": [], "kind": "path", "contains": ["\\example-staging\\"]}, "is in another entry already"),
    ({"text": "Too short."}, "tool-example"), ({"severity": "critical"}, "tool-example"),
    ({"extra": 1}, "tool-example"), ({"id": "Bad Id"}, "")])
def test_a_name_that_could_be_anybodys_or_is_known_is_doubted(changed, said):
    entry = {k: v for k, v in {**ENTRY, **changed}.items() if v != []}
    told = doubts({**row(), "entry": entry}, here=frozenset({"on-this-one"}))
    assert told and said in told


@pytest.mark.parametrize("entry", [
    {"products": ["exmaker network scanner"]}, {"products": ["netsupport"]}, {"signers": ["exmaker pty. ltd."]},
    {"kind": "path", "contains": ["\\exwrapper-remote access\\"]}])
def test_a_program_with_a_general_file_name_can_go_in_by_what_its_file_says(entry):
    held = {k: v for k, v in {**ENTRY, "files": [], **entry}.items() if v != []}
    assert doubts({**row(), "entry": held}) == ""


@pytest.mark.parametrize("text", ["Extool runs on this PC. Find out who started it.",
                                  "Somebody can see this PC. The name says it, so find out who did."])
def test_a_text_does_not_take_a_name_for_proof(text):
    assert "takes the program for certain" in doubts(row(text=text))
    assert "takes the program for certain" in doubts(row(text=text, files=["extool"], products=["extool maker"]))
    held = {k: v for k, v in {**ENTRY, "text": text, "products": ["extool maker"]}.items() if k != "files"}
    assert doubts({**row(), "entry": held}) == ""                   # there the file itself says what it is
    for good in ("This looks like Extool. Find out who started it.", ENTRY["text"],
                 "A program with a name of Extool runs. Find out who started it."):
        assert doubts(row(text=good)) == "", good


def test_the_text_of_a_published_entry_can_change_and_a_new_general_name_cannot_come_with_it():
    old = {**ENTRY, "id": "tool-old", "files": ["client32", "nc"], "products": ["remote control"]}
    listed = {"entries": [old]}
    new = {**old, "text": "This looks like Extool. Another program can have this name too."}
    assert doubts({**row(), "entry": new}, **listed) == ""
    for more in ({"files": ["client32", "nc", "agent"]}, {"files": ["client64"]}, {"files": ["nc64", "ncs"]},
                 {"starts": ["server-"]}, {"products": ["remote control", "network scanner"]}):
        assert "anybody's" in doubts({**row(), "entry": {**new, **more}}, **listed), more
    assert "anybody's" in doubts({**row(), "entry": {**new, "id": "tool-other"}}, entries=[])     # of no use elsewhere


def test_the_text_of_a_published_entry_can_change_also_for_a_program_that_people_have():
    old = {**ENTRY, "id": "tool-old", "severity": "info", "files": ["7z"]}
    text = "This looks like Extool. Another program can have this name too."
    here = frozenset({"on-this-one", "7z"})
    assert doubts({**row(), "entry": {**old, "text": text}}, here=here, entries=[old]) == ""
    for more, said in (({"files": ["7z", "notepad"]}, "a program named notepad"),
                       ({"starts": ["on-this"]}, "named on-this-one"),
                       ({"severity": "warning"}, "a program named 7z"), ({"id": "tool-other"}, "a program named 7z")):
        there = [] if "id" in more else [old]
        assert said in doubts({**row(), "entry": {**old, "text": text, **more}}, here=here, entries=there), more
    warned = {**old, "severity": "warning"}
    assert doubts({**row(), "entry": {**warned, "text": text}}, here=here, entries=[warned]) == ""


def test_general_words_are_seen_when_they_are_written_together():
    for name in ("netscan", "remote_netscan64", "portscanner", "agentmonitor", "x", "client32", "Password-List"):
        assert rounds.ordinary(name), name
    for name in ("adfind", "nezha-agent", "lazagne", "netscanx1y", "scanq", "qscan", "fleetdeck", "meshagent"):
        assert not rounds.ordinary(name), name


def test_no_entry_of_this_repository_goes_by_a_general_word():
    """Those two are older than the rule, and without them real tools would be missed."""
    entries = rounds.sign_patterns.load(rounds.sign_patterns.FILES.source)["entries"]
    general = {name for e in entries for name in e.get("files", []) if rounds.ordinary(name) or len(name) < 4}
    general |= {start for e in entries for start in e.get("starts", []) if rounds.ordinary(start)}
    general |= {product for e in entries for product in e.get("products", []) if rounds.only_words(product)}
    assert general <= {"client32", "nc"}


def test_a_row_that_is_no_row_is_doubted():
    for bad in ({}, [], None, "x", {**row(), "more": 1}, {"entry": ENTRY}, {**row(), "entry": None}):
        assert doubts(bad), bad
    for why in ("", "short", "x" * 161, " with spaces at its ends ", "two\nlines of text", "caf\u00e9 is not plain", 7):
        assert "why it is in" in doubts(row(why=why)), why


def test_the_list_of_common_programs_is_one():
    names = rounds.common_programs()
    assert {"chrome", "notepad", "putty", "svchost"} <= names and len(names) > 300
    assert all(name == name.strip().casefold() and not name.endswith(".exe") for name in names)


def test_the_programs_of_this_pc_are_read_from_its_folders(tmp_path, monkeypatch):
    for name in ("pf/Maker/Deep/One.EXE", "pf86/Two.exe", "win/System32/Three.exe", "local/Programs/x/Four.exe",
                 "local/Temp/five.exe", "pf/readme.txt"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(b"")
    for name, folder in (("ProgramFiles", "pf"), ("ProgramFiles(x86)", "pf86"), ("SystemRoot", "win"),
                         ("LOCALAPPDATA", "local")):
        monkeypatch.setenv(name, str(tmp_path / folder))
    assert rounds.on_this_pc() == {"one", "two", "three", "four"}


# ------------------------------------------------------------------------ the sources
def test_the_catalogue_is_read_and_cleaned():
    tools = [{"Name": "Ex\x1b[31mTool\nTwo", "LastModified": "2027-01-01", "Details": {
                  "InstallationPaths": ["C:\\Program Files\\Ex\\ExTool.exe", "*/exnix", "C:\\x\\bad name?.exe"],
                  "PEMetadata": {"Filename": "exhelper.exe", "OriginalFileName": None}}},
             {"Name": "Empty", "Details": None},
             {"Name": "List", "Details": {"PEMetadata": [None, {"Filename": "extwo.EXE"}]}}]
    one, two, three = rounds.lolrmm(lambda url: json.dumps(tools).encode())
    assert one.title == "Ex [31mTool Two" and one.names == ("exhelper", "extool") and one.stamp == "2027-01-01"
    assert (two.names, three.names) == ((), ("extwo",))


def test_the_tools_of_attack_are_asked_one_by_one():
    listed = [{"name": f"tool--{'a' * 8}-1111-2222-3333-{'b' * 12}.json", "sha": "f" * 40},
              {"name": "../../x.json", "sha": "1"}, {"name": "readme.md", "sha": "2"}]
    [one] = rounds.attack(lambda url: json.dumps(listed).encode())

    def tool(**more):
        held = {"name": "ExTool", "x_mitre_platforms": ["Windows", "Linux"],
                "external_references": [{"source_name": "mitre-attack", "external_id": "S9999"}], **more}
        return rounds.attack_named(one, lambda url: json.dumps({"objects": [held]}).encode())
    assert tool().title == "S9999 ExTool" and tool().url == "https://attack.mitre.org/software/S9999/"
    assert one.stamp == "f" * 16                                        # as in the lists kept until now
    listed[0]["sha"] = "\x1b[2J" + "f" * 40                            # goes to a console
    assert rounds.attack(lambda url: json.dumps(listed).encode())[0].stamp == "[2J" + "f" * 12
    for more in ({"revoked": True}, {"x_mitre_deprecated": True}, {"x_mitre_platforms": ["Linux"]},
                 {"external_references": []},
                 {"external_references": [{"source_name": "mitre-attack", "external_id": "S1/../x"}]}):
        assert tool(**more) is None, more


def test_the_advisories_are_read():
    text = ("<rss><item><title>Ransomware &amp; more</title><link>https://www.cisa.gov/news-events/"
            "cybersecurity-advisories/aa27-001a</link><pubDate>Fri, 15 Jan 27</pubDate></item>"
            "<item><title>Else</title><link>https://www.example.com/aa27-002a</link></item></rss>")
    [one] = rounds.cisa(lambda url: text.encode())
    assert one.key == "cisa:aa27-001a" and one.stamp == "Fri, 15 Jan 27" and one.url.startswith("https://www.cisa.gov/")


def test_only_https_is_read_and_not_too_much(monkeypatch):
    class Answer:
        def __init__(self, url, data=b"x"):
            self.url, self.data = url, data

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def read(self, most):
            return self.data[:most]
    answers = {}
    monkeypatch.setattr(rounds.urllib.request, "urlopen", lambda ask, timeout: answers[ask.full_url])
    monkeypatch.setattr(rounds, "MOST_BYTES", 10)
    answers["https://a.example/"] = Answer("https://a.example/", b"fine")
    assert rounds.fetched("https://a.example/") == b"fine"
    for url, answer in (("http://a.example/", None), ("file:///c:/x", None),
                        ("https://b.example/", Answer("http://b.example/")),
                        ("https://c.example/", Answer("https://c.example/", b"x" * 11))):
        answers[url] = answer
        with pytest.raises(rounds.Refused):
            rounds.fetched(url)

    def gone(ask, timeout):
        raise OSError("no way there")
    monkeypatch.setattr(rounds.urllib.request, "urlopen", gone)
    with pytest.raises(rounds.Refused, match="no way there"):
        rounds.fetched("https://a.example/")


# ---------------------------------------------------------------------------- the desk
class Desk:
    """A repository with a signed version 1, and the folder with the notes."""

    def __init__(self, tmp_path):
        self.repo = Repo(tmp_path / "repo")
        top = self.repo.folder
        self.files = rounds.sign_patterns.Files(top / only.SOURCE, top / only.SIGNED, top / only.SHIPPED)
        self.notes, self.batch, self.said, self.tried = tmp_path / "notes", tmp_path / "batch.json", [], []

    def ready(self, *rows, out=(), **more):
        self.batch.write_text(json.dumps({"entries": list(rows), "out": list(out)}), encoding="ascii")
        self.said.clear()
        return rounds.ready(self.batch, self.notes, self.files, NOW, **{
            "here": frozenset(), "try_it": self.tried.append, "say": self.said.append, **more})

    def withdraw(self, version, why="it was too loud on honest programs"):
        rounds.withdraw(version, why, self.notes, self.files, self.repo.folder, self.tried.append, self.said.append)

    def sign(self, version):
        """What sign_patterns.py sign does after the click, with the key of the tests. Then the commit."""
        data = {**json.loads(self.files.source.read_bytes()), "version": version, "made": TODAY,
                "expires": day(NOW + 30 * DAY)}
        return self.repo.commit((self.notes / "message.txt").read_text(encoding="ascii"), {
            only.SOURCE: written(data), only.SIGNED: signed(data, WORKING), only.SHIPPED: written(data)})

    def now(self):
        return {e["id"] for e in json.loads(self.files.source.read_bytes())["entries"]}

    def state(self):
        return [path.read_bytes() for path in self.files]


@pytest.fixture
def desk(tmp_path, monkeypatch):
    monkeypatch.setattr(patterns, "KEYS", KEYS)
    return Desk(tmp_path)


def test_a_batch_is_left_for_the_signature_and_nothing_is_signed(desk):
    _, signed_before, shipped_before = desk.state()
    assert desk.ready(row(), out=[{"id": "port-example", "why": "honest programs use it too"}])
    assert "tool-example" in desk.now() and "port-example" not in desk.now()
    assert desk.state()[1:] == [signed_before, shipped_before]
    assert desk.tried == [desk.files.source.read_bytes()]           # the clean PC was asked about these very bytes
    message = (desk.notes / "message.txt").read_text(encoding="ascii")
    assert message == (f"Detection patterns: 1 new, 1 taken out\n\nnew tool-example: {row()['why']}\n"
                       f"- {CISA['url']} (read {TODAY})\n- {MAKER['url']} (read {TODAY})\n\n"
                       "out port-example: honest programs use it too\n")
    text = "\n".join(desk.said)
    assert "Example tool" in text and "READY for the signature: 1 new, 1 taken out" in text
    assert re.search(r"After it: 4 of 400 entries, \d of 256 KiB", text)


def test_the_doubtful_are_left_out_and_the_rest_goes_on(desk):
    assert desk.ready(row(), row(id="tool-agent", files=["agent"]), row([CISA], id="tool-other", files=["othertool"]))
    assert desk.now() - {e["id"] for e in database()["entries"]} == {"tool-example"}
    text = "\n".join(desk.said)
    assert "LEFT OUT tool-agent: agent could be" in text and "LEFT OUT tool-other: it needs 2 sources" in text
    assert "tool-agent" not in (desk.notes / "message.txt").read_text(encoding="ascii")


def test_a_day_without_good_patterns_has_no_update(desk):
    before = desk.state()
    for rows in ((), (row([CISA]),), (row(files=["agent"]), row(id="x", files=["server"]))):
        assert desk.ready(*rows) is False
    assert "no update today" in desk.said[-1]
    assert desk.state() == before and not desk.tried and not (desk.notes / "message.txt").exists()


def test_the_same_thing_twice_is_left_out(desk):
    assert desk.ready(row(), row(), row(id="tool-twin"))
    assert len(desk.now()) == len(database()["entries"]) + 1
    text = "\n".join(desk.said)
    assert "in this batch twice" in text and "LEFT OUT tool-twin: extool: the entry tool-example names it" in text
    desk.sign(2)
    assert desk.ready(row()) is False and "it is there already, just so" in "\n".join(desk.said)


def test_what_the_clean_pc_refuses_is_not_written(desk):
    before = desk.state()

    def alarm(payload):
        raise rounds.Refused("the tests of the database failed")
    with pytest.raises(rounds.Refused, match="tests of the database failed"):
        desk.ready(row(), try_it=alarm)
    assert desk.state() == before and not desk.notes.exists()


def test_changes_that_nobody_signed_are_not_built_on(desk):
    assert desk.ready(row())
    for call in (lambda: desk.ready(row(id="tool-two", files=["twotool"])), lambda: desk.withdraw(1)):
        with pytest.raises(rounds.Refused, match="holds changes that were not signed"):
            call()
    desk.files.signed.unlink()
    with pytest.raises(rounds.Refused, match="nothing was signed yet"):
        desk.ready(row())


def test_a_batch_of_the_wrong_form_is_refused(desk):
    for text in ("", "[]", "{", '{"entries": {}}', '{"entries": [], "more": []}', '{"entries": "x"}'):
        desk.batch.write_text(text, encoding="ascii")
        with pytest.raises(rounds.Refused):
            rounds.ready(desk.batch, desk.notes, desk.files, NOW, frozenset(), desk.tried.append, desk.said.append)
    for out in ({"id": "nobody", "why": "it is not there at all"}, {"id": "port-example", "why": "short"},
                {"id": "port-example"}, "port-example"):
        with pytest.raises(rounds.Refused, match="is not an entry that is there"):
            desk.ready(out=[out])


def test_too_many_are_refused_before_anybody_signs(desk, monkeypatch):
    before = desk.state()
    monkeypatch.setattr(patterns, "MAX_ENTRIES", len(database()["entries"]))
    with pytest.raises(rounds.Refused, match="the program would not take it"):
        desk.ready(row())
    assert desk.state() == before


def test_a_whole_round_and_the_way_back(desk, tmp_path):
    """New patterns, signed, looked at as GitHub does, taken by a PC. Then the patterns of before under a new number:
    the PC takes them too, and what was too loud is gone."""
    first = desk.repo.first
    came = tmp_path / "came.json"
    came.write_bytes(written(database(1)))
    pc = patterns.Patterns(keys=KEYS, clock=Clock(NOW + 60), came_with=came)

    def finds():
        return [r["id"] for r in pc.found([(1, "c:\\x\\extool.exe", Facts())], {})["rows"]]

    assert desk.ready(row())
    second = desk.sign(2)
    assert only.why_not(first, second, desk.repo.folder) == ""
    assert only.check(first, second, desk.repo.folder)[0].endswith("version 2, 1 new or changed, 0 taken out")
    assert "to version 2 of" in pc.take(desk.files.signed.read_bytes())
    assert finds() == ["tool-example"]
    two = desk.files.signed.read_bytes()

    desk.withdraw(1)
    assert "tool-example" not in desk.now() and desk.files.signed.read_bytes() == two       # signed by nobody yet
    message = (desk.notes / "message.txt").read_text(encoding="ascii")
    assert message == ("Detection patterns: those of version 1 again\n\n"
                       "back to version 1: it was too loud on honest programs\n")
    third = desk.sign(3)
    assert only.check(second, third, desk.repo.folder)[0].endswith("version 3, the patterns of version 1 again")
    assert "to version 3 of" in pc.take(desk.files.signed.read_bytes())
    assert finds() == []
    with pytest.raises(patterns.PatternError, match="it is older"):         # the withdrawn one is offered again
        pc.take(two)
    assert finds() == []


def test_a_way_back_that_leads_nowhere_is_refused(desk):
    assert desk.ready(row())
    desk.sign(2)
    before = desk.state()
    for version, why, said in ((2, "it was too loud", "is not before the one in use"),
                               (0, "it was too loud", "no version 0"),
                               (1, "short", "--why"), (1, "two\nlines of text", "--why")):
        with pytest.raises(rounds.Refused, match=said):
            desk.withdraw(version, why)
    desk.withdraw(1)
    desk.sign(3)
    with pytest.raises(rounds.Refused, match="has the same patterns"):
        desk.withdraw(1)
    assert desk.state() != before


# ----------------------------------------------------------------------------- collect
def found(key, stamp="1", names=("extool",)):
    return rounds.Found(key, stamp, "Example", names, "https://example.com/")


def collected(desk, monkeypatch, *rows, **more):
    monkeypatch.setattr(rounds.sign_patterns, "FILES", desk.files)
    desk.said.clear()
    return rounds.collect(desk.notes, {"Example": lambda: list(rows)}, say=desk.said.append, **more)


def test_collect_shows_what_is_new_and_leaves_out_the_rest(desk, monkeypatch):
    got = collected(desk, monkeypatch, found("a"), found("b", names=("anydesk",)), found("c", names=("extunnel", "zz")),
                    found("d", names=("agent", "chrome", "abc")), found("e", names=()),
                    found("f", names=("agent", "exother")), found("g", names=("netscan", "agent")))
    assert [(one.key, one.names) for one in got] == [("a", ("extool",)), ("e", ()), ("f", ("exother",)), ("g", ())]
    assert "7 entries: 4 new, 2 known, 1 ordinary, 0 looked at" in desk.said[0]
    # a tool with nothing but a general name is not hidden: it can go in by its product or signer
    assert "names no file" in desk.said[2] and "needs its product or signer" in desk.said[4]


def test_what_was_looked_at_comes_again_only_when_its_source_changes(desk, monkeypatch):
    rounds.looked(desk.notes, ["a"], "one source only", {"a": "1", "b": "1"})
    assert [one.key for one in collected(desk, monkeypatch, found("a"), found("b"))] == ["b"]
    assert [one.key for one in collected(desk, monkeypatch, found("a", "2"), found("b"))] == ["a", "b"]
    assert json.loads((desk.notes / "looked-at.json").read_text(encoding="utf-8"))["a"]["why"] == "one source only"
    with pytest.raises(rounds.Refused, match="no source names c now"):
        rounds.looked(desk.notes, ["c"], "whatever", {"a": "1"})


def test_a_source_that_fails_does_not_stop_the_others(desk, monkeypatch):
    monkeypatch.setattr(rounds.sign_patterns, "FILES", desk.files)

    def broken():
        raise KeyError("Name")
    got = rounds.collect(desk.notes, {"Broken": broken, "Example": lambda: [found("a")]}, say=desk.said.append)
    assert [one.key for one in got] == ["a"] and "Broken: not read today" in desk.said[0]


def test_a_tool_of_attack_that_is_not_for_windows_is_asked_about_once(desk, monkeypatch):
    asked = []

    def named(one):
        asked.append(one.key)
        if one.key == "attack:c":
            raise rounds.Refused("no answer")
        return one if one.key == "attack:a" else None
    rows = [found(f"attack:{name}", names=()) for name in "abc"]
    for _ in range(2):
        assert [one.key for one in collected(desk, monkeypatch, *rows, named=named)] == ["attack:a"]
    assert asked == ["attack:a", "attack:b", "attack:c", "attack:a", "attack:c"]


def test_damaged_notes_are_said_and_not_written_over(desk, monkeypatch):
    desk.notes.mkdir()
    for text in ("{", "[]"):
        (desk.notes / "looked-at.json").write_text(text, encoding="utf-8")
        with pytest.raises(rounds.Refused, match=r"looked-at\.json"):
            collected(desk, monkeypatch, found("a"))
        assert (desk.notes / "looked-at.json").read_text(encoding="utf-8") == text


def test_the_commands(desk, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(rounds.sign_patterns, "FILES", desk.files)
    monkeypatch.setattr(rounds, "FEEDS", {"Example": lambda: [found("a")]})
    folder = ["--folder", str(desk.notes)]
    assert rounds.main([*folder, "collect"]) == 0 and "  a | 1 | Example" in capsys.readouterr().out
    assert rounds.main([*folder, "looked", "a", "--why", "left out: one source"]) == 0
    assert rounds.main([*folder, "collect"]) == 0 and "  a |" not in capsys.readouterr().out
    assert rounds.main([*folder, "ready", str(tmp_path / "missing.json")]) == 1
    assert "Not done:" in capsys.readouterr().err
    assert rounds.main([*folder, "withdraw", "7", "--why", "it was too loud"]) == 1
    assert "is not before the one in use" in capsys.readouterr().err
