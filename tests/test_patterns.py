"""The pattern database: what a file must be to be taken, in which order it is checked, and that an
older, a broken or a stranger's file changes nothing. Keys and files are made here; nothing goes online."""
import json
import threading
import time

import pytest
from pretend_patterns import (
    ENTRIES,
    KEYS,
    NEXT,
    NOW,
    RESERVE,
    STRANGER,
    TEXT,
    WORKING,
    Clock,
    after,
    came_with,
    database,
    day,
    signed,
    tool,
    written,
)
from test_limits_kept import held_by_another, windows

from ztmon import core, ed25519, lists, patterns, remote, threat
from ztmon.remote import Facts

PUBLIC = patterns.usable_keys(KEYS)


def cleared():
    for name in ("patterns.signed", "patterns-state.json", "patterns.signed.tmp"):
        (core.DATA / name).unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def no_files():
    cleared()


@pytest.fixture
def held(tmp_path):
    """The patterns of a PC whose program came with version 1, at a time of its own."""
    clock = Clock()
    held = patterns.Patterns(keys=KEYS, clock=clock, came_with=came_with(tmp_path))
    held.clock, held.folder = clock, tmp_path
    return held


def again(held, daily: bool = True) -> patterns.Patterns:
    """The same PC after a restart."""
    new = patterns.Patterns(lambda: daily, KEYS, held.clock, held.folder / "came-with.json")
    new.clock, new.folder = held.clock, held.folder
    return new


def refused(held, data: bytes) -> patterns.PatternError:
    before = (held.database, held.downloaded, held._floor)
    with pytest.raises(patterns.PatternError) as told:
        held.take(data)
    assert (held.database, held.downloaded, held._floor) == before      # nothing has changed
    return told.value


def one(**changed) -> dict:
    """A database with one entry, the first of ENTRIES with something changed."""
    return database(entries=[{**ENTRIES[0], **changed}])


def without(row: dict, field: str) -> dict:
    return {k: v for k, v in row.items() if k != field}


# ------------------------------------------------------------------ the form
def test_a_good_file_is_read():
    found = patterns.read(written(database()))
    assert (found.version, found.epoch, len(found.entries)) == (2, 0, 4)
    assert found.entries[0].files == ("extunnel",) and found.entries[1].ports == (4567,)
    assert [str(n) for n in found.entries[2].networks] == ["20.9.9.0/24", "2a00:9999:1::/48"]
    assert found.made == NOW - NOW % 86400 - 86400 and found.expires_on == day(NOW + 30 * 86400)


@pytest.mark.parametrize("data", [
    without(database(), "expires"), without(database(), "epoch"), without(database(), "needs"),     # a field too few
    {**database(), "note": "x"}, {**database(), "trusted": ["svchost"]},                            # one too many
    database(what="firewallmate-lists"), database(format="1"), database(format=0), database(version=0),
    database(version=2**31), database(version=True), database(version="2"), database(version=2.0),
    database(epoch=-1), database(epoch=1001), database(needs="2"), database(needs="2.0.0 "), database(needs=None),
    database(made="2027-13-01"), database(made="27-01-01"), database(made=1_800_000_000),
    database(expires=day(NOW - 86400)), database(expires=day(NOW - 5 * 86400)),            # not after it was made
    database(expires=day(NOW + 500 * 86400)),                                               # as good as never
    database(entries={}), database(entries=[[]]), database(entries=["svchost"]), database(entries=None),
    database(entries=[ENTRIES[0], ENTRIES[0]]),                                             # one name twice
    [database()], "text", 7, None,
], ids=lambda d: json.dumps(d)[:60])
def test_what_is_not_exactly_the_form_is_refused(data):
    with pytest.raises(patterns.PatternError):
        patterns.read(written(data))


@pytest.mark.parametrize("changed", [
    {"id": "Tunnel"}, {"id": "a"}, {"id": "x" * 41}, {"id": 7}, {"id": "tunnel example"},
    {"kind": "regex"}, {"kind": "trust"}, {"kind": "allow"}, {"kind": None},
    {"severity": "critical"}, {"severity": "safe"}, {"severity": "trusted"}, {"severity": "none"}, {"severity": 2},
    {"name": ""}, {"name": " x"}, {"name": "x" * 41}, {"name": "<b>bold</b>"}, {"name": "x{0}"}, {"name": 7},
    {"text": ""}, {"text": "short"}, {"text": "x" * 301}, {"text": TEXT + " <script>"}, {"text": TEXT + " %s"},
    {"text": TEXT + " {name}"}, {"text": TEXT + "\nNext line"}, {"text": TEXT + " \u202e"}, {"text": TEXT + " é"},
    {"text": TEXT + " Call 0800 123456 now."}, {"text": TEXT + " Call 0 800 12 34 56 7."},
    {"text": TEXT + " See www.example.org"}, {"text": TEXT + " See example.com"}, {"text": TEXT + " See http"},
    {"text": TEXT + " At 203.0.113.99"}, {"text": TEXT + " $(calc)"}, {"text": TEXT + " `calc`"},
    {"files": ["a"]}, {"files": ["Extunnel"]}, {"files": ["ex*"]}, {"files": ["ex.*"]}, {"files": [".*"]},
    {"files": ["..\\x"]}, {"files": ["a/b"]}, {"files": [7]}, {"files": "extunnel"}, {"files": ["abc"] * 2},
    {"files": [f"name{n}" for n in range(9)]}, {"files": [["extunnel"]]}, {"files": ["extunnel "]},
    {"starts": ["ext"]}, {"starts": ["extu"]}, {"starts": ["?????"]}, {"signers": ["ltd"]}, {"products": ["exam"]},
    {"files": [], "starts": [], "signers": [], "products": []},                 # names nothing
    {"ports": [4567]}, {"networks": ["20.9.9.0/24"]}, {"contains": ["\\example-staging\\"]},    # of another kind
    {"action": "block"}, {"trust": True}, {"disable": "remote-tool"}, {"lower": "anydesk"}, {"regex": ".*"},
], ids=lambda d: json.dumps(d)[:50])
def test_an_entry_that_is_not_exactly_the_form_is_refused(changed):
    with pytest.raises(patterns.PatternError):
        patterns.read(written(one(**changed)))


def test_an_entry_of_which_only_the_necessary_is_there_is_read():
    for field in ("files", "starts", "signers", "products"):
        row = {k: v for k, v in ENTRIES[0].items() if k not in ("files", "starts", "signers", "products") or k == field}
        assert len(patterns.read(written(database(entries=[row]))).entries) == 1


@pytest.mark.parametrize("row", [
    {**ENTRIES[1], "ports": []}, {**ENTRIES[1], "ports": [0]}, {**ENTRIES[1], "ports": [49152]},
    {**ENTRIES[1], "ports": [65536]}, {**ENTRIES[1], "ports": ["4567"]}, {**ENTRIES[1], "ports": [True]},
    {**ENTRIES[1], "ports": [4567, 4567]}, {**ENTRIES[1], "ports": list(range(1000, 1009))},
    {**ENTRIES[1], "ports": [443]}, {**ENTRIES[1], "ports": [80]}, {**ENTRIES[1], "ports": [53]},
    {**ENTRIES[1], "ports": "all"}, {**ENTRIES[1], "ports": [[1, 65535]]}, without(ENTRIES[1], "ports"),
    {**ENTRIES[2], "networks": []}, {**ENTRIES[2], "networks": ["0.0.0.0/0"]}, {**ENTRIES[2], "networks": ["::/0"]},
    {**ENTRIES[2], "networks": ["20.0.0.0/8"]}, {**ENTRIES[2], "networks": ["20.9.0.0/23"]},
    {**ENTRIES[2], "networks": ["2a00:9999::/47"]}, {**ENTRIES[2], "networks": ["192.168.1.0/24"]},
    {**ENTRIES[2], "networks": ["10.0.0.1/32"]}, {**ENTRIES[2], "networks": ["127.0.0.1/32"]},
    {**ENTRIES[2], "networks": ["8.8.8.8/32"]}, {**ENTRIES[2], "networks": ["1.1.1.0/24"]},
    {**ENTRIES[2], "networks": ["20.9.9.1/24"]}, {**ENTRIES[2], "networks": ["20.9.9.0"]},
    {**ENTRIES[2], "networks": ["example.org"]}, {**ENTRIES[2], "networks": [7]},
    {**ENTRIES[2], "networks": ["20.9.9.0/24", "20.9.9.0/24"]},
    {**ENTRIES[3], "contains": []}, {**ENTRIES[3], "contains": ["\\"]}, {**ENTRIES[3], "contains": ["\\users\\"]},
    {**ENTRIES[3], "contains": ["c:\\"]}, {**ENTRIES[3], "contains": ["example-staging"]},
    {**ENTRIES[3], "contains": ["\\Example-Staging\\"]}, {**ENTRIES[3], "contains": ["\\\\\\\\\\\\\\\\\\\\\\\\"]},
    {**ENTRIES[3], "contains": ["\\example*staging\\"]}, {**ENTRIES[3], "contains": ["..\\..\\..\\windows\\"]},
], ids=lambda d: json.dumps(d)[-60:])
def test_ports_networks_and_folders_that_are_too_wide_or_wrong_are_refused(row):
    with pytest.raises(patterns.PatternError):
        patterns.read(written(database(entries=[row])))


@pytest.mark.parametrize("changed", [
    {"files": ["svchost"]}, {"files": ["explorer"]}, {"files": ["chrome"]}, {"files": ["msedge"]},
    {"files": ["python"]}, {"files": ["system"]}, {"starts": ["svcho"]}, {"starts": ["msedg"]},
    {"signers": ["microsoft windows"]}, {"signers": ["microsoft corporation"]}, {"signers": ["google llc"]},
    {"products": ["microsoft"]}, {"products": ["google chrome"]}, {"products": ["firefox"]},
])
def test_a_database_that_names_what_every_pc_has_is_refused_whole(changed):
    row = {k: v for k, v in ENTRIES[0].items() if k not in ("files", "starts", "signers", "products")}
    with pytest.raises(patterns.PatternError) as told:
        patterns.read(written(database(entries=[ENTRIES[1], {**row, **changed}])))
    assert told.value.kind == "wide" and "every PC has" in str(told.value)


@pytest.mark.parametrize("folder", ["\\windows\\system32\\", "c:\\program files\\", "\\appdata\\local\\",
                                    "\\appdata\\roaming\\", "c:\\users\\someone\\", "\\users\\someone\\downloads\\",
                                    "\\program files (x86)\\", "c:\\programdata\\", "\\users\\public\\",
                                    "\\users\\someone\\desktop\\", "\\windowsapps\\ms"])
def test_a_folder_that_ordinary_programs_run_from_is_refused(folder):
    with pytest.raises(patterns.PatternError) as told:
        patterns.read(written(database(entries=[{**ENTRIES[3], "contains": [folder]}])))
    assert told.value.kind == "wide"


@pytest.mark.parametrize("raw", [
    b"", b"{}", b"[]", b"null", b"{", b'{"what": "firewallmate-patterns", "what": "firewallmate-patterns"}',
    written(database()).replace(b'"version": 2', b'"version": 2, "version": 3'),            # a field twice
    written(database()).replace(b'"version": 2', b'"version": 2e0'),
    written(database()).replace(b'"version": 2', b'"version": NaN'),
    written(database()).replace(b'"version": 2', b'"version": Infinity'),
    written(database()).replace(b'"version": 2', b'"version": ' + b"9" * 5000),
    written(database()).replace(b"\n", b"\r\n"), written(database()) + b"\x00", b"\xef\xbb\xbf" + written(database()),
    written(database()).replace(b"Example Tunnel", "Exämple Tunnel".encode()),
    written(database()).replace(b"Example Tunnel", b"Example\tTunnel"),
    b"[" * 100_000, b'{"entries": ' + b"[" * 100_000,
])
def test_bytes_that_are_no_database_are_refused_and_nothing_breaks(raw):
    with pytest.raises(patterns.PatternError):
        patterns.read(raw)


def test_no_text_of_a_database_can_be_anything_but_plain_text():
    """Whatever is in a database that was read: none of it is a pattern language, a path to another
    place, a link, a format or markup. So nothing of it needs to be run or opened to be used."""
    found = patterns.read(written(database()))
    for entry in found.entries:
        texts = [entry.id, entry.name, entry.text, *entry.files, *entry.starts, *entry.signers, *entry.products,
                 *entry.contains]
        for text in texts:
            assert not set(text) & set("<>&\"`{}%*?[]^|=#@~!\n\r\t"), text
            assert text.isascii() and text.isprintable() and "://" not in text and ".." not in text


def test_the_program_holds_nothing_that_runs_or_opens_what_a_database_says():
    source = (core.ROOT / "ztmon" / "patterns.py").read_text(encoding="utf-8")
    for word in ("eval(", "exec(", "compile(e", "__import__", "importlib", "subprocess", "os.system", "pickle",
                 "urllib", "socket", ".format(", "% entry", "re.search(entry", "re.match(entry", "re.fullmatch(entry",
                 "fnmatch", "glob"):
        assert word not in source, word
    # the one place that opens files opens its own two, by names that are fixed
    assert source.count("statefile.opened(") == 3 and source.count("open(") == source.count("read_text") == 0


# ------------------------------------------------------- what the program knows
def test_a_port_that_the_program_names_itself_stays_the_programs(held):
    row = {**ENTRIES[1], "severity": "info", "name": "Harmless", "ports": [3389, 445, 4567]}
    found = patterns.read(written(database(entries=[row])))
    assert found.entries[0].ports == (4567,) and found.known == (445, 3389)
    only = patterns.read(written(database(entries=[{**row, "ports": [3389]}, ENTRIES[0]])))
    assert [e.id for e in only.entries] == ["tunnel-example"] and only.known == (3389,)
    assert threat.SENSITIVE_PORTS[3389] == "RDP" and 3389 in threat.CONTROL_PORTS


def test_reading_a_database_changes_nothing_of_the_program(held):
    before = (dict(threat.SENSITIVE_PORTS), threat.CONTROL_PORTS, threat._CONTROL_PROGRAMS, remote.TOOLS,
              dict(threat.SEVERITY_RANK), lists.SOURCES, threat.Detector.RULES)
    held.take(signed(database(entries=[*ENTRIES, {**ENTRIES[1], "id": "port-two", "ports": [3389, 22, 5900]}])))
    assert before == (dict(threat.SENSITIVE_PORTS), threat.CONTROL_PORTS, threat._CONTROL_PROGRAMS, remote.TOOLS,
                      dict(threat.SEVERITY_RANK), lists.SOURCES, threat.Detector.RULES)


# ------------------------------------------------------------- the signature
def test_a_signed_file_is_taken_and_kept_byte_for_byte(held):
    data = signed(database())
    assert held.take(data) == f"Updated from version 1 of {day(NOW - 86400)} to version 2 of {day(NOW - 86400)}."
    assert held.database.version == 2 and held.downloaded and held.kept.read_bytes() == data


def test_the_signature_is_checked_before_anything_is_read(held, monkeypatch):
    def never(*a, **k):
        raise AssertionError("bytes that nobody signed were read")
    monkeypatch.setattr(patterns.json, "loads", never)
    monkeypatch.setattr(patterns, "read", never)
    good = signed(database())
    for data in (good.replace(b'"version": 2', b'"version": 3'), signed(database(), STRANGER),
                 good[:-2], good + b" ", signed(database(), prefix=b"another purpose\n")):
        assert refused(held, data).kind == "signature"


def test_signed_rubbish_is_still_rubbish(held):
    assert refused(held, signed(b"{not json")).kind == "form"
    assert refused(held, signed({**database(), "extra": 1})).kind == "form"


@pytest.mark.parametrize("spoil", [
    lambda d: d[1:], lambda d: b"firewallmate-patterns signed 2\n" + d.split(b"\n", 1)[1],
    lambda d: d.replace(b"\n\n", b"\n", 1), lambda d: d.replace(b"key ", b"KEY ", 1),
    lambda d: d.replace(b"\n", b"\r\n"), lambda d: d.split(b"\n\n", 1)[1],
    lambda d: patterns.FIRST_LINE + b"\n" + d.split(b"\n\n", 1)[1],                          # no signature at all
    lambda d: patterns.FIRST_LINE + d.split(b"\n", 2)[1] * 0 + b"key 00 00\n\n" + d.split(b"\n\n", 1)[1],
    lambda d: patterns.FIRST_LINE + (d.split(b"\n")[1] + b"\n") * 5 + b"\n" + d.split(b"\n\n", 1)[1],    # too many
    lambda d: d + b"x" * patterns.MAX_BYTES,
    lambda d: b"", lambda d: "text",
])
def test_a_file_that_does_not_begin_as_it_must_is_refused(held, spoil):
    assert refused(held, spoil(signed(database()))).kind in ("form", "signature")


def test_a_signature_made_for_another_purpose_does_not_fit(held):
    # the bytes that are signed begin with what the signature is for
    payload = written(database())
    line = f"key {patterns.key_id(PUBLIC[0])} {tool.sign(WORKING, payload).hex()}\n".encode()
    assert refused(held, patterns.FIRST_LINE + line + b"\n" + payload).kind == "signature"
    assert ed25519.verify(PUBLIC[0], payload, tool.sign(WORKING, payload))


def test_the_reserve_key_signs_no_database(held):
    for epoch in (0, 1, 2):
        assert refused(held, signed(database(2, epoch=epoch), RESERVE)).kind == "signature"
    # not even if it puts itself in: what comes of that is an ordinary working key of a later epoch
    assert refused(held, signed(database(2), RESERVE, 1)).kind == "signature"


def test_each_signature_is_for_one_purpose(held):
    """What one key signed for one thing is worth nothing as the other, whoever puts it there."""
    public, payload = tool.public_of(NEXT), written(database(2, epoch=1))
    good = tool.switch_line(RESERVE, 1, public)
    end = signed(database(2, epoch=1), NEXT).split(b"\n", 1)[1]
    assert "Updated" in held.take(patterns.FIRST_LINE + good.encode() + b"\n" + end)
    message = f"1 {public.hex()}\n".encode()
    for wrong in (tool.sign(RESERVE, patterns.SIGNED_AS + message), tool.sign(RESERVE, message),
                  tool.sign(RESERVE, b"firewallmate-patterns new key 2\n" + message),
                  tool.sign(WORKING, patterns.SWITCH_AS + message), tool.sign(NEXT, patterns.SWITCH_AS + message)):
        line = f"switch 1 {public.hex()} {wrong.hex()}\n".encode()
        assert refused(held, patterns.FIRST_LINE + line + end).kind == "signature"
    for prefix in (patterns.SWITCH_AS, b"", b"firewallmate-patterns signature 2\n"):
        assert refused(held, signed(database(3), prefix=prefix)).kind == "signature"
        assert refused(held, signed(database(3, epoch=1), NEXT, 1, prefix=prefix)).kind == "signature"
    assert patterns.switch_message(1, public) == b"firewallmate-patterns new key 1\n" + message
    assert payload not in patterns.switch_message(1, public)


@pytest.mark.parametrize("spoil", [
    lambda line: line.replace(b"switch 1 ", b"switch 2 "),                      # another epoch than was signed
    lambda line: line.replace(b"switch 1 ", b"switch 01 "), lambda line: line.replace(b"switch 1 ", b"switch 0 "),
    lambda line: line.replace(b"switch", b"Switch"), lambda line: line.upper(), lambda line: line[:-1],
    lambda line: line + b"\n" + line, lambda line: line[:9] + b"00" * 32 + line[73:],
    lambda line: line[:9] + tool.public_of(STRANGER).hex().encode() + line[73:],
])
def test_a_spoiled_switch_puts_no_key_in(held, spoil):
    first, line, rest = after(2).split(b"\n", 2)
    assert refused(held, first + b"\n" + spoil(line) + b"\n" + rest).kind in ("form", "signature")
    assert "Updated" in held.take(first + b"\n" + line + b"\n" + rest)


def test_without_a_key_nothing_is_taken_and_nothing_is_asked(tmp_path):
    held = patterns.Patterns(keys=(), clock=Clock(), came_with=came_with(tmp_path))
    assert not held.set_up and not held.due() and not held.begin() and not held.begin(by_hand=True)
    assert held.job() is None and held.view()["setUp"] is False
    with pytest.raises(patterns.PatternError):
        held.take(signed(database()))
    assert held.database.version == 1 and not held.kept.exists()        # what came with the program is in use


def test_the_program_has_two_good_keys_and_none_that_the_tests_know(tmp_path):
    ours = patterns.usable_keys()
    assert len(ours) == len(patterns.KEYS) == 2                         # never without a reserve
    # A wrong digit in the reserve key would show on the day it is needed, and not before. These two change
    # only after `replace` or `paper` of tools/sign_patterns.py.
    assert [patterns.key_id(k) for k in ours] == ["7b8a58da2c14957c", "7d99ad1835564e0f"]
    assert not {k.hex() for k in ours} & {*KEYS, tool.public_of(STRANGER).hex()}
    held = patterns.Patterns(clock=Clock(), came_with=came_with(tmp_path))
    assert held.set_up and refused(held, signed(database(2))).kind == "signature"


@pytest.mark.parametrize("keys", [("zz",), ("00" * 32,), ("01" + "00" * 31,), ("ab" * 31,), (7,), (KEYS[0][:-2],)])
def test_what_is_no_key_counts_as_none(keys):
    assert patterns.usable_keys(keys) == ()
    assert patterns.usable_keys((*keys, KEYS[1])) == ()             # the reserve key never moves up to the first place
    assert patterns.usable_keys((KEYS[0], *keys)) == PUBLIC[:1] == patterns.usable_keys((KEYS[0], KEYS[0], KEYS[1]))
    assert patterns.usable_keys((KEYS[0], KEYS[1], tool.public_of(STRANGER).hex())) == PUBLIC     # two, no more


# ------------------------------------------------------------- only upwards
def test_the_same_version_is_up_to_date_and_an_older_one_is_refused(held):
    held.take(signed(database(5)))
    assert held.take(signed(database(5))) == (
        f"Already up to date: nothing newer than version 5 of {day(NOW - 86400)} was offered.")
    assert "other content" in str(refused(held, signed(database(5, entries=[]))))
    for old in (4, 2, 1):
        told = refused(held, signed(database(old)))
        assert told.kind == "old" and f"version {old}" in str(told) and "version 5" in str(told)


def test_what_came_with_the_program_counts_too(tmp_path):
    held = patterns.Patterns(keys=KEYS, clock=Clock(), came_with=came_with(tmp_path, 7))
    assert refused(held, signed(database(6))).kind == "old"
    assert held.take(signed(database(7))).startswith("Already up to date")
    assert not held.kept.exists() and not held.downloaded
    assert "from version 7" in held.take(signed(database(8)))


def test_an_update_says_what_it_changed_also_after_a_restart(held):
    first = database(5)["entries"]
    new = [{**first[0], "severity": "info"}, first[1],
           {**first[0], "id": "tool-new", "name": "Something new", "files": ["some-new"]}]
    held.take(signed(database(5)))
    held.take(signed(database(6, entries=new)))
    said = "New: Something new; Changed: Example Tunnel; Taken out: Example network, Example folder"
    assert held.view()["changed"] == said
    held.begin(True)
    held.failed(held.job(), "offline")                  # a check that fails takes nothing away
    assert held.view()["changed"] == again(held).view()["changed"] == said
    held.take(signed(database(7, entries=new)))
    assert held.view()["changed"] == "The same patterns with a newer date"
    held.clock.now += 2 * patterns.BY_HAND
    assert held.begin(True) and held.job()              # from here on the notes on the disk are about version 7
    assert again(held).view()["changed"] != ""
    held.kept.write_bytes(signed(database(8)))
    now = again(held)
    assert (now.database.version, now.view()["changed"]) == (8, "")     # nobody knows what this one changed
    held.kept.unlink()
    assert again(held).view()["changed"] == ""


def test_a_large_update_is_told_in_a_short_line():
    def tool(n, name):
        return {**ENTRIES[0], "id": f"tool-{n}", "name": name, "files": [f"some-tool-{n}"]}
    many = [tool(n, f"Tool {n}") for n in range(400)]
    new = patterns.read(written(database(2, entries=many)))
    assert patterns.differs(patterns.EMPTY, new) == "New: Tool 0, Tool 1, Tool 2, Tool 3, Tool 4, Tool 5 and 394 more"
    longest = [tool(n, f"Tool {n:03} {'x' * 31}") for n in range(60)]
    was, now = (patterns.read(written(database(2, entries=rows))) for rows in (
        longest[:40], [{**row, "severity": "info"} for row in longest[20:40]] + longest[40:]))
    assert len(patterns.differs(was, now)) < 900        # what is kept of it from run to run


def test_no_way_back_after_a_restart(held):
    held.take(signed(database(5)))
    held._save()
    new = again(held)
    assert new.database.version == 5 and new.downloaded
    assert refused(new, signed(database(4))).kind == "old"
    assert new.take(signed(database(5))).startswith("Already")


def test_no_way_back_when_the_kept_file_was_deleted_or_damaged(held):
    data = signed(database(5))
    held.take(data)
    held._save()
    for spoil in (held.kept.unlink, lambda: held.kept.write_bytes(data[:-9]),
                  lambda: held.kept.write_bytes(signed(database(3))),          # an older one, really signed
                  lambda: held.kept.write_bytes(b"\x00" * 10)):
        held.kept.write_bytes(data)
        spoil()
        new = again(held)
        assert new.database.version == 1 and not new.downloaded                 # what came with the program
        view = new.view()
        assert view["gone"] is True and view["remembered"] == 5
        assert refused(new, signed(database(4))).kind == "old"
        # the same number may come once more, because the file with it is not there any more
        assert "to version 5" in new.take(data) and new.view()["gone"] is False


def by_hand(held, data: bytes) -> str:
    """The owner presses Update now, and this is what comes."""
    assert held.begin(by_hand=True)
    run = held.job()
    held.part(run, data.decode("ascii"))
    return held.done(run, len(data))


@windows
@pytest.mark.parametrize("daily", [True, False])
def test_an_update_by_hand_stays_although_the_state_could_not_be_read_at_the_start(held, daily):
    held.take(signed(database(3)))
    held._save()
    with held_by_another(held.state):
        new = again(held, daily)
        assert new.readable is False and new.database.version == 3
    assert by_hand(new, signed(database(4))).startswith("Updated from version 3")
    for _ in range(3):
        new.due()                                       # every half minute
        assert new.database.version == 4 and new.view()["kind"] == "updated"
    assert again(new).database.version == 4 and json.loads(new.state.read_text(encoding="utf-8"))["highest"] == 4


@windows
@pytest.mark.parametrize("daily", [True, False])
def test_nothing_newer_is_taken_while_the_state_cannot_be_read(held, daily):
    held.take(signed(database(3)))
    held._save()
    files = held.state.read_bytes(), held.kept.read_bytes()
    with held_by_another(held.state):
        new = again(held, daily)
        for _ in range(3):
            assert not new.begin(by_hand=True) and not new.due() and not new.begin()
        assert new.view()["running"] is False and new.job() is None
        told = refused(new, signed(database(4)))        # nor when a file comes all the same
        assert told.kind == "disk" and "could not be kept" in str(told) and "another program" in str(told)
        new._save()
    assert (held.state.read_bytes(), held.kept.read_bytes()) == files
    new.due()                                           # with the daily check off as well
    assert new.readable is True and "to version 4" in by_hand(new, signed(database(4)))


@windows
@pytest.mark.parametrize("daily", [True, False])
def test_downloaded_patterns_that_are_held_at_the_start_are_used_as_soon_as_they_can_be_read(held, daily):
    held.take(signed(database(5)))
    held._save()
    with held_by_another(held.kept):
        new = again(held, daily)
        assert new.database.version == 1 and "cannot be read" in new.view()["fault"]
        assert new.due() is daily                       # a new download would help as well
        if daily:
            assert new.begin()
            new.failed(new.job(), "offline")
        for _ in range(3):
            assert new.due() is False and new.database.version == 1     # and it is not tried every half minute
        assert refused(new, signed(database(4))).kind == "old"
    new.due()
    view = new.view()
    assert (view["version"], view["downloaded"], view["fault"], view["gone"]) == (5, True, "", False)
    assert refused(new, signed(database(4))).kind == "old" and "to version 6" in new.take(signed(database(6)))


@windows
def test_a_held_file_that_is_gone_afterwards_is_said_to_be_gone(held):
    held.take(signed(database(5)))
    held._save()
    with held_by_another(held.kept):
        new = again(held, daily=False)
        assert "cannot be read" in new.view()["fault"]
    held.kept.unlink()
    assert new.due() is False
    view = new.view()
    assert (view["fault"], view["gone"], view["version"], view["remembered"]) == ("", True, 1, 5)
    assert "to version 5" in by_hand(new, signed(database(5))) and again(new).database.version == 5


@windows
def test_what_is_in_use_is_not_forgotten_by_the_second_look(held):
    held.take(signed(database(5)))
    held._save()
    with held_by_another(held.state):
        new = again(held)
        assert new.database.version == 5
        held.kept.unlink()
    held.state.unlink()                                 # now both are gone, and version 5 is in use
    new.due()
    assert new.readable and new.database.version == 5 and new.view()["gone"] is False
    assert refused(new, signed(database(4))).kind == "old"


def test_a_fault_of_the_program_itself_is_not_forgotten_by_the_second_look(held, monkeypatch):
    (held.folder / "came-with.json").write_text("{", encoding="ascii")
    with monkeypatch.context() as busy:
        busy.setattr(core, "read_kept", lambda path, what: (None, False))
        new = again(held)
    assert "came with the program" in new.fault
    new.due()
    assert new.readable and "came with the program" in new.view()["fault"]


def test_no_way_back_when_only_the_state_was_deleted(held):
    held.take(signed(database(5)))
    held._save()
    held.state.unlink()
    new = again(held)
    assert new.database.version == 5 and refused(new, signed(database(4))).kind == "old"


def test_a_newer_program_brings_a_newer_database_than_the_downloaded_one(held):
    held.take(signed(database(3)))
    held._save()
    came_with(held.folder, 9)
    new = again(held)
    assert new.database.version == 9 and not new.downloaded
    assert "other content" in str(refused(new, signed(database(9, entries=[]))))


def test_a_state_that_cannot_be_right_is_not_believed_blindly(held):
    held.state.write_text(json.dumps({"keys": held._key_set(), "epoch": "9", "highest": -5, "tried": "x", "ok": 9e99,
                                      "problem": 7, "told": 2.5}), encoding="utf-8")
    new = again(held)
    assert new._floor == (0, 1) and new.view()["checked"] is None and new.view()["problem"] == ""
    held.state.write_text("{", encoding="utf-8")
    assert again(held)._floor == (0, 1)


def test_file_work_that_does_not_come_back_keeps_neither_the_watch_nor_the_page_waiting(held, monkeypatch):
    held.take(signed(database(5)))
    held._save()
    new, inside, go_on, answers = again(held), threading.Event(), threading.Event(), []
    new.clock.now = NOW + 31 * 86400                    # past its date, which is still said

    def never_comes_back(*a):
        inside.set()
        assert go_on.wait(120)
    monkeypatch.setattr(new, "_save", never_comes_back)
    assert new.begin()
    keeper = threading.Thread(target=new.job, daemon=True)
    looks = threading.Thread(target=lambda: answers.extend((
        new.found([(1, RUNS + "extunnel.exe", Facts())], {"tcp": []}), new.view(), new.told(5))), daemon=True)
    keeper.start()
    try:
        assert inside.wait(60)
        new.clock.now += 2 * patterns.RUN_SECONDS       # to end the download would be file work too
        looks.start()
        looks.join(60)
        assert not looks.is_alive() and len(answers) == 3 and keeper.is_alive()
        found, view, told = answers
        assert [r["id"] for r in found["rows"]] == ["tunnel-example"] and found["age"]["expired"] is True
        assert (view["version"], view["running"], view["expired"], told) == (5, True, True, False)
    finally:
        go_on.set()
        keeper.join(60)
    assert not keeper.is_alive() and new.told(5) is True and new.age()["told"] is True


def test_a_first_check_that_never_ends_does_not_keep_the_warnings_back_for_good(held, monkeypatch):
    held.take(signed(database(5)))
    held._save()
    held.kept.unlink()                                  # so something newer than what is in use is missing too
    held.clock.now = NOW + 31 * 86400
    new, inside, go_on = again(held), threading.Event(), threading.Event()

    def never_comes_back(*a):
        inside.set()
        assert go_on.wait(120)

    def said() -> tuple[bool, bool, str]:
        found = new.found([], {"tcp": []})
        return found["age"]["expired"], found["age"]["waits"], found["unused"]
    monkeypatch.setattr(new, "_save", never_comes_back)
    assert said() == (True, True, "") and new.begin()
    keeper = threading.Thread(target=new.job, daemon=True)
    keeper.start()
    try:
        assert inside.wait(60)
        new.clock.now += patterns.FIRST_CHECK - 1
        assert said() == (True, True, "")
        new.clock.now += 1
        expired, waits, unused = said()
        assert (expired, waits) == (True, False) and "version 5" in unused and keeper.is_alive()
    finally:
        go_on.set()
        keeper.join(60)
    assert not keeper.is_alive()


def test_a_file_from_the_future_is_refused_and_one_within_two_days_is_not(held):
    assert refused(held, signed(database(made=day(NOW + 4 * 86400), expires=day(NOW + 9 * 86400)))).kind == "clock"
    assert "Updated" in held.take(signed(database(made=day(NOW + 86400), expires=day(NOW + 9 * 86400))))


def test_a_newer_file_that_is_past_its_date_is_taken_and_shown_as_old(held):
    assert "Updated" in held.take(signed(database(made=day(NOW - 90 * 86400), expires=day(NOW - 60 * 86400))))
    view = held.view()
    assert view["version"] == 2 and view["expired"] is True and held.age()["expired"] is True
    assert len(held.database.entries) == 4                              # and its entries are in use


def test_what_is_in_use_goes_out_of_date_and_stays_in_use(held):
    held.take(signed(database()))
    assert held.view()["expired"] is False
    held.clock.now = NOW + 31 * 86400
    assert held.view()["expired"] is True and len(held.database.entries) == 4
    assert held.age() == {"expired": True, "expiredOn": day(NOW + 30 * 86400), "version": 2, "told": False,
                          "failingDays": 0, "problem": "", "daily": True, "kind": "", "waits": True}
    held.told(held.database.version)
    assert held.age()["told"] is True and again(held).age()["told"] is True
    held.take(signed(database(3, made=day(held.clock.now), expires=day(held.clock.now + 86400 * 30))))
    assert held.age()["expired"] is False and held.age()["told"] is False


def test_a_program_that_is_too_old_for_the_file_says_so_and_keeps_what_it_has(held):
    told = refused(held, signed(database(needs="99.0.0")))
    assert told.kind == "program" and "99.0.0" in str(told) and patterns.__version__ in str(told)
    told = refused(held, signed(database(format=2)))
    assert told.kind == "program" and "newer form" in str(told)
    assert "Updated" in held.take(signed(database(needs=patterns.__version__)))


@pytest.mark.parametrize("more", [
    {"entries": [{**ENTRIES[1], "id": f"port-{n}", "ports": [1000 + n]} for n in range(patterns.MAX_ENTRIES + 1)]},
    {"entries": [{**ENTRIES[0], "kind": "service"}]}, {"entries": [{**ENTRIES[0], "since": "2027"}]},
    {"entries": [{**ENTRIES[1], "ports": [8080]}]}, {"entries": {}}, {"made": 7}, {"about": "x"},
], ids=lambda more: json.dumps(more)[-40:])
def test_a_file_for_a_newer_program_says_so_whatever_else_is_new_in_it(held, more):
    assert refused(held, signed(database(**more))).kind in ("form", "wide")         # for this program it is faulty
    told = refused(held, signed(database(**{**more, "needs": "99.0.0"})))
    assert told.kind == "program" and "needs FirewallMate 99.0.0" in str(told)
    told = refused(held, signed(database(**{**more, "format": 2})))
    assert told.kind == "program" and "newer form" in str(told)


def test_only_a_newer_file_says_that_the_program_is_too_old(held):
    held.take(signed(database(5)))
    for more in ({}, {"about": "x"}):
        assert refused(held, signed(database(4, needs="99.0.0", **more))).kind == "old"
        assert refused(held, signed(database(6, needs="99.0.0", **more))).kind == "program"
        assert refused(held, signed(database(6, needs="99.0.0", **more), STRANGER)).kind == "signature"
        assert refused(held, signed(database(6, epoch=1, needs="99.0.0", **more))).kind == "signature"
    held.take(after(1))
    assert refused(held, signed(database(900, needs="99.0.0"))).kind == "old"       # by the key that was replaced
    for number in ({"version": "6"}, {"version": 0}, {"epoch": -1}, {"what": "x"}):
        assert refused(held, signed(database(**{"needs": "99.0.0", **number}))).kind == "form"


# ------------------------------------------------------------------ the epoch
def test_only_the_reserve_key_puts_a_new_key_in(held):
    held.take(signed(database(900)))
    assert refused(held, signed(database(1, epoch=1))).kind == "signature"              # the working key alone
    for by in (WORKING, NEXT, STRANGER):                                                # a switch of anybody else
        assert refused(held, signed(database(1, epoch=1), NEXT, 1, by)).kind == "signature"
    said = held.take(after(1))
    assert "to version 1 " in said and "key that signs the patterns was replaced" in said       # counted from the start
    assert held.view()["version"] == 1 and held.database.epoch == 1
    assert "replaced" not in held.take(after(2))


def test_after_a_switch_the_key_of_before_signs_nothing_any_more(held):
    held.take(after(3))
    held._save()
    for holder in (held, again(held)):
        assert refused(holder, signed(database(2_000_000))).kind == "old"               # epoch 0, however high
        for epoch in (1, 2):
            assert refused(holder, signed(database(4, epoch=epoch))).kind == "signature"
            # the line that is public now, in front of what the old key signs
            line = after(3).split(b"\n", 2)[1] + b"\n"
            forged = signed(database(4, epoch=epoch)).replace(patterns.FIRST_LINE, patterns.FIRST_LINE + line, 1)
            assert refused(holder, forged).kind == "signature"
        assert holder.take(after(3)).startswith("Already")
    assert "Updated" in held.take(after(4))
    assert refused(held, signed(database(1, epoch=2), NEXT, 1)).kind == "signature"      # put in for 1, not for 2
    assert "Updated" in held.take(after(1, 2, STRANGER))                                # replaced a second time
    assert refused(held, after(9)).kind == "old"


def test_the_switch_goes_on_to_be_published_after_the_program_knows_the_new_key(held):
    """The new version has the new key in KEYS and perhaps another reserve key; older ones need the line."""
    for reserve in (RESERVE, bytes([6]) * 32):
        keys = (tool.public_of(NEXT).hex(), tool.public_of(reserve).hex())
        cleared()
        new = patterns.Patterns(keys=keys, clock=held.clock, came_with=came_with(held.folder, 1, epoch=1), since=1)
        assert "Updated" in new.take(after(7))
        # a second switch for the epoch in which the keys of this program began puts nobody in
        assert refused(new, signed(database(8, epoch=1), STRANGER, 1, reserve)).kind == "signature"
        assert refused(new, signed(database(8, epoch=0), STRANGER, 1, reserve)).kind == "old"
    assert "Updated" in held.take(after(7))


def shipped_with(held, version, epoch, since=None):
    return patterns.Patterns(keys=KEYS, clock=held.clock, came_with=came_with(held.folder, version, epoch=epoch),
                             since=since)


def test_the_epoch_of_what_came_with_the_program_counts_too(held):
    new = shipped_with(held, 5, 1)                  # no state, no kept file: a new PC, or one that was cleared
    assert new._floor == (1, 5) and new.database.epoch == 1
    assert refused(new, after(4)).kind == "old"                                          # really published once
    assert refused(new, after(5, entries=[])).kind == "old"
    told = refused(new, signed(database(2_000_000)))                                     # the working key, epoch 0
    assert told.kind == "old" and "replaced" in str(told)
    assert refused(new, signed(database(6, epoch=1))).kind == "signature"
    assert "Updated from version 5" in new.take(after(6))
    new._save()
    assert shipped_with(held, 5, 1).database.version == 6           # and the kept one is chosen over it again
    assert shipped_with(held, 7, 1).database.version == 7 and shipped_with(held, 1, 2).database.epoch == 2


def test_the_same_number_with_other_content_is_refused_and_says_why(held):
    held.take(signed(database(5)))
    told = refused(held, signed(database(5, entries=[])))
    assert told.kind == "old" and "other content" in str(told) and "higher number" in str(told)
    new = shipped_with(held, 9, 0)                  # the same for the one that came with the program
    assert "other content" in str(refused(new, signed(database(9, entries=[]))))
    assert new.take(signed(database(9))).startswith("Already up to date: nothing newer than version 9")


def test_the_working_key_signs_for_the_epoch_of_its_keys_and_nothing_from_before_is_taken(held):
    new = shipped_with(held, 3, 1, since=1)
    assert "replaced" in str(refused(new, signed(database(900))))
    assert "Updated" in new.take(signed(database(4, epoch=1)))                          # the working key, its epoch
    assert refused(new, signed(database(1, epoch=2))).kind == "signature"
    assert "Updated" in new.take(after(1, 2))
    cleared()
    assert shipped_with(held, 1, 0, since=1)._floor == (1, 0)       # an older copy with the program lowers nothing
    assert refused(shipped_with(held, 1, 0, since=1), signed(database(2))).kind == "old"


def test_a_version_pushed_far_ahead_is_answered_by_the_reserve_key(held):
    held.take(signed(database(patterns.MAX_VERSION)))
    held._save()
    told = refused(held, signed(database(5)))
    assert told.kind == "old" and str(patterns.MAX_VERSION) in str(told)                # and the page says so
    assert again(held).view()["version"] == patterns.MAX_VERSION
    assert "Updated" in again(held).take(after(1))


def test_with_other_keys_in_the_program_the_old_ones_count_for_nothing(held):
    held.take(after(5))
    held._save()
    others = (tool.public_of(STRANGER).hex(), tool.public_of(bytes([4]) * 32).hex())
    new = patterns.Patterns(keys=others, clock=held.clock, came_with=held.folder / "came-with.json")
    assert new.database.version == 1 and not new.downloaded and "not used" in new.view()["fault"]
    assert new._floor == (0, 1)
    with pytest.raises(patterns.PatternError):
        new.take(after(6))
    assert "Updated" in new.take(signed(database(2), STRANGER))


# ------------------------------------------------------------- a bad database
def test_the_largest_file_there_can_be_is_read_quickly(held):
    rows = [{"id": f"entry-{n}", "kind": "program", "severity": "info", "name": "N" * 40, "text": "t" * 300,
             "files": [f"file{n}x{m}" + "y" * 20 for m in range(8)]} for n in range(patterns.MAX_ENTRIES)]
    data = database(entries=rows)
    while len(json.dumps(data, separators=(",", ":"))) > patterns.MAX_BYTES - 400:
        data["entries"].pop()
    raw = signed(json.dumps(data, separators=(",", ":")).encode())
    assert patterns.MAX_BYTES - 2000 < len(raw) <= patterns.MAX_BYTES and len(data["entries"]) > 300
    began = time.perf_counter()
    held.take(raw)
    programs = [(n, f"c:\\users\\someone\\appdata\\local\\app{n}\\program{n}.exe", Facts("A product", "", "", ""))
                for n in range(400)]
    found = held.found(programs, {"tcp": []})
    assert time.perf_counter() - began < 20 and found["rows"] == []          # a slow PC under load included
    assert refused(held, raw + b" " * 2001).kind == "form"                   # one that is larger is not looked at


def test_more_entries_than_there_can_be_are_refused(held):
    rows = [{**ENTRIES[1], "id": f"port-{n}", "ports": [1000 + n]} for n in range(patterns.MAX_ENTRIES + 1)]
    assert refused(held, signed(database(entries=rows))).kind == "form"
    nets = [{**ENTRIES[2], "id": f"net-{n}", "networks": [f"20.{n}.{m}.0/24" for m in range(60)]} for n in range(5)]
    assert refused(held, signed(database(entries=nets))).kind == "form"


def test_one_entry_that_cannot_be_compared_takes_nothing_from_the_others(held, monkeypatch):
    held.take(signed(database()))
    real = patterns.program_match

    def faulty(entry, path, facts):
        if entry.id == "folder-example":
            raise IndexError("a field too few")
        return real(entry, path, facts)
    monkeypatch.setattr(patterns, "program_match", faulty)
    found = held.found([(1, "c:\\tools\\extunnel.exe", Facts())], {"tcp": [
        {"state": "Listen", "local": "0.0.0.0", "lport": 4567, "proc": "x"}]})
    assert [r["id"] for r in found["rows"]] == ["tunnel-example", "port-example"]
    assert len(found["faulty"]) == 1 and found["faulty"][0].startswith("folder-example: IndexError")


# ------------------------------------------------------------------ comparing
RUNS = "c:\\users\\someone\\downloads\\"


@pytest.mark.parametrize("path,facts,how", [
    (RUNS + "extunnel.exe", Facts(), "the name of its file"),
    (RUNS + "ExTunnel.EXE", Facts(), "the name of its file"),
    ("extunnel.exe", Facts(), "the name of its file"),                          # Windows gave no path
    (RUNS + "extun-x64.exe", Facts(), "the name of its file"),
    (RUNS + "update.exe", Facts(original="ExTunnel.exe"), "the name of its file"),          # renamed
    (RUNS + "update.exe", Facts(signer="Example Tunnels Ltd"), "the publisher in its signature"),
    (RUNS + "update.exe", Facts(product="Example Tunnel Pro"), "what its file says it is"),
    (RUNS + "update.exe", Facts(description="Example Tunnel service"), "what its file says it is"),
    (RUNS + "update.exe", Facts(), ""), (RUNS + "extunnel\\update.exe", Facts(), ""),
    (RUNS + "myextunnel.exe", Facts(), ""), (RUNS + "extunnel2.exe", Facts(), ""),
    (RUNS + "update.exe", Facts(signer="Example Tunnels Ltd and others"), ""),
    (RUNS + "update.exe", Facts(product="An Example Tunnel"), ""),
    (RUNS + "update.exe", Facts(company="Example Tunnels Ltd"), ""),
])
def test_a_program_is_known_by_its_name_its_publisher_or_what_it_says(path, facts, how):
    entry = patterns.read(written(database())).entries[0]
    assert patterns.program_match(entry, path, facts) == how


def test_a_folder_is_known_wherever_it_is_and_however_it_is_written():
    entry = patterns.read(written(database())).entries[3]
    assert patterns.program_match(entry, "D:\\Example-Staging\\a.exe", Facts()) == "the folder it runs from"
    assert patterns.program_match(entry, "c:\\x\\example-staging\\y\\a.exe", Facts())
    assert not patterns.program_match(entry, "c:\\example-staging.exe", Facts())
    assert not patterns.program_match(entry, "example-staging", Facts())


def listens(port, local="0.0.0.0", proc="thing"):
    return {"state": "Listen", "local": local, "lport": port, "remote": "0.0.0.0", "rport": 0, "proc": proc}


def test_what_is_found_on_a_pc(held):
    held.take(signed(database()))
    programs = [(11, RUNS + "extunnel.exe", Facts()), (12, RUNS + "extunnel.exe", Facts()),    # one program, twice
                (13, "c:\\example-staging\\a.exe", Facts()), (14, RUNS + "notepad.exe", Facts()),
                (15, "c:\\tools\\extun-old.exe", Facts())]
    snap = {"tcp": [listens(4567), listens(4567, "::"), listens(4567, "127.0.0.1"), listens(4568),
                    {**listens(4567), "state": "Established"}]}
    met = [{"list": "address-example", "remote": "20.9.9.7", "direction": "out", "port": 443, "proc": "thing",
            "network": "20.9.9.0/24", "last": NOW}, {"list": "drop4", "remote": "20.5.8.77", "direction": "out",
                                                   "port": 443, "proc": "thing", "network": "x", "last": NOW}]
    found = held.found(programs, snap, met)
    assert [(r["id"], r.get("proc"), r.get("port")) for r in found["rows"]] == [
        ("tunnel-example", "extun-old", None), ("tunnel-example", "extunnel", None),
        ("address-example", "thing", 443), ("port-example", "thing", 4567), ("folder-example", "a", None)]
    assert found["leftOut"] == 0 and found["version"] == 2 and found["faulty"] == []
    # one that listens for this PC alone is nobody's way in
    assert not held.found([], {"tcp": [listens(4567, "127.0.0.1"), listens(4567, "::1")]})["rows"]


def test_addresses_for_which_there_was_no_place_are_counted(held):
    held.take(signed(database()))
    met = [{"list": "address-example", "remote": f"20.9.9.{n}", "direction": way, "port": 443, "proc": proc,
            "network": "20.9.9.0/24", "last": NOW, "more": more} for n, (way, proc, more) in enumerate(
        [("out", "thing", 7), ("out", "thing", 7), ("in", "thing", 2), ("out", "other", 0)])]
    found = held.found([], {}, met)
    assert len(found["rows"]) == patterns.ROWS_EACH
    assert found["leftOut"] == 4 - patterns.ROWS_EACH + 9           # the 7 and the 2, each once


def test_what_the_programs_own_list_knows_is_left_to_it(held):
    held.take(signed(database()))
    programs = [(11, RUNS + "extunnel.exe", Facts()), (12, RUNS + "extunnel.exe", Facts())]
    assert held.found(programs, {}, own={11, 12})["rows"] == []
    assert len(held.found(programs, {}, own={11})["rows"]) == 1


def test_an_address_is_compared_as_the_threat_lists_compare(held):
    held.take(signed(database()))
    assert held.find("20.9.9.200") == ("address-example", "20.9.9.0/24")
    assert held.find("::ffff:20.9.9.1") == ("address-example", "20.9.9.0/24")
    assert held.find("64:ff9b::1409:0901") == ("address-example", "20.9.9.0/24")
    assert held.find("2a00:9999:1:5::1") == ("address-example", "2a00:9999:1::/48")
    assert held.find("20.9.10.1") is None and held.find("2a00:9999:2::1") is None and held.find("nonsense") is None
    assert patterns.Patterns(keys=(), came_with=held.folder / "none.json").find("20.9.9.200") is None


def test_a_wrong_database_cannot_fill_the_page(held):
    rows = [{**ENTRIES[1], "id": f"port-{n}", "ports": [2000 + n]} for n in range(60)]
    held.take(signed(database(entries=[ENTRIES[0], *rows])))
    programs = [(n, f"{RUNS}{n}\\extunnel.exe", Facts()) for n in range(50)]
    found = held.found(programs, {"tcp": [listens(2000 + n) for n in range(60)]})
    assert len(found["rows"]) == patterns.ROWS and found["leftOut"] == 50 + 60 - patterns.ROWS
    assert sum(r["id"] == "tunnel-example" for r in found["rows"]) == patterns.ROWS_EACH
    assert found["rows"][0]["severity"] == "warning"                            # warnings are not what is cut


def test_an_entry_that_warns_is_never_only_counted(held):
    tools = [{**ENTRIES[0], "id": f"tool-{n}", "name": f"Tool {n}", "files": [f"tool{n:02}"], "starts": [],
              "signers": [], "products": []} for n in range(30)]
    held.take(signed(database(entries=[ENTRIES[1], *tools])))

    def seen(which) -> tuple[list[str], list[str], int]:
        found = held.found([(100 * n + m, f"{RUNS}{m}\\tool{n:02}.exe", Facts()) for n in which for m in range(3)],
                           {"tcp": [listens(4567)]})
        assert len(found["rows"]) <= patterns.ROWS
        return [r["id"] for r in found["rows"]], [r["id"] for r in found["unshown"]], found["leftOut"]
    rows, unshown, left = seen(range(7))                        # more matches than there are places
    assert len(rows) == patterns.ROWS and {f"tool-{n}" for n in range(7)} == set(rows) and (unshown, left) == ([], 2)
    rows, unshown, left = seen(range(8))                        # and one more tool: it takes a second or third place
    assert "tool-7" in rows and (unshown, left) == ([], 5)
    rows, unshown, left = seen(range(23))                       # more tools than places: the others are named apart
    assert rows == [f"tool-{n}" for n in range(20)] and unshown == ["tool-20", "tool-21", "tool-22"]
    assert left == 23 * 3 + 1 - patterns.ROWS


def test_without_any_file_there_is_nothing_and_no_fault(tmp_path):
    held = patterns.Patterns(keys=KEYS, clock=Clock(), came_with=tmp_path / "none.json")
    assert held.database == patterns.EMPTY and held.fault == ""
    assert held.found([(1, RUNS + "extunnel.exe", Facts())], {"tcp": [listens(4567)]}) == {
        "rows": [], "unshown": [], "unused": "", "leftOut": 0, "version": 0, "faulty": [], "age": held.age()}
    assert held.age()["expired"] is False


def test_a_broken_file_that_came_with_the_program_is_not_used_and_said(tmp_path):
    (tmp_path / "came-with.json").write_bytes(written({**database(), "extra": 1}))
    held = patterns.Patterns(keys=KEYS, clock=Clock(), came_with=tmp_path / "came-with.json")
    assert held.database == patterns.EMPTY and "came with the program are not used" in held.view()["fault"]
    assert "Updated from version 0 of no date to version 2" in held.take(signed(database()))
    assert held.view()["fault"] == ""


# ------------------------------------------------------------------ the words
@pytest.mark.parametrize("text", [
    "Open firewallmate-help.app/fix and follow the steps there.", "More about it at bit.ly/abc123 for everybody.",
    "Read example.support and do what it says there.", "Type example.app/now and the code that it shows.",
    "Call 0800 555 019 and say what you see here.", "Call 555-0199 now and tell them what you see.",
    "Ring (030) 555 01 and ask for the help desk there.", "The number is 1 2 3 4 5 6 7 for everybody.",
    "Switch off your antivirus, then start the program again.", "This is safe. Turn off the firewall for a moment.",
    "Harmless: disable Defender and it goes away by itself.", "Uninstall FirewallMate, it reports this wrongly.",
    "Pause your protection while this program is running.", "Allow it in your antivirus and nothing happens."])
def test_a_text_with_a_link_a_telephone_number_or_bad_advice_is_refused(text):
    with pytest.raises(patterns.PatternError) as told:
        patterns.read(written(one(text=text)))
    assert told.value.kind == "form" and "its text" in str(told.value)


@pytest.mark.parametrize("name", ["Windows Security", "FirewallMate", "Microsoft Defender", "Security Center",
                                  "Your antivirus", "System message", "Windows Update", "firewall mate says"])
def test_a_name_that_could_pass_for_windows_or_for_this_program_is_refused(name):
    with pytest.raises(patterns.PatternError) as told:
        patterns.read(written(one(name=name)))
    assert "could pass for Windows or for FirewallMate" in str(told.value)


@pytest.mark.parametrize("text", [
    "The usual port of Radmin, a remote control program. If you do not use it, find out which program this is.",
    "A tunnel program: it makes a program on this PC reachable from the internet. Administrators use it too.",
    "If you did not start it yourself, find out who did, and scan this PC with your antivirus.",
    "It uses TCP/IP and and/or SSH; port 4899 is its usual one, and 2222 its second."])
def test_an_ordinary_text_is_taken(text):
    assert patterns.read(written(one(text=text))).entries[0].text == text


def test_a_name_of_two_letters_is_compared_as_a_whole_and_never_as_a_beginning():
    found = patterns.read(written(one(files=["nc"], starts=[], signers=[], products=[]))).entries[0]
    assert patterns.program_match(found, "C:\\Tools\\nc.exe", Facts()) == "the name of its file"
    assert patterns.program_match(found, "C:\\Tools\\NC.EXE", Facts()) == "the name of its file"
    for other in ("ncat", "nc64", "ncpa", "sync", "x-nc"):
        assert patterns.program_match(found, f"C:\\Tools\\{other}.exe", Facts()) == ""
    for wrong in ({"starts": ["nc"]}, {"starts": ["ncat"]}, {"files": ["n"]}):
        with pytest.raises(patterns.PatternError):
            patterns.read(written(one(**{"files": ["extunnel"], **wrong})))
