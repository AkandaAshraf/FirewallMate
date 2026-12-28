"""What the AI tools are given and what they are kept from: their own switches,
no keys out of the environment, and no tool that cannot be limited.
"""
import json
import re
from pathlib import Path

import pytest

import advisor
import sentinel_app

KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_PROFILE",
        "CLAUDE_CODE_USE_BEDROCK", "OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_API_KEY",
        "GEMINI_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "DB_PASSWORD")


@pytest.fixture
def started(monkeypatch):
    """What the tool was started with."""
    runs = []

    def fake_run(args, timeout, env, **more):
        runs.append((args, env))
        return type("Done", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()
    monkeypatch.setattr(advisor, "_find_tool", lambda name: f"C:\\tools\\{name}.exe")
    monkeypatch.setattr(advisor.core, "_run", fake_run)
    for name in KEYS:
        monkeypatch.setenv(name, "for other work")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "the plan's own")
    monkeypatch.setenv("ZTS_ORDINARY", "stays")
    return runs


@pytest.mark.parametrize("preset", ["agy", "claude", "codex"])
def test_no_key_for_other_work_reaches_a_tool(started, preset):
    advisor.ask(advisor.PRESETS[preset], "x")
    env = {name.upper(): value for name, value in started[0][1].items()}
    assert not set(KEYS) & set(env)
    assert env["ZTS_ORDINARY"] == "stays" and "PATH" in env
    assert ("CLAUDE_CODE_OAUTH_TOKEN" in env) == (preset == "claude")


@pytest.mark.parametrize("value", [
    "postgres://me:secret@db.example/x", "redis://:secret@cache.example:6379", "https://secret@git.example/x.git",
    "amqps://me:se/secret@queue.example", "jdbc:mysql://me:secret@db.example/x",
    "Server=db.example;User=me;Password=secret", "server=db.example; pwd = secret"])
@pytest.mark.parametrize("preset", ["agy", "claude", "codex"])
def test_a_value_with_a_sign_in_in_it_does_not_reach_a_tool_whatever_its_name(started, monkeypatch, preset, value):
    monkeypatch.setenv("ZTS_PLACE", value)
    advisor.ask(advisor.PRESETS[preset], "x")
    assert "secret" not in "".join(started[0][1].values())


@pytest.mark.parametrize("name", ["HTTP_PROXY", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "NO_PROXY", "PATH",
                                  "CLAUDE_CONFIG_DIR", "CODEX_HOME"])
def test_what_the_tools_need_reaches_them(started, monkeypatch, name):
    monkeypatch.setenv(name, "http://me:pass@proxy.example:8080")       # a proxy can need a sign-in
    monkeypatch.setenv("ZTS_PAGE", "https://www.example:8443/a?b=c")
    advisor.ask(advisor.PRESETS["claude"], "x")
    env = {k.upper(): v for k, v in started[0][1].items()}
    assert env[name.upper()] == "http://me:pass@proxy.example:8080" and "ZTS_PAGE" in env
    assert env["CLAUDE_CODE_OAUTH_TOKEN"] == "the plan's own"


def test_a_command_of_the_owners_own_gets_the_whole_environment(started):
    advisor.ask({"provider": "command", "command": ["claude", "-p", "--model", "x"]}, "x")
    assert started[0][1] is None


def test_codex_starts_without_the_owners_settings(started):
    advisor.ask(advisor.PRESETS["codex"], "x")
    argv = started[0][0][1:]
    assert argv[argv.index("--sandbox") + 1] == "read-only" and "--ignore-user-config" in argv


@pytest.mark.parametrize("old,preset", [
    (["claude", "-p", "--tools", ""], "claude"),
    (["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check", "-"], "codex")])
def test_a_choice_made_with_an_earlier_version_gets_the_new_limits(monkeypatch, tmp_path, old, preset):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    advisor.CONFIG_PATH.write_text(json.dumps({"enabled": True, "provider": "command", "command": old}),
                                   encoding="utf-8")
    cfg = advisor.load_config()
    assert cfg["command"] == advisor.PRESETS[preset]["command"] and advisor.preset_of(cfg) == preset
    cfg["command"].append("changed")
    assert "changed" not in advisor.PRESETS[preset]["command"]


@pytest.mark.parametrize("own", [["claude", "-p", "--tools", "Read"], "claude -p", [["claude"]], None])
def test_a_command_of_the_owners_own_is_not_rewritten(monkeypatch, tmp_path, own):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    advisor.CONFIG_PATH.write_text(json.dumps({"enabled": True, "provider": "command", "command": own}),
                                   encoding="utf-8")
    assert advisor.load_config()["command"] == own


def test_gemini_cli_is_not_offered_and_an_earlier_choice_of_it_sends_nothing(started):
    for offered in (advisor.PRESETS, sentinel_app.ADVISOR_PRESETS, *advisor.BACKUPS.values(),
                    *sentinel_app.ADVISOR_BACKUPS.values()):
        assert "gemini" not in offered
    cfg = {**advisor.DEFAULTS, "enabled": True, "provider": "command", "command": ["gemini", "-p", "{prompt}"]}
    assert "no longer offered" in advisor.ready_problem(cfg)
    with pytest.raises(advisor.AdvisorError, match="no longer offered"):
        advisor.ask(cfg, "x")
    for provider in advisor.BACKUPS:
        assert advisor._backup({**cfg, "provider": provider, "backup": "gemini"}) is None
    assert started == []


PAGE = (Path(sentinel_app.__file__).parent / "static" / "sentinel.js").read_text(encoding="utf-8")


def test_the_page_and_the_helper_offer_the_same():
    assert set(advisor.PRESETS) == set(sentinel_app.ADVISOR_PRESETS)
    assert advisor.BACKUPS == sentinel_app.ADVISOR_BACKUPS
    lists = re.findall(r'"?([\w-]+)"?: \[(\[.*?\])\]', PAGE[PAGE.index("const AI_BACKUPS = {"):], re.DOTALL)
    offered = {name: re.findall(r'\["([\w-]+)", "', rows) for name, rows in lists}
    assert offered == {name: ["none", *others] for name, others in sentinel_app.ADVISOR_BACKUPS.items()}


def test_who_would_get_the_data_is_said_for_every_stand_in_of_ollama():
    """Beside the choice, and by the helper while that one answers."""
    for name in advisor.BACKUPS["ollama"]:
        label, maker = advisor._MAKERS[name]
        assert f'["{name}", "{label} (sends to {maker})"]' in PAGE
