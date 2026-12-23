"""What the AI tools are given and what they are kept from: their own switches,
no keys out of the environment, and no tool that cannot be limited.
"""
import json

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
    advisor.CONFIG_PATH.write_text(json.dumps({"enabled": True, "provider": "command", "command": old}))
    cfg = advisor.load_config()
    assert cfg["command"] == advisor.PRESETS[preset]["command"] and advisor.preset_of(cfg) == preset
    cfg["command"].append("changed")
    assert "changed" not in advisor.PRESETS[preset]["command"]


@pytest.mark.parametrize("own", [["claude", "-p", "--tools", "Read"], "claude -p", [["claude"]], None])
def test_a_command_of_the_owners_own_is_not_rewritten(monkeypatch, tmp_path, own):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    advisor.CONFIG_PATH.write_text(json.dumps({"enabled": True, "provider": "command", "command": own}))
    assert advisor.load_config()["command"] == own


def test_gemini_cli_is_not_offered_and_an_earlier_choice_of_it_sends_nothing(started):
    for offered in advisor.PRESETS, advisor.BACKUPS, sentinel_app.ADVISOR_PRESETS, sentinel_app.ADVISOR_BACKUPS:
        assert "gemini" not in offered
    cfg = {**advisor.DEFAULTS, "enabled": True, "provider": "command", "command": ["gemini", "-p", "{prompt}"]}
    assert "no longer offered" in advisor.ready_problem(cfg)
    with pytest.raises(advisor.AdvisorError, match="no longer offered"):
        advisor.ask(cfg, "x")
    assert advisor._backup({**cfg, "provider": "claude-api", "backup": "gemini"}) is None
    assert started == []


def test_the_page_and_the_helper_offer_the_same():
    assert set(advisor.PRESETS) == set(sentinel_app.ADVISOR_PRESETS)
    assert {"none", *advisor.BACKUPS} == set(sentinel_app.ADVISOR_BACKUPS)
