"""Config loading + clean-error regression tests."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from mcp_sentinel.cli import app
from mcp_sentinel.config import ConfigError, load_targets
from mcp_sentinel.models import Transport

runner = CliRunner()


def test_load_single_target(tmp_path):
    p = tmp_path / "t.json"
    p.write_text('{"name":"x","transport":"http","url":"http://127.0.0.1/mcp","authorized":true}')
    targets = load_targets(p)
    assert len(targets) == 1
    assert targets[0].transport == Transport.HTTP
    assert targets[0].authorized is True


def test_load_target_list_and_wrapper(tmp_path):
    p = tmp_path / "t.json"
    p.write_text('{"targets":[{"name":"a","transport":"stdio","command":["python","s.py"]}]}')
    targets = load_targets(p)
    assert targets[0].command == ["python", "s.py"]


def test_missing_file_raises_configerror(tmp_path):
    with pytest.raises(ConfigError) as e:
        load_targets(tmp_path / "nope.json")
    assert "not found" in str(e.value)


def test_invalid_json_raises_configerror(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{ not json ")
    with pytest.raises(ConfigError) as e:
        load_targets(p)
    assert "invalid JSON" in str(e.value)


def test_invalid_schema_raises_configerror(tmp_path):
    # http transport without url is invalid per Target validation.
    p = tmp_path / "bad.json"
    p.write_text('{"name":"x","transport":"http"}')
    with pytest.raises(ConfigError) as e:
        load_targets(p)
    assert "invalid target" in str(e.value)


def test_wrong_toplevel_type_raises_configerror(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("42")
    with pytest.raises(ConfigError):
        load_targets(p)


def test_cli_missing_config_is_clean(tmp_path):
    """CLI must exit 1 with a clean message, not a traceback."""
    result = runner.invoke(app, ["scan", "--config", str(tmp_path / "nope.json")])
    assert result.exit_code == 1
    assert "Config error" in result.stdout
    # No raw traceback leaked.
    assert "Traceback" not in result.stdout
    assert "FileNotFoundError" not in result.stdout


def test_cli_invalid_json_is_clean(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{ broken")
    result = runner.invoke(app, ["scan", "--config", str(p)])
    assert result.exit_code == 1
    assert "Config error" in result.stdout
    assert "Traceback" not in result.stdout
