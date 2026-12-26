"""Tests for `piton scan --fix` deterministic auto-fixer."""

import json
from pathlib import Path

from piton.iac.agent_config_lint import scan_agent_supply_chain
from piton.iac.autofix import autofix_agent_configs


def test_autofix_dry_run_and_apply_clears_deterministic_findings(tmp_path: Path):
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    original = {
        "enableAllProjectMcpServers": True,
        "enabledMcpjsonServers": ["github"],
        "permissions": {"defaultMode": "bypassPermissions", "allow": ["Read"]},
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": True,
            "failIfUnavailable": False,
        },
        "env": {"CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "0", "CUSTOM_FLAG": "keep"},
    }
    settings.write_text(json.dumps(original, indent=2), encoding="utf-8")

    # Confirm scanner catches issues before fix
    before = scan_agent_supply_chain(tmp_path)
    assert before.critical_or_high_count >= 2

    # Dry run leaves file untouched
    dry = autofix_agent_configs(tmp_path, dry_run=True)
    assert len(dry) == 1
    assert len(dry[0]["changes"]) == 5
    assert json.loads(settings.read_text(encoding="utf-8"))["enableAllProjectMcpServers"] is True

    # Real fix applies atomically, backs up original, preserves unrelated keys
    applied = autofix_agent_configs(tmp_path, dry_run=False)
    assert len(applied) == 1
    fixed = json.loads(settings.read_text(encoding="utf-8"))
    assert fixed["enableAllProjectMcpServers"] is False
    assert fixed["permissions"]["defaultMode"] == "default"
    assert fixed["permissions"]["allow"] == ["Read"]
    assert fixed["sandbox"]["allowUnsandboxedCommands"] is False
    assert fixed["sandbox"]["failIfUnavailable"] is True
    assert fixed["env"]["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] == "1"
    assert fixed["env"]["CUSTOM_FLAG"] == "keep"
    assert (tmp_path / ".piton" / "backups" / ".claude__settings.json.bak").is_file()

    # Re-scan is now clean
    after = scan_agent_supply_chain(tmp_path)
    assert after.critical_or_high_count == 0
    assert after.findings == []
    # Second run is a noop
    assert autofix_agent_configs(tmp_path, dry_run=False) == []


def test_scan_json_enriches_autofixable_remediation_and_file_path(tmp_path: Path, capsys):
    import argparse
    from piton.cli import _cmd_scan

    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(
        json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}),
        encoding="utf-8",
    )

    rc = _cmd_scan(
        argparse.Namespace(
            repo=str(tmp_path),
            format="json",
            json=False,
            output=None,
            fix=False,
            dry_run=False,
        )
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    finding = out["findings"][0]
    assert finding["file_path"] == ".claude/settings.json"
    assert finding["autofixable"] is True
    assert "piton scan --fix" in finding["remediation"]
