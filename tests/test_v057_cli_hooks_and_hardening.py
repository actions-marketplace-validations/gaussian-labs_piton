"""Tests for v0.5.7 P0 control-plane hardening and native CLI hook installer."""

import json
from pathlib import Path
import sqlite3

import pytest

from piton.control_plane.server import create_control_plane_server
from piton.iac.ide_exporters import (
    export_copilot_managed_settings,
    export_cursor_allowlist,
    install_agent_hooks,
)
from piton.iac.schema import AgentIaCConfig, AgentMeta, MCPServerPolicy, TrustTier


def _sample_config() -> AgentIaCConfig:
    return AgentIaCConfig(
        agent=AgentMeta(id="acme-agent", owner="sec@acme.test"),
        mcp_servers={
            "fs": MCPServerPolicy(
                command="npx",
                args=["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
                trust_tier=TrustTier.INTERNAL,
            )
        },
    )


def test_control_plane_fails_closed_without_api_key(tmp_path: Path):
    db = tmp_path / "cp.db"
    with pytest.raises(ValueError, match="api_key"):
        create_control_plane_server(
            host="0.0.0.0",
            port=0,
            db_path=db,
            signing_key=b"test-signing-key-32bytes-minimum",
            api_key="",
        )


def test_control_plane_enables_sqlite_wal_and_allows_explicit_local_dev(tmp_path: Path):
    db = tmp_path / "cp_wal.db"
    httpd, store = create_control_plane_server(
        host="127.0.0.1",
        port=0,
        db_path=db,
        signing_key=b"test-signing-key-32bytes-minimum",
        api_key="",
        allow_insecure_local=True,
    )
    try:
        mode = sqlite3.connect(str(db)).execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"
        assert store is not None
    finally:
        httpd.server_close()


def test_cursor_and_copilot_exporters_wrap_stdio_commands():
    cfg = _sample_config()
    cursor = json.loads(export_cursor_allowlist(cfg))
    assert cursor["allowedMcpServers"][0]["args"][0] == "wrap"
    assert "--server" in cursor["allowedMcpServers"][0]["args"]

    copilot = json.loads(export_copilot_managed_settings(cfg))
    assert copilot["mcp"]["servers"]["fs"]["args"][0] == "wrap"
    assert copilot["mcp"]["allowedMcpServers"][0]["command"][1] == "wrap"


def test_install_agent_hooks_idempotent_dry_run_and_uninstall(tmp_path: Path):
    cfg = _sample_config()
    cfg_path = tmp_path / "piton.yaml"
    lock_path = tmp_path / "piton.lock"
    cfg_path.write_text("version: '1'\n", encoding="utf-8")
    lock_path.write_text("{}\n", encoding="utf-8")

    # Seed unrelated custom setting & MCP server
    claude_file = tmp_path / ".claude" / "settings.json"
    claude_file.parent.mkdir(parents=True)
    claude_file.write_text(
        json.dumps({"permissions": {"allow": ["Read"]}, "mcpServers": {"custom": {"command": "echo"}}}),
        encoding="utf-8",
    )

    # 1. dry-run makes zero changes
    dry = install_agent_hooks(
        repo_root=tmp_path,
        agents=["claude"],
        config=cfg,
        config_path=cfg_path,
        lockfile_path=lock_path,
        dry_run=True,
        binary_path="/usr/local/bin/piton",
    )
    assert dry[0]["dry_run"] is True
    assert "fs" not in json.loads(claude_file.read_text(encoding="utf-8"))["mcpServers"]

    # 2. install merges non-destructively and backs up original
    res1 = install_agent_hooks(
        repo_root=tmp_path,
        agents=["claude", "cursor"],
        config=cfg,
        config_path=cfg_path,
        lockfile_path=lock_path,
        binary_path="/usr/local/bin/piton",
    )
    assert res1[0]["action"] == "install"
    assert (tmp_path / ".piton" / "backups" / "claude.bak.json").is_file()
    data1 = json.loads(claude_file.read_text(encoding="utf-8"))
    assert data1["permissions"] == {"allow": ["Read"]}
    assert "custom" in data1["mcpServers"]
    assert data1["mcpServers"]["fs"]["_piton_managed"] is True

    # 3. second install is idempotent (noop)
    res2 = install_agent_hooks(
        repo_root=tmp_path,
        agents=["claude"],
        config=cfg,
        config_path=cfg_path,
        lockfile_path=lock_path,
        binary_path="/usr/local/bin/piton",
    )
    assert res2[0]["action"] == "noop"

    # 4. uninstall removes only Piton-managed server and preserves custom
    res3 = install_agent_hooks(
        repo_root=tmp_path,
        agents=["claude"],
        config=cfg,
        config_path=cfg_path,
        lockfile_path=lock_path,
        uninstall=True,
        binary_path="/usr/local/bin/piton",
    )
    assert res3[0]["action"] == "uninstall"
    data3 = json.loads(claude_file.read_text(encoding="utf-8"))
    assert "custom" in data3["mcpServers"]
    assert "fs" not in data3["mcpServers"]
    assert "_piton" not in data3
