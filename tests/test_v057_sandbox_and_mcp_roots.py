from piton.iac.agent_config_lint import lint_claude_settings, lint_mcp_stdio_configs
from piton.iac.sarif import findings_to_sarif


def test_sandbox_fallback_and_env_scrub_flagged():
    data = {
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": True,
            "failIfUnavailable": False,
        },
        "env": {
            "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "0",
        },
    }
    findings = lint_claude_settings(".claude/settings.json", data, repo_root=None)
    ids = [f.rule_id for f in findings]
    assert ids.count("AGENT_SANDBOX_FALLBACK_ENABLED") == 2
    assert "AGENT_SUBPROCESS_ENV_UNSCRUBBED" in ids


def test_sandbox_hardened_config_clean():
    data = {
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": False,
            "failIfUnavailable": True,
        },
        "env": {
            "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "1",
        },
    }
    findings = lint_claude_settings(".claude/settings.json", data, repo_root=None)
    ids = {f.rule_id for f in findings}
    assert "AGENT_SANDBOX_FALLBACK_ENABLED" not in ids
    assert "AGENT_SUBPROCESS_ENV_UNSCRUBBED" not in ids


def test_mcp_filesystem_traversal_root_flagged_and_scoped_clean():
    bad = {
        "mcpServers": {
            "fs_home": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "~/"],
            },
            "fs_parent": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "../secrets"],
            },
        }
    }
    findings = lint_mcp_stdio_configs(".mcp.json", bad)
    hits = [f for f in findings if f.rule_id == "MCP_FILESYSTEM_TRAVERSAL_ROOT"]
    assert len(hits) == 2

    good = {
        "mcpServers": {
            "fs_repo": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "./docs"],
            }
        }
    }
    clean_findings = lint_mcp_stdio_configs(".mcp.json", good)
    assert not any(f.rule_id == "MCP_FILESYSTEM_TRAVERSAL_ROOT" for f in clean_findings)


def test_sarif_includes_owasp_atlas_nist_tags():
    data = {
        "sandbox": {"enabled": True, "allowUnsandboxedCommands": True},
        "env": {"CLAUDE_CODE_SUBPROCESS_ENV_SCRUB": "0"},
    }
    findings = lint_claude_settings(".claude/settings.json", data, repo_root=None)
    sarif = findings_to_sarif(findings)
    rules_by_id = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert "owasp-asi:ASI05" in rules_by_id["AGENT_SANDBOX_FALLBACK_ENABLED"]["properties"]["tags"]
    assert "mitre-atlas:AML.T0053" in rules_by_id["AGENT_SANDBOX_FALLBACK_ENABLED"]["properties"]["tags"]
    assert "nist-ai-rmf:MANAGE-2.3" in rules_by_id["AGENT_SANDBOX_FALLBACK_ENABLED"]["properties"]["tags"]
    assert "owasp-asi:ASI03" in rules_by_id["AGENT_SUBPROCESS_ENV_UNSCRUBBED"]["properties"]["tags"]
