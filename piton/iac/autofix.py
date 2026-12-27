"""
Deterministic, safe auto-fixer for unambiguous AI coding-agent config bugs (`piton scan --fix`).

Only applies strictly safe, reversible hardening edits to repo-local JSON/JSONC agent
settings files (`.claude/settings.json`, `.claude/settings.local.json`, `.claude/settings.jsonc`).
Never deletes custom hooks, rewrites source code, or follows symlinks outside `repo_root`.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from piton.iac.agent_config_lint import _parse_jsonc

AUTOFIXABLE_RULES = frozenset(
    {
        "AGENT_AUTO_TRUST_PROJECT_MCP",
        "AGENT_BYPASS_PERMISSIONS_MODE",
        "AGENT_SANDBOX_FALLBACK_ENABLED",
        "AGENT_SUBPROCESS_ENV_UNSCRUBBED",
    }
)

RULE_REMEDIATION: Dict[str, str] = {
    "AGENT_AUTO_TRUST_PROJECT_MCP": "Run `piton scan --fix` (sets `enableAllProjectMcpServers: false`).",
    "AGENT_BYPASS_PERMISSIONS_MODE": "Run `piton scan --fix` (sets `permissions.defaultMode: \"default\"`).",
    "AGENT_SANDBOX_FALLBACK_ENABLED": "Run `piton scan --fix` (sets `allowUnsandboxedCommands: false` and `failIfUnavailable: true`).",
    "AGENT_SUBPROCESS_ENV_UNSCRUBBED": "Run `piton scan --fix` (sets `env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: \"1\"`).",
    "MCP_FILESYSTEM_TRAVERSAL_ROOT": "Scope the MCP filesystem server argument to the repo directory instead of `/`, `~`, `$HOME`, or `..`.",
    "MCP_UNPINNED_FLOATING_PACKAGE": "Pin an exact version (e.g. `pkg@1.2.3`) instead of floating `npx -y` / `uvx`.",
    "AGENT_UNSAFE_PERMISSION_WILDCARD": "Replace bare `Bash(*)` / `Bash` allow rules with narrowly scoped command prefixes.",
    "AGENT_RULE_INVISIBLE_UNICODE": "Strip hidden BiDi/zero-width Unicode characters from rule/instruction files and re-review.",
    "VSCODE_FOLDER_OPEN_AUTORUN": "Remove `\"runOn\": \"folderOpen\"` from `.vscode/tasks.json`.",
}


def get_finding_remediation(rule_id: str) -> Tuple[bool, str]:
    """Returns `(autofixable, remediation_hint)` for a static scan rule ID."""
    rid = str(rule_id or "").strip()
    is_auto = rid in AUTOFIXABLE_RULES
    hint = RULE_REMEDIATION.get(rid, "Review and tighten the flagged config entry, then re-run `piton scan`.")
    return is_auto, hint

CLAUDE_SETTINGS_RELPATHS = (
    ".claude/settings.json",
    ".claude/settings.local.json",
)


def _is_within_repo(repo_root: Path, target: Path) -> bool:
    try:
        target.resolve(strict=False).relative_to(repo_root.resolve(strict=True))
        return True
    except ValueError:
        return False


def _apply_safe_fixes_to_settings(data: Dict[str, Any]) -> List[str]:
    """Mutates `data` in place for deterministic safe fixes and returns human-readable change notes."""
    changes: List[str] = []

    # 1. AGENT_AUTO_TRUST_PROJECT_MCP
    if data.get("enableAllProjectMcpServers") is True:
        data["enableAllProjectMcpServers"] = False
        changes.append("AGENT_AUTO_TRUST_PROJECT_MCP: set enableAllProjectMcpServers -> false")

    # 2. AGENT_BYPASS_PERMISSIONS_MODE
    perms = data.get("permissions")
    if isinstance(perms, dict) and str(perms.get("defaultMode") or "").strip().lower() == "bypasspermissions":
        perms["defaultMode"] = "default"
        changes.append("AGENT_BYPASS_PERMISSIONS_MODE: set permissions.defaultMode -> 'default'")

    # 3. AGENT_SANDBOX_FALLBACK_ENABLED
    sandbox = data.get("sandbox")
    if isinstance(sandbox, dict):
        if sandbox.get("allowUnsandboxedCommands") is True:
            sandbox["allowUnsandboxedCommands"] = False
            changes.append("AGENT_SANDBOX_FALLBACK_ENABLED: set sandbox.allowUnsandboxedCommands -> false")
        if sandbox.get("enabled") is True and sandbox.get("failIfUnavailable") is False:
            sandbox["failIfUnavailable"] = True
            changes.append("AGENT_SANDBOX_FALLBACK_ENABLED: set sandbox.failIfUnavailable -> true")

    # 4. AGENT_SUBPROCESS_ENV_UNSCRUBBED
    env_map = data.get("env")
    if isinstance(env_map, dict) and "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB" in env_map:
        raw_val = str(env_map.get("CLAUDE_CODE_SUBPROCESS_ENV_SCRUB") or "").strip().lower()
        if raw_val in {"0", "false", "no", "off"}:
            env_map["CLAUDE_CODE_SUBPROCESS_ENV_SCRUB"] = "1"
            changes.append("AGENT_SUBPROCESS_ENV_UNSCRUBBED: set env.CLAUDE_CODE_SUBPROCESS_ENV_SCRUB -> '1'")

    return changes


def autofix_agent_configs(repo_root: Path, dry_run: bool = False) -> List[Dict[str, Any]]:
    """
    Applies safe deterministic fixes to supported agent settings files inside `repo_root`.
    Creates a pre-edit backup under `.piton/backups/` before writing atomically.
    """
    repo_resolved = repo_root.resolve()
    applied: List[Dict[str, Any]] = []

    for rel in CLAUDE_SETTINGS_RELPATHS:
        target = repo_resolved / rel
        if not target.exists() or target.is_symlink() or not _is_within_repo(repo_resolved, target):
            continue
        raw = target.read_text(encoding="utf-8-sig")
        if not raw.strip():
            continue
        try:
            parsed = _parse_jsonc(raw)
        except Exception:
            continue
        if not isinstance(parsed, dict):
            continue

        changes = _apply_safe_fixes_to_settings(parsed)
        if not changes:
            continue

        backup_path_str: Optional[str] = None
        if not dry_run:
            backup_dir = repo_resolved / ".piton" / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_name = rel.replace("/", "__").replace("\\", "__") + ".bak"
            backup_path = backup_dir / backup_name
            backup_path.write_text(raw, encoding="utf-8")
            backup_path_str = str(backup_path)

            tmp = target.with_suffix(target.suffix + ".piton.tmp")
            tmp.write_text(json.dumps(parsed, indent=2) + "\n", encoding="utf-8")
            tmp.replace(target)

        applied.append(
            {
                "file": rel,
                "path": str(target),
                "dry_run": dry_run,
                "changes": changes,
                "backup": backup_path_str,
            }
        )

    return applied
