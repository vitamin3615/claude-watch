"""Deterministic off-LLM-context 3-tier tool policy engine (Strict Positive Allowlist for Tier 1).

Hardened against all multi-agent audit findings:
- Resolves relative paths against verified `hook_cwd` inside `worktree_root`.
- Re-resolves original `raw_path` from scratch in `verify_toctou_invariant` (fixes symlink-swap TOCTOU).
- Rejects symlinks on any path component and hard links (`st_nlink > 1`) for Tier 1.
- Strict positive Tier 1 allowlist: NO dot-prefixed path segments anywhere (casefolded), NO venv/node_modules/vendor,
  explicit safe source/doc extensions, excludes Python stdlib module basenames (prevents CWD shadowing RCE)
  and all build/CI/script/agent/test-runner files.
- Computes accurate overwrite removed-line counts on `Write` over existing files and escalates `Edit(replace_all=True)` to Tier 2.
- Inspects `Grep`/`Glob` `glob` & `pattern` for secret harvesting.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import stat
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any

from claude_watch.crypto import CanonicalizationError, canonical_args_sha256
from claude_watch.hooks import (
    _path_hits_secret,
    is_safe_claude_runtime_path,
    strip_safe_claude_bash_refs,
)


class Tier(str, Enum):
    TIER_0 = "tier_0"  # Safe in-worktree reads / internal watch reply
    TIER_1 = "tier_1"  # Watch-approvable once (strict allowlist normal source edits)
    TIER_2 = "tier_2"  # Hard-blocked on watch -> escalate to Phone / Terminal


TIER_0_TOOLS = frozenset({"Read", "Glob", "Grep", "LS"})
TIER_0_NONFILE_TOOLS = frozenset({
    "WebSearch",
    "ToolSearch",
    "TaskList",
    "TaskGet",
    "TodoRead",
    "TodoWrite",
    "TaskCreate",
    "TaskUpdate",
    "ListMcpResourcesTool",
    "ListMcpResources",
    "CronList",
})
TIER_1_CANDIDATE_TOOLS = frozenset({"Edit", "Write", "MultiEdit"})
ALWAYS_ALLOW_INTERNAL_TOOLS = frozenset({"mcp__watch-channel__reply"})

# Secret files/dirs blocked from BOTH Tier 0 and Tier 1 (casefolded segment matching anywhere in path)
SECRET_DIR_SEGMENTS = frozenset({
    ".ssh", ".aws", ".gnupg", ".claude", ".claude-watch", ".claude-watch-run",
    ".git", ".azure", ".kube",
})
SECRET_BASENAME_GLOBS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*id_rsa*",
    "*id_ed25519*",
    "*id_ecdsa*",
    "*credentials*",
    "*secret*",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".credentials.json",
    ".claude.json",
)

# Forbidden dependency / environment directories anywhere in Tier 1 path (casefolded)
TIER_1_FORBIDDEN_DIR_SEGMENTS = frozenset({
    "node_modules",
    "venv",
    "site-packages",
    "dist-packages",
    "vendor",
    "__pycache__",
})

# Explicit safe source/doc extensions allowed for Tier 1 (everything else -> Tier 2)
TIER_1_ALLOWED_EXTENSIONS = frozenset({
    ".py", ".kt", ".java", ".ts", ".tsx", ".js", ".jsx", ".rs", ".go",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift",
    ".scala", ".r", ".sql", ".html", ".css", ".scss", ".md", ".txt",
    ".json", ".yaml", ".yml", ".toml", ".xml", ".proto", ".graphql",
})

# Basenames (casefolded) excluded from Tier 1 even when matching an allowed extension
TIER_1_EXCLUDED_BASENAME_GLOBS = (
    "claude.md",
    "claude.local.md",
    "agents.md",
    "makefile",
    "gnumakefile",
    "cmakelists.txt",
    "dockerfile",
    "dockerfile.*",
    "docker-compose.yml",
    "docker-compose.yaml",
    "docker-compose.*.yml",
    "docker-compose.*.yaml",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "cargo.toml",
    "cargo.lock",
    "build.rs",
    "gradlew",
    "gradle.properties",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "justfile",
    "noxfile.py",
    "pytest.ini",
    "tox.ini",
    "conftest.py",
    "sitecustomize.py",
    "usercustomize.py",
    "*.config.js",
    "*.config.ts",
    "*.config.mjs",
    "*.config.cjs",
    "*.config.json",
    "pom.xml",
    "build.xml",
    "composer.json",
    "requirements*.txt",
    "taskfile.y*ml",
    "cloudbuild.y*ml",
    "azure-pipelines.y*ml",
    "deno.json",
    "deno.jsonc",
    "turbo.json",
    "project.json",
    "vercel.json",
    "mkdocs.y*ml",
    "netlify.toml",
    "pixi.toml",
    "hatch.toml",
    "tasks.py",
    "fabfile.py",
    "poetry.lock",
    "uv.lock",
    "go.mod",
    "go.sum",
    "gemfile",
    "gemfile.lock",
    "*.mk",
    "*.pth",
    "*.sh",
    "*.bash",
    "*.zsh",
    "*.ps1",
    "*.bat",
    "*.cmd",
)

ROOT_CONFIG_EXTENSIONS = frozenset({".json", ".yaml", ".yml", ".toml", ".xml"})
MAX_WRITE_EXISTING_SCAN_BYTES = 2 * 1024 * 1024

STDLIB_PY_MODULE_NAMES = frozenset(m.casefold() for m in sys.stdlib_module_names)
STDLIB_PY_BASENAMES = frozenset(f"{m}.py" for m in STDLIB_PY_MODULE_NAMES)
MAX_WATCH_RELPATH_CHARS = 64


@dataclass(frozen=True)
class PolicyDecision:
    tier: Tier
    tool_name: str
    reason: str
    canonical_args_sha256: str
    relative_path: str | None = None
    raw_path: str | None = None
    hook_cwd: str | None = None
    target_realpath: str | None = None
    target_inode: tuple[int, int] | None = None
    added_lines: int = 0
    removed_lines: int = 0
    is_overwrite: bool = False

    def to_watch_card_fields(self) -> dict[str, Any]:
        """Deterministic metadata rendered on the watch (never LLM prose)."""
        return {
            "tier": self.tier.value,
            "tool_name": self.tool_name,
            "reason": self.reason,
            "relative_path": self.relative_path or "",
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "is_overwrite": self.is_overwrite,
            "args_sha256_short": self.canonical_args_sha256[:8],
            "canonical_args_sha256": self.canonical_args_sha256,
        }


def _normalize_rel_posix(rel: Path) -> str:
    return PurePosixPath(*rel.parts).as_posix()


def _matches_any_glob(name: str, globs: tuple[str, ...]) -> bool:
    cf = name.casefold()
    return any(fnmatch.fnmatch(cf, pat.casefold()) for pat in globs)


def _is_secret_path(rel_posix: str) -> bool:
    parts = PurePosixPath(rel_posix).parts
    for idx, part in enumerate(parts):
        cf = part.casefold()
        if cf in SECRET_DIR_SEGMENTS:
            # Allow read-only non-config inside .git? No — block ALL .git/** from Tier 0/1!
            return True
        if _matches_any_glob(part, SECRET_BASENAME_GLOBS):
            return True
    return False


def _is_secret_query_token(text: str) -> bool:
    low = text.casefold().replace("\\", "/")
    if low.startswith(("/", "~")) or ".." in PurePosixPath(low).parts:
        return True
    for tok in (
        ".env", ".en*", ".ssh", ".aws", ".gnupg", ".claude", ".claude-watch",
        ".git", "id_rsa", "id_ed25519", "id_ecdsa", ".pem", ".key",
        ".p12", ".pfx", ".jks", ".keystore", "secret", "credential",
        ".netrc", ".npmrc", ".pypirc",
    ):
        if tok in low:
            return True
    # Catch dotfile wildcards like ".*", ".e*", "**/.??*"
    for seg in PurePosixPath(low).parts:
        if seg.startswith(".") and seg not in (".", "..") and any(ch in seg for ch in "*?["):
            return True
    return False


def _is_tier1_allowed_path(rel_posix: str) -> tuple[bool, str]:
    """Strict positive allowlist for Tier 1 source edits."""
    if _is_secret_path(rel_posix):
        return False, "secret_path_blocked"
    parts = PurePosixPath(rel_posix).parts
    if not parts:
        return False, "empty_rel_path"
    for part in parts:
        cf = part.casefold()
        # Reject ANY dot-prefixed file or directory anywhere in the path (.git, .github, .vscode, .envrc, .venv, ...)
        if cf.startswith("."):
            return False, "dot_segment_excluded"
        if cf in TIER_1_FORBIDDEN_DIR_SEGMENTS:
            return False, "forbidden_dir_segment"

    basename = parts[-1]
    cf_base = basename.casefold()
    if _matches_any_glob(cf_base, TIER_1_EXCLUDED_BASENAME_GLOBS):
        return False, "excluded_exec_or_config_file"
    if cf_base in STDLIB_PY_BASENAMES:
        return False, "python_stdlib_shadow_excluded"
    if cf_base.endswith(".py") and len(parts) >= 2:
        if parts[0].casefold() in STDLIB_PY_MODULE_NAMES or parts[-2].casefold() in STDLIB_PY_MODULE_NAMES:
            return False, "python_stdlib_package_shadow_excluded"

    ext = PurePosixPath(cf_base).suffix
    if ext not in TIER_1_ALLOWED_EXTENSIONS:
        return False, "extension_not_in_tier1_allowlist"
    if len(parts) == 1 and ext in ROOT_CONFIG_EXTENSIONS:
        return False, "root_config_file_excluded"
    return True, "ok"


def _has_symlink_component(path: Path, stop_at: Path) -> bool:
    """Return True if any component INSIDE `stop_at` (ignoring symlinked ancestors above `stop_at`) is a symlink."""
    try:
        # Resolve relative to the logical worktree prefix if candidate is under it, else check down to stop_at
        if os.path.islink(path):
            return True
        cur = path
        while True:
            if os.path.islink(cur):
                return True
            try:
                if cur == stop_at or (".." not in cur.parts and Path(os.path.realpath(cur)) == stop_at):
                    break
            except OSError:
                pass
            if cur.parent == cur:
                break
            cur = cur.parent
    except OSError:
        return True
    return False


def resolve_confined_path(
    raw_path: str,
    worktree_root: Path,
    *,
    hook_cwd: Path | None = None,
    allow_missing_leaf: bool,
    reject_symlinks: bool = False,
    reject_hardlinks: bool = False,
) -> tuple[Path, str, tuple[int, int] | None]:
    """Resolve raw_path strictly inside worktree_root using verified hook_cwd for relative paths."""
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Empty or NUL-containing path")

    root_real = Path(os.path.realpath(worktree_root))
    base_dir = root_real
    if hook_cwd is not None:
        if reject_symlinks and not Path(raw_path).is_absolute() and _has_symlink_component(hook_cwd, root_real):
            raise ValueError(f"Symlink hook_cwd rejected for Tier 1: {hook_cwd}")
        cwd_real = Path(os.path.realpath(hook_cwd))
        try:
            cwd_real.relative_to(root_real)
        except ValueError as exc:
            raise ValueError(f"hook_cwd escapes worktree root: {cwd_real}") from exc
        base_dir = cwd_real

    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = base_dir / candidate

    if os.path.lexists(candidate):
        if reject_symlinks and _has_symlink_component(candidate, root_real):
            raise ValueError("Symlink component rejected for Tier 1")
        resolved = Path(os.path.realpath(candidate))
        try:
            rel = resolved.relative_to(root_real)
        except ValueError as exc:
            raise ValueError(f"Path escapes worktree root: {resolved}") from exc
        if not os.path.exists(resolved):
            raise ValueError("Broken symlink target")
        st = os.lstat(resolved)
        if reject_hardlinks and not stat.S_ISREG(st.st_mode):
            raise ValueError("Non-regular file rejected for Tier 1")
        if reject_hardlinks and st.st_nlink > 1:
            raise ValueError(f"Hard-linked file rejected for Tier 1 (nlink={st.st_nlink})")
        return resolved, _normalize_rel_posix(rel), (st.st_dev, st.st_ino)

    if not allow_missing_leaf:
        raise ValueError("Target file does not exist")

    # New-file Write: walk up to deepest existing ancestor without allowing '..' or symlinks
    parts_after: list[str] = []
    cur = candidate
    while not os.path.lexists(cur):
        if cur.name in ("", ".", ".."):
            raise ValueError("Unsafe path segment in new-file target")
        parts_after.append(cur.name)
        if cur.parent == cur:
            raise ValueError("Reached filesystem root before worktree")
        cur = cur.parent

    if reject_symlinks and _has_symlink_component(cur, root_real):
        raise ValueError("Symlink parent rejected for Tier 1")
    ancestor_real = Path(os.path.realpath(cur))
    if not os.path.exists(ancestor_real):
        raise ValueError("Broken symlink ancestor")
    try:
        rel_ancestor = ancestor_real.relative_to(root_real)
    except ValueError as exc:
        raise ValueError(f"New-file parent escapes worktree root: {ancestor_real}") from exc

    resolved = ancestor_real
    rel = rel_ancestor
    for seg in reversed(parts_after):
        resolved = resolved / seg
        rel = rel / seg
    st = os.stat(ancestor_real)
    return resolved, _normalize_rel_posix(rel), (st.st_dev, st.st_ino)


def _compute_line_deltas(
    tool_name: str,
    tool_input: dict[str, Any],
    resolved_target: Path,
) -> tuple[int, int, bool]:
    if tool_name == "Edit":
        old_s = str(tool_input.get("old_string", ""))
        new_s = str(tool_input.get("new_string", ""))
        removed = len(old_s.splitlines()) if old_s else 0
        added = len(new_s.splitlines()) if new_s else 0
        return added, removed, False
    if tool_name == "Write":
        content = str(tool_input.get("content", ""))
        added = len(content.splitlines()) if content else 0
        if resolved_target.is_file():
            try:
                st_size = resolved_target.stat().st_size
                if st_size > MAX_WRITE_EXISTING_SCAN_BYTES:
                    return added, -1, True
                existing_lines = len(resolved_target.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                existing_lines = 0
            return added, existing_lines, True
        return added, 0, False
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if not isinstance(edits, list):
            return 0, 0, False
        added = 0
        removed = 0
        for item in edits:
            if isinstance(item, dict):
                old_s = str(item.get("old_string", ""))
                new_s = str(item.get("new_string", ""))
                removed += len(old_s.splitlines()) if old_s else 0
                added += len(new_s.splitlines()) if new_s else 0
        return added, removed, False
    return 0, 0, False


def evaluate_tool_call(
    *,
    tool_name: str,
    tool_input: Any,
    worktree_root: Path,
    hook_cwd: Path | None = None,
    max_input_bytes: int = 65_536,
    max_relpath_chars: int = MAX_WATCH_RELPATH_CHARS,
) -> PolicyDecision:
    """Deterministically classify a raw Claude Code tool call into Tier 0, Tier 1, or Tier 2."""
    try:
        if not isinstance(tool_input, dict):
            raise CanonicalizationError("tool_input must be a JSON object")
        args_hash, _ = canonical_args_sha256(tool_input, max_bytes=max_input_bytes)
    except CanonicalizationError as exc:
        return PolicyDecision(
            tier=Tier.TIER_2,
            tool_name=tool_name,
            reason=f"fail_closed_input:{exc}",
            canonical_args_sha256="0" * 64,
        )

    if tool_input.get("_oversized") is True:
        return PolicyDecision(
            tier=Tier.TIER_2,
            tool_name=tool_name,
            reason="oversized_tool_input",
            canonical_args_sha256="0" * 64,
        )

    if tool_name in ALWAYS_ALLOW_INTERNAL_TOOLS:
        return PolicyDecision(
            tier=Tier.TIER_0,
            tool_name=tool_name,
            reason="internal_watch_reply",
            canonical_args_sha256=args_hash,
        )

    if tool_name in TIER_0_NONFILE_TOOLS:
        reason = (
            "safe_web_search"
            if tool_name == "WebSearch"
            else ("safe_tool_search" if tool_name == "ToolSearch" else "safe_builtin_nonfile")
        )
        return PolicyDecision(
            tier=Tier.TIER_0,
            tool_name=tool_name,
            reason=reason,
            canonical_args_sha256=args_hash,
        )

    # ALL Bash / shell / unknown / external MCP tools hard-blocked at Tier 2
    if tool_name == "Bash" or (tool_name not in TIER_0_TOOLS and tool_name not in TIER_1_CANDIDATE_TOOLS):
        return PolicyDecision(
            tier=Tier.TIER_2,
            tool_name=tool_name,
            reason="tier2_hard_blocked_tool",
            canonical_args_sha256=args_hash,
        )

    # Tier 0 safe in-worktree reads (inspect Glob pattern & Grep glob for secret harvesting; never block normal Grep code regex!)
    if tool_name in TIER_0_TOOLS:
        if tool_name == "Grep":
            val = tool_input.get("glob")
            if isinstance(val, str) and _is_secret_query_token(val):
                return PolicyDecision(Tier.TIER_2, tool_name, "secret_query_pattern_blocked", args_hash)
        elif tool_name == "Glob":
            for key in ("glob", "pattern"):
                val = tool_input.get(key)
                if isinstance(val, str) and _is_secret_query_token(val):
                    return PolicyDecision(Tier.TIER_2, tool_name, "secret_query_pattern_blocked", args_hash)

        # Strict per-tool path keys (defeats decoy file_path on Grep/Glob/LS!)
        if tool_name == "Read":
            if "path" in tool_input and tool_input.get("path") not in (None, "", tool_input.get("file_path")):
                return PolicyDecision(Tier.TIER_2, tool_name, "conflicting_path_key", args_hash)
            raw_path = tool_input.get("file_path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                return PolicyDecision(Tier.TIER_2, tool_name, "missing_file_path", args_hash)
        else:
            if "file_path" in tool_input and tool_input.get("file_path") not in (None, "", tool_input.get("path")):
                return PolicyDecision(Tier.TIER_2, tool_name, "conflicting_file_path_key", args_hash)
            raw_path = tool_input.get("path") or "."
            if not isinstance(raw_path, str):
                return PolicyDecision(Tier.TIER_2, tool_name, "non_string_path", args_hash)
        # Safe Claude runtime reads (~/.claude/skills/**, plugin skills, memory, tool-results) are Tier 0 in ALL modes!
        hook_cwd_str = str(hook_cwd) if hook_cwd else str(worktree_root)
        if is_safe_claude_runtime_path(raw_path, cwd=hook_cwd_str, for_write=False):
            try:
                expanded = os.path.expanduser(os.path.expandvars(raw_path))
                cand = Path(expanded) if os.path.isabs(expanded) else (Path(hook_cwd_str) / expanded)
                resolved_rt = Path(os.path.realpath(cand))
                claude_root = Path(os.path.realpath(Path.home() / ".claude"))
                rel_rt = _normalize_rel_posix(resolved_rt.relative_to(claude_root))
                return PolicyDecision(
                    tier=Tier.TIER_0,
                    tool_name=tool_name,
                    reason="safe_claude_runtime_read",
                    canonical_args_sha256=args_hash,
                    relative_path=f".claude/{rel_rt}",
                    raw_path=raw_path,
                    hook_cwd=str(hook_cwd) if hook_cwd else None,
                    target_realpath=str(resolved_rt),
                )
            except (ValueError, OSError):
                pass

        try:
            resolved, rel_posix, inode = resolve_confined_path(
                raw_path,
                worktree_root,
                hook_cwd=hook_cwd,
                allow_missing_leaf=(tool_name in ("Glob", "Grep")),
                reject_symlinks=False,
                reject_hardlinks=False,
            )
        except (ValueError, OSError) as exc:
            return PolicyDecision(Tier.TIER_2, tool_name, f"path_escape:{exc}", args_hash)
        if rel_posix != "." and _is_secret_path(rel_posix):
            return PolicyDecision(
                Tier.TIER_2, tool_name, "secret_path_blocked", args_hash,
                relative_path=rel_posix, target_realpath=str(resolved),
            )
        return PolicyDecision(
            tier=Tier.TIER_0,
            tool_name=tool_name,
            reason="safe_in_tree_read",
            canonical_args_sha256=args_hash,
            relative_path=rel_posix,
            raw_path=raw_path,
            hook_cwd=str(hook_cwd) if hook_cwd else None,
            target_realpath=str(resolved),
            target_inode=inode,
        )

    # Tier 1 candidate in-tree edits (Edit / Write / MultiEdit)
    if tool_name == "Edit" and bool(tool_input.get("replace_all")):
        return PolicyDecision(Tier.TIER_2, tool_name, "replace_all_escalated_tier2", args_hash)
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if isinstance(edits, list) and any(isinstance(e, dict) and e.get("replace_all") for e in edits):
            return PolicyDecision(Tier.TIER_2, tool_name, "replace_all_escalated_tier2", args_hash)

    raw_path = tool_input.get("file_path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return PolicyDecision(Tier.TIER_2, tool_name, "missing_file_path", args_hash)

    try:
        resolved, rel_posix, inode = resolve_confined_path(
            raw_path,
            worktree_root,
            hook_cwd=hook_cwd,
            allow_missing_leaf=(tool_name == "Write"),
            reject_symlinks=True,
            reject_hardlinks=True,
        )
    except (ValueError, OSError) as exc:
        return PolicyDecision(Tier.TIER_2, tool_name, f"path_escape:{exc}", args_hash)

    if len(rel_posix) > max_relpath_chars:
        return PolicyDecision(
            Tier.TIER_2, tool_name, "path_too_long_for_watch", args_hash,
            relative_path=rel_posix[-max_relpath_chars:],
            target_realpath=str(resolved),
        )

    allowed, allow_reason = _is_tier1_allowed_path(rel_posix)
    if not allowed:
        return PolicyDecision(
            Tier.TIER_2, tool_name, allow_reason, args_hash,
            relative_path=rel_posix,
            target_realpath=str(resolved),
        )

    added, removed, is_overwrite = _compute_line_deltas(tool_name, tool_input, resolved)
    if removed < 0:
        return PolicyDecision(
            Tier.TIER_2, tool_name, "large_file_overwrite_tier2", args_hash,
            relative_path=rel_posix,
            target_realpath=str(resolved),
            is_overwrite=True,
        )
    return PolicyDecision(
        tier=Tier.TIER_1,
        tool_name=tool_name,
        reason="scoped_source_edit",
        canonical_args_sha256=args_hash,
        relative_path=rel_posix,
        raw_path=raw_path,
        hook_cwd=str(hook_cwd) if hook_cwd else None,
        target_realpath=str(resolved),
        target_inode=inode,
        added_lines=added,
        removed_lines=removed,
        is_overwrite=is_overwrite,
    )


def verify_toctou_invariant(decision: PolicyDecision, worktree_root: Path) -> bool:
    """Re-resolve ORIGINAL raw_path from scratch against hook_cwd and re-verify inode/symlink/hardlink."""
    if decision.tier != Tier.TIER_1 or not decision.raw_path or not decision.target_realpath:
        return False
    if decision.target_inode is None:
        return False
    hook_cwd_path = Path(decision.hook_cwd) if decision.hook_cwd else None
    try:
        resolved, rel_posix, current_inode = resolve_confined_path(
            decision.raw_path,
            worktree_root,
            hook_cwd=hook_cwd_path,
            allow_missing_leaf=(decision.tool_name == "Write"),
            reject_symlinks=True,
            reject_hardlinks=True,
        )
    except (ValueError, OSError):
        return False
    if str(resolved) != decision.target_realpath:
        return False
    allowed, _ = _is_tier1_allowed_path(rel_posix)
    if not allowed:
        return False
    if current_inode != decision.target_inode:
        return False
    return True


# --- Optional Local Host Policy Overrides (~/.claude-watch/policy.json, 0o600, gitignored) ---

_SAFE_MCP_GLOB_RE = re.compile(r"^mcp__[A-Za-z0-9_-]+__[A-Za-z0-9_*?-]+$")
_SAFE_AUTO_NOTE_EXTENSIONS = frozenset({".md", ".txt"})
_VALID_LOCAL_POLICY_MODES = frozenset({"strict", "allow_unless_dangerous"})
_MAX_POLICY_CONFIG_BYTES = 16_384
_MAX_AUTO_NOTE_RELPATH_CHARS = 320
_LOCAL_AUTO_EDIT_EXCLUDED_BASENAMES = frozenset({
    "claude.md",
    "claude.local.md",
    "agents.md",
    ".mcp.json",
    "package.json",
    "pyproject.toml",
    "makefile",
    "gnumakefile",
    "cargo.toml",
    "build.rs",
    "conftest.py",
})

# Highly dangerous MCP action keywords (always excluded from auto-allow in allow_unless_dangerous mode)
_DANGEROUS_MCP_KEYWORDS = frozenset({
    "delete", "remove", "destroy", "drop", "purge", "wipe", "truncate", "erase",
    "login", "logout", "auth", "revoke", "grant", "password", "token", "secret", "cred",
    "send", "email", "mail", "publish", "push", "deploy", "release",
    "transfer", "pay", "buy", "charge", "billing",
    "exec", "shell", "bash", "eval", "sudo", "admin", "chmod", "chown", "kill", "reboot", "shutdown",
})

# Highly dangerous Bash base executables (always excluded from auto-allow)
_DANGEROUS_BASH_CMDS = frozenset({
    "rm", "rmdir", "unlink", "shred", "wipefs", "dd", "fdisk", "sfdisk", "parted",
    "umount", "losetup", "truncate",
    "sudo", "su", "doas", "pkexec", "chown", "chgrp", "passwd", "useradd", "usermod", "userdel", "visudo",
    "shutdown", "reboot", "poweroff", "halt", "init", "telinit",
    "killall", "pkill", "iptables", "ip6tables", "nft", "ufw", "firewall-cmd",
    "crontab", "at", "ssh", "scp", "sftp", "ftp", "telnet", "nc", "netcat", "ncat", "socat",
    "env", "printenv", "eval", "nohup",
})

_DANGEROUS_BASH_SUBSTR_RE = re.compile(
    r"(?:^|[/\s\"'=~:;<>(){},`])(?:\.ssh|\.aws|\.gnupg|\.azure|\.kube|\.claude(?:-watch(?:-run)?)?|\.claude\.json|\.credentials\.json|\.env(?:\.[A-Za-z0-9._-]+)?|\.netrc|\.git-credentials|\.npmrc|\.pypirc|\.config/(?:gh|gcloud)|\.docker/config\.json|/etc/claude-code|id_rsa|id_ed25519|id_ecdsa)(?=/|$|\s|[\"';&|<>(){},`])"
    r"|(?:^|[/\s\"'=~:;<>(){},`])(?:[^\s\"';&|<>(){},`/]*\.(?:pem|key|p12|pfx|jks|keystore))(?=$|\s|[\"';&|<>(){},`])"
    r"|(?:/mnt/[a-z]/users/[^/\s\"'`;&|<>()]+/appdata(?:/|$|\s|[\"';&|<>(){},`]))"
    r"|(?:\bdrop\s+(?:table|database|schema)\b|\btruncate\s+table\b|\bdelete\s+from\b)"
    r"|(?:shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir|pathlib\.Path[^\n]*\.unlink|rimraf|fs\.rmSync|fs\.unlinkSync)"
    r"|(?:>\s*>\s*|>\s*)(?:/etc/|/usr/|/bin/|/sbin/|/boot/|/dev/(?!null\b)|/sys/|/proc/|/var/|~/\.|\$HOME/\.)",
    re.IGNORECASE,
)

_PIPE_TO_SHELL_RE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node)\b",
    re.IGNORECASE,
)

_GIT_FLAGS_WITH_ARG = frozenset({"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})
_DANGEROUS_GIT_SUBCMDS = frozenset({"push", "rebase", "filter-branch", "filter-repo", "submodule", "gc", "prune"})
_DANGEROUS_KUBE_VERBS = frozenset({"delete", "apply", "patch", "replace", "edit", "exec", "drain", "cordon", "scale", "rollout"})
_DANGEROUS_DOCKER_VERBS = frozenset({"rm", "rmi", "prune", "kill", "stop", "push", "login", "exec"})
_DANGEROUS_SYSTEMCTL_VERBS = frozenset({"stop", "disable", "mask", "kill", "poweroff", "reboot", "halt", "isolate", "edit", "revert", "reset-failed"})


@dataclass(frozen=True)
class LocalPolicyOverrides:
    """Hardened user-local auto-allow rules (default mode='strict'; never auto-allows secrets or catastrophic ops)."""

    mode: str = "strict"  # "strict" | "allow_unless_dangerous"
    auto_allow_mcp_tools: tuple[str, ...] = ()
    deny_mcp_tools: tuple[str, ...] = ()
    auto_allow_note_extensions: frozenset[str] = frozenset()
    auto_allow_worktrees: frozenset[str] = frozenset()
    auto_allow_write_roots: tuple[str, ...] = ()

    def is_empty(self) -> bool:
        return (
            self.mode == "strict"
            and not self.auto_allow_mcp_tools
            and not self.auto_allow_note_extensions
            and not self.auto_allow_write_roots
        )


def _is_dangerous_mcp_tool(tool_name: str, deny_patterns: tuple[str, ...]) -> bool:
    for pat in deny_patterns:
        if fnmatch.fnmatchcase(tool_name, pat):
            return True
    # Split mcp__<server>__<action> and inspect action tokens cleanly
    parts = tool_name.split("__", 2)
    action = parts[2] if len(parts) == 3 else tool_name
    tokens = [t for t in re.split(r"[^a-z0-9]+", action.lower()) if t]
    for tok in tokens:
        if tok in _DANGEROUS_MCP_KEYWORDS:
            return True
    return False


def _split_bash_segments(cmd: str) -> list[list[str]] | None:
    """Split a Bash command into command segments across ;, &&, ||, |, &, newlines, and subshells."""
    # Normalize subshell/grouping/newline boundaries into ';' separators so nested `$(rm -rf /)` is inspected
    normalized = re.sub(r"\$\(|[()`{}\r\n]", " ; ", cmd)
    try:
        lexer = shlex.shlex(normalized, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return None

    segments: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok in ("&&", "||", ";", "|", "&") or all(ch in ";&|" for ch in tok):
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def is_dangerous_bash_command(cmd: str, *, _depth: int = 0) -> tuple[bool, str]:
    """Return `(True, reason)` if `cmd` matches any highly dangerous pattern; fail-closed on parse errors."""
    if not isinstance(cmd, str) or not cmd.strip():
        return True, "empty_command"
    if "\x00" in cmd:
        return True, "null_byte"
    if _DANGEROUS_BASH_SUBSTR_RE.search(strip_safe_claude_bash_refs(cmd)):
        return True, "sensitive_or_destructive_pattern"
    if _PIPE_TO_SHELL_RE.search(cmd):
        return True, "pipe_to_shell"

    segments = _split_bash_segments(cmd)
    if segments is None or not segments:
        return True, "unparseable_shell_syntax"

    for seg in segments:
        # Skip leading VAR=val env assignments
        idx = 0
        while idx < len(seg) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", seg[idx]):
            idx += 1
        if idx >= len(seg):
            continue
        args = seg[idx:]
        exe = os.path.basename(args[0]).lstrip("\\").lower()
        rest = args[1:]
        rest_low = [a.lower() for a in rest]

        if exe in ("sh", "bash", "zsh", "dash", "ksh"):
            for i, a in enumerate(rest):
                if a in ("-c", "-lc", "-ec") or (a.startswith("-") and not a.startswith("--") and "c" in a[1:]):
                    if _depth >= 1 or i + 1 >= len(rest):
                        return True, f"dangerous_nested_shell:{exe}"
                    sub_bad, sub_why = is_dangerous_bash_command(rest[i + 1], _depth=_depth + 1)
                    if sub_bad:
                        return True, f"dangerous_nested_shell:{sub_why}"
                    break

        if exe in _DANGEROUS_BASH_CMDS or exe.startswith("mkfs"):
            return True, f"dangerous_cmd:{exe}"

        if exe == "mount":
            # Read-only `mount` (no args or `-l`/`--show-labels`) merely lists mounts; mutating mount is dangerous
            if rest and not all(a in ("-l", "--show-labels") for a in rest):
                return True, "dangerous_cmd:mount"

        elif exe == "chmod":
            for a in rest:
                if a in ("-R", "--recursive") or "777" in a or "+s" in a or "u+s" in a or "g+s" in a:
                    return True, "dangerous_chmod"
                if a.startswith("-") and not a.startswith("--") and "R" in a[1:]:
                    return True, "dangerous_chmod"

        elif exe == "mv":
            for a in rest:
                if a in ("/", "/etc", "/usr", "/bin", "/sbin", "/var", "/home") or a.startswith(("/etc/", "/usr/", "/bin/", "/sbin/", "/boot/", "/dev/", "~/.")):
                    return True, "dangerous_mv_target"

        elif exe in ("curl", "wget"):
            for a in rest:
                al = a.lower()
                if a in ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "--post-data", "--post-file"):
                    return True, f"dangerous_http_upload:{exe}"
                if (len(a) > 2 and a[:2] in ("-d", "-F", "-T")) or re.match(r"^-x(?:post|put|delete|patch)$", al):
                    return True, f"dangerous_http_upload:{exe}"
                if al in ("post", "put", "delete", "patch") or al.startswith(("--data=", "--form=", "--upload-file=", "--post-data=", "--post-file=")):
                    return True, f"dangerous_http_upload:{exe}"

        elif exe == "rsync":
            if any(":" in a and not a.startswith("-") for a in rest):
                return True, "dangerous_remote_rsync"

        elif exe == "find":
            for a in rest_low:
                if a in ("-delete", "-exec", "-execdir", "-ok", "-okdir") or a.startswith("-fprint"):
                    return True, f"dangerous_find:{a}"

        elif exe == "xargs":
            # Inspect the subcommand xargs invokes
            sub_idx = 0
            while sub_idx < len(rest) and rest[sub_idx].startswith("-"):
                if rest[sub_idx] in ("-I", "-n", "-P", "-L", "-d", "-E", "-s") and sub_idx + 1 < len(rest):
                    sub_idx += 2
                else:
                    sub_idx += 1
            if sub_idx < len(rest):
                sub_exe = os.path.basename(rest[sub_idx]).lower()
                if sub_exe in _DANGEROUS_BASH_CMDS or sub_exe in ("sh", "bash", "zsh", "chmod"):
                    return True, f"dangerous_xargs:{sub_exe}"

        elif exe == "git":
            subcmd = ""
            skip_next = False
            sub_args: list[str] = []
            for tok in rest:
                if not subcmd:
                    if skip_next:
                        skip_next = False
                        continue
                    if tok in _GIT_FLAGS_WITH_ARG:
                        skip_next = True
                        continue
                    if tok.startswith("-"):
                        continue
                    subcmd = tok.lower()
                else:
                    sub_args.append(tok)
            if subcmd in _DANGEROUS_GIT_SUBCMDS:
                return True, f"dangerous_git:{subcmd}"
            if subcmd == "reset" and any(a in ("--hard", "--merge") for a in sub_args):
                return True, "dangerous_git:reset_hard"
            if subcmd == "clean" and any(a in ("-f", "--force") or (a.startswith("-") and not a.startswith("--") and "f" in a[1:]) for a in sub_args):
                return True, "dangerous_git:clean_force"
            if subcmd == "branch" and any(a in ("-D", "--delete") for a in sub_args):
                return True, "dangerous_git:branch_delete"
            if subcmd == "tag" and any(a in ("-d", "--delete") for a in sub_args):
                return True, "dangerous_git:tag_delete"
            if subcmd == "config" and any(a in ("--global", "--system") for a in sub_args):
                return True, "dangerous_git:config_global"
            if subcmd == "remote" and any(a in ("set-url", "add", "remove", "rm", "rename") for a in sub_args):
                return True, "dangerous_git:remote_mutate"
            if subcmd in ("checkout", "restore") and any(a in (".", "--") for a in sub_args):
                return True, f"dangerous_git:{subcmd}_discard"

        elif exe == "systemctl":
            for a in rest_low:
                if a in _DANGEROUS_SYSTEMCTL_VERBS:
                    return True, f"dangerous_systemctl:{a}"

        elif exe == "kubectl":
            for a in rest_low:
                if a in _DANGEROUS_KUBE_VERBS:
                    return True, f"dangerous_kubectl:{a}"

        elif exe == "helm":
            for a in rest_low:
                if a in ("uninstall", "delete", "upgrade", "rollback", "install"):
                    return True, f"dangerous_helm:{a}"

        elif exe == "terraform":
            for a in rest_low:
                if a in ("destroy", "apply", "force-unlock", "state"):
                    return True, f"dangerous_terraform:{a}"

        elif exe == "gcloud":
            for a in rest_low:
                if a in ("delete", "destroy", "add-iam-policy-binding", "set-iam-policy", "remove-iam-policy-binding", "deploy"):
                    return True, f"dangerous_gcloud:{a}"

        elif exe == "docker":
            for a in rest_low:
                if a in _DANGEROUS_DOCKER_VERBS or a == "--privileged":
                    return True, f"dangerous_docker:{a}"

        elif exe == "gh":
            for a in rest_low:
                if a in ("delete", "secret", "ssh-key", "gpg-key"):
                    return True, f"dangerous_gh:{a}"

    return False, "ok"


def load_local_policy_overrides(path: Path) -> tuple[LocalPolicyOverrides, str]:
    """Load ~/.claude-watch/policy.json using O_NOFOLLOW + fstat (0o600, owned by current EUID).

    Returns an empty LocalPolicyOverrides on missing or invalid files (strictly fail-closed).
    """
    empty = LocalPolicyOverrides()
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return empty, "missing"
    except OSError:
        return empty, "stat_error"

    if stat.S_ISLNK(lst.st_mode):
        return empty, "symlink_rejected"
    if not stat.S_ISREG(lst.st_mode):
        return empty, "not_regular_file"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return empty, "open_error"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return empty, "not_regular_file"
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return empty, "wrong_owner"
        if stat.S_IMODE(st.st_mode) & 0o077:
            return empty, "insecure_permissions"
        if st.st_size > _MAX_POLICY_CONFIG_BYTES:
            return empty, "oversized_config"
        raw_bytes = os.read(fd, _MAX_POLICY_CONFIG_BYTES + 1)
    except OSError:
        return empty, "read_error"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if len(raw_bytes) > _MAX_POLICY_CONFIG_BYTES:
        return empty, "oversized_config"

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return empty, "invalid_json"
    if not isinstance(data, dict):
        return empty, "invalid_json"

    raw_mode = data.get("mode", "strict")
    if not isinstance(raw_mode, str) or raw_mode.strip() not in _VALID_LOCAL_POLICY_MODES:
        return empty, "invalid_mode"
    mode = raw_mode.strip()

    mcp_patterns: list[str] = []
    raw_mcp = data.get("auto_allow_mcp_tools", [])
    if not isinstance(raw_mcp, list):
        return empty, "invalid_mcp_tools"
    for item in raw_mcp[:64]:
        if not isinstance(item, str) or not _SAFE_MCP_GLOB_RE.match(item.strip()):
            return empty, "invalid_mcp_pattern"
        mcp_patterns.append(item.strip())

    deny_mcp: list[str] = []
    raw_deny_mcp = data.get("deny_mcp_tools", [])
    if not isinstance(raw_deny_mcp, list):
        return empty, "invalid_deny_mcp_tools"
    for item in raw_deny_mcp[:64]:
        if not isinstance(item, str) or not _SAFE_MCP_GLOB_RE.match(item.strip()):
            return empty, "invalid_deny_mcp_pattern"
        deny_mcp.append(item.strip())

    note_exts: set[str] = set()
    raw_exts = data.get("auto_allow_note_extensions", [])
    if not isinstance(raw_exts, list):
        return empty, "invalid_note_extensions"
    for item in raw_exts[:8]:
        if not isinstance(item, str):
            return empty, "invalid_note_extension"
        ext = item.strip().casefold()
        if ext not in _SAFE_AUTO_NOTE_EXTENSIONS:
            return empty, "disallowed_note_extension"
        note_exts.add(ext)

    worktrees: set[str] = set()
    raw_wts = data.get("auto_allow_worktrees", [])
    if not isinstance(raw_wts, list):
        return empty, "invalid_worktrees"
    for item in raw_wts[:32]:
        if not isinstance(item, str) or not item.strip():
            return empty, "invalid_worktree"
        try:
            rp = os.path.realpath(os.path.expanduser(item.strip()))
            if rp not in ("/", os.path.realpath(str(Path.home()))):
                worktrees.add(rp)
        except OSError:
            return empty, "invalid_worktree"

    write_roots: list[str] = []
    raw_wroots = data.get("auto_allow_write_roots", [])
    if not isinstance(raw_wroots, list):
        return empty, "invalid_write_roots"
    home_real = os.path.realpath(str(Path.home()))
    for item in raw_wroots[:16]:
        if not isinstance(item, str) or not item.strip():
            return empty, "invalid_write_root"
        try:
            rp = os.path.realpath(os.path.expanduser(item.strip()))
            if rp in ("/", home_real) or _path_hits_secret(rp):
                return empty, "disallowed_write_root"
            if rp not in write_roots:
                write_roots.append(rp)
        except OSError:
            return empty, "invalid_write_root"

    return (
        LocalPolicyOverrides(
            mode=mode,
            auto_allow_mcp_tools=tuple(mcp_patterns),
            deny_mcp_tools=tuple(deny_mcp),
            auto_allow_note_extensions=frozenset(note_exts),
            auto_allow_worktrees=frozenset(worktrees),
            auto_allow_write_roots=tuple(write_roots),
        ),
        "ok",
    )


def match_local_auto_allow(
    *,
    overrides: LocalPolicyOverrides,
    tool_name: str,
    tool_input: dict[str, Any],
    worktree_root: Path,
    hook_cwd: Path | None = None,
    max_input_bytes: int = 65_536,
) -> tuple[bool, str, str | None]:
    """Check if a tool call qualifies for local auto-allow.

    - In `strict` mode: only explicit `auto_allow_mcp_tools` and `auto_allow_note_extensions` apply (NEVER Bash).
    - In `allow_unless_dangerous` mode: routine Bash, MCP tools, and in-worktree edits are allowed while
      highly dangerous commands, destructive/auth MCP actions, secret paths, dotfiles, symlinks, hardlinks,
      and out-of-worktree writes remain excluded and require approval.
    """
    if overrides.is_empty() or not isinstance(tool_input, dict):
        return False, "", None
    if tool_input.get("_oversized") is True:
        return False, "", None

    # 1. MCP tools (deny_mcp_tools always wins!)
    if tool_name.startswith("mcp__"):
        for pat in overrides.deny_mcp_tools:
            if fnmatch.fnmatchcase(tool_name, pat):
                return False, "", None
        for pat in overrides.auto_allow_mcp_tools:
            if fnmatch.fnmatchcase(tool_name, pat):
                return True, "local_policy_mcp_tool", None
        if overrides.mode == "allow_unless_dangerous":
            if not _is_dangerous_mcp_tool(tool_name, overrides.deny_mcp_tools):
                return True, "local_policy_mcp_default", None
        return False, "", None

    # 2. Bash (NEVER allowed in strict mode; in allow_unless_dangerous mode, exclude highly dangerous commands)
    if tool_name == "Bash":
        if overrides.mode != "allow_unless_dangerous":
            return False, "", None
        wt_real = os.path.realpath(worktree_root)
        if overrides.auto_allow_worktrees and wt_real not in overrides.auto_allow_worktrees:
            return False, "", None
        cmd = tool_input.get("command")
        if not isinstance(cmd, str):
            return False, "", None
        dangerous, _why = is_dangerous_bash_command(cmd)
        if dangerous:
            return False, "", None
        return True, "local_policy_safe_bash", None

    # 2b. Non-secret out-of-worktree reads (Read / Glob / Grep / LS) in allow_unless_dangerous mode
    if tool_name in TIER_0_TOOLS:
        if overrides.mode != "allow_unless_dangerous":
            return False, "", None
        if tool_name == "Grep":
            val = tool_input.get("glob")
            if isinstance(val, str) and _is_secret_query_token(val):
                return False, "", None
        elif tool_name == "Glob":
            for key in ("glob", "pattern"):
                val = tool_input.get(key)
                if isinstance(val, str) and _is_secret_query_token(val):
                    return False, "", None
        if tool_name == "Read":
            if "path" in tool_input and tool_input.get("path") not in (None, "", tool_input.get("file_path")):
                return False, "", None
            raw_path = tool_input.get("file_path")
            if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
                return False, "", None
        else:
            if "file_path" in tool_input and tool_input.get("file_path") not in (None, "", tool_input.get("path")):
                return False, "", None
            raw_path = tool_input.get("path") or "."
            if not isinstance(raw_path, str) or "\x00" in raw_path:
                return False, "", None
        base_cwd = str(hook_cwd) if hook_cwd else str(worktree_root)
        try:
            expanded = os.path.expanduser(os.path.expandvars(raw_path))
            cand = Path(expanded) if os.path.isabs(expanded) else (Path(base_cwd) / expanded)
            resolved_read = Path(os.path.realpath(cand))
        except OSError:
            return False, "", None
        home_real = Path(os.path.realpath(str(Path.home())))
        # Refuse root/home directory recursive scans via Glob/Grep/LS
        if tool_name != "Read" and resolved_read in (Path("/"), home_real):
            return False, "", None
        if _path_hits_secret(raw_path, cwd=base_cwd) or _path_hits_secret(str(resolved_read)):
            return False, "", None
        if _is_secret_path(str(resolved_read)):
            return False, "", None
        return True, "local_policy_safe_read", resolved_read.name or str(resolved_read)

    # 3. File edits (Write / Edit / MultiEdit)
    if tool_name in TIER_1_CANDIDATE_TOOLS:
        wt_real = os.path.realpath(worktree_root)
        if overrides.auto_allow_worktrees and wt_real not in overrides.auto_allow_worktrees:
            return False, "", None

        raw_path = tool_input.get("file_path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return False, "", None

        # In allow_unless_dangerous mode, allow Claude Code's own auto-memory Markdown writes under ~/.claude/projects/*/memory/*.md
        if overrides.mode == "allow_unless_dangerous" and is_safe_claude_runtime_path(
            raw_path,
            cwd=str(hook_cwd) if hook_cwd else str(worktree_root),
            for_write=True,
        ):
            try:
                canonical_args_sha256(tool_input, max_bytes=max_input_bytes)
                mem_root = Path(os.path.realpath(Path.home() / ".claude" / "projects"))
                resolved_mem, rel_mem, _inode = resolve_confined_path(
                    raw_path,
                    mem_root,
                    hook_cwd=None,
                    allow_missing_leaf=(tool_name == "Write"),
                    reject_symlinks=True,
                    reject_hardlinks=True,
                )
                _added, removed, _is_ow = _compute_line_deltas(tool_name, tool_input, resolved_mem)
                if removed >= 0:
                    return True, "local_policy_claude_memory", f".claude/projects/{rel_mem}"
            except (CanonicalizationError, ValueError, OSError):
                return False, "", None

        matched_write_root = False
        resolved: Path | None = None
        rel_posix = ""
        try:
            canonical_args_sha256(tool_input, max_bytes=max_input_bytes)
            resolved, rel_posix, _inode = resolve_confined_path(
                raw_path,
                worktree_root,
                hook_cwd=hook_cwd,
                allow_missing_leaf=(tool_name == "Write"),
                reject_symlinks=True,
                reject_hardlinks=True,
            )
        except (CanonicalizationError, ValueError, OSError):
            resolved = None

        if resolved is None and overrides.auto_allow_write_roots:
            for wroot in overrides.auto_allow_write_roots:
                wroot_p = Path(wroot)
                if not wroot_p.is_dir():
                    continue
                try:
                    canonical_args_sha256(tool_input, max_bytes=max_input_bytes)
                    resolved, rel_posix, _inode = resolve_confined_path(
                        raw_path,
                        wroot_p,
                        hook_cwd=None,
                        allow_missing_leaf=(tool_name == "Write"),
                        reject_symlinks=True,
                        reject_hardlinks=True,
                    )
                    matched_write_root = True
                    break
                except (CanonicalizationError, ValueError, OSError):
                    resolved = None

        if resolved is None:
            return False, "", None

        if len(rel_posix) > _MAX_AUTO_NOTE_RELPATH_CHARS:
            return False, "", None
        if _is_secret_path(rel_posix) or _path_hits_secret(str(resolved)):
            return False, "", None
        # Always keep dot-prefixed dirs/files (.git, .claude, .env, .github) and build/config/agent files gated
        parts = PurePosixPath(rel_posix).parts
        if any(seg.casefold().startswith(".") for seg in parts):
            return False, "", None
        if parts[-1].casefold() in _LOCAL_AUTO_EDIT_EXCLUDED_BASENAMES:
            return False, "", None

        if overrides.mode == "allow_unless_dangerous":
            _added, removed, _is_ow = _compute_line_deltas(tool_name, tool_input, resolved)
            if removed < 0:
                return False, "", None
            reason_tag = "local_policy_write_root_edit" if matched_write_root else "local_policy_worktree_edit"
            return True, reason_tag, rel_posix

        # Strict mode: only allow safe Markdown/text note edits passing full Tier 1 path rules
        if not overrides.auto_allow_note_extensions:
            return False, "", None
        if tool_name == "Edit" and bool(tool_input.get("replace_all")):
            return False, "", None
        if tool_name == "MultiEdit":
            edits = tool_input.get("edits")
            if isinstance(edits, list) and any(isinstance(e, dict) and e.get("replace_all") for e in edits):
                return False, "", None
        ok_path, _ = _is_tier1_allowed_path(rel_posix)
        if not ok_path:
            return False, "", None
        ext = PurePosixPath(rel_posix).suffix.casefold()
        if ext not in overrides.auto_allow_note_extensions:
            return False, "", None
        _added, removed, _is_ow = _compute_line_deltas(tool_name, tool_input, resolved)
        if removed < 0:
            return False, "", None
        reason_tag = "local_policy_write_root_note" if matched_write_root else "local_policy_note_edit"
        return True, reason_tag, rel_posix

    # 4. Other non-destructive built-in Claude tools (e.g., WebFetch, Skill, Agent, NotebookEdit) in allow_unless_dangerous mode
    if overrides.mode == "allow_unless_dangerous" and tool_name in ("WebFetch", "Skill", "Agent"):
        return True, "local_policy_builtin_tool", None

    return False, "", None
