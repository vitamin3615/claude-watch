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
import os
import stat
import sys
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any

from claude_watch.crypto import CanonicalizationError, canonical_args_sha256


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
SECRET_DIR_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".claude", ".claude-watch", ".git"})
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
    ".npmrc",
    ".pypirc",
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
