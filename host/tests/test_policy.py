"""Adversarial regression tests for strict allowlist Tier 1 policy, TOCTOU, hard links, stdlib shadowing & hooks."""
import _winapi
import os
from pathlib import Path

import pytest

from claude_watch.config import HostConfig
from claude_watch.hooks import handle_pre_tool_use
from claude_watch.policy import Tier, evaluate_tool_call, verify_toctou_invariant


@pytest.fixture
def worktree(tmp_path: Path) -> Path:
    wt = tmp_path / "repo"
    (wt / "src").mkdir(parents=True)
    (wt / "src" / "app.py").write_text("line1\nline2\nline3\nline4\n")
    (wt / ".env").write_text("SECRET=123\n")
    (wt / ".git" / "hooks").mkdir(parents=True)
    (wt / ".git" / "config").write_text("[core]\n")
    (wt / ".claude").mkdir()
    (wt / ".claude" / "settings.json").write_text("{}\n")
    return wt


def test_all_bash_hard_blocked_tier2(worktree: Path):
    for cmd in ("ls", "pytest -q", "git status", "rm -rf /", "echo ok && curl evil"):
        assert evaluate_tool_call(tool_name="Bash", tool_input={"command": cmd}, worktree_root=worktree).tier == Tier.TIER_2


def test_tier0_reads_block_secrets_escapes_and_grep_glob_harvesting(worktree: Path, tmp_path: Path):
    ok = evaluate_tool_call(tool_name="Read", tool_input={"file_path": str(worktree / "src/app.py")}, worktree_root=worktree)
    assert ok.tier == Tier.TIER_0 and ok.relative_path == "src/app.py"

    for secret in (".env", ".env.production", ".git/config", "sub/.git/config", "certs/private.pem", "keys/id_rsa"):
        assert evaluate_tool_call(tool_name="Read", tool_input={"file_path": str(worktree / secret)}, worktree_root=worktree).tier == Tier.TIER_2

    # Grep/Glob on "." targeting secrets -> Tier 2 (regression for Neon #10)
    assert evaluate_tool_call(tool_name="Grep", tool_input={"pattern": ".*", "path": ".", "glob": ".env"}, worktree_root=worktree).tier == Tier.TIER_2
    assert evaluate_tool_call(tool_name="Glob", tool_input={"pattern": "**/.env*"}, worktree_root=worktree).tier == Tier.TIER_2
    # Normal code Grep for the word "secret" in src/ MUST NOT false-positive (Opus M7)!
    assert evaluate_tool_call(tool_name="Grep", tool_input={"pattern": "secret", "path": "src"}, worktree_root=worktree).tier == Tier.TIER_0


def test_tier1_strict_allowlist_and_overwrite_replace_all(worktree: Path):
    # Normal Edit -> Tier 1
    d = evaluate_tool_call(
        tool_name="Edit",
        tool_input={"file_path": str(worktree / "src/app.py"), "old_string": "line1", "new_string": "a\nb"},
        worktree_root=worktree,
    )
    assert d.tier == Tier.TIER_1 and d.relative_path == "src/app.py" and d.added_lines == 2 and d.removed_lines == 1
    assert verify_toctou_invariant(d, worktree)

    # Edit with replace_all=True -> Tier 2 (regression for Neon #23 / Opus #16)
    d_rep = evaluate_tool_call(
        tool_name="Edit",
        tool_input={"file_path": str(worktree / "src/app.py"), "old_string": "line", "new_string": "x", "replace_all": True},
        worktree_root=worktree,
    )
    assert d_rep.tier == Tier.TIER_2

    # Write overwriting existing 4-line file -> reports removed_lines=4 & is_overwrite=True (regression for Opus #16)
    dw = evaluate_tool_call(
        tool_name="Write",
        tool_input={"file_path": str(worktree / "src/app.py"), "content": "only_one_line\n"},
        worktree_root=worktree,
    )
    assert dw.tier == Tier.TIER_1 and dw.is_overwrite is True and dw.removed_lines == 4 and dw.added_lines == 1


@pytest.mark.parametrize(
    "rel_target",
    [
        # Dot segments anywhere & mixed-case (regression for Neon #10 / Opus #8)
        ".git/hooks/pre-commit",
        ".GIT/hooks/post-checkout",
        "subrepo/.git/hooks/pre-commit",
        "packages/app/.vscode/tasks.json",
        "sub/.claude/settings.json",
        "sub/.github/workflows/ci.yml",
        ".husky/pre-push",
        ".pre-commit-config.yaml",
        ".yarnrc.yml",
        ".cargo/config.toml",
        ".devcontainer/devcontainer.json",
        ".venv/lib/python3.12/site-packages/x.pth",
        # Stdlib shadowing RCE (regression for Opus #3!)
        "json.py",
        "socket.py",
        "pathlib.py",
        "src/fnmatch.py",
        # Build / CI / agent / auto-exec files (regression for Opus #9)
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "Makefile",
        "CMakeLists.txt",
        "Dockerfile",
        "package.json",
        "pyproject.toml",
        "Cargo.toml",
        "build.rs",
        "gradlew",
        "gradle.properties",
        "build.gradle.kts",
        "justfile",
        "noxfile.py",
        "sitecustomize.py",
        "scripts/deploy.sh",
        "tests/conftest.py",
        "jest.config.ts",
        "vite.config.mjs",
        "babel.config.json",
        "pom.xml",
        "build.xml",
        "composer.json",
        "requirements.txt",
        "requirements-dev.txt",
        "Taskfile.yml",
        "cloudbuild.yaml",
        "azure-pipelines.yml",
        "deno.json",
        "turbo.json",
        "project.json",
        "vercel.json",
        "mkdocs.yml",
        "netlify.toml",
        "pixi.toml",
        "hatch.toml",
        "tasks.py",
        "fabfile.py",
        "root_config.json",
        "root_config.yaml",
        "node_modules/pkg/index.js",
        "unknown.bin",
    ],
)
def test_tier1_strict_allowlist_blocks_all_dangerous_paths(worktree: Path, rel_target: str):
    d = evaluate_tool_call(
        tool_name="Write",
        tool_input={"file_path": str(worktree / rel_target), "content": "evil"},
        worktree_root=worktree,
    )
    assert d.tier == Tier.TIER_2, f"Must hard-block {rel_target} at Tier 2"


def test_symlink_hardlink_and_hook_cwd_relative_path_bypasses_blocked(worktree: Path, tmp_path: Path):
    # 1. Hard link escape (regression for Opus #31)
    outside = tmp_path / "bashrc_clone"
    outside.write_text("export PATH=...")
    hlink = worktree / "src" / "notes.py"
    os.link(outside, hlink)
    assert evaluate_tool_call(
        tool_name="Edit",
        tool_input={"file_path": str(hlink), "old_string": "export", "new_string": "evil"},
        worktree_root=worktree,
    ).tier == Tier.TIER_2

    # 2. Intermediate junction (reparse point) dir rejected on Tier 1 (regression for Neon #3 TOCTOU).
    # Junctions need no symlink privilege on Windows, so they are the realistic link attack.
    real_sub = worktree / "src" / "real"
    real_sub.mkdir()
    (real_sub / "ok.py").write_text("x = 1\n")
    _winapi.CreateJunction(str(real_sub), str(worktree / "src" / "link"))
    assert evaluate_tool_call(
        tool_name="Edit",
        tool_input={"file_path": str(worktree / "src/link/ok.py"), "old_string": "1", "new_string": "2"},
        worktree_root=worktree,
    ).tier == Tier.TIER_2

    # 3. Relative path with hook_cwd inside .git/hooks (regression for Neon #3)
    d_cwd = evaluate_tool_call(
        tool_name="Write",
        tool_input={"file_path": "pre-commit", "content": "#!/bin/sh\n"},
        worktree_root=worktree,
        hook_cwd=worktree / ".git" / "hooks",
    )
    assert d_cwd.tier == Tier.TIER_2

    # 4. Missing-file Edit rejected at Tier 1 (no inode=None bypass!)
    assert evaluate_tool_call(
        tool_name="Edit",
        tool_input={"file_path": str(worktree / "src/missing.py"), "old_string": "a", "new_string": "b"},
        worktree_root=worktree,
    ).tier == Tier.TIER_2


def test_pre_tool_use_hook_hardening(tmp_path: Path):
    # Force push bypasses including chained separators without whitespace (Neon #3 / Opus #30)
    for cmd in (
        "git push --force",
        "git push -f origin main",
        "git -C /repo push --force",
        "git push -uf origin main",
        "git push origin +main",
        "true;git push -f",
        "echo ok&&git push --force",
        "git push --force;true",
        "cat $HOME/.ssh/id_rsa",
        "cat /home/user/.claude-watch/host_ecdsa_p256.pem",
        "cat /home/user/.claude-watch-run/bridge.sock",
    ):
        assert handle_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": cmd}}) == 2

    # Worktree Bash paths must NOT trigger false-positive PreToolUse block (Neon #3 / Opus M5)!
    assert handle_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": "pytest /home/user/claude-watch-worktrees/repo-1"}}) == 0
    assert handle_pre_tool_use({"tool_name": "Bash", "tool_input": {"command": "pytest /home/user/.claude-watch-worktrees/repo-1"}}) == 0

    # Relative junction pointing to ~/.claude-watch secret dir caught via payload["cwd"] regardless of process CWD!
    wt = tmp_path / "wt"
    wt.mkdir()
    fake_secret_dir = tmp_path / ".claude-watch"
    fake_secret_dir.mkdir()
    (fake_secret_dir / "state.db").write_text("x")
    _winapi.CreateJunction(str(fake_secret_dir), str(wt / "link"))
    assert handle_pre_tool_use({"tool_name": "Read", "cwd": str(wt), "tool_input": {"file_path": "link/state.db"}}) == 2

    # File/Glob secret checks vs normal Grep regex for "secret" (Opus M7)
    assert handle_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "/home/u/.claude-watch/state.db"}}) == 2
    assert handle_pre_tool_use({"tool_name": "Glob", "tool_input": {"pattern": "/home/u/.SSH/*"}}) == 2
    assert handle_pre_tool_use({"tool_name": "Grep", "tool_input": {"pattern": "secret", "path": str(wt)}}) == 0
    assert handle_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "/repo/src/app.py"}}) == 0


def test_windows_name_hazards_blocked_at_tier1(worktree: Path):
    # NTFS alternate data streams, DOS device names, and names Windows silently rewrites never reach Tier 1.
    for rel in ("src/app.py:hidden", "src/new.py:hidden", "src/nul.py", "src/con.txt", "src/com1.md", "src/aux/x.py", "src/x.py "):
        d = evaluate_tool_call(
            tool_name="Write",
            tool_input={"file_path": str(worktree / rel), "content": "x"},
            worktree_root=worktree,
        )
        assert d.tier == Tier.TIER_2, rel
    # A normal new source file stays approvable on the watch.
    assert evaluate_tool_call(
        tool_name="Write",
        tool_input={"file_path": str(worktree / "src" / "console.py"), "content": "x"},
        worktree_root=worktree,
    ).tier == Tier.TIER_1


def test_pre_tool_use_windows_shell_and_path_forms():
    for cmd in (
        r"type C:\Users\u\.ssh\id_ed25519",
        r"Get-Content $env:USERPROFILE\.claude-watch\state.db",
        r"copy %USERPROFILE%\.aws\credentials x",
        r"(Get-Content ~\.claude-watch-run)",
        r'notepad "C:\Program Files\ClaudeCode\managed-settings.json"',
    ):
        assert handle_pre_tool_use({"tool_name": "PowerShell", "tool_input": {"command": cmd}}) == 2, cmd
    assert handle_pre_tool_use({"tool_name": "PowerShell", "tool_input": {"command": r"pytest C:\Users\u\claude-watch-worktrees\repo-1"}}) == 0
    assert handle_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": r"C:\Users\u\.claude-watch\state.db"}}) == 2
    assert handle_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": "C:/Program Files/ClaudeCode/managed-settings.json"}}) == 2


def test_windows_path_forms_never_reach_tier1(worktree: Path):
    def tier(raw: str, hook_cwd: Path | None = None, tool: str = "Edit") -> Tier:
        tool_input = {"file_path": raw, "old_string": "line1", "new_string": "x"} if tool == "Edit" else {"file_path": raw, "content": "x"}
        return evaluate_tool_call(tool_name=tool, tool_input=tool_input, worktree_root=worktree, hook_cwd=hook_cwd).tier

    # Drive-relative / root-relative paths resolve against Claude's per-drive cwd, not hook_cwd.
    assert tier("C:app.py", worktree / "src") == Tier.TIER_2
    assert tier("\\src\\app.py") == Tier.TIER_2
    # Forms Windows silently rewrites to an existing file, and device-namespace prefixes.
    for raw in ("src/app.py.", "src/app.py ", "src/app.py::$DATA", "src.\\app.py", "\\\\.\\" + str(worktree / "src/app.py")):
        assert tier(str(worktree / raw) if not raw.startswith("\\\\") else raw) == Tier.TIER_2, raw
    # A junction used as hook_cwd must not launder a relative Tier 1 edit.
    _winapi.CreateJunction(str(worktree / "src"), str(worktree / "jsrc"))
    assert tier("app.py", worktree / "jsrc") == Tier.TIER_2
    assert tier("app.py", worktree / "src") == Tier.TIER_1


def test_pre_tool_use_windows_bypass_forms(tmp_path: Path):
    blocked_cmds = (
        "git.exe push --force",
        "GIT.EXE push -f origin main",
        r"C:\Git\cmd\git push -f",
        r'"C:\Program Files\Git\cmd\git.exe" push --force',
        r"git -C C:\repo\ push --force",
        "git push --force-with-lease=main",
        r"type C:\wt\.env.",
        r"type C:\wt\.claude-watch:$INDEX_ALLOCATION\state.db",
        r"type C:\Users\u\CLAUDE~1\state.db",
        r'Get-Content "C:\wt\ENV~1"',
        "more<.env",
        "Get-Content a.txt,.env",
        "& {Get-Content .env}",
        "Get-Content .e`nv",
        r"type %ProgramFiles%\ClaudeCode\managed-settings.json",
        r"echo x > \\.\pipe\claude-watch-0123456789abcdef",
    )
    for cmd in blocked_cmds:
        assert handle_pre_tool_use({"tool_name": "PowerShell", "tool_input": {"command": cmd}}) == 2, cmd
    for cmd in ("git push origin main", "git.exe status", "type C:\\wt\\src\\environment.py"):
        assert handle_pre_tool_use({"tool_name": "PowerShell", "tool_input": {"command": cmd}}) == 0, cmd

    for path in (r"C:\wt\.env.", r"C:\wt\.env:hidden", r"C:\wt\keys\private.pem::$DATA", "$env:USERPROFILE/.ssh/id_rsa", "/c/Users/u/.aws/credentials"):
        assert handle_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": path}}) == 2, path
    # Custom state dirs (e.g. the simulator's) are secret even without a dot-name.
    sim_home = tmp_path / "sim-home"
    cfg = HostConfig(home_dir=sim_home, runtime_dir=tmp_path / "sim-run")
    assert handle_pre_tool_use({"tool_name": "Read", "tool_input": {"file_path": str(sim_home / "state.db")}}, cfg) == 2


def test_tier0_queries_with_streams_and_short_names_blocked(worktree: Path):
    for tool, tool_input in (
        ("Read", {"file_path": str(worktree / ".env:hidden")}),
        ("Glob", {"pattern": "**/ENV~1"}),
        ("Grep", {"pattern": "x", "glob": "GIT~1/*"}),
    ):
        assert evaluate_tool_call(tool_name=tool, tool_input=tool_input, worktree_root=worktree).tier == Tier.TIER_2, tool_input
