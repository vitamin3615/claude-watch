"""Centralized security, timing, and path configuration for Claude Watch Host."""
from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class HostConfig:
    # Secret & state directory (host keys, SQLite WAL, audit log) — denied in managed-settings & hooks
    home_dir: Path = field(default_factory=lambda: Path(os.environ.get("CLAUDE_WATCH_HOME", Path.home() / ".claude-watch")))
    # Separate runtime directory (daemon.pid; also keys the bridge pipe name) isolated from private keys & state.db
    runtime_dir: Path = field(default_factory=lambda: Path(os.environ.get("CLAUDE_WATCH_RUN_DIR", Path.home() / ".claude-watch-run")))

    ws_bind_host: str = "127.0.0.1"
    ws_bind_port: int = 8765
    tls_extra_sans: tuple[str, ...] = ()
    use_tls: bool = True

    # Cryptographic & Approval Invariants (Panel + Audit Consensus)
    approval_ttl_seconds: int = 45
    watch_tap_guard_ms: int = 1500
    hook_correlation_window_ms: int = 1200
    pairing_ttl_seconds: int = 180
    ws_auth_timeout_seconds: float = 5.0
    ws_pre_auth_max_bytes: int = 16_384
    ws_send_timeout_seconds: float = 2.0

    # Consumer ToS Human-In-The-Loop Cadence Guardrails
    max_in_flight: int = 1
    inter_turn_cooldown_seconds: float = 3.0
    max_turns_per_10_min: int = 12
    max_turns_per_hour: int = 50
    idle_detach_seconds: int = 900         # 15-minute host idle session ceiling
    stale_turn_expiry_seconds: float = 600.0

    # Payload Size & Fail-Closed Limits
    max_tool_input_bytes: int = 65_536
    max_opus_audio_bytes: int = 2 * 1024 * 1024
    max_reply_text_chars: int = 600
    max_watch_relpath_chars: int = 64

    # Local Speech Engine Defaults ("auto" picks CUDA large-v3-turbo on NVIDIA GPUs, or fast int8 small.en on AMD/Intel CPUs like GEEKOM A8 Max!)
    whisper_model: str = "auto"
    whisper_device: str = "auto"
    whisper_compute_type: str = "auto"
    piper_voice_path: str = ""
    preload_speech: bool = False

    # Security flags (require_claude_parent can be relaxed ONLY in unit tests!)
    require_claude_parent: bool = True
    require_ws_auth: bool = True

    @property
    def state_db_path(self) -> Path:
        return self.home_dir / "state.db"

    @property
    def audit_log_path(self) -> Path:
        return self.home_dir / "audit.jsonl"

    @property
    def host_key_path(self) -> Path:
        return self.home_dir / "host_ecdsa_p256.pem"

    @property
    def tls_cert_path(self) -> Path:
        return self.home_dir / "tls_cert.pem"

    @property
    def tls_key_path(self) -> Path:
        return self.home_dir / "tls_key.pem"

    @property
    def bridge_pipe_name(self) -> str:
        # Derived from runtime_dir so simulator/test daemons (separate CLAUDE_WATCH_RUN_DIR) never share a pipe.
        digest = hashlib.sha256(os.path.normcase(os.path.abspath(self.runtime_dir)).encode("utf-8")).hexdigest()[:16]
        return rf"\\.\pipe\claude-watch-{digest}"

    @property
    def pid_file_path(self) -> Path:
        return self.runtime_dir / "daemon.pid"

    def ensure_dirs(self) -> None:
        """Create home/runtime dirs and lock them, and everything already inside, to the current user."""
        # Imported lazily so hooks (which only need bridge_pipe_name) skip loading pywin32.
        from claude_watch.winsys import is_owner_only, restrict_to_owner

        for d in (self.home_dir, self.runtime_dir):
            d.mkdir(parents=True, exist_ok=True)
            # Explicit/protected ACLs on existing children (e.g. a key file moved in) survive a parent ACL change,
            # so every entry is locked individually; a junction would redirect keys into a foreign ACL.
            for root, dirs, files in os.walk(d):
                for p in (Path(root), *(Path(root) / n for n in dirs + files)):
                    if os.lstat(p).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                        raise PermissionError(f"Refusing reparse point (junction/symlink) in secret directory: {p}")
                    restrict_to_owner(p)
                    if not is_owner_only(p):
                        raise PermissionError(f"Refusing path whose ACL grants access beyond the current user: {p}")
