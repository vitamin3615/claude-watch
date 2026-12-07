"""Centralized security, timing, and path configuration for Claude Watch Host."""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class HostConfig:
    # Secret & state directory (host keys, SQLite WAL, audit log) — denied in managed-settings & hooks
    home_dir: Path = field(default_factory=lambda: Path(os.environ.get("CLAUDE_WATCH_HOME") or (Path.home() / ".claude-watch")))
    # Separate runtime socket directory so bridge.sock is isolated from private keys & state.db
    runtime_dir: Path = field(default_factory=lambda: Path(os.environ.get("CLAUDE_WATCH_RUN_DIR") or (Path.home() / ".claude-watch-run")))

    ws_bind_host: str = "127.0.0.1"
    ws_bind_port: int = 8765
    tls_extra_sans: tuple[str, ...] = ()
    use_tls: bool = True

    # Zero-Knowledge Cloudflare Relay (replaces Tailscale completely when configured!)
    relay_url: str = ""
    relay_room_id: str = ""
    relay_gate_secret: str = ""

    # Cryptographic & Approval Invariants (Panel + Audit Consensus)
    approval_ttl_seconds: int = 45
    pretool_hold_timeout_seconds: int = 540  # Safely under Claude Code's 600s PreToolUse hook ceiling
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
    active_turn_max_seconds: int = 7200    # 2-hour hard wall cap for active long-running tasks
    stale_turn_expiry_seconds: float = 90.0

    # Long-Running Task Notifications & Zero-Content ntfy Wake Ping (v1.1.0)
    notify_min_pc_turn_seconds: float = 30.0
    notify_ack_timeout_seconds: float = 8.0
    desk_presence_ttl_seconds: float = 43_200.0  # 12h mtime TTL for notification suppression only
    notify_cooldown_seconds: float = 60.0
    notify_daily_cap: int = 50
    trash_retention_days: int = 30
    trash_max_bytes: int = 512 * 1024 * 1024

    # Payload Size & Fail-Closed Limits
    max_tool_input_bytes: int = 65_536
    max_opus_audio_bytes: int = 512 * 1024  # Matches OpusFramer & Relay 960 KiB frame ceiling (~685 KiB Base64+E2EE)
    max_reply_text_chars: int = 600
    max_watch_relpath_chars: int = 64

    # Local Speech Engine Defaults
    # Converged v2: CLI defaults --tts-mode watch (zero PC TTS models; streams text chunks to Watch TTS),
    # while "local" keeps legacy Piper/Mock Opus synthesis for unit tests or optional LAN HD mode.
    tts_mode: str = "local"  # "watch" | "local"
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
    def unix_socket_path(self) -> Path:
        return self.runtime_dir / "bridge.sock"

    @property
    def pid_file_path(self) -> Path:
        return self.runtime_dir / "daemon.pid"

    @property
    def relay_config_path(self) -> Path:
        return self.home_dir / "relay.json"

    @property
    def notify_config_path(self) -> Path:
        return self.home_dir / "notify.json"

    @property
    def policy_config_path(self) -> Path:
        return self.home_dir / "policy.json"

    @property
    def trash_dir(self) -> Path:
        return self.home_dir / "trash"

    @property
    def desk_presence_path(self) -> Path:
        return self.runtime_dir / "at_desk"

    def ensure_dirs(self) -> None:
        for d in (self.home_dir, self.runtime_dir):
            if os.path.islink(d):
                raise PermissionError(f"Refusing symlink directory: {d}")
            old_umask = os.umask(0o077)
            try:
                d.mkdir(parents=True, exist_ok=True, mode=0o700)
            finally:
                os.umask(old_umask)
            st = os.lstat(d)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"Refusing non-directory or symlink: {d}")
            os.chmod(d, 0o700)
            mode = stat.S_IMODE(os.lstat(d).st_mode)
            if mode & 0o077:
                raise PermissionError(f"Refusing insecure directory permissions {oct(mode)} on {d}")
