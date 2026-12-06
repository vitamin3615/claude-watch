"""Atomic SQLite WAL replay/key/cadence store and append-only audit logger."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class PairedWatch:
    watch_id: str
    watch_pub_spki_b64: str
    paired_at: int
    last_monotonic_seq: int


@dataclass(frozen=True)
class PairingChallenge:
    pair_code: str
    nonce_b64: str
    expires_at: int
    require_host_confirm: bool = True
    host_approved: int = 0  # 0=pending, 1=approved, -1=rejected
    pending_watch_id: str = ""
    pending_watch_pub: str = ""
    pending_sas: str = ""
    failed_attempts: int = 0


class AuditLogger:
    """Append-only JSONL audit log (never chmod 0400; compatible with chattr +a)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.close(fd)

    def log(self, event: str, data: dict[str, Any]) -> None:
        sanitized: dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, str) and len(v) > 256:
                sanitized[k] = v[:256] + "...(trunc)"
            else:
                sanitized[k] = v
        record = {"ts": round(time.time(), 3), "event": event, **sanitized}
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())


class StateStore:
    """Single-operator atomic SQLite WAL store for keys, host_seq, replay protection, and ToS cadence caps."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        old_umask = os.umask(0o077)
        try:
            self._conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
            if db_path.exists():
                os.chmod(db_path, 0o600)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()
        finally:
            os.umask(old_umask)

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS host_meta (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                host_boot_id TEXT NOT NULL,
                host_seq INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS paired_watch (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                watch_id TEXT NOT NULL,
                watch_pub_spki_b64 TEXT NOT NULL,
                paired_at INTEGER NOT NULL,
                last_monotonic_seq INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS pairing_challenges (
                nonce_b64 TEXT PRIMARY KEY,
                pair_code TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                require_host_confirm INTEGER NOT NULL DEFAULT 1,
                host_approved INTEGER NOT NULL DEFAULT 0,
                pending_watch_id TEXT NOT NULL DEFAULT '',
                pending_watch_pub TEXT NOT NULL DEFAULT '',
                pending_sas TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS consumed_requests (
                session_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                consumed_at INTEGER NOT NULL,
                PRIMARY KEY (session_id, request_id)
            );

            CREATE TABLE IF NOT EXISTS turn_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                turn_id TEXT UNIQUE NOT NULL,
                session_id TEXT NOT NULL DEFAULT '',
                mode TEXT NOT NULL,
                started_at REAL NOT NULL,
                completed_at REAL
            );
            """
        )
        # Schema migration for pre-Round-2 DBs
        existing_cols = {
            row[1] for row in self._conn.execute("PRAGMA table_info(pairing_challenges)").fetchall()
        }
        for col_name, col_def in (
            ("failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("require_host_confirm", "INTEGER NOT NULL DEFAULT 1"),
            ("host_approved", "INTEGER NOT NULL DEFAULT 0"),
            ("pending_watch_id", "TEXT NOT NULL DEFAULT ''"),
            ("pending_watch_pub", "TEXT NOT NULL DEFAULT ''"),
            ("pending_sas", "TEXT NOT NULL DEFAULT ''"),
        ):
            if col_name not in existing_cols:
                self._conn.execute(f"ALTER TABLE pairing_challenges ADD COLUMN {col_name} {col_def}")
        # Ensure host_meta singleton row exists
        row = self._conn.execute("SELECT host_boot_id FROM host_meta WHERE slot = 1").fetchone()
        if row is None:
            self._conn.execute(
                "INSERT INTO host_meta (slot, host_boot_id, host_seq) VALUES (1, ?, 0)",
                (secrets.token_hex(8),),
            )

    def close(self) -> None:
        self._conn.close()

    # --- Persisted Host Monotonic Counter (Anti-Replay for Host->Watch Envelopes) ---

    def next_host_seq(self) -> tuple[str, int]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute("SELECT host_boot_id, host_seq FROM host_meta WHERE slot = 1").fetchone()
            boot_id, seq = row[0], int(row[1]) + 1
            self._conn.execute("UPDATE host_meta SET host_seq = ? WHERE slot = 1", (seq,))
            self._conn.execute("COMMIT")
            return boot_id, seq
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    # --- Pairing & Key Pinning (Single Operator, 6-Digit Code + 3-Strike Burn + Host SAS Confirm) ---

    def create_pairing_challenge(
        self,
        nonce_b64: str,
        expires_at: int,
        pair_code: str = "000000",
        *,
        require_host_confirm: bool = True,
    ) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            # Supersede any prior unused pairing challenges
            self._conn.execute("UPDATE pairing_challenges SET used = 1 WHERE used = 0")
            self._conn.execute(
                """
                INSERT INTO pairing_challenges (
                    nonce_b64, pair_code, expires_at, used, failed_attempts,
                    require_host_confirm, host_approved, pending_watch_id, pending_watch_pub, pending_sas
                ) VALUES (?, ?, ?, 0, 0, ?, ?, '', '', '')
                """,
                (nonce_b64, pair_code, expires_at, 1 if require_host_confirm else 0, 0 if require_host_confirm else 1),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def _row_to_challenge(self, row: tuple[Any, ...]) -> PairingChallenge:
        return PairingChallenge(
            pair_code=row[0],
            nonce_b64=row[1],
            expires_at=int(row[2]),
            require_host_confirm=bool(row[3]),
            host_approved=int(row[4]),
            pending_watch_id=str(row[5]),
            pending_watch_pub=str(row[6]),
            pending_sas=str(row[7]),
            failed_attempts=int(row[8]),
        )

    def lookup_or_burn_pairing_code(
        self,
        pair_code: str,
        now: int,
        max_failures: int = 3,
    ) -> tuple[PairingChallenge | None, str]:
        """Atomically look up active pair_code; increment failures & burn active challenges after max_failures."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                """
                SELECT pair_code, nonce_b64, expires_at, require_host_confirm, host_approved,
                       pending_watch_id, pending_watch_pub, pending_sas, failed_attempts
                FROM pairing_challenges
                WHERE pair_code = ? AND used = 0 AND expires_at >= ? AND failed_attempts < ?
                """,
                (pair_code, now, max_failures),
            ).fetchone()
            if row is not None:
                self._conn.execute("COMMIT")
                return self._row_to_challenge(row), "ok"

            # Wrong code: increment global failed_attempts on all active challenges and burn at threshold
            cur = self._conn.execute(
                "UPDATE pairing_challenges SET failed_attempts = failed_attempts + 1 WHERE used = 0 AND expires_at >= ?",
                (now,),
            )
            burned = self._conn.execute(
                "UPDATE pairing_challenges SET used = 1 WHERE used = 0 AND failed_attempts >= ?",
                (max_failures,),
            )
            self._conn.execute("COMMIT")
            if burned.rowcount > 0:
                return None, "burned"
            if cur.rowcount > 0:
                return None, "invalid"
            return None, "no_active_challenge"
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def record_pending_pair_candidate(
        self,
        nonce_b64: str,
        watch_id: str,
        watch_pub_spki_b64: str,
        sas: str,
        now: int,
    ) -> bool:
        """Bind a Watch candidate (watch_id, watch_pub, SAS) to an active pairing challenge (first writer wins)."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT used, expires_at, pending_watch_pub FROM pairing_challenges WHERE nonce_b64 = ?",
                (nonce_b64,),
            ).fetchone()
            if row is None or row[0] != 0 or now > row[1]:
                self._conn.execute("ROLLBACK")
                return False
            # Do not let a second client overwrite an already-bound candidate on the same nonce
            if row[2] and row[2] != watch_pub_spki_b64:
                self._conn.execute("ROLLBACK")
                return False
            self._conn.execute(
                """
                UPDATE pairing_challenges
                SET pending_watch_id = ?, pending_watch_pub = ?, pending_sas = ?
                WHERE nonce_b64 = ?
                """,
                (watch_id, watch_pub_spki_b64, sas, nonce_b64),
            )
            self._conn.execute("COMMIT")
            return True
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def get_pairing_challenge(self, nonce_b64: str, now: int) -> PairingChallenge | None:
        row = self._conn.execute(
            """
            SELECT pair_code, nonce_b64, expires_at, require_host_confirm, host_approved,
                   pending_watch_id, pending_watch_pub, pending_sas, failed_attempts
            FROM pairing_challenges
            WHERE nonce_b64 = ? AND used = 0 AND expires_at >= ?
            """,
            (nonce_b64, now),
        ).fetchone()
        return self._row_to_challenge(row) if row is not None else None

    def set_host_pair_approval(self, nonce_b64: str, approved: bool) -> bool:
        val = 1 if approved else -1
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if approved:
                cur = self._conn.execute(
                    "UPDATE pairing_challenges SET host_approved = 1 WHERE nonce_b64 = ? AND used = 0",
                    (nonce_b64,),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE pairing_challenges SET host_approved = -1, used = 1 WHERE nonce_b64 = ? AND used = 0",
                    (nonce_b64,),
                )
            self._conn.execute("COMMIT")
            return cur.rowcount > 0
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def peek_pairing_challenge(self, nonce_b64: str, now: int) -> bool:
        return self.get_pairing_challenge(nonce_b64, now) is not None

    def consume_pairing_challenge(self, nonce_b64: str, now: int) -> bool:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT expires_at, used, require_host_confirm, host_approved FROM pairing_challenges WHERE nonce_b64 = ?",
                (nonce_b64,),
            ).fetchone()
            if row is None or row[1] != 0 or now > row[0]:
                self._conn.execute("ROLLBACK")
                return False
            if row[2] and row[3] != 1:
                self._conn.execute("ROLLBACK")
                return False
            self._conn.execute(
                "UPDATE pairing_challenges SET used = 1 WHERE nonce_b64 = ?",
                (nonce_b64,),
            )
            self._conn.execute("COMMIT")
            return True
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def pin_watch(self, watch_id: str, watch_pub_spki_b64: str, now: int | None = None) -> None:
        ts = int(now if now is not None else time.time())
        self._conn.execute(
            """
            INSERT INTO paired_watch (slot, watch_id, watch_pub_spki_b64, paired_at, last_monotonic_seq)
            VALUES (1, ?, ?, ?, 0)
            ON CONFLICT(slot) DO UPDATE SET
                watch_id = excluded.watch_id,
                watch_pub_spki_b64 = excluded.watch_pub_spki_b64,
                paired_at = excluded.paired_at,
                last_monotonic_seq = 0
            """,
            (watch_id, watch_pub_spki_b64, ts),
        )

    def get_paired_watch(self) -> PairedWatch | None:
        row = self._conn.execute(
            "SELECT watch_id, watch_pub_spki_b64, paired_at, last_monotonic_seq FROM paired_watch WHERE slot = 1"
        ).fetchone()
        if row is None:
            return None
        return PairedWatch(
            watch_id=row[0],
            watch_pub_spki_b64=row[1],
            paired_at=row[2],
            last_monotonic_seq=row[3],
        )

    def revoke_watch(self) -> bool:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self._conn.execute("DELETE FROM paired_watch WHERE slot = 1")
            self._conn.execute("DELETE FROM pairing_challenges")
            self._conn.execute("COMMIT")
            return cur.rowcount > 0
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    # --- Atomic Monotonic Sequence & Single-Use Request Replay Guard ---

    def advance_monotonic_seq(self, seq: int) -> bool:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute("SELECT last_monotonic_seq FROM paired_watch WHERE slot = 1").fetchone()
            if row is None or seq <= row[0]:
                self._conn.execute("ROLLBACK")
                return False
            self._conn.execute("UPDATE paired_watch SET last_monotonic_seq = ? WHERE slot = 1", (seq,))
            self._conn.execute("COMMIT")
            return True
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def consume_request_and_seq(
        self,
        *,
        session_id: str,
        request_id: str,
        monotonic_seq: int,
        decision: str,
        now: int | None = None,
    ) -> bool:
        ts = int(now if now is not None else time.time())
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute("SELECT last_monotonic_seq FROM paired_watch WHERE slot = 1").fetchone()
            if row is None or monotonic_seq <= row[0]:
                self._conn.execute("ROLLBACK")
                return False
            exists = self._conn.execute(
                "SELECT 1 FROM consumed_requests WHERE session_id = ? AND request_id = ?",
                (session_id, request_id),
            ).fetchone()
            if exists is not None:
                self._conn.execute("ROLLBACK")
                return False
            self._conn.execute(
                "INSERT INTO consumed_requests (session_id, request_id, decision, consumed_at) VALUES (?, ?, ?, ?)",
                (session_id, request_id, decision, ts),
            )
            self._conn.execute("UPDATE paired_watch SET last_monotonic_seq = ? WHERE slot = 1", (monotonic_seq,))
            self._conn.execute("COMMIT")
            return True
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    # --- ToS Cadence Guardrails (PTT-only, concurrency=1, 3s cooldown, 12/10m, 50/hr) ---

    def try_start_turn(
        self,
        *,
        turn_id: str,
        session_id: str = "",
        mode: str,
        now: float,
        max_in_flight: int = 1,
        cooldown_s: float = 3.0,
        max_10m: int = 12,
        max_1h: int = 50,
        stale_expiry_s: float = 600.0,
        protected_session_ids: set[str] | None = None,
    ) -> tuple[bool, str]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            # Auto-expire orphaned turns using sentinel completed_at = 0.0 (never triggers 3s cooldown & never rolls back!)
            if protected_session_ids:
                placeholders = ",".join("?" for _ in protected_session_ids)
                self._conn.execute(
                    f"UPDATE turn_history SET completed_at = 0.0 WHERE completed_at IS NULL AND started_at < ? AND session_id NOT IN ({placeholders})",
                    (now - stale_expiry_s, *protected_session_ids),
                )
            else:
                self._conn.execute(
                    "UPDATE turn_history SET completed_at = 0.0 WHERE completed_at IS NULL AND started_at < ?",
                    (now - stale_expiry_s,),
                )

            in_flight = self._conn.execute(
                "SELECT COUNT(*) FROM turn_history WHERE completed_at IS NULL"
            ).fetchone()[0]
            if in_flight >= max_in_flight:
                self._conn.execute("COMMIT")
                return False, "max_in_flight_reached"

            # Check inter-turn cooldown strictly against genuinely completed turns (completed_at > 0.0)
            last_completed = self._conn.execute(
                "SELECT MAX(completed_at) FROM turn_history WHERE completed_at > 0.0"
            ).fetchone()[0]
            if last_completed is not None and (now - last_completed) < cooldown_s:
                self._conn.execute("COMMIT")
                return False, "inter_turn_cooldown_active"

            cnt_10m = self._conn.execute(
                "SELECT COUNT(*) FROM turn_history WHERE started_at >= ?",
                (now - 600.0,),
            ).fetchone()[0]
            if cnt_10m >= max_10m:
                self._conn.execute("COMMIT")
                return False, "rate_limit_10m_exceeded"

            cnt_1h = self._conn.execute(
                "SELECT COUNT(*) FROM turn_history WHERE started_at >= ?",
                (now - 3600.0,),
            ).fetchone()[0]
            if cnt_1h >= max_1h:
                self._conn.execute("COMMIT")
                return False, "rate_limit_1h_exceeded"

            self._conn.execute(
                "INSERT INTO turn_history (turn_id, session_id, mode, started_at, completed_at) VALUES (?, ?, ?, ?, NULL)",
                (turn_id, session_id, mode, now),
            )
            self._conn.execute("COMMIT")
            return True, "ok"
        except sqlite3.IntegrityError:
            self._conn.execute("ROLLBACK")
            return False, "duplicate_turn_id"
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def finish_turn(self, turn_id: str, now: float | None = None) -> None:
        ts = now if now is not None else time.time()
        self._conn.execute(
            "UPDATE turn_history SET completed_at = ? WHERE turn_id = ? AND completed_at IS NULL",
            (ts, turn_id),
        )

    def finish_session_turns(self, session_id: str, now: float | None = None, *, apply_cooldown: bool = False) -> None:
        ts = (now if now is not None else time.time()) if apply_cooldown else 0.0
        self._conn.execute(
            "UPDATE turn_history SET completed_at = ? WHERE session_id = ? AND completed_at IS NULL",
            (ts, session_id),
        )

    def abort_turn(self, turn_id: str) -> None:
        """Delete an un-delivered local turn (e.g. failed local STT) so it doesn't burn ToS rate limits."""
        self._conn.execute(
            "DELETE FROM turn_history WHERE turn_id = ?",
            (turn_id,),
        )

    def is_turn_in_flight(self, turn_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM turn_history WHERE turn_id = ? AND completed_at IS NULL",
            (turn_id,),
        ).fetchone()
        return row is not None

    def clear_stale_in_flight(self, now: float | None = None) -> None:
        self._conn.execute(
            "UPDATE turn_history SET completed_at = 0.0 WHERE completed_at IS NULL",
        )
