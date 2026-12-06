"""Per-connection X25519 + HKDF-SHA256 + AES-256-GCM E2EE and Cloudflare Relay HMAC gate tokens.

Wire format (identical across Direct LAN and Zero-Knowledge Cloudflare Relay):
- Binary frame header (14 bytes):
    [magic=0xE2 (1B) | flags (1B: 0x01=UTF-8 JSON) | epoch (4B BE uint32) | seq (8B BE uint64)]
- Nonce (12 bytes):
    [direction_prefix (4B: b"H2W\\x00" or b"W2H\\x00") | seq (8B BE uint64)]
- AAD (22 bytes):
    header (14B) || transcript_hash[:8]
- Frame bytes:
    header (14B) || AES-256-GCM(key, nonce, plaintext, aad)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import socket
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

E2EE_MAGIC = 0xE2
FLAG_JSON = 0x01
FLAG_BINARY = 0x02
HEADER_STRUCT = struct.Struct(">BBIQ")  # magic(1), flags(1), epoch(4), seq(8) = 14 bytes
DIR_H2W = b"H2W\x00"
DIR_W2H = b"W2H\x00"


class E2eeError(ValueError):
    """Raised when E2EE handshake, decryption, or replay/sequence validation fails."""


def _validate_pipe_field(name: str, val: str) -> None:
    if "|" in val:
        raise ValueError(f"Pipe delimiter prohibited in {name}")
    for ch in val:
        if ord(ch) < 0x20 or (0xD800 <= ord(ch) <= 0xDFFF):
            raise ValueError(f"Control/surrogate character prohibited in {name}")


def build_relay_subprotocol(gate_secret: str, room_id: str, role: str, now_s: float | None = None) -> str:
    """Compute time-bucketed edge pre-auth token for `Sec-WebSocket-Protocol`."""
    if role not in ("host", "watch"):
        raise ValueError(f"Invalid relay role: {role}")
    if not gate_secret or not room_id:
        raise ValueError("gate_secret and room_id must be non-empty")
    ts_min = int((time.time() if now_s is None else now_s) // 60)
    mac = hmac.new(
        gate_secret.encode("utf-8"),
        f"{room_id}|{role}|{ts_min}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"cw-v2.{role}.{ts_min}.{mac}"


def verify_relay_subprotocol(
    gate_secret: str,
    room_id: str,
    subprotocol: str,
    now_s: float | None = None,
    skew_minutes: int = 2,
) -> tuple[bool, str]:
    """Verify edge gate token (used in tests and local relay simulator)."""
    parts = subprotocol.strip().split(".")
    if len(parts) != 4 or parts[0] != "cw-v2":
        return False, ""
    _, role, ts_str, mac_hex = parts
    if role not in ("host", "watch") or not ts_str.isdigit() or len(mac_hex) != 64:
        return False, ""
    now_min = int((time.time() if now_s is None else now_s) // 60)
    ts_min = int(ts_str)
    if abs(now_min - ts_min) > skew_minutes:
        return False, ""
    expected = hmac.new(
        gate_secret.encode("utf-8"),
        f"{room_id}|{role}|{ts_min}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if hmac.compare_digest(expected.lower(), mac_hex.lower()):
        return True, role
    return False, ""


def build_e2ee_ws_auth_signing_bytes(
    *,
    auth_nonce_b64: str,
    watch_id: str,
    timestamp: int,
    path_id: str,
    room_id: str,
    host_eph_pub_b64: str,
    watch_eph_pub_b64: str,
) -> bytes:
    """Domain-separated Watch TEE signature binding ws_auth to BOTH ephemeral X25519 keys & transport path."""
    for nm, val in (
        ("auth_nonce_b64", auth_nonce_b64),
        ("watch_id", watch_id),
        ("path_id", path_id),
        ("room_id", room_id),
        ("host_eph_pub_b64", host_eph_pub_b64),
        ("watch_eph_pub_b64", watch_eph_pub_b64),
    ):
        _validate_pipe_field(nm, val)
    return (
        f"claude-watch-v2|e2ee-auth|{auth_nonce_b64}|{watch_id}|{timestamp}|"
        f"{path_id}|{room_id}|{host_eph_pub_b64}|{watch_eph_pub_b64}"
    ).encode("utf-8")


def compute_e2ee_transcript_hash(
    *,
    path_id: str,
    room_id: str,
    host_pub_spki_b64: str,
    watch_pub_spki_b64: str,
    host_eph_pub_b64: str,
    watch_eph_pub_b64: str,
) -> bytes:
    for nm, val in (
        ("path_id", path_id),
        ("room_id", room_id),
        ("host_pub_spki_b64", host_pub_spki_b64),
        ("watch_pub_spki_b64", watch_pub_spki_b64),
        ("host_eph_pub_b64", host_eph_pub_b64),
        ("watch_eph_pub_b64", watch_eph_pub_b64),
    ):
        _validate_pipe_field(nm, val)
    material = (
        f"cw-v2-e2ee|{path_id}|{room_id}|{host_pub_spki_b64}|{watch_pub_spki_b64}|"
        f"{host_eph_pub_b64}|{watch_eph_pub_b64}"
    ).encode("utf-8")
    return hashlib.sha256(material).digest()


def derive_session_keys(shared_secret: bytes, transcript_hash: bytes) -> tuple[bytes, bytes]:
    """Derive directional 32-byte AES-256-GCM keys (host_to_watch, watch_to_host) via HKDF-SHA256."""
    if len(shared_secret) != 32 or shared_secret == b"\x00" * 32:
        raise E2eeError("Invalid or all-zero X25519 shared secret")
    if len(transcript_hash) != 32:
        raise E2eeError("Invalid transcript hash length")
    h2w = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=b"cw-v2|h2w",
    ).derive(shared_secret)
    w2h = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=b"cw-v2|w2h",
    ).derive(shared_secret)
    return h2w, w2h


@dataclass
class EphemeralX25519:
    private_key: x25519.X25519PrivateKey

    @classmethod
    def generate(cls) -> "EphemeralX25519":
        return cls(x25519.X25519PrivateKey.generate())

    @classmethod
    def from_raw_private_bytes(cls, raw32: bytes) -> "EphemeralX25519":
        if len(raw32) != 32:
            raise E2eeError("X25519 private key must be 32 bytes")
        return cls(x25519.X25519PrivateKey.from_private_bytes(raw32))

    def public_bytes_raw(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def public_b64(self) -> str:
        return base64.b64encode(self.public_bytes_raw()).decode("ascii")

    def exchange_b64(self, peer_pub_b64: str) -> bytes:
        try:
            peer_raw = base64.b64decode(peer_pub_b64, validate=True)
        except Exception as exc:
            raise E2eeError("Invalid base64 ephemeral public key") from exc
        if len(peer_raw) != 32:
            raise E2eeError("Peer X25519 public key must be 32 bytes")
        try:
            peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_raw)
            shared = self.private_key.exchange(peer_pub)
        except ValueError as exc:
            raise E2eeError("Low-order or invalid X25519 public key") from exc
        if shared == b"\x00" * 32:
            raise E2eeError("Low-order X25519 point rejected")
        return shared


class E2eeSession:
    """Stateful directional AES-256-GCM framing with strictly increasing sequence counters."""

    def __init__(
        self,
        *,
        role: str,  # "host" or "watch"
        h2w_key: bytes,
        w2h_key: bytes,
        transcript_hash: bytes,
        epoch: int = 1,
    ) -> None:
        if role not in ("host", "watch"):
            raise ValueError(f"Invalid E2EE role: {role}")
        self.role = role
        self.epoch = epoch
        self.transcript_prefix = transcript_hash[:8]
        if role == "host":
            self._tx_aead = AESGCM(h2w_key)
            self._rx_aead = AESGCM(w2h_key)
            self._tx_dir = DIR_H2W
            self._rx_dir = DIR_W2H
        else:
            self._tx_aead = AESGCM(w2h_key)
            self._rx_aead = AESGCM(h2w_key)
            self._tx_dir = DIR_W2H
            self._rx_dir = DIR_H2W
        self._tx_seq = 0
        self._rx_seq = 0

    @classmethod
    def establish(
        cls,
        *,
        role: str,
        my_eph: EphemeralX25519,
        peer_eph_pub_b64: str,
        path_id: str,
        room_id: str,
        host_pub_spki_b64: str,
        watch_pub_spki_b64: str,
        epoch: int = 1,
    ) -> "E2eeSession":
        shared = my_eph.exchange_b64(peer_eph_pub_b64)
        host_eph_b64 = my_eph.public_b64() if role == "host" else peer_eph_pub_b64
        watch_eph_b64 = peer_eph_pub_b64 if role == "host" else my_eph.public_b64()
        try:
            transcript_hash = compute_e2ee_transcript_hash(
                path_id=path_id,
                room_id=room_id,
                host_pub_spki_b64=host_pub_spki_b64,
                watch_pub_spki_b64=watch_pub_spki_b64,
                host_eph_pub_b64=host_eph_b64,
                watch_eph_pub_b64=watch_eph_b64,
            )
            h2w, w2h = derive_session_keys(shared, transcript_hash)
            return cls(role=role, h2w_key=h2w, w2h_key=w2h, transcript_hash=transcript_hash, epoch=epoch)
        except ValueError as exc:
            raise E2eeError(str(exc)) from exc

    def encrypt_frame(self, plaintext: bytes, flags: int = FLAG_JSON) -> bytes:
        if self._tx_seq >= (1 << 63) - 1:
            raise E2eeError("E2EE sequence counter exhausted")
        self._tx_seq += 1
        seq = self._tx_seq
        header = HEADER_STRUCT.pack(E2EE_MAGIC, flags, self.epoch, seq)
        nonce = self._tx_dir + struct.pack(">Q", seq)
        aad = header + self.transcript_prefix
        ct = self._tx_aead.encrypt(nonce, plaintext, aad)
        return header + ct

    def encrypt_text(self, text: str) -> bytes:
        return self.encrypt_frame(text.encode("utf-8"), flags=FLAG_JSON)

    def decrypt_frame(self, frame: bytes) -> tuple[int, int, bytes]:
        """Decrypt binary frame and return (flags, epoch, plaintext). Rejects replays & tampering."""
        if len(frame) < HEADER_STRUCT.size + 16:
            raise E2eeError("E2EE frame too short")
        magic, flags, epoch, seq = HEADER_STRUCT.unpack_from(frame, 0)
        if magic != E2EE_MAGIC:
            raise E2eeError(f"Bad E2EE magic: 0x{magic:02x}")
        if epoch != self.epoch:
            raise E2eeError(f"E2EE epoch mismatch ({epoch} != {self.epoch})")
        if seq <= self._rx_seq:
            raise E2eeError(f"E2EE replay/out-of-order seq ({seq} <= {self._rx_seq})")
        header = frame[: HEADER_STRUCT.size]
        ct = frame[HEADER_STRUCT.size :]
        nonce = self._rx_dir + struct.pack(">Q", seq)
        aad = header + self.transcript_prefix
        try:
            pt = self._rx_aead.decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise E2eeError("AES-256-GCM authentication failed") from exc
        self._rx_seq = seq
        return flags, epoch, pt

    def decrypt_text(self, frame: bytes) -> str:
        flags, _epoch, pt = self.decrypt_frame(frame)
        if flags != FLAG_JSON:
            raise E2eeError(f"Expected JSON E2EE frame, got flags=0x{flags:02x}")
        try:
            return pt.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise E2eeError("Invalid UTF-8 in E2EE JSON frame") from exc


def detect_primary_lan_ip() -> str:
    """Best-effort local LAN IPv4 address (no packets transmitted; returns '' if unavailable)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
        return ""
    except OSError:
        return ""
    finally:
        s.close()
