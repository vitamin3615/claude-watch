"""Mutual Watch<->Host ECDSA P-256 cryptography, strict RFC 8785 JCS, SAS pairing & TLS pinning."""
from __future__ import annotations

import base64
import datetime
import decimal
import hashlib
import ipaddress
import json
import math
import os
import secrets
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID


class CanonicalizationError(ValueError):
    """Raised when a payload fails fail-closed JCS validation."""


def sanitize_display_text(text: str, max_len: int = 600) -> str:
    """Strip NUL bytes, control chars, lone surrogates, and Unicode format chars (Cf: bidi/ZWJ)."""
    cleaned = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            continue
        if code == 0 or (code < 0x20 and ch not in ("\n", "\t")):
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        cleaned.append(ch)
        if len(cleaned) >= max_len:
            break
    return "".join(cleaned)


def _validate_pipe_field(name: str, val: str) -> None:
    if "|" in val:
        raise ValueError(f"Pipe delimiter prohibited in {name}")
    for ch in val:
        if ord(ch) < 0x20 or (0xD800 <= ord(ch) <= 0xDFFF):
            raise ValueError(f"Control/surrogate character prohibited in {name}")


def _format_jcs_float(val: float) -> str:
    """Format finite IEEE 754 double per RFC 8785 §3.2.2.3 (ECMAScript Number.toString)."""
    if math.isnan(val) or math.isinf(val):
        raise CanonicalizationError("NaN/Infinity prohibited in RFC 8785 JCS")
    if val == 0.0:
        return "0"
    sign = "-" if val < 0 else ""
    d = decimal.Decimal(repr(abs(val))).normalize()
    digits = "".join(str(x) for x in d.as_tuple().digits)
    exp = int(d.as_tuple().exponent)
    k = len(digits)
    n = k + exp  # value = 0.<digits> * 10^n
    if 0 < k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    mant = digits[0] if k == 1 else f"{digits[0]}.{digits[1:]}"
    e_val = n - 1
    e_sign = "+" if e_val >= 0 else "-"
    return f"{sign}{mant}e{e_sign}{abs(e_val)}"


def _encode_jcs_value(obj: Any, out: list[str]) -> None:
    if obj is None:
        out.append("null")
    elif isinstance(obj, bool):
        out.append("true" if obj else "false")
    elif isinstance(obj, int):
        out.append(str(obj))
    elif isinstance(obj, float):
        out.append(_format_jcs_float(obj))
    elif isinstance(obj, str):
        if "\x00" in obj:
            raise CanonicalizationError("NUL byte prohibited in JCS string")
        try:
            obj.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise CanonicalizationError("Invalid UTF-8 / lone surrogate string") from exc
        out.append(json.dumps(obj, ensure_ascii=False))
    elif isinstance(obj, list):
        out.append("[")
        for idx, v in enumerate(obj):
            if idx > 0:
                out.append(",")
            _encode_jcs_value(v, out)
        out.append("]")
    elif isinstance(obj, dict):
        items = []
        for k, v in obj.items():
            if not isinstance(k, str):
                raise CanonicalizationError("Non-string JSON key prohibited")
            if "\x00" in k:
                raise CanonicalizationError("NUL byte prohibited in JSON key")
            try:
                k.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise CanonicalizationError("Invalid UTF-8 key") from exc
            items.append((k, v))
        items.sort(key=lambda kv: kv[0].encode("utf-16-be"))
        out.append("{")
        for idx, (k, v) in enumerate(items):
            if idx > 0:
                out.append(",")
            out.append(json.dumps(k, ensure_ascii=False))
            out.append(":")
            _encode_jcs_value(v, out)
        out.append("}")
    else:
        raise CanonicalizationError(f"Unsupported JSON type: {type(obj).__name__}")


def jcs_canonical_bytes(obj: Any, max_bytes: int | None = None) -> bytes:
    """Serialize obj to deterministic RFC 8785 (JCS) UTF-8 JSON bytes."""
    parts: list[str] = []
    _encode_jcs_value(obj, parts)
    encoded = "".join(parts).encode("utf-8")
    if max_bytes is not None and len(encoded) > max_bytes:
        raise CanonicalizationError(f"Canonical payload exceeds limit ({len(encoded)} > {max_bytes})")
    return encoded


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_fingerprint_80(value: str, *, is_hex: bool = False) -> str:
    """Return 80-bit (20 hex char) grouped fingerprint (XXXX-XXXX-XXXX-XXXX-XXXX)."""
    h = value.upper() if is_hex else sha256_hex(value.encode("ascii")).upper()
    h20 = h[:20]
    return "-".join(h20[i : i + 4] for i in range(0, len(h20), 4))


def canonical_args_sha256(tool_input: Any, max_bytes: int = 65_536) -> tuple[str, bytes]:
    raw = jcs_canonical_bytes(tool_input, max_bytes=max_bytes)
    return sha256_hex(raw), raw


def compute_sas_code(
    nonce_b64: str,
    host_pub_spki_b64: str,
    watch_pub_spki_b64: str,
    tls_spki_sha256: str = "",
) -> str:
    """6-digit channel-bound Short Authentication String binding nonce + Host_PK + Watch_PK + TLS SPKI."""
    for nm, val in (
        ("nonce_b64", nonce_b64),
        ("host_pub_spki_b64", host_pub_spki_b64),
        ("watch_pub_spki_b64", watch_pub_spki_b64),
        ("tls_spki_sha256", tls_spki_sha256),
    ):
        _validate_pipe_field(nm, val)
    material = (
        f"claude-watch-v1|sas|{nonce_b64}|{host_pub_spki_b64}|{watch_pub_spki_b64}|{tls_spki_sha256.lower()}"
    ).encode("utf-8")
    digest = hashlib.sha256(material).digest()
    num = int.from_bytes(digest[:4], "big") % 1_000_000
    return f"{num:06d}"


# --- Domain-Separated Canonical Signing Messages (Pipe-Safe) ---

def build_decision_signing_bytes(
    *,
    session_id: str,
    request_id: str,
    monotonic_seq: int,
    tool_name: str,
    canonical_args_hash: str,
    expires_at: int,
    decision: str,
) -> bytes:
    if decision not in ("allow", "deny", "ask", "hold"):
        raise ValueError(f"Invalid decision: {decision}")
    for nm, val in (
        ("session_id", session_id),
        ("request_id", request_id),
        ("tool_name", tool_name),
        ("canonical_args_hash", canonical_args_hash),
    ):
        _validate_pipe_field(nm, val)
    msg = (
        f"claude-watch-v1|decision|{session_id}|{request_id}|{monotonic_seq}|"
        f"{tool_name}|{canonical_args_hash}|{expires_at}|{decision}"
    )
    return msg.encode("utf-8")


def build_ptt_signing_bytes(
    *,
    session_id: str,
    turn_id: str,
    monotonic_seq: int,
    mode: str,
    opus_audio_sha256: str,
    timestamp: int,
) -> bytes:
    if mode not in ("code", "chat"):
        raise ValueError(f"Invalid mode: {mode}")
    for nm, val in (
        ("session_id", session_id),
        ("turn_id", turn_id),
        ("opus_audio_sha256", opus_audio_sha256),
    ):
        _validate_pipe_field(nm, val)
    msg = (
        f"claude-watch-v1|ptt|{session_id}|{turn_id}|{monotonic_seq}|"
        f"{mode}|{opus_audio_sha256}|{timestamp}"
    )
    return msg.encode("utf-8")


def build_text_turn_signing_bytes(
    *,
    session_id: str,
    turn_id: str,
    monotonic_seq: int,
    mode: str,
    text_sha256: str,
    timestamp: int,
) -> bytes:
    if mode not in ("code", "chat"):
        raise ValueError(f"Invalid mode: {mode}")
    for nm, val in (
        ("session_id", session_id),
        ("turn_id", turn_id),
        ("text_sha256", text_sha256),
    ):
        _validate_pipe_field(nm, val)
    msg = (
        f"claude-watch-v2|text|{session_id}|{turn_id}|{monotonic_seq}|"
        f"{mode}|{text_sha256}|{timestamp}"
    )
    return msg.encode("utf-8")


def build_session_action_signing_bytes(
    *,
    action: str,
    target_id: str,
    mode: str,
    monotonic_seq: int,
    timestamp: int,
) -> bytes:
    if action not in ("select", "resume", "new_chat", "delete"):
        raise ValueError(f"Invalid session action: {action}")
    if mode not in ("code", "chat", ""):
        raise ValueError(f"Invalid mode: {mode}")
    if action == "delete" and mode != "":
        raise ValueError("delete session action requires empty mode")
    for nm, val in (("target_id", target_id),):
        _validate_pipe_field(nm, val)
    msg = f"claude-watch-v2|session|{action}|{target_id}|{mode}|{monotonic_seq}|{timestamp}"
    return msg.encode("utf-8")


def build_ws_auth_signing_bytes(*, auth_nonce_b64: str, watch_id: str, timestamp: int) -> bytes:
    _validate_pipe_field("auth_nonce_b64", auth_nonce_b64)
    _validate_pipe_field("watch_id", watch_id)
    return f"claude-watch-v1|ws-auth|{auth_nonce_b64}|{watch_id}|{timestamp}".encode("utf-8")


def build_host_card_signing_bytes(card_payload: dict[str, Any]) -> bytes:
    """Host signs inbound Watch cards/replies to defeat MITM/WYSIWYS spoofing."""
    return b"claude-watch-v1|host-card|" + jcs_canonical_bytes(card_payload)


def build_pairing_ack_bytes(
    *,
    challenge_nonce_b64: str,
    watch_id: str,
    watch_pub_spki_b64: str,
    tls_spki_sha256: str = "",
) -> bytes:
    for nm, val in (
        ("challenge_nonce_b64", challenge_nonce_b64),
        ("watch_id", watch_id),
        ("watch_pub_spki_b64", watch_pub_spki_b64),
        ("tls_spki_sha256", tls_spki_sha256),
    ):
        _validate_pipe_field(nm, val)
    msg = (
        f"claude-watch-v1|pair-ack|{challenge_nonce_b64}|{watch_id}|"
        f"{watch_pub_spki_b64}|{tls_spki_sha256.lower()}"
    )
    return msg.encode("utf-8")


# --- ECDSA P-256 Key Management ---

@dataclass
class EcdsaKeyPair:
    private_key: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls) -> "EcdsaKeyPair":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def load_or_create(cls, path: Path) -> "EcdsaKeyPair":
        if path.exists():
            os.chmod(path, 0o600)
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, ec.EllipticCurvePrivateKey):
                raise TypeError("Key file is not ECDSA")
            return cls(key)
        kp = cls.generate()
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = kp.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        return kp

    def public_spki_b64(self) -> str:
        der = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(der).decode("ascii")

    def sign_b64(self, payload: bytes) -> str:
        sig = self.private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(sig).decode("ascii")


def encode_host_signed_envelope(body: dict[str, Any], host_keys: EcdsaKeyPair) -> str:
    """Transmit the EXACT canonicalized JSON bytes of `body` that were signed (zero JCS drift!)."""
    canonical_body = jcs_canonical_bytes(body)
    sig = host_keys.sign_b64(b"claude-watch-v1|host-card|" + canonical_body)
    return f'{{"body":{canonical_body.decode("utf-8")},"host_sig":{json.dumps(sig)}}}'


def load_public_key_spki_b64(spki_b64: str) -> ec.EllipticCurvePublicKey:
    der = base64.b64decode(spki_b64, validate=True)
    pub = serialization.load_der_public_key(der)
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
        raise ValueError("Expected ECDSA P-256 (SECP256R1) SPKI public key")
    return pub


def verify_ecdsa_p256_b64(spki_b64: str, payload: bytes, sig_b64: str) -> bool:
    try:
        pub = load_public_key_spki_b64(spki_b64)
        sig = base64.b64decode(sig_b64, validate=True)
        pub.verify(sig, payload, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False


def generate_nonce_b64(nbytes: int = 32) -> str:
    return base64.b64encode(secrets.token_bytes(nbytes)).decode("ascii")


def generate_pair_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _parse_san_host(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host.lower())


def cert_spki_sha256_hex(cert: x509.Certificate) -> str:
    """Return SHA-256 hex of the certificate's DER SubjectPublicKeyInfo (survives cert renewal!)."""
    spki_der = cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).hexdigest()


def read_existing_tls_spki_sha256(cert_path: Path) -> str | None:
    """Read-only lookup of existing TLS cert SPKI SHA-256 (never overwrites files on disk)."""
    if not cert_path.exists():
        return None
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return cert_spki_sha256_hex(cert)


def ensure_self_signed_tls_cert(
    cert_path: Path,
    key_path: Path,
    bind_host: str,
    extra_sans: tuple[str, ...] = (),
) -> str:
    """Create/validate self-signed ECDSA P-256 TLS cert reusing existing private key; return SPKI SHA-256 hex."""
    raw_hosts = {h.strip() for h in (bind_host, *extra_sans) if h and h.strip() not in ("0.0.0.0", "::")}
    raw_hosts.add("127.0.0.1")
    raw_hosts.add("localhost")
    normalized_required = {str(_parse_san_host(h).value).lower() for h in raw_hosts}

    existing_priv: ec.EllipticCurvePrivateKey | None = None
    if key_path.exists():
        os.chmod(key_path, 0o600)
        try:
            loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if isinstance(loaded, ec.EllipticCurvePrivateKey) and isinstance(loaded.curve, ec.SECP256R1):
                existing_priv = loaded
        except Exception:
            existing_priv = None

    if cert_path.exists() and existing_priv is not None:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        now = datetime.datetime.now(datetime.timezone.utc)
        valid_time = cert.not_valid_after_utc > (now + datetime.timedelta(days=7))
        san_ok = False
        try:
            san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            present = {str(name.value).lower() for name in san_ext}
            san_ok = normalized_required.issubset(present)
        except x509.ExtensionNotFound:
            san_ok = False
        if valid_time and san_ok:
            return cert_spki_sha256_hex(cert)

    cert_path.parent.mkdir(parents=True, exist_ok=True)
    # Reuse existing P-256 TLS private key on renewal/SAN update so Watch SPKI pin NEVER breaks!
    priv = existing_priv if existing_priv is not None else ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "claude-watch-host")])
    san_entries = [_parse_san_host(h) for h in sorted(normalized_required)]

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(priv, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    if existing_priv is None:
        key_pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key_pem)
    cert_path.write_bytes(cert_pem)
    return cert_spki_sha256_hex(cert)
