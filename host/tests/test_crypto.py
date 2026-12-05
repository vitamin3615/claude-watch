"""Tests for strict RFC 8785 JCS, pipe-safe mutual ECDSA P-256, channel-bound SAS, 80-bit FPs & SPKI TLS pinning."""
import base64
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import pytest

from claude_watch.crypto import (
    CanonicalizationError,
    EcdsaKeyPair,
    build_decision_signing_bytes,
    build_host_card_signing_bytes,
    build_pairing_ack_bytes,
    build_ptt_signing_bytes,
    build_ws_auth_signing_bytes,
    compute_sas_code,
    encode_host_signed_envelope,
    ensure_self_signed_tls_cert,
    format_fingerprint_80,
    jcs_canonical_bytes,
    read_existing_tls_spki_sha256,
    sanitize_display_text,
    verify_ecdsa_p256_b64,
)


def test_jcs_number_normalization_float_parity_and_exact_wire_bytes():
    host = EcdsaKeyPair.generate()
    body = {
        "b": 2.0,
        "c": -0.0,
        "d": 0.0001,
        "e": 1e-5,
        "f": 1e-7,
        "g": 12345678.5,
        "h": 1796423331.5,
        "a": {"z": True, "m": [3, 1, 2]},
    }
    raw_env = encode_host_signed_envelope(body, host)
    # Must match Kotlin SharedProtocolTest byte-for-byte!
    expected = (
        '{"a":{"m":[3,1,2],"z":true},"b":2,"c":0,"d":0.0001,'
        '"e":0.00001,"f":1e-7,"g":12345678.5,"h":1796423331.5}'
    )
    assert f'"body":{expected}' in raw_env
    parsed = json.loads(raw_env)
    assert verify_ecdsa_p256_b64(host.public_spki_b64(), build_host_card_signing_bytes(parsed["body"]), parsed["host_sig"])


def test_jcs_rejects_nul_nan_and_oversized():
    with pytest.raises(CanonicalizationError):
        jcs_canonical_bytes({"cmd": "echo\x00evil"})
    with pytest.raises(CanonicalizationError):
        jcs_canonical_bytes({"val": float("nan")})
    with pytest.raises(CanonicalizationError):
        jcs_canonical_bytes({"big": "x" * 1000}, max_bytes=128)


def test_sanitize_display_text_strips_bidi_override_and_zwj():
    spoofed = "src/safe\u202eyp.evil\u200d.py"
    cleaned = sanitize_display_text(spoofed)
    assert "\u202e" not in cleaned and "\u200d" not in cleaned
    assert cleaned == "src/safeyp.evil.py"


def test_pipe_delimiter_injection_rejected():
    with pytest.raises(ValueError):
        build_decision_signing_bytes(
            session_id="a|b", request_id="c", monotonic_seq=1, tool_name="Edit",
            canonical_args_hash="0" * 64, expires_at=1800000000, decision="allow",
        )
    with pytest.raises(ValueError):
        build_ptt_signing_bytes(
            session_id="s", turn_id="t|1", monotonic_seq=1, mode="code",
            opus_audio_sha256="0" * 64, timestamp=1800000000,
        )
    with pytest.raises(ValueError):
        build_ws_auth_signing_bytes(auth_nonce_b64="n|1", watch_id="w", timestamp=1800000000)
    with pytest.raises(ValueError):
        build_pairing_ack_bytes(challenge_nonce_b64="n", watch_id="w", watch_pub_spki_b64="p", tls_spki_sha256="bad|tls")


def test_non_p256_curve_rejected_cleanly():
    priv384 = ec.generate_private_key(ec.SECP384R1())
    pub384 = base64.b64encode(
        priv384.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).decode()
    sig384 = base64.b64encode(priv384.sign(b"hello", ec.ECDSA(hashes.SHA256()))).decode()
    assert not verify_ecdsa_p256_b64(pub384, b"hello", sig384)


def test_channel_bound_sas_80bit_fp_and_spki_preserving_tls_renewal(tmp_path):
    sas1 = compute_sas_code("nonce", "hostPub", "watchPub", "a" * 64)
    sas2 = compute_sas_code("nonce", "hostPub", "watchPub", "b" * 64)
    assert len(sas1) == 6 and sas1.isdigit()
    assert sas1 != sas2  # Channel-bound to TLS SPKI SHA-256!

    fp80 = format_fingerprint_80("0123456789abcdef0123456789abcdef", is_hex=True)
    assert fp80 == "0123-4567-89AB-CDEF-0123"

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    spki1 = ensure_self_signed_tls_cert(cert, key, "127.0.0.1")
    spki2 = ensure_self_signed_tls_cert(cert, key, "127.0.0.1")
    assert spki1 == spki2 and len(spki1) == 64
    assert read_existing_tls_spki_sha256(cert) == spki1

    # Adding new SANs / uppercase DNS / IPv6 / '::' renews cert WITH THE SAME TLS PRIVATE KEY -> SPKI pin survives!
    cert_bytes_before = cert.read_bytes()
    spki3 = ensure_self_signed_tls_cert(cert, key, "::", extra_sans=("192.168.1.50", "MYHOST.LOCAL", "2001:0db8::1"))
    assert spki3 == spki1
    assert cert.read_bytes() != cert_bytes_before  # SANs updated on leaf cert
    cert_bytes_after = cert.read_bytes()
    # Calling again with uppercase DNS / uncompressed IPv6 must NOT regenerate!
    spki4 = ensure_self_signed_tls_cert(cert, key, "::", extra_sans=("192.168.1.50", "MYHOST.LOCAL", "2001:0db8::1"))
    assert spki4 == spki1 and cert.read_bytes() == cert_bytes_after
