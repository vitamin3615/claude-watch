"""Cross-platform bit-exact tests for X25519 + HKDF-SHA256 + AES-256-GCM E2EE & relay HMAC gate."""
from __future__ import annotations

import base64
import pytest

from claude_watch.e2ee import (
    E2eeError,
    E2eeSession,
    EphemeralX25519,
    build_e2ee_ws_auth_signing_bytes,
    build_relay_subprotocol,
    verify_relay_subprotocol,
)


def test_rfc7748_and_kotlin_bit_exact_vectors() -> None:
    alice_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    host_eph = EphemeralX25519.from_raw_private_bytes(alice_priv)
    watch_eph = EphemeralX25519.from_raw_private_bytes(bob_priv)

    assert host_eph.public_bytes_raw().hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert watch_eph.public_bytes_raw().hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    assert host_eph.exchange_b64(watch_eph.public_b64()).hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

    h_sess = E2eeSession.establish(
        role="host",
        my_eph=host_eph,
        peer_eph_pub_b64=watch_eph.public_b64(),
        path_id="relay",
        room_id="room_alpha_01",
        host_pub_spki_b64="HOST_SPKI_VEC",
        watch_pub_spki_b64="WATCH_SPKI_VEC",
    )
    w_sess = E2eeSession.establish(
        role="watch",
        my_eph=watch_eph,
        peer_eph_pub_b64=host_eph.public_b64(),
        path_id="relay",
        room_id="room_alpha_01",
        host_pub_spki_b64="HOST_SPKI_VEC",
        watch_pub_spki_b64="WATCH_SPKI_VEC",
    )

    f_h2w = h_sess.encrypt_text('{"type":"tts_chunk","text":"你好 Claude"}')
    assert base64.b64encode(f_h2w).decode() == (
        "4gEAAAABAAAAAAAAAAHw2OTHm4R9vqyZby7FggqP2TicK9iL0ahsmXgBKanJKWwUrBlck1kbXEC0eg1g+NrwsUtDGaIrOsZmzw=="
    )
    assert w_sess.decrypt_text(f_h2w) == '{"type":"tts_chunk","text":"你好 Claude"}'

    # Replay must be rejected
    with pytest.raises(E2eeError):
        w_sess.decrypt_text(f_h2w)

    # Tampered ciphertext must fail GCM tag verification
    bad = bytearray(h_sess.encrypt_text('{"ok":true}'))
    bad[-1] ^= 0x01
    with pytest.raises(E2eeError):
        w_sess.decrypt_text(bytes(bad))

    # Cross-path downgrade/replay (lan vs relay) must fail AAD + key mismatch
    lan_watch = E2eeSession.establish(
        role="watch",
        my_eph=watch_eph,
        peer_eph_pub_b64=host_eph.public_b64(),
        path_id="lan",
        room_id="room_alpha_01",
        host_pub_spki_b64="HOST_SPKI_VEC",
        watch_pub_spki_b64="WATCH_SPKI_VEC",
    )
    with pytest.raises(E2eeError):
        lan_watch.decrypt_text(f_h2w)


def test_relay_subprotocol_gate_token() -> None:
    tok = build_relay_subprotocol("test-gate-secret-1234", "room_alpha_01", "watch", now_s=29900000 * 60 + 10)
    assert tok == "cw-v2.watch.29900000.553e2290d85ab544b894c8b116c54f627ac86710f70bb0711f530b7d02a0d934"
    ok, role = verify_relay_subprotocol("test-gate-secret-1234", "room_alpha_01", tok, now_s=29900000 * 60 + 40)
    assert ok and role == "watch"
    # Expired (> 2 min skew)
    ok_exp, _ = verify_relay_subprotocol("test-gate-secret-1234", "room_alpha_01", tok, now_s=29900005 * 60)
    assert not ok_exp
    # Wrong room
    ok_room, _ = verify_relay_subprotocol("test-gate-secret-1234", "other_room", tok, now_s=29900000 * 60 + 40)
    assert not ok_room


def test_e2ee_auth_signing_rejects_pipes() -> None:
    msg = build_e2ee_ws_auth_signing_bytes(
        auth_nonce_b64="abc",
        watch_id="w1",
        timestamp=1800000000,
        path_id="relay",
        room_id="room1",
        host_eph_pub_b64="hpub",
        watch_eph_pub_b64="wpub",
    )
    assert b"claude-watch-v2|e2ee-auth|" in msg
    with pytest.raises(ValueError):
        build_e2ee_ws_auth_signing_bytes(
            auth_nonce_b64="a|b",
            watch_id="w1",
            timestamp=1800000000,
            path_id="relay",
            room_id="room1",
            host_eph_pub_b64="hpub",
            watch_eph_pub_b64="wpub",
        )
