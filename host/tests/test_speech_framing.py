"""Tests for [uint16_be len][uint16_be seq] Opus framing, 22050Hz Piper PyAV fix, and in-memory NumPy decode."""
import io
import math
import struct
import wave

import pytest

from claude_watch.speech import (
    OpusFramingError,
    decode_framed_opus_to_float32_np,
    decode_framed_opus_to_wav_bytes,
    encode_pcm16_to_framed_opus,
    pack_opus_frames,
    unpack_opus_frames,
)


def test_pack_unpack_wraparound_and_byte_cap():
    frames = [b"\xaa\xbb", b"\xcc\xdd\xee", b"\xff"]
    packed = pack_opus_frames(frames, start_seq=0xFFFE)
    assert unpack_opus_frames(packed) == frames
    with pytest.raises(OpusFramingError):
        pack_opus_frames(frames, max_bytes=8)


def test_rejects_corrupt_and_out_of_order_frames():
    with pytest.raises(OpusFramingError):
        unpack_opus_frames(b"")
    with pytest.raises(OpusFramingError):
        unpack_opus_frames(b"\x00\x05\x00")
    with pytest.raises(OpusFramingError):
        unpack_opus_frames(b"\x00\x05\x00\x00abc")
    bad = struct.pack(">HH", 2, 0) + b"aa" + struct.pack(">HH", 2, 2) + b"bb"
    with pytest.raises(OpusFramingError):
        unpack_opus_frames(bad)


@pytest.mark.parametrize("sr", [16000, 22050, 48000])
def test_pcm16_to_framed_opus_roundtrip_incl_22050hz_piper(sr: int):
    # Regression for Carbon #4: 22050 Hz (441 samples = 882 bytes) previously crashed PyAV Plane.update()!
    samples = [int(12000 * math.sin(2 * math.pi * 440 * i / sr)) for i in range(int(sr * 0.25))]
    pcm = struct.pack(f"<{len(samples)}h", *samples)

    framed = encode_pcm16_to_framed_opus(pcm, sample_rate=sr, bitrate=24_000)
    packets = unpack_opus_frames(framed)
    assert len(packets) >= 10

    wav_bytes = decode_framed_opus_to_wav_bytes(framed, sample_rate=16000)
    with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
        assert wf.getnchannels() == 1 and wf.getframerate() == 16000 and wf.getnframes() > 2500

    arr = decode_framed_opus_to_float32_np(framed, sample_rate=16000)
    assert arr.ndim == 1 and arr.size > 2500 and float(abs(arr).max()) > 0.1
