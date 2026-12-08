"""Framed 20ms Opus wire codec ([uint16_be len][uint16_be seq]) + Ultrafast local Whisper/Piper speech.

Hardened & Latency-Optimized:
- Fixes PyAV 22,050 Hz Plane.update() SIMD alignment crash via av.AudioFrame.from_ndarray().
- Fixes libopus variable frame_size EINVAL via AudioResampler(..., frame_size=960) + padded final frame.
- Fixes decoder SIMD plane padding corruption by slicing [:resampled.samples * 2].
- Handles zero-phoneme Piper replies ("...", emojis) gracefully with 100ms silence fallback.
- Passes in-memory float32 NumPy waveform straight to Faster-Whisper (zero temp WAV / ffmpeg overhead).
- Preloads & caches Faster-Whisper (CUDA float16) and PiperVoice in RAM (~500-800ms saved per reply!).
"""
from __future__ import annotations

import io
import logging
import struct
import threading
import wave
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Sequence

import av
import numpy as np

_LOG = logging.getLogger("claude_watch.speech")

OPUS_FRAME_HEADER = struct.Struct(">HH")  # [uint16_be len][uint16_be seq]
MAX_SINGLE_OPUS_FRAME_BYTES = 1500
MAX_TOTAL_OPUS_FRAMES = 6000
MAX_TOTAL_OPUS_BYTES = 512 * 1024  # Aligned with OpusFramer & Relay 960 KiB frame limit


class OpusFramingError(ValueError):
    """Raised when framed Opus stream bytes are malformed or violate limits."""


def pack_opus_frames(
    frames: Sequence[bytes],
    start_seq: int = 0,
    max_bytes: int = MAX_TOTAL_OPUS_BYTES,
) -> bytes:
    """Pack raw 20ms Opus packets with explicit [uint16_be len][uint16_be seq] framing."""
    if not frames or len(frames) > MAX_TOTAL_OPUS_FRAMES:
        raise OpusFramingError(f"Invalid Opus frame count ({len(frames)})")
    out = bytearray()
    for idx, frame in enumerate(frames):
        if not frame or len(frame) > MAX_SINGLE_OPUS_FRAME_BYTES:
            raise OpusFramingError(f"Invalid Opus frame length: {len(frame)}")
        if len(out) + OPUS_FRAME_HEADER.size + len(frame) > max_bytes:
            raise OpusFramingError(f"Framed Opus stream exceeds {max_bytes} bytes")
        seq = (start_seq + idx) & 0xFFFF
        out.extend(OPUS_FRAME_HEADER.pack(len(frame), seq))
        out.extend(frame)
    return bytes(out)


def unpack_opus_frames(framed_bytes: bytes, *, max_bytes: int = MAX_TOTAL_OPUS_BYTES) -> list[bytes]:
    """Unpack framed Opus stream into ordered raw Opus packets, checking sequence continuity."""
    if len(framed_bytes) > max_bytes:
        raise OpusFramingError(f"Opus stream exceeds max_bytes ({len(framed_bytes)} > {max_bytes})")
    frames: list[bytes] = []
    pos = 0
    expected_seq: int | None = None
    total = len(framed_bytes)
    while pos < total:
        if pos + OPUS_FRAME_HEADER.size > total:
            raise OpusFramingError("Truncated Opus frame header")
        length, seq = OPUS_FRAME_HEADER.unpack_from(framed_bytes, pos)
        pos += OPUS_FRAME_HEADER.size
        if length == 0 or length > MAX_SINGLE_OPUS_FRAME_BYTES:
            raise OpusFramingError(f"Invalid Opus frame length {length}")
        if pos + length > total:
            raise OpusFramingError("Truncated Opus frame payload")
        if expected_seq is not None and seq != expected_seq:
            raise OpusFramingError(f"Out-of-order Opus seq: got {seq}, expected {expected_seq}")
        expected_seq = (seq + 1) & 0xFFFF
        frames.append(framed_bytes[pos : pos + length])
        pos += length
        if len(frames) > MAX_TOTAL_OPUS_FRAMES:
            raise OpusFramingError("Exceeded maximum frame count")
    if not frames:
        raise OpusFramingError("Empty Opus stream")
    return frames


def decode_framed_opus_to_pcm16(framed_bytes: bytes, sample_rate: int = 16000) -> bytes:
    """Decode framed 20ms raw Opus packets into mono 16-bit PCM bytes (SIMD padding stripped)."""
    packets = unpack_opus_frames(framed_bytes)
    codec_ctx = av.CodecContext.create("opus", "r")
    codec_ctx.sample_rate = 48000
    codec_ctx.layout = "mono"
    resampler = av.AudioResampler(format="s16", layout="mono", rate=sample_rate)

    pcm_chunks: list[bytes] = []
    for raw in packets:
        pkt = av.Packet(raw)
        for frame in codec_ctx.decode(pkt):
            for resampled in resampler.resample(frame):
                valid_bytes = resampled.samples * 2
                pcm_chunks.append(bytes(resampled.planes[0])[:valid_bytes])
    for resampled in resampler.resample(None):
        valid_bytes = resampled.samples * 2
        pcm_chunks.append(bytes(resampled.planes[0])[:valid_bytes])
    return b"".join(pcm_chunks)


def decode_framed_opus_to_float32_np(framed_bytes: bytes, sample_rate: int = 16000) -> np.ndarray:
    """Zero-tempfile in-memory float32 waveform (-1.0..1.0) ready directly for Faster-Whisper."""
    pcm = decode_framed_opus_to_pcm16(framed_bytes, sample_rate=sample_rate)
    if not pcm:
        return np.zeros(0, dtype=np.float32)
    return np.frombuffer(pcm, dtype=np.int16).astype(np.float32) / 32768.0


def decode_framed_opus_to_wav_bytes(framed_bytes: bytes, sample_rate: int = 16000) -> bytes:
    pcm = decode_framed_opus_to_pcm16(framed_bytes, sample_rate=sample_rate)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm)
    return buf.getvalue()


def encode_pcm16_to_framed_opus(
    pcm16_mono: bytes,
    sample_rate: int = 16000,
    bitrate: int = 24_000,
) -> bytes:
    """Encode arbitrary-rate mono 16-bit PCM (incl. 22050 Hz Piper!) into exact 20ms framed Opus."""
    if not pcm16_mono:
        raise OpusFramingError("Empty PCM input")
    # Truncate any stray odd trailing byte safely
    if len(pcm16_mono) % 2 != 0:
        pcm16_mono = pcm16_mono[:-1]
    if not pcm16_mono:
        raise OpusFramingError("Empty PCM input")

    codec_ctx = av.CodecContext.create("libopus", "w")
    codec_ctx.sample_rate = 48000
    codec_ctx.layout = "mono"
    codec_ctx.format = "s16"
    codec_ctx.bit_rate = bitrate
    codec_ctx.options = {"frame_duration": "20", "application": "voip"}
    codec_ctx.open()

    # Fixed 960-sample (20ms @ 48kHz) resampler output guarantees libopus never hits EINVAL!
    resampler = av.AudioResampler(format="s16", layout="mono", rate=48000, frame_size=960)
    raw_frames: list[bytes] = []

    pcm_arr = np.frombuffer(pcm16_mono, dtype=np.int16)
    chunk_samples = max(1, int(sample_rate * 0.02))
    pts = 0

    def _encode_resampled_frame(rf: av.AudioFrame) -> None:
        nonlocal pts
        # Pad final short flushed frame (<960 samples) to 960 samples for strict 20ms libopus
        if rf.samples < 960:
            arr = rf.to_ndarray()
            pad = np.zeros((arr.shape[0], 960 - rf.samples), dtype=np.int16)
            arr = np.concatenate([arr, pad], axis=1)
            rf = av.AudioFrame.from_ndarray(arr, format="s16", layout="mono")
            rf.sample_rate = 48000
        rf.pts = pts
        pts += rf.samples
        for pkt in codec_ctx.encode(rf):
            raw_frames.append(bytes(pkt))

    for offset in range(0, len(pcm_arr), chunk_samples):
        seg = pcm_arr[offset : offset + chunk_samples]
        af = av.AudioFrame.from_ndarray(seg.reshape(1, -1), format="s16", layout="mono")
        af.sample_rate = sample_rate
        for rf in resampler.resample(af):
            _encode_resampled_frame(rf)

    for rf in resampler.resample(None):
        _encode_resampled_frame(rf)
    for pkt in codec_ctx.encode(None):
        raw_frames.append(bytes(pkt))

    return pack_opus_frames(raw_frames)


class SpeechEngine(Protocol):
    def preload(self) -> None: ...
    def transcribe_framed_opus(self, framed_opus: bytes, initial_prompt: str = "") -> str: ...
    def synthesize_to_framed_opus(self, text: str) -> bytes: ...


@dataclass
class MockSpeechEngine:
    """Deterministic zero-model speech engine for tests and text-only simulation."""

    fixed_transcript: str = "Summarize the current git status."

    def preload(self) -> None:
        return None

    def transcribe_framed_opus(self, framed_opus: bytes, initial_prompt: str = "") -> str:
        frames = unpack_opus_frames(framed_opus)
        if len(frames) == 1 and frames[0].startswith(b"MOCKTXT:"):
            return frames[0][len(b"MOCKTXT:") :].decode("utf-8")
        return self.fixed_transcript

    def synthesize_to_framed_opus(self, text: str) -> bytes:
        pcm_silence = b"\x00" * (16000 * 2 // 10)
        return encode_pcm16_to_framed_opus(pcm_silence, sample_rate=16000)


class LocalSpeechEngine:
    """Ultrafast private workstation Faster-Whisper (auto CUDA or AVX-512 CPU int8) + cached in-process Piper ONNX."""

    def __init__(
        self,
        *,
        whisper_model: str = "auto",
        whisper_device: str = "auto",
        whisper_compute_type: str = "auto",
        piper_voice_path: str = "",
    ) -> None:
        self.whisper_model_name = whisper_model
        self.whisper_device = whisper_device
        self.whisper_compute_type = whisper_compute_type
        self.piper_voice_path = piper_voice_path
        self._whisper = None
        self._whisper_active_device: str = ""
        self._piper_voice = None
        self._whisper_lock = threading.Lock()
        self._piper_lock = threading.Lock()

    def _resolve_whisper_settings(self) -> tuple[str, str, str]:
        has_cuda = False
        try:
            import ctranslate2  # type: ignore
            has_cuda = ctranslate2.get_cuda_device_count() > 0
        except Exception:
            has_cuda = False

        device = ("cuda" if has_cuda else "cpu") if self.whisper_device == "auto" else self.whisper_device
        if self.whisper_compute_type == "auto":
            compute = "float16" if device == "cuda" else "int8"
        else:
            compute = self.whisper_compute_type
        if self.whisper_model_name == "auto":
            # GPU: large-v3-turbo; CPU (e.g. AMD Zen 4 AVX-512): multilingual `small` int8 (supports EN+ZH!)
            model = "large-v3-turbo" if device == "cuda" else "small"
        else:
            model = self.whisper_model_name
        return model, device, compute

    def preload(self) -> None:
        """Warm both Whisper and Piper into RAM/VRAM at daemon start (~0ms cold start on turns)."""
        with self._whisper_lock:
            self._get_whisper_locked()
        if self.piper_voice_path and Path(self.piper_voice_path).exists():
            with self._piper_lock:
                self._get_piper_locked()

    @staticmethod
    def _init_whisper_model(model: str, *, device: str, compute_type: str, cpu_threads: int):
        from faster_whisper import WhisperModel  # type: ignore

        # Try local HuggingFace cache first (avoids HTTPS revision round-trip on every cold daemon start)
        try:
            return WhisperModel(
                model,
                device=device,
                compute_type=compute_type,
                cpu_threads=cpu_threads,
                local_files_only=True,
            )
        except Exception:
            return WhisperModel(
                model,
                device=device,
                compute_type=compute_type,
                cpu_threads=cpu_threads,
            )

    def _load_cpu_whisper_locked(self, cpu_threads: int):
        fallback_model = "small" if self.whisper_model_name == "auto" else self.whisper_model_name
        model = self._init_whisper_model(
            fallback_model,
            device="cpu",
            compute_type="int8",
            cpu_threads=cpu_threads,
        )
        self._whisper_active_device = "cpu"
        return model

    def _get_whisper_locked(self):
        if self._whisper is None:
            import os

            model, device, compute = self._resolve_whisper_settings()
            cpu_threads = min(8, os.cpu_count() or 4)
            try:
                self._whisper = self._init_whisper_model(
                    model,
                    device=device,
                    compute_type=compute,
                    cpu_threads=cpu_threads,
                )
                self._whisper_active_device = device
            except Exception as exc:
                if device == "cpu":
                    raise
                _LOG.warning("CUDA Whisper init failed (%s); falling back to multilingual CPU int8", exc)
                self._whisper = self._load_cpu_whisper_locked(cpu_threads)
        return self._whisper

    def _get_piper_locked(self):
        if self._piper_voice is None:
            if not self.piper_voice_path or not Path(self.piper_voice_path).exists():
                raise RuntimeError(
                    "Piper voice model not configured. Run host/scripts/setup_speech.sh to install Piper voice."
                )
            from piper.voice import PiperVoice  # type: ignore

            self._piper_voice = PiperVoice.load(self.piper_voice_path)
        return self._piper_voice

    def _run_whisper_transcribe(self, model, audio_np: np.ndarray, hotwords: str) -> str:
        is_multi = bool(getattr(getattr(model, "model", None), "is_multilingual", True))
        kwargs: dict[str, object] = {
            "beam_size": 2,
            "temperature": 0.0,
            "condition_on_previous_text": False,
            "vad_filter": True,
            "vad_parameters": {
                "min_speech_duration_ms": 150,
                "min_silence_duration_ms": 500,
                "speech_pad_ms": 250,
            },
            "no_speech_threshold": 0.6,
            "log_prob_threshold": -1.0,
            "compression_ratio_threshold": 2.4,
            "hotwords": hotwords or None,
        }
        if is_multi:
            kwargs["multilingual"] = True
        segments, _ = model.transcribe(audio_np, **kwargs)
        kept: list[str] = []
        for seg in segments:
            txt = seg.text.strip()
            if not txt or not any(ch.isalnum() for ch in txt):
                continue
            if getattr(seg, "no_speech_prob", 0.0) > 0.6:
                continue
            if getattr(seg, "avg_logprob", 0.0) < -1.0:
                continue
            if getattr(seg, "compression_ratio", 0.0) > 2.4:
                continue
            kept.append(txt)
        return " ".join(kept).strip()

    def transcribe_framed_opus(self, framed_opus: bytes, initial_prompt: str = "") -> str:
        import os
        audio_np = decode_framed_opus_to_float32_np(framed_opus, sample_rate=16000)
        if audio_np.size == 0:
            return ""
        hotwords = initial_prompt.strip()
        with self._whisper_lock:
            model = self._get_whisper_locked()
            try:
                return self._run_whisper_transcribe(model, audio_np, hotwords)
            except Exception as exc:
                if self._whisper_active_device != "cuda":
                    raise
                _LOG.warning("CUDA Whisper transcribe failed (%s); switching to multilingual CPU int8", exc)
                cpu_threads = min(8, os.cpu_count() or 4)
                self._whisper = self._load_cpu_whisper_locked(cpu_threads)
                return self._run_whisper_transcribe(self._whisper, audio_np, hotwords)

    def synthesize_to_framed_opus(self, text: str) -> bytes:
        clean_text = text.strip()[:600]
        if not clean_text:
            clean_text = "Done."
        with self._piper_lock:
            voice = self._get_piper_locked()
            sr = int(getattr(voice.config, "sample_rate", 22050))
            raw_chunks = [chunk.audio_int16_bytes for chunk in voice.synthesize(clean_text)]
        pcm = b"".join(raw_chunks)
        if not pcm:
            # Non-phonemic text ("...", emojis) -> 100ms silence fallback instead of crashing
            pcm = b"\x00" * (sr * 2 // 10)
        return encode_pcm16_to_framed_opus(pcm, sample_rate=sr)
