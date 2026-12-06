package com.claudewatch.wear

import android.annotation.SuppressLint
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFocusRequest
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.media.MediaRecorder
import android.os.PowerManager
import android.os.SystemClock
import com.claudewatch.shared.OpusFramer
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.PI
import kotlin.math.log10
import kotlin.math.max
import kotlin.math.sin
import kotlin.math.sqrt

enum class VadPhase {
    IDLE,
    CALIBRATING,
    WAITING_SPEECH,
    SPEECH_ACTIVE,
    HANGOVER,
}

enum class RecordingStopReason {
    MANUAL_STOP,
    VAD_SILENCE,
    VAD_NO_SPEECH_TIMEOUT,
    MAX_DURATION,
    MAX_BYTES,
    ABORTED,
}

data class RecordedAudioResult(
    val framedOpus: ByteArray,
    val stopReason: RecordingStopReason,
    val speechDetected: Boolean,
    val speechDurationMs: Long,
    val totalDurationMs: Long,
)

/**
 * Process-wide singleton Watch built-in microphone + built-in speaker pipeline (NO earbuds required).
 *
 * v0.3.3 hardened + calibrated Schmitt-trigger dBFS VAD for Hands-Free Conversation Mode:
 * - Atomic CAS recording lifecycle with `abortRequested` distinction and `PARTIAL_WAKE_LOCK`.
 * - Monotonic `SystemClock.elapsedRealtime()` for all deadlines (immune to NTP/BT clock jumps).
 * - 4x minBuf AudioRecord, clean negative-read abort, 140ms manual-stop tail grace, 40ms zero-PCM EOS pad,
 *   512 KiB Opus byte budget matching Host & Cloudflare Relay.
 * - Calibrated 40..260ms noise-floor Schmitt-trigger VAD (onset = max(floor+10.5dB, -42dBFS) x3 frames,
 *   continue = max(floor+6.0dB, -47dBFS), minSpeech 350ms, silence hangover 1300ms, no-speech timeout 9s,
 *   trailing silence trimmed to 200ms).
 * - `USAGE_MEDIA` + `CONTENT_TYPE_SPEECH` across chime & Opus speaker playback for One UI Watch 6 parity.
 */
class WatchAudioPipeline private constructor(appContext: Context) {

    private val audioManager = appContext.getSystemService(AudioManager::class.java)
    private val powerManager = appContext.getSystemService(PowerManager::class.java)
    // Split hardware ownership (`micActive`) from stop signal (`stopRequested`) so TTS/second recorder
    // can NEVER collide with AudioRecord during PTT tail grace or MediaCodec EOS drain!
    private val micActive = AtomicBoolean(false)
    private val stopRequested = AtomicBoolean(false)
    private val abortRequested = AtomicBoolean(false)
    private val playbackGeneration = AtomicLong(0L)
    private val playLock = Any()

    val playbackDispatcher: CoroutineDispatcher = Executors.newSingleThreadExecutor { r ->
        Thread(r, "cw-tts-playback").apply { isDaemon = true }
    }.asCoroutineDispatcher()

    private val _micLevel = MutableStateFlow(0f)
    val micLevel: StateFlow<Float> = _micLevel

    private val _speakerLevel = MutableStateFlow(0f)
    val speakerLevel: StateFlow<Float> = _speakerLevel

    private val _vadPhase = MutableStateFlow(VadPhase.IDLE)
    val vadPhase: StateFlow<VadPhase> = _vadPhase

    @Volatile
    var onMicReleased: (() -> Unit)? = null

    fun isRecording(): Boolean = micActive.get()

    fun isPlaying(): Boolean = activeTrack != null

    fun setExternalSpeakerLevel(level: Float) {
        _speakerLevel.value = level.coerceIn(0f, 1f)
    }

    private fun computePcm16Rms(pcm: ByteArray, length: Int, strideSamples: Int = 2): Double {
        if (length < 2) return 0.0
        var sumSq = 0.0
        var count = 0
        var i = 0
        val step = (strideSamples * 2).coerceAtLeast(2)
        while (i + 1 < length) {
            val lo = pcm[i].toInt() and 0xFF
            val hi = pcm[i + 1].toInt()
            val sample = ((hi shl 8) or lo).toShort().toDouble() / 32768.0
            sumSq += sample * sample
            count++
            i += step
        }
        return if (count == 0) 0.0 else sqrt(sumSq / count)
    }

    private fun rmsToVisualLevel(rms: Double): Float = (rms * 4.2).toFloat().coerceIn(0f, 1f)

    private fun rmsToDbfs(rms: Double): Double = 20.0 * log10(max(rms, 1e-6))

    @Volatile
    private var activeTrack: AudioTrack? = null
    @Volatile
    private var activeFocusRequest: AudioFocusRequest? = null
    @Volatile
    var lastMicReleaseElapsedMs: Long = 0L
        private set

    fun playTestChime() {
        var track: AudioTrack? = null
        var focusReq: AudioFocusRequest? = null
        try {
            val sr = 24_000
            val durSamples = (sr * 0.22).toInt()
            val pcm = ShortArray(durSamples)
            val half = durSamples / 2
            for (i in 0 until durSamples) {
                val freq = if (i < half) 523.25 else 659.25 // C5 -> E5 warm ascending chime
                val localIdx = if (i < half) i else (i - half)
                val env = (1.0 - (localIdx.toDouble() / half)).coerceIn(0.0, 1.0) *
                    (localIdx.toDouble() / 240.0).coerceIn(0.0, 1.0)
                pcm[i] = (sin(2.0 * PI * freq * i / sr) * env * 14_000.0).toInt().toShort()
            }
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build()
            focusReq = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK)
                .setAudioAttributes(attrs)
                .build()
            runCatching { audioManager.mode = AudioManager.MODE_NORMAL }
            runCatching { audioManager.requestAudioFocus(focusReq) }

            val fmt = AudioFormat.Builder()
                .setSampleRate(sr)
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                .build()
            track = AudioTrack.Builder()
                .setAudioAttributes(attrs)
                .setAudioFormat(fmt)
                .setBufferSizeInBytes(pcm.size * 2)
                .setTransferMode(AudioTrack.MODE_STATIC)
                .build()
            audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS)
                .firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
                ?.let { track.setPreferredDevice(it) }
            track.write(pcm, 0, pcm.size)
            track.play()
            Thread.sleep(260L)
        } catch (_: Throwable) {
            // Best-effort chime
        } finally {
            track?.let { t ->
                runCatching { t.stop() }
                runCatching { t.release() }
            }
            focusReq?.let { f -> runCatching { audioManager.abandonAudioFocusRequest(f) } }
        }
    }

    fun stopPlayback() {
        playbackGeneration.incrementAndGet()
        synchronized(playLock) {
            runCatching {
                activeTrack?.pause()
                activeTrack?.flush()
            }
        }
    }

    fun stopRecording(abort: Boolean = false) {
        if (abort) {
            abortRequested.set(true)
        }
        stopRequested.set(true)
    }

    @SuppressLint("MissingPermission")
    fun recordFramedOpus(
        maxDurationMs: Long = 45_000L,
        autoVadStop: Boolean = false,
        silenceHangoverMs: Long = 1_300L,
        noSpeechTimeoutMs: Long = 9_000L,
        minSpeechMs: Long = 350L,
    ): RecordedAudioResult {
        stopPlayback()
        if (!micActive.compareAndSet(false, true)) {
            throw IllegalStateException("Microphone is already active")
        }
        stopRequested.set(false)
        abortRequested.set(false)
        _vadPhase.value = if (autoVadStop) VadPhase.CALIBRATING else VadPhase.IDLE

        val sampleRate = 16_000
        val frameSamples = 320 // 20ms @ 16kHz mono
        val frameBytes = frameSamples * 2
        val frameMs = 20L
        val minBufRaw = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        )
        val bufBytes = ((if (minBufRaw > 0) minBufRaw else frameBytes * 4) * 4).coerceAtLeast(frameBytes * 8)

        val wakeLock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ClaudeWatch:MicCapture")
        runCatching { wakeLock.acquire(maxDurationMs + 6_000L) }

        var recorder: AudioRecord? = null
        var encoder: MediaCodec? = null
        val encodedFrames = mutableListOf<ByteArray>()
        var approxBytes = 0
        val startElapsed = SystemClock.elapsedRealtime()
        val deadlineElapsed = startElapsed + maxDurationMs
        var stopReason = RecordingStopReason.MANUAL_STOP
        var speechConfirmed = false
        var speechFrames = 0
        var lastSpeechFrameIdx = -1

        try {
            recorder = AudioRecord(
                MediaRecorder.AudioSource.VOICE_RECOGNITION,
                sampleRate,
                AudioFormat.CHANNEL_IN_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
                bufBytes,
            )
            if (recorder.state != AudioRecord.STATE_INITIALIZED) {
                throw IllegalStateException("Watch microphone failed to initialize")
            }

            val format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, sampleRate, 1).apply {
                setInteger(MediaFormat.KEY_BIT_RATE, 16_000)
                setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, frameBytes * 2)
            }
            encoder = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            encoder.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
            encoder.start()

            val pcmChunk = ByteArray(frameBytes)
            val info = MediaCodec.BufferInfo()
            var ptsUs = 0L

            // Calibrated Schmitt-trigger VAD state
            val calSamples = ArrayList<Double>(12)
            var calibrated = !autoVadStop
            var onsetDb = -42.0
            var continueDb = -47.0
            var consecutiveOnset = 0
            var speechActive = false
            var silenceStartElapsed = 0L
            var waitingSpeechStartElapsed = startElapsed
            var frameIndex = 0
            var manualTailFramesRemaining = -1

            recorder.startRecording()

            while (true) {
                val nowElapsed = SystemClock.elapsedRealtime()
                if (abortRequested.get()) {
                    stopReason = RecordingStopReason.ABORTED
                    break
                }
                if (nowElapsed >= deadlineElapsed) {
                    stopReason = RecordingStopReason.MAX_DURATION
                    break
                }
                if (approxBytes >= OpusFramer.MAX_TOTAL_BYTES - 2048 || encodedFrames.size >= OpusFramer.MAX_TOTAL_FRAMES - 16) {
                    stopReason = RecordingStopReason.MAX_BYTES
                    break
                }
                if (stopRequested.get()) {
                    if (autoVadStop) {
                        stopReason = RecordingStopReason.MANUAL_STOP
                        break
                    }
                    // Manual PTT: capture 140ms (7 frames) tail grace so final syllable is never clipped!
                    if (manualTailFramesRemaining < 0) {
                        manualTailFramesRemaining = 7
                    } else if (manualTailFramesRemaining == 0) {
                        stopReason = RecordingStopReason.MANUAL_STOP
                        break
                    }
                }

                val read = recorder.read(pcmChunk, 0, frameBytes, AudioRecord.READ_BLOCKING)
                if (read < 0) {
                    stopReason = RecordingStopReason.ABORTED
                    break
                }
                if (read == 0) continue

                if (manualTailFramesRemaining > 0) {
                    manualTailFramesRemaining--
                }

                val rms = computePcm16Rms(pcmChunk, read)
                val visualLvl = rmsToVisualLevel(rms)
                _micLevel.value = _micLevel.value * 0.45f + visualLvl * 0.55f

                // Queue PCM to Opus encoder
                var queued = false
                var tries = 0
                while (!queued && tries < 10) {
                    val inIdx = encoder.dequeueInputBuffer(15_000)
                    if (inIdx >= 0) {
                        encoder.getInputBuffer(inIdx)?.apply {
                            clear()
                            put(pcmChunk, 0, read)
                        }
                        encoder.queueInputBuffer(inIdx, 0, read, ptsUs, 0)
                        ptsUs += (read / 2L) * 1_000_000L / sampleRate
                        queued = true
                    } else {
                        approxBytes += drainEncoder(encoder, info, encodedFrames, waitForEos = false)
                        tries++
                    }
                }
                approxBytes += drainEncoder(encoder, info, encodedFrames, waitForEos = false)

                // VAD state machine (only when autoVadStop == true)
                if (autoVadStop) {
                    val db = rmsToDbfs(rms)
                    if (!calibrated) {
                        // Discard first 40ms (frames 0..1) mic activation pop; calibrate on frames 2..12 (40..260ms)
                        if (frameIndex >= 2) {
                            calSamples.add(db)
                        }
                        if (calSamples.size >= 11) {
                            calSamples.sort()
                            val p40Idx = ((calSamples.size * 40) / 100).coerceIn(0, calSamples.lastIndex)
                            val floorDb = calSamples[p40Idx].coerceIn(-68.0, -34.0)
                            onsetDb = maxOf(floorDb + 10.5, -42.0)
                            continueDb = maxOf(floorDb + 6.0, -47.0)
                            calibrated = true
                            waitingSpeechStartElapsed = nowElapsed
                            _vadPhase.value = VadPhase.WAITING_SPEECH
                        }
                    } else {
                        if (!speechActive) {
                            if (db >= onsetDb) {
                                consecutiveOnset++
                                if (consecutiveOnset >= 3) {
                                    speechActive = true
                                    silenceStartElapsed = 0L
                                    speechFrames += consecutiveOnset
                                    lastSpeechFrameIdx = encodedFrames.size
                                    if (speechFrames * frameMs >= minSpeechMs) {
                                        speechConfirmed = true
                                    }
                                    _vadPhase.value = VadPhase.SPEECH_ACTIVE
                                }
                            } else {
                                consecutiveOnset = 0
                                if (nowElapsed - waitingSpeechStartElapsed >= noSpeechTimeoutMs) {
                                    stopReason = RecordingStopReason.VAD_NO_SPEECH_TIMEOUT
                                    break
                                }
                            }
                        } else {
                            if (db >= continueDb) {
                                silenceStartElapsed = 0L
                                speechFrames++
                                lastSpeechFrameIdx = encodedFrames.size
                                if (speechFrames * frameMs >= minSpeechMs) {
                                    speechConfirmed = true
                                }
                                _vadPhase.value = VadPhase.SPEECH_ACTIVE
                            } else {
                                if (silenceStartElapsed == 0L) {
                                    silenceStartElapsed = nowElapsed
                                    _vadPhase.value = VadPhase.HANGOVER
                                } else if (nowElapsed - silenceStartElapsed >= silenceHangoverMs) {
                                    if (speechConfirmed) {
                                        stopReason = RecordingStopReason.VAD_SILENCE
                                        break
                                    } else {
                                        // Brief cough/tap shorter than minSpeechMs -> reset back to waiting!
                                        speechActive = false
                                        consecutiveOnset = 0
                                        speechFrames = 0
                                        silenceStartElapsed = 0L
                                        _vadPhase.value = VadPhase.WAITING_SPEECH
                                        if (nowElapsed - waitingSpeechStartElapsed >= noSpeechTimeoutMs) {
                                            stopReason = RecordingStopReason.VAD_NO_SPEECH_TIMEOUT
                                            break
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                frameIndex++
            }

            if (stopReason != RecordingStopReason.ABORTED && stopReason != RecordingStopReason.VAD_NO_SPEECH_TIMEOUT) {
                // Append 40ms (2 frames) of zero-PCM pad before EOS for clean Opus tail flush
                val zeroPad = ByteArray(frameBytes)
                for (pad in 0 until 2) {
                    val idx = encoder.dequeueInputBuffer(25_000)
                    if (idx >= 0) {
                        encoder.getInputBuffer(idx)?.apply {
                            clear()
                            put(zeroPad)
                        }
                        encoder.queueInputBuffer(idx, 0, frameBytes, ptsUs, 0)
                        ptsUs += frameMs * 1_000L
                    }
                    drainEncoder(encoder, info, encodedFrames, waitForEos = false)
                }
                var eosSent = false
                for (attempt in 0 until 10) {
                    val eosIdx = encoder.dequeueInputBuffer(30_000)
                    if (eosIdx >= 0) {
                        encoder.queueInputBuffer(eosIdx, 0, 0, ptsUs, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                        eosSent = true
                        break
                    }
                    drainEncoder(encoder, info, encodedFrames, waitForEos = false)
                }
                if (eosSent) {
                    drainEncoder(encoder, info, encodedFrames, waitForEos = true)
                }
            }
        } finally {
            _micLevel.value = 0f
            _vadPhase.value = VadPhase.IDLE
            recorder?.let { r ->
                runCatching { r.stop() }
                runCatching { r.release() }
            }
            encoder?.let { e ->
                runCatching { e.stop() }
                runCatching { e.release() }
            }
            runCatching { audioManager.mode = AudioManager.MODE_NORMAL }
            lastMicReleaseElapsedMs = SystemClock.elapsedRealtime()
            if (wakeLock.isHeld) runCatching { wakeLock.release() }
            stopRequested.set(false)
            // Release micActive ONLY AFTER AudioRecord is released and lastMicReleaseElapsedMs is stamped!
            micActive.set(false)
            runCatching { onMicReleased?.invoke() }
        }

        val totalMs = (SystemClock.elapsedRealtime() - startElapsed).coerceAtLeast(0L)
        if (stopReason == RecordingStopReason.ABORTED ||
            stopReason == RecordingStopReason.VAD_NO_SPEECH_TIMEOUT ||
            encodedFrames.isEmpty()
        ) {
            return RecordedAudioResult(
                framedOpus = ByteArray(0),
                stopReason = stopReason,
                speechDetected = false,
                speechDurationMs = speechFrames * frameMs,
                totalDurationMs = totalMs,
            )
        }

        // Trim trailing silence down to ~200ms (10 frames) after last speech frame on VAD auto-stop
        val finalFrames = if (stopReason == RecordingStopReason.VAD_SILENCE && lastSpeechFrameIdx > 0) {
            val keepUntil = (lastSpeechFrameIdx + 12).coerceAtMost(encodedFrames.size)
            encodedFrames.subList(0, keepUntil).toList()
        } else {
            encodedFrames
        }

        val packed = OpusFramer.pack(finalFrames, maxBytes = OpusFramer.MAX_TOTAL_BYTES)
        return RecordedAudioResult(
            framedOpus = packed,
            stopReason = stopReason,
            speechDetected = if (autoVadStop) speechConfirmed else true,
            speechDurationMs = speechFrames * frameMs,
            totalDurationMs = totalMs,
        )
    }

    private fun drainEncoder(
        encoder: MediaCodec,
        info: MediaCodec.BufferInfo,
        outFrames: MutableList<ByteArray>,
        waitForEos: Boolean,
    ): Int {
        var addedBytes = 0
        val eosDeadline = SystemClock.elapsedRealtime() + 1_500L
        while (true) {
            val outIdx = encoder.dequeueOutputBuffer(info, if (waitForEos) 15_000 else 2_000)
            if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                continue
            }
            if (outIdx == MediaCodec.INFO_TRY_AGAIN_LATER || outIdx < 0) {
                if (waitForEos && SystemClock.elapsedRealtime() < eosDeadline) continue
                break
            }
            val outBuf = encoder.getOutputBuffer(outIdx)
            if (outBuf != null && info.size > 0 && (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0) {
                val packet = ByteArray(info.size)
                outBuf.position(info.offset)
                outBuf.get(packet)
                outFrames.add(packet)
                addedBytes += OpusFramer.HEADER_BYTES + packet.size
            }
            encoder.releaseOutputBuffer(outIdx, false)
            if ((info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) break
        }
        return addedBytes
    }

    fun playFramedOpusOnSpeaker(framedOpus: ByteArray) {
        if (micActive.get()) return
        stopPlayback()
        val myGen = playbackGeneration.incrementAndGet()
        val packets = runCatching { OpusFramer.unpack(framedOpus) }.getOrNull() ?: return
        if (packets.isEmpty()) return

        val wakeLock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ClaudeWatch:SpeakerTts")
        runCatching { wakeLock.acquire(60_000L) }

        var track: AudioTrack? = null
        var decoder: MediaCodec? = null
        var focusReq: AudioFocusRequest? = null

        try {
            if (micActive.get() || playbackGeneration.get() != myGen) return
            runCatching { audioManager.mode = AudioManager.MODE_NORMAL }
            val sampleRate = 48_000
            // USAGE_MEDIA + CONTENT_TYPE_SPEECH matches Quick Panel Media volume cleanly on One UI Watch 6
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build()
            focusReq = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK)
                .setAudioAttributes(attrs)
                .build()
            audioManager.requestAudioFocus(focusReq)

            val minBuf = AudioTrack.getMinBufferSize(
                sampleRate,
                AudioFormat.CHANNEL_OUT_MONO,
                AudioFormat.ENCODING_PCM_16BIT,
            ).coerceAtLeast(4096)

            track = AudioTrack.Builder()
                .setAudioAttributes(attrs)
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(sampleRate)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build()
                )
                .setBufferSizeInBytes(minBuf)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()

            synchronized(playLock) {
                activeTrack = track
                activeFocusRequest = focusReq
            }

            val format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, sampleRate, 1).apply {
                val opusHead = ByteBuffer.allocate(19).order(ByteOrder.LITTLE_ENDIAN).apply {
                    put("OpusHead".toByteArray(Charsets.US_ASCII))
                    put(1.toByte())
                    put(1.toByte())
                    putShort(312.toShort())
                    putInt(sampleRate)
                    putShort(0.toShort())
                    put(0.toByte())
                }.array()
                setByteBuffer("csd-0", ByteBuffer.wrap(opusHead))
                setByteBuffer("csd-1", ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(6_500_000L).apply { flip() })
                setByteBuffer("csd-2", ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(80_000_000L).apply { flip() })
            }

            decoder = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
            decoder.configure(format, null, null, 0)
            decoder.start()

            val info = MediaCodec.BufferInfo()
            var ptsUs = 0L
            val framesWritten = longArrayOf(0L)

            track.play()
            for (pkt in packets) {
                if (micActive.get() || playbackGeneration.get() != myGen) break
                var queued = false
                var tries = 0
                while (!queued && !micActive.get() && playbackGeneration.get() == myGen && tries < 10) {
                    val inIdx = decoder.dequeueInputBuffer(20_000)
                    if (inIdx >= 0) {
                        decoder.getInputBuffer(inIdx)?.apply {
                            clear()
                            put(pkt)
                        }
                        decoder.queueInputBuffer(inIdx, 0, pkt.size, ptsUs, 0)
                        ptsUs += 20_000L
                        queued = true
                    } else {
                        drainDecoderToTrack(decoder, info, track, myGen, framesWritten, waitForEos = false)
                        tries++
                    }
                }
                drainDecoderToTrack(decoder, info, track, myGen, framesWritten, waitForEos = false)
            }
            if (!micActive.get() && playbackGeneration.get() == myGen) {
                val eosIdx = decoder.dequeueInputBuffer(25_000)
                if (eosIdx >= 0) {
                    decoder.queueInputBuffer(eosIdx, 0, 0, ptsUs, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                }
                drainDecoderToTrack(decoder, info, track, myGen, framesWritten, waitForEos = true)
                runCatching { track.stop() }
                val totalFrames = framesWritten[0]
                if (totalFrames > 0L) {
                    val drainDeadline = SystemClock.elapsedRealtime() + 1_500L
                    var lastHead = -1L
                    var stagnantChecks = 0
                    while (!micActive.get() && playbackGeneration.get() == myGen && SystemClock.elapsedRealtime() < drainDeadline) {
                        val head = track.playbackHeadPosition.toLong() and 0xFFFFFFFFL
                        if (head >= totalFrames) break
                        if (head == lastHead) {
                            stagnantChecks++
                            if (stagnantChecks >= 10) break
                        } else {
                            lastHead = head
                            stagnantChecks = 0
                        }
                        try {
                            Thread.sleep(20L)
                        } catch (_: InterruptedException) {
                            break
                        }
                    }
                }
            }
        } catch (_: Throwable) {
            // Never crash Wear OS process on MediaCodec/AudioTrack errors
        } finally {
            _speakerLevel.value = 0f
            decoder?.let { d ->
                runCatching { d.stop() }
                runCatching { d.release() }
            }
            synchronized(playLock) {
                if (activeTrack === track) activeTrack = null
                if (activeFocusRequest === focusReq) activeFocusRequest = null
            }
            track?.let { t -> runCatching { t.release() } }
            focusReq?.let { f -> runCatching { audioManager.abandonAudioFocusRequest(f) } }
            if (wakeLock.isHeld) runCatching { wakeLock.release() }
        }
    }

    private fun drainDecoderToTrack(
        decoder: MediaCodec,
        info: MediaCodec.BufferInfo,
        track: AudioTrack,
        myGen: Long,
        framesWritten: LongArray,
        waitForEos: Boolean,
    ) {
        val eosDeadline = SystemClock.elapsedRealtime() + 1_500L
        while (!micActive.get() && playbackGeneration.get() == myGen) {
            val outIdx = decoder.dequeueOutputBuffer(info, if (waitForEos) 15_000 else 5_000)
            if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                continue
            }
            if (outIdx == MediaCodec.INFO_TRY_AGAIN_LATER || outIdx < 0) {
                if (waitForEos && SystemClock.elapsedRealtime() < eosDeadline) continue
                break
            }
            val outBuf = decoder.getOutputBuffer(outIdx)
            if (outBuf != null && info.size > 0) {
                val pcm = ByteArray(info.size)
                outBuf.position(info.offset)
                outBuf.get(pcm)
                val lvl = rmsToVisualLevel(computePcm16Rms(pcm, pcm.size))
                _speakerLevel.value = _speakerLevel.value * 0.4f + lvl * 0.6f
                val written = track.write(pcm, 0, pcm.size)
                if (written > 0) {
                    framesWritten[0] += written / 2L
                }
            }
            decoder.releaseOutputBuffer(outIdx, false)
            if ((info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) break
        }
    }

    companion object {
        @Volatile
        private var instance: WatchAudioPipeline? = null

        fun getInstance(context: Context): WatchAudioPipeline =
            instance ?: synchronized(this) {
                instance ?: WatchAudioPipeline(context.applicationContext).also { instance = it }
            }
    }
}
