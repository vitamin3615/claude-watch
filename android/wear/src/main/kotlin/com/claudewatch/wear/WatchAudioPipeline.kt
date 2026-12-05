package com.claudewatch.wear

import android.annotation.SuppressLint
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioRecord
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.media.MediaRecorder
import android.os.PowerManager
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
import kotlin.math.sqrt

/**
 * Process-wide singleton Watch built-in microphone + built-in speaker pipeline (NO earbuds required).
 *
 * Hardened against all Round 1 & Round 2 multi-agent audio audit catches:
 * - Single-thread playback dispatcher + monotonic playbackGeneration token (no concurrent playback/release race).
 * - Never calls track.release() from stopPlayback(); playback owner exclusively releases AudioTrack in finally.
 * - Normal completion polls AudioTrack.playbackHeadPosition after track.stop() so AudioFlinger drains the
 *   final ~200-350ms cleanly without clipping short replies like "Done.".
 * - Skips/aborts playback while mic recording is active; wraps codec ops in runCatching so errors never crash UI.
 * - Verifies AudioRecord.STATE_INITIALIZED, reads with READ_BLOCKING, and advances PTS by exact samples read.
 */
class WatchAudioPipeline private constructor(appContext: Context) {

    private val audioManager = appContext.getSystemService(AudioManager::class.java)
    private val powerManager = appContext.getSystemService(PowerManager::class.java)
    private val recording = AtomicBoolean(false)
    private val playbackGeneration = AtomicLong(0L)
    private val playLock = Any()

    val playbackDispatcher: CoroutineDispatcher = Executors.newSingleThreadExecutor { r ->
        Thread(r, "cw-tts-playback").apply { isDaemon = true }
    }.asCoroutineDispatcher()

    // Live normalized audio envelopes (0f..1f) powering motion on the Compose ClaudeWatchLogo
    private val _micLevel = MutableStateFlow(0f)
    val micLevel: StateFlow<Float> = _micLevel

    private val _speakerLevel = MutableStateFlow(0f)
    val speakerLevel: StateFlow<Float> = _speakerLevel

    private fun computePcm16Level(pcm: ByteArray, length: Int): Float {
        if (length < 2) return 0f
        var sumSq = 0.0
        var count = 0
        var i = 0
        // Stride by 4 samples for ultra-low CPU overhead on watch
        while (i + 1 < length) {
            val lo = pcm[i].toInt() and 0xFF
            val hi = pcm[i + 1].toInt()
            val sample = ((hi shl 8) or lo).toShort().toDouble() / 32768.0
            sumSq += sample * sample
            count++
            i += 8
        }
        if (count == 0) return 0f
        val rms = sqrt(sumSq / count)
        // Boost typical speech RMS (~0.02..0.28) smoothly into 0..1 visual range
        return (rms * 4.2).toFloat().coerceIn(0f, 1f)
    }

    @Volatile
    private var activeTrack: AudioTrack? = null
    @Volatile
    private var activeFocusRequest: AudioFocusRequest? = null

    fun stopPlayback() {
        playbackGeneration.incrementAndGet()
        synchronized(playLock) {
            // Only pause+flush here; NEVER release() from another thread while track.write() may be running!
            runCatching {
                activeTrack?.pause()
                activeTrack?.flush()
            }
        }
    }

    fun stopRecording() {
        recording.set(false)
    }

    @SuppressLint("MissingPermission")
    fun recordFramedOpus(maxDurationMs: Long = 45_000L): ByteArray {
        stopPlayback()
        recording.set(true)

        val sampleRate = 16000
        val frameSamples = 320 // 20ms @ 16kHz mono
        val frameBytes = frameSamples * 2
        val minBuf = AudioRecord.getMinBufferSize(
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
        ).coerceAtLeast(frameBytes * 4)

        val recorder = AudioRecord(
            MediaRecorder.AudioSource.VOICE_COMMUNICATION,
            sampleRate,
            AudioFormat.CHANNEL_IN_MONO,
            AudioFormat.ENCODING_PCM_16BIT,
            minBuf,
        )
        if (recorder.state != AudioRecord.STATE_INITIALIZED) {
            recording.set(false)
            runCatching { recorder.release() }
            throw IllegalStateException("Watch microphone failed to initialize")
        }

        val format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_OPUS, sampleRate, 1).apply {
            setInteger(MediaFormat.KEY_BIT_RATE, 24_000)
            setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, frameBytes * 2)
        }
        val encoder = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_AUDIO_OPUS)
        encoder.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
        encoder.start()

        val encodedFrames = mutableListOf<ByteArray>()
        val pcmChunk = ByteArray(frameBytes)
        val info = MediaCodec.BufferInfo()
        val deadline = System.currentTimeMillis() + maxDurationMs
        var ptsUs = 0L

        try {
            recorder.startRecording()
            while (recording.get() && System.currentTimeMillis() < deadline) {
                val read = recorder.read(pcmChunk, 0, frameBytes, AudioRecord.READ_BLOCKING)
                if (read > 0) {
                    val lvl = computePcm16Level(pcmChunk, read)
                    _micLevel.value = _micLevel.value * 0.45f + lvl * 0.55f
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
                            drainEncoder(encoder, info, encodedFrames, waitForEos = false)
                            tries++
                        }
                    }
                }
                drainEncoder(encoder, info, encodedFrames, waitForEos = false)
            }
            val eosIdx = encoder.dequeueInputBuffer(50_000)
            if (eosIdx >= 0) {
                encoder.queueInputBuffer(eosIdx, 0, 0, ptsUs, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
            }
            drainEncoder(encoder, info, encodedFrames, waitForEos = true)
        } finally {
            recording.set(false)
            _micLevel.value = 0f
            runCatching { recorder.stop(); recorder.release() }
            runCatching { encoder.stop(); encoder.release() }
        }

        return OpusFramer.pack(encodedFrames)
    }

    private fun drainEncoder(
        encoder: MediaCodec,
        info: MediaCodec.BufferInfo,
        outFrames: MutableList<ByteArray>,
        waitForEos: Boolean,
    ) {
        val eosDeadline = System.currentTimeMillis() + 1500L
        while (true) {
            val outIdx = encoder.dequeueOutputBuffer(info, if (waitForEos) 15_000 else 2_000)
            if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                continue
            }
            if (outIdx == MediaCodec.INFO_TRY_AGAIN_LATER || outIdx < 0) {
                if (waitForEos && System.currentTimeMillis() < eosDeadline) continue
                break
            }
            val outBuf = encoder.getOutputBuffer(outIdx)
            if (outBuf != null && info.size > 0 && (info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) == 0) {
                val packet = ByteArray(info.size)
                outBuf.position(info.offset)
                outBuf.get(packet)
                outFrames.add(packet)
            }
            encoder.releaseOutputBuffer(outIdx, false)
            if ((info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) break
        }
    }

    fun playFramedOpusOnSpeaker(framedOpus: ByteArray) {
        if (recording.get()) return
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
            if (recording.get() || playbackGeneration.get() != myGen) return
            val sampleRate = 48000
            val attrs = AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_ASSISTANT)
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
                if (recording.get() || playbackGeneration.get() != myGen) break
                var queued = false
                var tries = 0
                while (!queued && !recording.get() && playbackGeneration.get() == myGen && tries < 10) {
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
            if (!recording.get() && playbackGeneration.get() == myGen) {
                val eosIdx = decoder.dequeueInputBuffer(25_000)
                if (eosIdx >= 0) {
                    decoder.queueInputBuffer(eosIdx, 0, 0, ptsUs, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                }
                drainDecoderToTrack(decoder, info, track, myGen, framesWritten, waitForEos = true)
                // MODE_STREAM track.stop() is non-blocking; poll playbackHeadPosition so AudioFlinger drains tail cleanly!
                runCatching { track.stop() }
                val totalFrames = framesWritten[0]
                if (totalFrames > 0L) {
                    val drainDeadline = System.currentTimeMillis() + 1500L
                    var lastHead = -1L
                    var stagnantChecks = 0
                    while (!recording.get() && playbackGeneration.get() == myGen && System.currentTimeMillis() < drainDeadline) {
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
            // Never crash the Wear OS process on MediaCodec or AudioTrack errors!
        } finally {
            _speakerLevel.value = 0f
            decoder?.let { d -> runCatching { d.stop(); d.release() } }
            synchronized(playLock) {
                if (activeTrack === track) {
                    activeTrack = null
                }
                if (activeFocusRequest === focusReq) {
                    activeFocusRequest = null
                }
            }
            // Exclusive owner releases AudioTrack and abandons focus cleanly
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
        val eosDeadline = System.currentTimeMillis() + 1500L
        while (!recording.get() && playbackGeneration.get() == myGen) {
            val outIdx = decoder.dequeueOutputBuffer(info, if (waitForEos) 15_000 else 5_000)
            if (outIdx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                continue
            }
            if (outIdx == MediaCodec.INFO_TRY_AGAIN_LATER || outIdx < 0) {
                if (waitForEos && System.currentTimeMillis() < eosDeadline) continue
                break
            }
            val outBuf = decoder.getOutputBuffer(outIdx)
            if (outBuf != null && info.size > 0) {
                val pcm = ByteArray(info.size)
                outBuf.position(info.offset)
                outBuf.get(pcm)
                val lvl = computePcm16Level(pcm, pcm.size)
                _speakerLevel.value = _speakerLevel.value * 0.4f + lvl * 0.6f
                val written = track.write(pcm, 0, pcm.size)
                if (written > 0) {
                    framesWritten[0] += written / 2L // 16-bit mono = 2 bytes/frame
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
