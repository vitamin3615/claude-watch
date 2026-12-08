package com.claudewatch.shared

enum class AdaptiveVadPhase {
    CALIBRATING,
    WAITING_SPEECH,
    SPEECH_ACTIVE,
    HANGOVER,
}

enum class AdaptiveVadDecision {
    CONTINUE,
    STOP_SILENCE,
    STOP_NO_SPEECH_TIMEOUT,
}

/**
 * Noise-resilient adaptive Voice Activity Detector for Wear OS 20 ms PCM frames.
 *
 * Key properties vs. fixed-threshold VAD:
 * - Immediate-speech safe calibration (won't poison the noise floor if the user speaks right on tap).
 * - Continuously adapts the ambient noise floor during pauses so steady AC/lab hood hum doesn't trap it.
 * - Tracks the speaker's `speechPeakDb` so a sharp ~13 dB drop back to ambient reliably ends speech even
 *   when background noise rises mid-utterance above the initial calibration floor.
 * - Blip-proof hangover: requires >=3 consecutive speech frames (60 ms) to reset the silence timer, so
 *   isolated 20-40 ms clicks, breathing, or cloth rustles NEVER reset end-of-speech detection.
 */
class AdaptiveVad(
    private val startElapsedMs: Long,
    private val frameMs: Long = 20L,
    private val silenceHangoverMs: Long = 900L,
    private val noSpeechTimeoutMs: Long = 9_000L,
    private val minSpeechMs: Long = 300L,
    private val retriggerFramesRequired: Int = 3,
) {
    private val calSamples = ArrayList<Double>(8)
    private var calibrated = false
    private var frameIndex = 0

    var noiseFloorDb: Double = -54.0
        private set
    var speechPeakDb: Double = -60.0
        private set
    var phase: AdaptiveVadPhase = AdaptiveVadPhase.CALIBRATING
        private set
    var speechConfirmed: Boolean = false
        private set
    var speechFrames: Int = 0
        private set
    var lastSpeechFrameIdx: Int = -1
        private set

    private var speechActive = false
    private var consecutiveOnset = 0
    private var earlyLoudFrames = 0
    private var silenceStartElapsedMs = 0L
    private var hangoverRetriggerFrames = 0
    private var hangoverSilentFrames = 0
    private var waitingSpeechStartElapsedMs = startElapsedMs

    fun onsetThresholdDb(): Double = maxOf(noiseFloorDb + 9.5, -42.0)

    fun continueThresholdDb(): Double {
        val floorContinue = maxOf(noiseFloorDb + 5.5, -46.0)
        if (speechConfirmed && speechPeakDb > noiseFloorDb + 12.0) {
            val peakDrop = (speechPeakDb - 13.0).coerceAtMost(-30.0)
            return maxOf(floorContinue, peakDrop)
        }
        return floorContinue
    }

    fun onFrame(db: Double, nowElapsedMs: Long, encodedFrameIndex: Int): AdaptiveVadDecision {
        val idx = frameIndex++

        if (!calibrated) {
            // Skip first 3 frames (0..60ms) to ignore mic activation pop and haptic ringdown
            if (idx >= 3) {
                calSamples.add(db)
                if (db >= -36.0) {
                    earlyLoudFrames++
                    if (earlyLoudFrames >= 3) {
                        // User began talking immediately after tapping the orb!
                        noiseFloorDb = -48.0
                        calibrated = true
                        speechActive = true
                        speechPeakDb = db
                        speechFrames = earlyLoudFrames
                        lastSpeechFrameIdx = encodedFrameIndex
                        if (speechFrames * frameMs >= minSpeechMs) {
                            speechConfirmed = true
                        }
                        phase = AdaptiveVadPhase.SPEECH_ACTIVE
                        return AdaptiveVadDecision.CONTINUE
                    }
                } else {
                    earlyLoudFrames = 0
                }
            }
            if (calSamples.size >= 8) {
                calSamples.sort()
                val p35Idx = ((calSamples.size * 35) / 100).coerceIn(0, calSamples.lastIndex)
                val rawFloor = calSamples[p35Idx]
                // If even the quietest calibration frame is loud speech, don't poison the noise floor
                noiseFloorDb = if (calSamples.first() > -34.0) {
                    -46.0
                } else {
                    rawFloor.coerceIn(-68.0, -32.0)
                }
                calibrated = true
                waitingSpeechStartElapsedMs = nowElapsedMs
                phase = AdaptiveVadPhase.WAITING_SPEECH
            }
            return AdaptiveVadDecision.CONTINUE
        }

        val onsetDb = onsetThresholdDb()
        val continueDb = continueThresholdDb()

        if (!speechActive) {
            if (db >= onsetDb) {
                consecutiveOnset++
                if (consecutiveOnset >= 3) {
                    speechActive = true
                    silenceStartElapsedMs = 0L
                    hangoverRetriggerFrames = 0
                    hangoverSilentFrames = 0
                    speechPeakDb = db
                    speechFrames += consecutiveOnset
                    lastSpeechFrameIdx = encodedFrameIndex
                    if (speechFrames * frameMs >= minSpeechMs) {
                        speechConfirmed = true
                    }
                    phase = AdaptiveVadPhase.SPEECH_ACTIVE
                }
            } else {
                consecutiveOnset = 0
                // Adapt ambient noise floor smoothly while waiting for speech
                noiseFloorDb = if (db < noiseFloorDb) {
                    (noiseFloorDb * 0.85 + db * 0.15).coerceIn(-68.0, -30.0)
                } else {
                    (noiseFloorDb * 0.94 + db * 0.06).coerceIn(-68.0, -30.0)
                }
                if (nowElapsedMs - waitingSpeechStartElapsedMs >= noSpeechTimeoutMs) {
                    return AdaptiveVadDecision.STOP_NO_SPEECH_TIMEOUT
                }
            }
            return AdaptiveVadDecision.CONTINUE
        }

        // Speech is active (either SPEECH_ACTIVE or HANGOVER)
        if (phase == AdaptiveVadPhase.HANGOVER) {
            if (db >= continueDb) {
                hangoverRetriggerFrames++
                hangoverSilentFrames = 0
                // Require continuous speech (>=60ms) to cancel hangover; ignore 20-40ms noise blips!
                if (hangoverRetriggerFrames >= retriggerFramesRequired) {
                    silenceStartElapsedMs = 0L
                    hangoverRetriggerFrames = 0
                    speechFrames += retriggerFramesRequired
                    lastSpeechFrameIdx = encodedFrameIndex
                    updateSpeechPeak(db)
                    if (speechFrames * frameMs >= minSpeechMs) {
                        speechConfirmed = true
                    }
                    phase = AdaptiveVadPhase.SPEECH_ACTIVE
                    return AdaptiveVadDecision.CONTINUE
                }
            } else {
                hangoverRetriggerFrames = 0
                hangoverSilentFrames++
                if (hangoverSilentFrames >= 3) {
                    noiseFloorDb = (noiseFloorDb * 0.95 + db * 0.05).coerceIn(-68.0, -30.0)
                }
            }

            if (nowElapsedMs - silenceStartElapsedMs >= silenceHangoverMs) {
                if (speechConfirmed) {
                    return AdaptiveVadDecision.STOP_SILENCE
                }
                // Brief cough/click shorter than minSpeechMs -> reset back to waiting!
                speechActive = false
                consecutiveOnset = 0
                speechFrames = 0
                speechPeakDb = -60.0
                silenceStartElapsedMs = 0L
                hangoverRetriggerFrames = 0
                hangoverSilentFrames = 0
                phase = AdaptiveVadPhase.WAITING_SPEECH
                if (nowElapsedMs - waitingSpeechStartElapsedMs >= noSpeechTimeoutMs) {
                    return AdaptiveVadDecision.STOP_NO_SPEECH_TIMEOUT
                }
            }
            return AdaptiveVadDecision.CONTINUE
        }

        // SPEECH_ACTIVE
        if (db >= continueDb) {
            speechFrames++
            lastSpeechFrameIdx = encodedFrameIndex
            updateSpeechPeak(db)
            if (speechFrames * frameMs >= minSpeechMs) {
                speechConfirmed = true
            }
            return AdaptiveVadDecision.CONTINUE
        }

        // Dropped below continueDb -> enter HANGOVER
        silenceStartElapsedMs = nowElapsedMs
        hangoverRetriggerFrames = 0
        hangoverSilentFrames = 1
        phase = AdaptiveVadPhase.HANGOVER
        return AdaptiveVadDecision.CONTINUE
    }

    private fun updateSpeechPeak(db: Double) {
        speechPeakDb = if (db > speechPeakDb) {
            speechPeakDb * 0.35 + db * 0.65
        } else {
            speechPeakDb * 0.994 + db * 0.006
        }
    }
}
