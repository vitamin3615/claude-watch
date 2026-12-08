package com.claudewatch.shared

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AdaptiveVadTest {

    private fun feedFrames(
        vad: AdaptiveVad,
        startMs: Long,
        count: Int,
        dbFn: (Int) -> Double,
    ): Pair<AdaptiveVadDecision, Long> {
        var now = startMs
        for (i in 0 until count) {
            val dec = vad.onFrame(dbFn(i), now, i)
            if (dec != AdaptiveVadDecision.CONTINUE) {
                return dec to now
            }
            now += 20L
        }
        return AdaptiveVadDecision.CONTINUE to now
    }

    @Test
    fun ignoresIsolatedNoiseBlipsDuringHangover() {
        val vad = AdaptiveVad(startElapsedMs = 0L, silenceHangoverMs = 900L)
        // 300ms quiet calibration (-60 dBFS)
        var (dec, now) = feedFrames(vad, 0L, 15) { -60.0 }
        assertEquals(AdaptiveVadDecision.CONTINUE, dec)
        assertEquals(AdaptiveVadPhase.WAITING_SPEECH, vad.phase)

        // 1.0s of speech (-22 dBFS)
        val r2 = feedFrames(vad, now, 50) { -22.0 }
        dec = r2.first; now = r2.second
        assertEquals(AdaptiveVadDecision.CONTINUE, dec)
        assertTrue(vad.speechConfirmed)
        assertEquals(AdaptiveVadPhase.SPEECH_ACTIVE, vad.phase)

        // Silence (-58 dBFS) interrupted every 300ms by 1-2 frame (20-40ms) loud clicks (-28 dBFS)!
        // Old VAD reset the timer forever; new AdaptiveVad MUST stop within ~900-960ms!
        val silenceStart = now
        val r3 = feedFrames(vad, now, 60) { i ->
            if (i in listOf(10, 11, 25, 38, 39)) -28.0 else -58.0
        }
        assertEquals(AdaptiveVadDecision.STOP_SILENCE, r3.first)
        val stopDelay = r3.second - silenceStart
        assertTrue("Expected crisp ~900ms stop despite noise blips, got ${stopDelay}ms", stopDelay in 880L..980L)
    }

    @Test
    fun stopsCleanlyWhenAmbientNoiseRisesMidSentence() {
        val vad = AdaptiveVad(startElapsedMs = 0L, silenceHangoverMs = 900L)
        // Starts in very quiet room (-60 dBFS)
        var (_, now) = feedFrames(vad, 0L, 15) { -60.0 }
        // User speaks at -20 dBFS for 1.2s
        val r2 = feedFrames(vad, now, 60) { -20.0 }
        now = r2.second
        // AC / lab hood kicks on at -42 dBFS (above the old frozen -47 dBFS floor!) when user finishes
        val silenceStart = now
        val r3 = feedFrames(vad, now, 60) { -42.0 }
        assertEquals(AdaptiveVadDecision.STOP_SILENCE, r3.first)
        val stopDelay = r3.second - silenceStart
        assertTrue("Expected stop despite -42 dBFS ambient rise, got ${stopDelay}ms", stopDelay in 880L..960L)
    }

    @Test
    fun handlesImmediateSpeechRightAfterOrbTap() {
        val vad = AdaptiveVad(startElapsedMs = 0L, silenceHangoverMs = 900L)
        // User begins speaking immediately at frame 0 (-22 dBFS for 1.0s)
        val r1 = feedFrames(vad, 0L, 50) { -22.0 }
        assertEquals(AdaptiveVadDecision.CONTINUE, r1.first)
        assertTrue(vad.speechConfirmed)
        // Then stops speaking (-56 dBFS)
        val r2 = feedFrames(vad, r1.second, 60) { -56.0 }
        assertEquals(AdaptiveVadDecision.STOP_SILENCE, r2.first)
    }

    @Test
    fun preservesMidSentencePauseAndSoftSpokenVoice() {
        val vad = AdaptiveVad(startElapsedMs = 0L, silenceHangoverMs = 900L)
        var (_, now) = feedFrames(vad, 0L, 15) { -60.0 }
        // Soft-spoken user at -38 dBFS for 600ms
        var r = feedFrames(vad, now, 30) { -38.0 }
        assertEquals(AdaptiveVadDecision.CONTINUE, r.first)
        now = r.second
        // 500ms thinking pause (must NOT stop early!)
        r = feedFrames(vad, now, 25) { -58.0 }
        assertEquals(AdaptiveVadDecision.CONTINUE, r.first)
        now = r.second
        // Resumes speaking softly at -38 dBFS for 500ms
        r = feedFrames(vad, now, 25) { -38.0 }
        assertEquals(AdaptiveVadDecision.CONTINUE, r.first)
        assertEquals(AdaptiveVadPhase.SPEECH_ACTIVE, vad.phase)
        now = r.second
        // Finishes speaking -> stops cleanly after 900ms
        r = feedFrames(vad, now, 60) { -58.0 }
        assertEquals(AdaptiveVadDecision.STOP_SILENCE, r.first)
    }

    @Test
    fun briefCoughResetsToWaitingAndTimesOutWithoutSpeech() {
        val vad = AdaptiveVad(startElapsedMs = 0L, silenceHangoverMs = 900L, noSpeechTimeoutMs = 4_000L)
        var (_, now) = feedFrames(vad, 0L, 15) { -60.0 }
        // Brief 120ms cough (6 frames < 300ms minSpeechMs)
        var r = feedFrames(vad, now, 6) { -25.0 }
        assertEquals(AdaptiveVadDecision.CONTINUE, r.first)
        assertFalse(vad.speechConfirmed)
        now = r.second
        // Followed by 4.5s silence -> should reset from cough and hit NO_SPEECH_TIMEOUT, NOT STOP_SILENCE!
        r = feedFrames(vad, now, 230) { -60.0 }
        assertEquals(AdaptiveVadDecision.STOP_NO_SPEECH_TIMEOUT, r.first)
        assertFalse(vad.speechConfirmed)
    }
}
