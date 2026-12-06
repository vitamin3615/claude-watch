package com.claudewatch.wear

import android.app.NotificationManager
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.speech.tts.TextToSpeech
import android.speech.tts.UtteranceProgressListener
import android.speech.tts.Voice
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Hardened Wear OS 5/6 (Samsung One UI Watch 6) on-device TextToSpeech engine (v0.3.4).
 *
 * Fixes all Subagent 1 P1/P2 findings on top of the 10-agent consensus:
 * 1. Atomic cascade-switch `initializing = true` + `switchGen` prevents `enqueueChunk()`/`warmUp()`
 *    from resetting back to a broken index-0 engine during async engine fallback.
 * 2. Strict `startWatchdogs.remove(uid) != null` guard eliminates `onStart()` vs watchdog `-99` race.
 * 3. `activeUtterances`, `beginSpeechEffectsLocked()`, `endSpeechEffectsLocked()`, and `onStart()`
 *    state/watchdog transitions run strictly under `lock` (no chunk #2 mute/focus-abandon race!).
 * 4. `fallbackPending` prevents premature `onTurnPlaybackFinished` when chunk N>1 retries on fallback.
 * 5. `lastNotifiedTurnId` deduplicates `isFinal` + `session_status(idle)` and never gets blocked by
 *    prior SelfTest/Replay/tool whispers.
 */
class WatchTtsManager private constructor(private val appContext: Context) {

    private val audioManager = appContext.getSystemService(AudioManager::class.java)
    private val powerManager = appContext.getSystemService(PowerManager::class.java)
    private val notifManager = appContext.getSystemService(NotificationManager::class.java)
    private val audioPipeline = WatchAudioPipeline.getInstance(appContext)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val lock = Any()

    private val engineCascade: List<String?> = listOf(null, GOOGLE_TTS_PKG, SAMSUNG_TTS_PKG)
    private val triedPackages = mutableSetOf<String>()
    @Volatile
    private var cascadeIdx: Int = 0
    @Volatile
    private var initGen: Long = 0L
    @Volatile
    private var activeEngineLabel: String = "system_default"
    @Volatile
    private var tts: TextToSpeech? = null
    @Volatile
    private var ready: Boolean = false
    @Volatile
    private var initializing: Boolean = false
    @Volatile
    private var fallbackPending: Boolean = false
    @Volatile
    private var hasSpokenOnceOnEngine: Boolean = false

    @Volatile
    private var cachedOfflineVoices: Map<String, Voice> = emptyMap()

    @Volatile
    private var lastServerEpoch: Long = 0L
    @Volatile
    private var currentSpeakingTurnId: String = ""
    @Volatile
    private var finalizedTurnId: String = ""
    @Volatile
    private var lastNotifiedTurnId: String = ""
    private val cancelledTurnIds = ArrayDeque<String>()

    private val pendingQueue = ArrayDeque<QueuedChunk>()
    private val activeUtterances = AtomicInteger(0)
    private val utteranceCounter = AtomicLong(0L)
    private val inFlightChunks = ConcurrentHashMap<String, QueuedChunk>()
    private val startWatchdogs = ConcurrentHashMap<String, Runnable>()
    private val completionWatchdogs = ConcurrentHashMap<String, Runnable>()
    @Volatile
    private var speakingNowUid: String? = null
    @Volatile
    private var lastSpokenTurnId: String = ""

    @Volatile
    private var focusRequest: AudioFocusRequest? = null
    @Volatile
    private var savedVolume: Int? = null
    @Volatile
    private var wakeLock: PowerManager.WakeLock? = null
    @Volatile
    var diagReporter: ((Map<String, Any?>) -> Unit)? = null
    @Volatile
    var onTurnPlaybackFinished: ((turnId: String) -> Unit)? = null

    private var pulseRunnable: Runnable? = null
    private var pulsePhase = 0.0

    data class QueuedChunk(
        val turnId: String,
        val turnEpoch: Long,
        val langTag: String,
        val text: String,
        val isFinal: Boolean,
        val isWhisper: Boolean = false,
        val retriesLeft: Int = 2,
        val showVolumeUiIfZero: Boolean = false,
    )

    init {
        audioPipeline.onMicReleased = {
            onMicReleased()
        }
    }

    fun warmUp() {
        synchronized(lock) {
            if (ready || initializing || fallbackPending) return
            triedPackages.clear()
            initEngineAtLocked(0)
        }
    }

    fun isSpeaking(): Boolean = synchronized(lock) {
        isSpeakingLocked()
    }

    private fun isSpeakingLocked(): Boolean =
        activeUtterances.get() > 0 || speakingNowUid != null || pendingQueue.isNotEmpty() || fallbackPending

    fun resetEpochOnConnect() {
        synchronized(lock) {
            lastServerEpoch = 0L
            currentSpeakingTurnId = ""
            finalizedTurnId = ""
            lastNotifiedTurnId = ""
            lastSpokenTurnId = ""
            cancelledTurnIds.clear()
        }
    }

    /** Called when `session_status(state=idle)` or Opus `reply_audio` completes. */
    fun markTurnFinalized(turnId: String = "") {
        var fireFinishedTid: String? = null
        synchronized(lock) {
            val tid = turnId.ifBlank { currentSpeakingTurnId.ifBlank { lastSpokenTurnId } }
            if (tid.isNotBlank()) {
                if (tid in cancelledTurnIds || tid == lastNotifiedTurnId) return
                finalizedTurnId = tid
            } else if (lastNotifiedTurnId.isNotBlank()) {
                return
            }
            if (!isSpeakingLocked()) {
                val token = tid.ifBlank { "idle-${utteranceCounter.incrementAndGet()}" }
                lastNotifiedTurnId = token
                finalizedTurnId = ""
                currentSpeakingTurnId = ""
                fireFinishedTid = token
            }
        }
        fireFinishedTid?.let { tid ->
            mainHandler.post { onTurnPlaybackFinished?.invoke(tid) }
        }
    }

    private fun onMicReleased() {
        synchronized(lock) {
            if (ready && speakingNowUid == null && pendingQueue.isNotEmpty()) {
                pumpNextLocked()
            }
        }
    }

    private fun findNextUntriedIndexLocked(fromIdx: Int): Int? {
        for (i in fromIdx until engineCascade.size) {
            val pkg = engineCascade[i]
            if (pkg == null || pkg !in triedPackages) {
                return i
            }
        }
        return null
    }

    private fun initEngineAtLocked(idx: Int) {
        val safeIdx = idx.coerceIn(0, engineCascade.lastIndex)
        cascadeIdx = safeIdx
        val targetPkg = engineCascade[safeIdx]
        val myGen = ++initGen
        activeEngineLabel = targetPkg ?: "system_default"
        initializing = true
        fallbackPending = false
        ready = false
        hasSpokenOnceOnEngine = false
        cachedOfflineVoices = emptyMap()
        runCatching { tts?.shutdown() }
        tts = null

        val listener = TextToSpeech.OnInitListener { status ->
            var fallbackNext: Int? = null
            var switchGen = 0L
            var engineNameSnap = activeEngineLabel
            var voiceCount = 0
            var exhausted = false
            synchronized(lock) {
                if (myGen != initGen) return@OnInitListener
                val engine = tts
                if (status == TextToSpeech.SUCCESS && engine != null) {
                    initializing = false
                    val resolvedPkg = targetPkg ?: runCatching { engine.defaultEngine }.getOrNull() ?: "system_default"
                    activeEngineLabel = resolvedPkg
                    triedPackages.add(resolvedPkg)
                    engineNameSnap = resolvedPkg
                    engine.setAudioAttributes(buildSpeechAttributes())
                    engine.setSpeechRate(1.04f)
                    engine.setOnUtteranceProgressListener(progressListener)
                    val builtCache = buildInstalledOfflineVoiceCache(engine)
                    cachedOfflineVoices = builtCache
                    voiceCount = builtCache.size
                    ready = true
                    pumpNextLocked()
                } else {
                    ready = false
                    if (targetPkg != null) triedPackages.add(targetPkg)
                    fallbackNext = findNextUntriedIndexLocked(cascadeIdx + 1)
                    if (fallbackNext != null) {
                        // Hold initializing=true with a fresh generation token so warmUp/enqueueChunk cannot reset to idx 0!
                        initializing = true
                        switchGen = ++initGen
                    } else {
                        initializing = false
                        exhausted = true
                        pendingQueue.clear()
                        endSpeechEffectsLocked()
                    }
                }
            }
            emitDiag(
                source = "init",
                engine = engineNameSnap,
                initStatus = status,
                note = if (status == TextToSpeech.SUCCESS) "ready voices=$voiceCount" else "init_failed_next=${fallbackNext != null}",
            )
            val nextIdx = fallbackNext
            if (nextIdx != null) {
                mainHandler.post {
                    synchronized(lock) {
                        if (switchGen == initGen) initEngineAtLocked(nextIdx)
                    }
                }
            } else if (exhausted) {
                WatchStateStore.update { s ->
                    s.copy(
                        status = if (s.status == "Speaking") "Idle" else s.status,
                        lastError = "Watch TTS unavailable ($status)",
                    )
                }
            }
        }

        var ctorErr: String? = null
        var nextOnErr: Int? = null
        var errSwitchGen = 0L
        tts = runCatching {
            if (targetPkg != null) TextToSpeech(appContext, listener, targetPkg)
            else TextToSpeech(appContext, listener)
        }.getOrElse { err ->
            ready = false
            if (targetPkg != null) triedPackages.add(targetPkg)
            ctorErr = err.message ?: "ctor_err"
            nextOnErr = findNextUntriedIndexLocked(safeIdx + 1)
            if (nextOnErr != null) {
                initializing = true
                errSwitchGen = ++initGen
            } else {
                initializing = false
                pendingQueue.clear()
                endSpeechEffectsLocked()
            }
            null
        }
        if (ctorErr != null) {
            val labelSnap = activeEngineLabel
            val nextIdx = nextOnErr
            mainHandler.post {
                emitDiag(source = "init_exc", engine = labelSnap, initStatus = -1, note = ctorErr ?: "ctor_err")
                if (nextIdx != null) {
                    synchronized(lock) {
                        if (errSwitchGen == initGen) initEngineAtLocked(nextIdx)
                    }
                } else {
                    WatchStateStore.update { s ->
                        s.copy(
                            status = if (s.status == "Speaking") "Idle" else s.status,
                            lastError = "Watch TTS unavailable",
                        )
                    }
                }
            }
        }
    }

    private fun buildInstalledOfflineVoiceCache(engine: TextToSpeech): Map<String, Voice> {
        val out = LinkedHashMap<String, Voice>()
        val voices = runCatching { engine.voices }.getOrNull() ?: return out
        val installedOffline = voices.filter { v ->
            val feats = runCatching { v.features }.getOrNull()
            val notInstalled = feats?.contains(TextToSpeech.Engine.KEY_FEATURE_NOT_INSTALLED) == true
            !v.isNetworkConnectionRequired && !notInstalled
        }.sortedWith(
            compareByDescending<Voice> { it.quality }
                .thenBy { it.latency }
        )
        for (v in installedOffline) {
            val lang = v.locale.language.lowercase(Locale.ROOT)
            val country = v.locale.country.lowercase(Locale.ROOT)
            if (lang.isBlank()) continue
            if (country.isNotBlank()) {
                out.putIfAbsent("$lang-$country", v)
            }
            out.putIfAbsent(lang, v)
        }
        return out
    }

    private fun buildSpeechAttributes(): AudioAttributes = AudioAttributes.Builder()
        .setUsage(AudioAttributes.USAGE_MEDIA)
        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
        .build()

    fun enqueueChunk(
        turnId: String = "",
        turnEpoch: Long,
        langTag: String,
        text: String,
        isFinal: Boolean,
        isWhisper: Boolean = false,
        showVolumeUiIfZero: Boolean = false,
    ) {
        val clean = text.trim()
        if (clean.isEmpty()) return
        if (WatchStateStore.state.value.muted && !showVolumeUiIfZero) {
            if (isFinal && !isWhisper) {
                markTurnFinalized(turnId)
            }
            return
        }

        synchronized(lock) {
            if (turnId.isNotBlank() && turnId in cancelledTurnIds) {
                return
            }
            if (turnEpoch > 0L && turnEpoch < lastServerEpoch) {
                return
            }
            if (turnEpoch > lastServerEpoch) {
                lastServerEpoch = turnEpoch
            }
            if (!isWhisper) {
                if (turnId.isNotBlank() && turnId != currentSpeakingTurnId) {
                    currentSpeakingTurnId = turnId
                    lastNotifiedTurnId = ""
                } else if (turnId.isBlank()) {
                    lastNotifiedTurnId = ""
                }
                if (isFinal && turnId.isNotBlank()) {
                    finalizedTurnId = turnId
                }
            }
            val item = QueuedChunk(
                turnId = turnId,
                turnEpoch = turnEpoch,
                langTag = langTag.ifBlank { "en-US" },
                text = clean,
                isFinal = isFinal,
                isWhisper = isWhisper,
                showVolumeUiIfZero = showVolumeUiIfZero,
            )
            if (pendingQueue.size >= 16) pendingQueue.removeFirst()
            pendingQueue.addLast(item)
            if (!ready) {
                if (!initializing && !fallbackPending) {
                    triedPackages.clear()
                    initEngineAtLocked(0)
                }
                return
            }
            pumpNextLocked()
        }
    }

    /** Immediate <20ms local barge-in; cancels active turn WITHOUT touching server epoch watermark! */
    fun bargeInStop(): String {
        val cancelledTid: String
        synchronized(lock) {
            cancelledTid = currentSpeakingTurnId
            if (cancelledTid.isNotBlank() && cancelledTid !in cancelledTurnIds) {
                if (cancelledTurnIds.size >= 16) cancelledTurnIds.removeFirst()
                cancelledTurnIds.addLast(cancelledTid)
            }
            currentSpeakingTurnId = ""
            finalizedTurnId = ""
            if (cancelledTid.isBlank()) lastNotifiedTurnId = ""
            fallbackPending = false
            pendingQueue.clear()
            cancelAllWatchdogs()
            inFlightChunks.clear()
            speakingNowUid = null
            activeUtterances.set(0)
            runCatching { tts?.stop() }
            endSpeechEffectsLocked()
        }
        return cancelledTid
    }

    fun stopAndBumpEpoch(): String = bargeInStop()

    /** 1-tap speaker diagnostic: plays bundled AudioTrack chime then speaks "Claude Watch ready." */
    fun runSelfTest() {
        Thread({
            audioPipeline.playTestChime()
            enqueueChunk(
                turnId = "self-test-${SystemClock.elapsedRealtime()}",
                turnEpoch = 0L,
                langTag = "en-US",
                text = "Claude Watch ready.",
                isFinal = true,
                isWhisper = true,
                showVolumeUiIfZero = true,
            )
        }, "cw-audio-selftest").start()
    }

    private fun pumpNextLocked() {
        if (!ready || speakingNowUid != null || fallbackPending || audioPipeline.isRecording()) return
        while (pendingQueue.isNotEmpty()) {
            val next = pendingQueue.removeFirst()
            if (next.turnId.isNotBlank() && next.turnId in cancelledTurnIds) continue
            if (next.turnEpoch > 0L && next.turnEpoch < lastServerEpoch) continue
            scheduleSpeakLocked(next)
            return
        }
    }

    private fun scheduleSpeakLocked(item: QueuedChunk) {
        val elapsedSinceMic = SystemClock.elapsedRealtime() - audioPipeline.lastMicReleaseElapsedMs
        val settleDelayMs = (110L - elapsedSinceMic).coerceAtLeast(0L)
        if (settleDelayMs > 0L) {
            val placeholderUid = "cw-wait-${utteranceCounter.incrementAndGet()}"
            speakingNowUid = placeholderUid
            mainHandler.postDelayed({
                var diagToEmit: Pair<String, Int>? = null
                synchronized(lock) {
                    if (speakingNowUid != placeholderUid) return@postDelayed
                    speakingNowUid = null
                    if (item.turnId.isNotBlank() && item.turnId in cancelledTurnIds) {
                        pumpNextLocked()
                        return@postDelayed
                    }
                    if (audioPipeline.isRecording() || !ready) {
                        pendingQueue.addFirst(item)
                        return@postDelayed
                    }
                    diagToEmit = speakLocked(item)
                }
                diagToEmit?.let { (eng, res) ->
                    emitDiag(source = "speak", engine = eng, speakResult = res, note = "lang=${item.langTag} len=${item.text.length}")
                }
            }, settleDelayMs)
        } else {
            val diag = speakLocked(item)
            if (diag != null) {
                val (eng, res) = diag
                mainHandler.post {
                    emitDiag(source = "speak", engine = eng, speakResult = res, note = "lang=${item.langTag} len=${item.text.length}")
                }
            }
        }
    }

    private fun speakLocked(item: QueuedChunk): Pair<String, Int>? {
        val engine = tts ?: return null
        runCatching { audioManager.mode = AudioManager.MODE_NORMAL }
        val locale = Locale.forLanguageTag(item.langTag)
        selectOfflineLocale(engine, locale)

        val uid = "cw-tts-${utteranceCounter.incrementAndGet()}"
        speakingNowUid = uid
        if (!item.isWhisper) {
            lastSpokenTurnId = item.turnId
        }
        inFlightChunks[uid] = item
        val wasIdle = activeUtterances.getAndIncrement() == 0
        if (wasIdle) {
            beginSpeechEffectsLocked(showVolumeUiIfZero = item.showVolumeUiIfZero)
        }

        val maxLen = runCatching { TextToSpeech.getMaxSpeechInputLength() }.getOrDefault(3900).coerceAtLeast(1000)
        val speakText = if (item.text.length > maxLen) item.text.take(maxLen) else item.text

        // Single-utterance serial pump: QUEUE_FLUSH ensures no stale blocked utterance jams the engine!
        val res = runCatching { engine.speak(speakText, TextToSpeech.QUEUE_FLUSH, null, uid) }
            .getOrDefault(TextToSpeech.ERROR)
        val engLabel = activeEngineLabel
        if (res != TextToSpeech.SUCCESS) {
            inFlightChunks.remove(uid)
            if (speakingNowUid == uid) speakingNowUid = null
            if (activeUtterances.decrementAndGet() <= 0) {
                activeUtterances.set(0)
                endSpeechEffectsLocked()
            }
            fallbackPending = true
            mainHandler.post {
                triggerCascadeFallback(item, reason = "speak_res_$res", errorCode = res)
            }
            return engLabel to res
        }

        // Locked 4.0s first-utterance / 2.5s subsequent onStart() watchdog
        val startTimeoutMs = if (!hasSpokenOnceOnEngine) 4_000L else 2_500L
        val wd = Runnable {
            var stalled: QueuedChunk? = null
            synchronized(lock) {
                // Critical race guard: if onStart() already removed this watchdog, do NOT abort live speech!
                if (startWatchdogs.remove(uid) == null || speakingNowUid != uid) return@Runnable
                stalled = inFlightChunks.remove(uid)
                if (stalled != null) {
                    speakingNowUid = null
                    fallbackPending = true
                    runCatching { tts?.stop() }
                    if (activeUtterances.decrementAndGet() <= 0) {
                        activeUtterances.set(0)
                        endSpeechEffectsLocked()
                    }
                }
            }
            val failedChunk = stalled ?: return@Runnable
            triggerCascadeFallback(failedChunk, reason = "onStart_timeout_${startTimeoutMs}ms", errorCode = -99)
        }
        startWatchdogs[uid] = wd
        mainHandler.postDelayed(wd, startTimeoutMs)
        return engLabel to res
    }

    private fun selectOfflineLocale(engine: TextToSpeech, desired: Locale) {
        val lang = desired.language.lowercase(Locale.ROOT)
        val country = desired.country.lowercase(Locale.ROOT)
        val cache = cachedOfflineVoices
        val candidate = (if (country.isNotBlank()) cache["$lang-$country"] else null) ?: cache[lang]
        if (candidate != null) {
            val res = runCatching { engine.setVoice(candidate) }.getOrDefault(TextToSpeech.ERROR)
            if (res == TextToSpeech.SUCCESS) return
        }
        val avail = runCatching { engine.isLanguageAvailable(desired) }.getOrDefault(TextToSpeech.LANG_MISSING_DATA)
        if (avail >= TextToSpeech.LANG_AVAILABLE) {
            runCatching { engine.language = desired }
        } else {
            val fallbackUs = cache["en-us"] ?: cache["en"]
            if (fallbackUs != null) {
                val r = runCatching { engine.setVoice(fallbackUs) }.getOrDefault(TextToSpeech.ERROR)
                if (r == TextToSpeech.SUCCESS) return
            }
            runCatching { engine.language = Locale.US }
        }
    }

    private fun triggerCascadeFallback(failedItem: QueuedChunk, reason: String, errorCode: Int) {
        emitDiag(
            source = "fallback",
            engine = activeEngineLabel,
            errorCode = errorCode,
            note = "$reason retries=${failedItem.retriesLeft}",
        )
        var switchToIdx: Int? = null
        var switchGen = 0L
        var exhausted = false
        synchronized(lock) {
            val nextIdx = findNextUntriedIndexLocked(cascadeIdx + 1)
            if (failedItem.retriesLeft > 0 && nextIdx != null) {
                switchToIdx = nextIdx
                switchGen = ++initGen
                pendingQueue.addFirst(failedItem.copy(retriesLeft = failedItem.retriesLeft - 1))
                ready = false
                initializing = true
                fallbackPending = false
            } else {
                exhausted = true
                fallbackPending = false
                initializing = false
                pendingQueue.clear()
                inFlightChunks.clear()
                speakingNowUid = null
                activeUtterances.set(0)
                endSpeechEffectsLocked()
            }
        }
        val next = switchToIdx
        if (next != null) {
            mainHandler.post {
                synchronized(lock) {
                    if (switchGen == initGen) initEngineAtLocked(next)
                }
            }
        } else if (exhausted) {
            WatchStateStore.update { s ->
                val cur = if (s.status == "Speaking") "Idle" else s.status
                s.copy(status = cur, lastError = "TTS audio error ($errorCode)")
            }
        }
    }

    private val progressListener = object : UtteranceProgressListener() {
        override fun onStart(utteranceId: String?) {
            val uid = utteranceId ?: return
            synchronized(lock) {
                if (speakingNowUid != uid) return
                startWatchdogs.remove(uid)?.let { mainHandler.removeCallbacks(it) }
                hasSpokenOnceOnEngine = true
                val item = inFlightChunks[uid] ?: return
                val maxSpeakMs = (item.text.length * 140L).coerceIn(12_000L, 35_000L)
                val compWd = Runnable {
                    handleUtteranceCompleted(uid, fromTimeout = true)
                }
                completionWatchdogs[uid] = compWd
                mainHandler.postDelayed(compWd, maxSpeakMs)
                WatchStateStore.update { s ->
                    if (s.pendingCard == null && !s.isRecording) s.copy(status = "Speaking") else s
                }
                startPulseAnimationLocked()
            }
        }

        override fun onDone(utteranceId: String?) {
            handleUtteranceCompleted(utteranceId, fromTimeout = false)
        }

        override fun onStop(utteranceId: String?, interrupted: Boolean) {
            handleUtteranceCompleted(utteranceId, fromTimeout = false, wasInterrupted = interrupted)
        }

        @Deprecated("Deprecated in Java")
        override fun onError(utteranceId: String?) {
            handleUtteranceError(utteranceId, -1)
        }

        override fun onError(utteranceId: String?, errorCode: Int) {
            handleUtteranceError(utteranceId, errorCode)
        }
    }

    private fun handleUtteranceCompleted(
        utteranceId: String?,
        fromTimeout: Boolean,
        wasInterrupted: Boolean = false,
    ) {
        var turnFinishedTid: String? = null
        var shouldRefreshComplication = false
        synchronized(lock) {
            if (utteranceId == null || speakingNowUid != utteranceId) {
                return
            }
            startWatchdogs.remove(utteranceId)?.let { mainHandler.removeCallbacks(it) }
            completionWatchdogs.remove(utteranceId)?.let { mainHandler.removeCallbacks(it) }
            val finishedChunk = inFlightChunks.remove(utteranceId) ?: return
            speakingNowUid = null
            if (fromTimeout) {
                runCatching { tts?.stop() }
            }
            var hasMore = false
            if (!wasInterrupted && ready && pendingQueue.isNotEmpty() && !audioPipeline.isRecording()) {
                pumpNextLocked()
                hasMore = speakingNowUid != null || fallbackPending || initializing
            }
            shouldRefreshComplication = handleUtteranceFinishedLocked(hasMorePending = hasMore)
            if (!hasMore && !fallbackPending && !initializing && pendingQueue.isEmpty() && !wasInterrupted && !finishedChunk.isWhisper) {
                val tid = finishedChunk.turnId
                val isTurnDone = finishedChunk.isFinal || (finalizedTurnId.isNotBlank() && (tid.isBlank() || finalizedTurnId == tid))
                if (isTurnDone && (tid.isBlank() || (tid !in cancelledTurnIds && tid != lastNotifiedTurnId))) {
                    val token = tid.ifBlank { finalizedTurnId.ifBlank { "done-${utteranceCounter.incrementAndGet()}" } }
                    lastNotifiedTurnId = token
                    finalizedTurnId = ""
                    currentSpeakingTurnId = ""
                    turnFinishedTid = token
                }
            }
        }
        if (shouldRefreshComplication) {
            WatchStateStore.refreshComplication(appContext)
        }
        turnFinishedTid?.let { tid ->
            mainHandler.post { onTurnPlaybackFinished?.invoke(tid) }
        }
    }

    private fun handleUtteranceError(utteranceId: String?, errorCode: Int) {
        val failed: QueuedChunk?
        var shouldRefreshComplication = false
        synchronized(lock) {
            if (utteranceId != null) {
                startWatchdogs.remove(utteranceId)?.let { mainHandler.removeCallbacks(it) }
                completionWatchdogs.remove(utteranceId)?.let { mainHandler.removeCallbacks(it) }
            }
            if (utteranceId == null || speakingNowUid != utteranceId) {
                failed = null
            } else {
                speakingNowUid = null
                failed = inFlightChunks.remove(utteranceId)
                if (failed != null) {
                    fallbackPending = true
                    shouldRefreshComplication = handleUtteranceFinishedLocked(hasMorePending = false)
                }
            }
        }
        if (shouldRefreshComplication) {
            WatchStateStore.refreshComplication(appContext)
        }
        if (failed == null) {
            emitDiag(source = "onError_stale", engine = activeEngineLabel, errorCode = errorCode)
            return
        }
        triggerCascadeFallback(failed, reason = "onError", errorCode = errorCode)
    }

    private fun handleUtteranceFinishedLocked(hasMorePending: Boolean = false): Boolean {
        val remaining = activeUtterances.decrementAndGet()
        if (remaining <= 0 && !hasMorePending) {
            activeUtterances.set(0)
            endSpeechEffectsLocked()
            WatchStateStore.update { s ->
                if (s.status == "Speaking") s.copy(status = "Idle") else s
            }
            return true
        } else if (remaining < 0) {
            activeUtterances.set(0)
        }
        return false
    }

    private fun cancelAllWatchdogs() {
        for ((_, r) in startWatchdogs) mainHandler.removeCallbacks(r)
        startWatchdogs.clear()
        for ((_, r) in completionWatchdogs) mainHandler.removeCallbacks(r)
        completionWatchdogs.clear()
    }

    private fun beginSpeechEffectsLocked(showVolumeUiIfZero: Boolean = false) {
        runCatching {
            val wl = wakeLock ?: powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ClaudeWatch:NativeTts")
            wakeLock = wl
            if (!wl.isHeld) wl.acquire(90_000L)
        }
        runCatching {
            audioManager.mode = AudioManager.MODE_NORMAL
            focusRequest?.let { old -> runCatching { audioManager.abandonAudioFocusRequest(old) } }
            val req = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT_MAY_DUCK)
                .setAudioAttributes(buildSpeechAttributes())
                .build()
            focusRequest = req
            audioManager.requestAudioFocus(req)

            val maxVol = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
            val curVol = audioManager.getStreamVolume(AudioManager.STREAM_MUSIC)
            if (maxVol > 0 && curVol < (maxVol * 55 / 100)) {
                if (savedVolume == null) savedVolume = curVol
                val floorVol = (maxVol * 65 / 100).coerceIn(1, maxVol)
                val flags = if (showVolumeUiIfZero && curVol == 0) AudioManager.FLAG_SHOW_UI else 0
                audioManager.setStreamVolume(AudioManager.STREAM_MUSIC, floorVol, flags)
            }
        }
        startPulseAnimationLocked()
    }

    private fun endSpeechEffectsLocked() {
        stopPulseAnimationLocked()
        audioPipeline.setExternalSpeakerLevel(0f)
        runCatching {
            savedVolume?.let { orig ->
                audioManager.setStreamVolume(AudioManager.STREAM_MUSIC, orig, 0)
            }
            savedVolume = null
        }
        runCatching {
            focusRequest?.let { audioManager.abandonAudioFocusRequest(it) }
            focusRequest = null
        }
        runCatching {
            wakeLock?.let { if (it.isHeld) it.release() }
        }
    }

    private fun emitDiag(
        source: String,
        engine: String,
        initStatus: Int? = null,
        errorCode: Int? = null,
        speakResult: Int? = null,
        note: String = "",
    ) {
        val reporter = diagReporter ?: return
        runCatching {
            val maxVol = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
            val curVol = audioManager.getStreamVolume(AudioManager.STREAM_MUSIC)
            val dnd = runCatching { notifManager.currentInterruptionFilter }.getOrDefault(-1)
            val outs = audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS)
                .map { deviceTypeName(it.type) }
                .distinct()
                .joinToString(",")
            val map = linkedMapOf<String, Any?>(
                "source" to source,
                "engine" to engine,
                "media_vol" to curVol,
                "max_vol" to maxVol,
                "ringer_mode" to audioManager.ringerMode,
                "dnd" to dnd,
                "outputs" to outs,
                "note" to note,
            )
            if (initStatus != null) map["init_status"] = initStatus
            if (errorCode != null) map["error_code"] = errorCode
            if (speakResult != null) map["speak_result"] = speakResult
            reporter(map)
        }
    }

    private fun deviceTypeName(type: Int): String = when (type) {
        AudioDeviceInfo.TYPE_BUILTIN_SPEAKER -> "speaker"
        AudioDeviceInfo.TYPE_BLUETOOTH_A2DP -> "bt_a2dp"
        AudioDeviceInfo.TYPE_BLUETOOTH_SCO -> "bt_sco"
        AudioDeviceInfo.TYPE_BLE_HEADSET -> "ble_headset"
        AudioDeviceInfo.TYPE_BLE_SPEAKER -> "ble_speaker"
        else -> "t$type"
    }

    private fun startPulseAnimationLocked() {
        stopPulseAnimationLocked()
        val r = object : Runnable {
            override fun run() {
                if (activeUtterances.get() <= 0) {
                    audioPipeline.setExternalSpeakerLevel(0f)
                    return
                }
                pulsePhase += 0.45
                val lvl = (0.35 + 0.35 * kotlin.math.sin(pulsePhase) + 0.15 * kotlin.math.sin(pulsePhase * 2.3))
                    .toFloat()
                    .coerceIn(0.15f, 0.92f)
                audioPipeline.setExternalSpeakerLevel(lvl)
                mainHandler.postDelayed(this, 60L)
            }
        }
        pulseRunnable = r
        mainHandler.post(r)
    }

    private fun stopPulseAnimationLocked() {
        pulseRunnable?.let { mainHandler.removeCallbacks(it) }
        pulseRunnable = null
    }

    companion object {
        private const val GOOGLE_TTS_PKG = "com.google.android.tts"
        private const val SAMSUNG_TTS_PKG = "com.samsung.SMT"

        @Volatile
        private var INSTANCE: WatchTtsManager? = null

        fun getInstance(context: Context): WatchTtsManager =
            INSTANCE ?: synchronized(this) {
                INSTANCE ?: WatchTtsManager(context.applicationContext).also { INSTANCE = it }
            }
    }
}
