package com.claudewatch.wear

import android.app.ActivityOptions
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.os.VibrationAttributes
import android.os.VibrationEffect
import android.os.VibratorManager
import androidx.core.app.NotificationCompat
import com.claudewatch.shared.ApprovalCardModel
import com.claudewatch.shared.E2eeSession
import com.claudewatch.shared.HistorySessionInfo
import com.claudewatch.shared.HostSignedEnvelope
import com.claudewatch.shared.LiveSessionInfo
import com.claudewatch.shared.ProtocolCrypto
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Locale
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Converged v2 Standalone Galaxy Watch Transport Client (v0.3.4 — final QA hardened).
 *
 * Acyclic lock hierarchy: `signedTxLock -> txSendLock -> connLock` (callbacks strictly outside locks).
 * - Fail-closed `transmitJson()` snapshots E2EE & endpoint atomically under `txSendLock -> connLock`.
 * - Versioned `authGeneration` gates async TEE signing & Relay rekeying (zero stale E2EE clobbering!).
 * - `turn_ack` never overwrites `lastReplyTurnId`, so Turn 2+ cleanly replaces Turn 1 in Response Card.
 * - Atomic `pendingUnsignedTurn` stash preserves original `createdElapsedMs` with zero TOCTOU loss.
 * - `armAuthTimeoutLocked()` uses `ws.cancel()` (instant pre-onOpen & dead-TCP abort) and avoids double `endpointIndex` skip.
 * - `ensureConnectedBlocking()` respects active pairing (never evicts `pairingWs` on wrist-raise `onResume()`).
 */
class WatchSocketClient private constructor(private val appContext: Context) {

    private enum class ConnState {
        DISCONNECTED,
        CONNECTING,
        WAIT_PEER,
        AUTHENTICATING,
        AUTHENTICATED,
    }

    private data class EndpointSpec(
        val label: String,
        val url: String,
        val isRelay: Boolean,
        val roomId: String = "direct",
    )

    private sealed class PendingTurn(val createdElapsedMs: Long) {
        class Voice(val framedOpus: ByteArray, createdElapsedMs: Long) : PendingTurn(createdElapsedMs)
        class Text(val text: String, createdElapsedMs: Long) : PendingTurn(createdElapsedMs)
    }

    private val exceptionHandler = CoroutineExceptionHandler { _, t ->
        WatchStateStore.update { it.copy(lastError = t.message ?: "Background error") }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + exceptionHandler)
    private val keyStore = WatchKeyStoreManager(appContext)
    private val audio = WatchAudioPipeline.getInstance(appContext)
    private val tts = WatchTtsManager.getInstance(appContext)

    // Strict lock order: signedTxLock -> txSendLock -> connLock (NEVER reversed!)
    private val signedTxLock = Any()
    private val txSendLock = Any()
    private val connLock = Any()
    private val pairingLock = Any()

    private val baseClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(6, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        .build()

    @Volatile
    private var connState: ConnState = ConnState.DISCONNECTED
    @Volatile
    private var activeWs: WebSocket? = null
    @Volatile
    private var activeE2ee: E2eeSession? = null
    @Volatile
    private var pendingE2ee: E2eeSession? = null
    @Volatile
    private var activeEndpoint: EndpointSpec? = null
    @Volatile
    private var pendingUnsignedTurn: PendingTurn? = null
    private var authGeneration: Long = 0L
    private var endpointIndex = 0
    private var backoffMs = 2_500L
    private var reconnectJob: Job? = null
    private var authTimeoutJob: Job? = null

    @Volatile
    private var pairingWs: WebSocket? = null
    @Volatile
    private var pairingInProgress: Boolean = false
    private var pairingJob: Job? = null

    @Volatile
    private var isActivityResumed: Boolean = false
    @Volatile
    private var authHostTsSec: Long = 0L
    @Volatile
    private var authElapsedMs: Long = 0L

    @Volatile
    var onConversationPauseRequired: ((reason: String) -> Unit)? = null
    @Volatile
    var onEmptyTranscript: (() -> Unit)? = null

    init {
        tts.diagReporter = { diagMap ->
            sendTtsDiag(diagMap)
        }
    }

    fun setActivityResumed(resumed: Boolean) {
        isActivityResumed = resumed
    }

    fun clearAlertNotifications() {
        runCatching {
            val nm = appContext.getSystemService(NotificationManager::class.java)
            nm.cancel(ALERT_NOTIF_ID)
            nm.cancel(COMPLETION_NOTIF_ID)
            nm.cancel(ATTENTION_NOTIF_ID)
        }
    }

    private fun cancelApprovalNotification() {
        runCatching {
            appContext.getSystemService(NotificationManager::class.java).cancel(ALERT_NOTIF_ID)
        }
    }

    private fun isActivelyViewing(): Boolean {
        val pm = appContext.getSystemService(PowerManager::class.java)
        return isActivityResumed && (pm?.isInteractive == true)
    }

    private fun isStaleReplay(envelopeTsSec: Long): Boolean {
        val anchorHost = authHostTsSec
        val anchorElapsed = authElapsedMs
        if (envelopeTsSec <= 0L || anchorHost <= 0L || anchorElapsed <= 0L) return false
        val estHostNowSec = anchorHost + ((SystemClock.elapsedRealtime() - anchorElapsed) / 1000L)
        return (estHostNowSec - envelopeTsSec) >= 6L
    }

    private fun sendNotifyAck(notifyId: String, delivered: Boolean) {
        if (notifyId.isBlank()) return
        val payload = JsonObject(
            mapOf(
                "type" to JsonPrimitive("notify_ack"),
                "notify_id" to JsonPrimitive(notifyId),
                "delivered" to JsonPrimitive(delivered),
            )
        ).toString()
        sendAuthenticatedOnly(payload)
    }

    fun isAuthenticated(): Boolean = synchronized(connLock) {
        connState == ConnState.AUTHENTICATED && activeWs != null
    }

    fun sendTtsCancel(turnId: String) {
        if (turnId.isBlank()) return
        val payload = JsonObject(
            mapOf(
                "type" to JsonPrimitive("tts_cancel"),
                "turn_id" to JsonPrimitive(turnId),
            )
        ).toString()
        sendAuthenticatedOnly(payload)
    }

    fun sendTtsDiag(diag: Map<String, Any?>) {
        val fields = mutableMapOf<String, kotlinx.serialization.json.JsonElement>(
            "type" to JsonPrimitive("tts_diag"),
        )
        for ((k, v) in diag) {
            when (v) {
                is Number -> fields[k] = JsonPrimitive(v)
                is Boolean -> fields[k] = JsonPrimitive(v)
                is String -> fields[k] = JsonPrimitive(v)
            }
        }
        sendAuthenticatedOnly(JsonObject(fields).toString())
    }

    fun sendSessionsRefresh() {
        val payload = JsonObject(mapOf("type" to JsonPrimitive("sessions_refresh"))).toString()
        sendAuthenticatedOnly(payload)
    }

    /** Manually clear the visible conversation box for the active session and suppress re-hydrating the same snapshot. */
    fun clearActiveConversation() {
        tts.bargeInStop()
        WatchStateStore.update { s ->
            val sid = s.activeSessionId()
            val liveObj = s.activeLiveSession()
            val dismissed = buildSet {
                if (s.lastTranscript.isNotBlank() || s.lastReply.isNotBlank()) {
                    add(s.lastTranscript to s.lastReply)
                }
                if (liveObj != null && (liveObj.lastTranscript.isNotBlank() || liveObj.lastReply.isNotBlank())) {
                    add(liveObj.lastTranscript to liveObj.lastReply)
                }
            }
            val updatedCleared = if (sid.isNotBlank() && dismissed.isNotEmpty()) {
                val prev = s.clearedHostSnapshots[sid].orEmpty()
                s.clearedHostSnapshots + (sid to (prev + dismissed))
            } else s.clearedHostSnapshots
            val updatedConvs = if (sid.isNotBlank()) {
                s.sessionConversations + (sid to SessionConversation())
            } else s.sessionConversations
            s.copy(
                status = if (s.status == "Speaking") "Idle" else s.status,
                sessionConversations = updatedConvs,
                clearedHostSnapshots = updatedCleared,
                lastTranscript = "",
                lastReply = "",
                lastReplyTurnId = "",
                lastReplyLang = "en-US",
                liveToolWhisper = "",
            )
        }
    }

    fun sendSessionAction(action: String, targetId: String, mode: String) {
        // Only interrupt TTS/active conversation when switching/starting OR when deleting the ACTIVE session!
        val currentActive = WatchStateStore.state.value.activeSessionId()
        if (action != "delete" || (targetId.isNotBlank() && targetId == currentActive)) {
            tts.bargeInStop()
        }
        WatchStateStore.update { s ->
            when (action) {
                "new_chat", "resume" -> s.copy(
                    status = "Idle",
                    startingSessionTitle = if (action == "new_chat") "New Chat" else "Resuming…",
                    deletingSessionId = "",
                    lastTranscript = "",
                    lastReply = "",
                    lastReplyTurnId = "",
                    lastReplyLang = "en-US",
                    liveToolWhisper = "",
                    lastError = "",
                )
                "select" -> {
                    val liveObj = s.liveSessions.firstOrNull { it.sessionId == targetId }
                    val conv = s.sessionConversations[targetId]
                        ?: liveObj?.let {
                            SessionConversation(
                                transcript = it.lastTranscript,
                                reply = it.lastReply,
                                replyTurnId = "",
                                replyLang = it.lastReplyLang.ifBlank { "en-US" },
                            )
                        }
                        ?: SessionConversation()
                    s.copy(
                        activeSessionId = targetId,
                        mode = liveObj?.mode ?: mode.ifBlank { s.mode },
                        status = if (s.pendingCard != null) s.status else "Idle",
                        startingSessionTitle = "",
                        lastTranscript = conv.transcript,
                        lastReply = conv.reply,
                        lastReplyTurnId = conv.replyTurnId,
                        lastReplyLang = conv.replyLang.ifBlank { "en-US" },
                        liveToolWhisper = "",
                        lastError = "",
                    )
                }
                "delete" -> {
                    val deletingActive = targetId.isNotBlank() && targetId == s.activeSessionId()
                    if (deletingActive) {
                        val clearPending = s.pendingCard != null && s.pendingCard.sessionId == targetId
                        s.copy(
                            status = "Idle",
                            deletingSessionId = targetId,
                            sessionConversations = s.sessionConversations - targetId,
                            clearedHostSnapshots = s.clearedHostSnapshots - targetId,
                            sessionIdsByMode = s.sessionIdsByMode.filterValues { it != targetId },
                            lastTranscript = "",
                            lastReply = "",
                            lastReplyTurnId = "",
                            lastReplyLang = "en-US",
                            liveToolWhisper = "",
                            pendingCard = if (clearPending) null else s.pendingCard,
                            submittingRequestId = if (clearPending) null else s.submittingRequestId,
                            lastError = "",
                        )
                    } else {
                        s.copy(
                            deletingSessionId = targetId,
                            lastError = "",
                        )
                    }
                }
                else -> s
            }
        }
        scope.launch(Dispatchers.IO) {
            val sentOk = runCatching {
                synchronized(signedTxLock) {
                    val nowSec = System.currentTimeMillis() / 1000L
                    val seq = keyStore.nextMonotonicSeq()
                    val sigBytes = ProtocolCrypto.sessionActionSigningBytes(
                        action = action,
                        targetId = targetId,
                        mode = mode,
                        monotonicSeq = seq,
                        timestampSec = nowSec,
                    )
                    val sigB64 = keyStore.signPayloadB64(sigBytes)
                    val payload = JsonObject(
                        mapOf(
                            "type" to JsonPrimitive("session_action"),
                            "action" to JsonPrimitive(action),
                            "target_id" to JsonPrimitive(targetId),
                            "mode" to JsonPrimitive(mode),
                            "monotonic_seq" to JsonPrimitive(seq),
                            "ts" to JsonPrimitive(nowSec),
                            "watch_sig" to JsonPrimitive(sigB64),
                        )
                    ).toString()
                    sendAuthenticatedOnly(payload)
                }
            }.onFailure { err ->
                WatchStateStore.update { s ->
                    s.copy(
                        deletingSessionId = if (action == "delete" && s.deletingSessionId == targetId) "" else s.deletingSessionId,
                        lastError = "Session error: ${err.message}",
                    )
                }
            }.getOrDefault(true)
            if (!sentOk) {
                ensureConnected()
                WatchStateStore.update { s ->
                    s.copy(
                        deletingSessionId = if (action == "delete" && s.deletingSessionId == targetId) "" else s.deletingSessionId,
                        lastError = "Offline — reconnect & retry",
                    )
                }
            }
        }
    }

    /** Sign & transmit a hardware-TEE approval decision strictly serialized with `signedTxLock`. */
    fun submitSignedDecision(
        card: ApprovalCardModel,
        decision: String,
        reason: String = "",
        onComplete: () -> Unit = {},
    ) {
        scope.launch(Dispatchers.IO) {
            var needReconnect = false
            runCatching {
                synchronized(signedTxLock) {
                    val seq = keyStore.nextMonotonicSeq()
                    val sigBytes = ProtocolCrypto.decisionSigningBytes(
                        sessionId = card.sessionId,
                        requestId = card.requestId,
                        monotonicSeq = seq,
                        toolName = card.toolName,
                        canonicalArgsHash = card.canonicalArgsSha256,
                        expiresAt = card.expiresAt,
                        decision = decision,
                    )
                    val sigB64 = keyStore.signPayloadB64(sigBytes)
                    val fields = mutableMapOf(
                        "type" to JsonPrimitive("decision"),
                        "session_id" to JsonPrimitive(card.sessionId),
                        "request_id" to JsonPrimitive(card.requestId),
                        "monotonic_seq" to JsonPrimitive(seq),
                        "decision" to JsonPrimitive(decision),
                        "watch_sig" to JsonPrimitive(sigB64),
                    )
                    if (reason.isNotBlank()) {
                        fields["reason"] = JsonPrimitive(reason.take(300))
                    }
                    val sent = sendAuthenticatedOnly(JsonObject(fields).toString())
                    if (!sent) {
                        needReconnect = true
                        WatchStateStore.update { it.copy(submittingRequestId = null, lastError = "Offline — reconnect & retry") }
                    }
                }
            }.onFailure { err ->
                WatchStateStore.update { it.copy(submittingRequestId = null, lastError = "Sign error: ${err.message}") }
            }
            if (needReconnect) ensureConnected()
            onComplete()
            WatchStateStore.refreshComplication(appContext)
        }
    }

    /**
     * Atomically check auth under `connLock`: if live, sign & send; otherwise stash unsigned
     * in `pendingUnsignedTurn` preserving original creation timestamp so `ws_auth_ok` signs fresh!
     */
    fun submitVoiceTurn(framedOpus: ByteArray) {
        if (!keyStore.isPaired()) {
            WatchStateStore.update { it.copy(status = "Idle", lastError = "Not paired") }
            return
        }
        val createdAt = SystemClock.elapsedRealtime()
        val liveNow = synchronized(connLock) {
            if (connState == ConnState.AUTHENTICATED && activeWs != null) {
                true
            } else {
                pendingUnsignedTurn = PendingTurn.Voice(framedOpus, createdAt)
                false
            }
        }
        if (!liveNow) {
            ensureConnected()
            return
        }
        scope.launch(Dispatchers.IO) {
            signAndSendVoiceTurn(framedOpus, createdAt)
        }
    }

    fun submitTextTurn(text: String) {
        if (!keyStore.isPaired()) {
            WatchStateStore.update { it.copy(status = "Idle", lastError = "Not paired") }
            return
        }
        val createdAt = SystemClock.elapsedRealtime()
        val liveNow = synchronized(connLock) {
            if (connState == ConnState.AUTHENTICATED && activeWs != null) {
                true
            } else {
                pendingUnsignedTurn = PendingTurn.Text(text, createdAt)
                false
            }
        }
        if (!liveNow) {
            ensureConnected()
            return
        }
        scope.launch(Dispatchers.IO) {
            signAndSendTextTurn(text, createdAt)
        }
    }

    private fun signAndSendVoiceTurn(framedOpus: ByteArray, createdElapsedMs: Long, allowRetry: Boolean = true) {
        var shouldRetryNow = false
        var needReconnect = false
        runCatching {
            synchronized(signedTxLock) {
                val nowSec = System.currentTimeMillis() / 1000L
                val turnId = "w-${UUID.randomUUID().toString().take(8)}"
                val snap = WatchStateStore.state.value
                val boundSid = snap.activeSessionId()
                val activeMode = snap.activeMode()
                val opusSha = ProtocolCrypto.sha256Hex(framedOpus)
                val seq = keyStore.nextMonotonicSeq()
                val sigBytes = ProtocolCrypto.pttSigningBytes(
                    sessionId = boundSid,
                    turnId = turnId,
                    monotonicSeq = seq,
                    mode = activeMode,
                    opusAudioSha256 = opusSha,
                    timestampSec = nowSec,
                )
                val sigB64 = keyStore.signPayloadB64(sigBytes)
                val envelope = JsonObject(
                    mapOf(
                        "type" to JsonPrimitive("ptt_turn"),
                        "session_id" to JsonPrimitive(boundSid),
                        "turn_id" to JsonPrimitive(turnId),
                        "monotonic_seq" to JsonPrimitive(seq),
                        "mode" to JsonPrimitive(activeMode),
                        "ts" to JsonPrimitive(nowSec),
                        "opus_b64" to JsonPrimitive(Base64.getEncoder().encodeToString(framedOpus)),
                        "watch_sig" to JsonPrimitive(sigB64),
                    )
                ).toString()
                if (!sendAuthenticatedOnly(envelope)) {
                    val liveAgain = synchronized(connLock) {
                        if (connState == ConnState.AUTHENTICATED && activeWs != null) {
                            true
                        } else {
                            if (SystemClock.elapsedRealtime() - createdElapsedMs <= 45_000L) {
                                pendingUnsignedTurn = PendingTurn.Voice(framedOpus, createdElapsedMs)
                            }
                            false
                        }
                    }
                    if (liveAgain && allowRetry) {
                        shouldRetryNow = true
                    } else if (!liveAgain) {
                        needReconnect = true
                    }
                }
            }
        }.onFailure { err ->
            WatchStateStore.update { it.copy(status = "Idle", lastError = "Sign error: ${err.message}") }
            onConversationPauseRequired?.invoke("sign_failed")
        }
        if (shouldRetryNow) {
            signAndSendVoiceTurn(framedOpus, createdElapsedMs, allowRetry = false)
        } else if (needReconnect) {
            ensureConnected()
        }
    }

    private fun signAndSendTextTurn(text: String, createdElapsedMs: Long, allowRetry: Boolean = true) {
        var shouldRetryNow = false
        var needReconnect = false
        runCatching {
            synchronized(signedTxLock) {
                val nowSec = System.currentTimeMillis() / 1000L
                val turnId = "t-${UUID.randomUUID().toString().take(8)}"
                val snap = WatchStateStore.state.value
                val boundSid = snap.activeSessionId()
                val activeMode = snap.activeMode()
                val textSha = ProtocolCrypto.sha256Hex(text.toByteArray(StandardCharsets.UTF_8))
                val seq = keyStore.nextMonotonicSeq()
                val sigBytes = ProtocolCrypto.textTurnSigningBytes(
                    sessionId = boundSid,
                    turnId = turnId,
                    monotonicSeq = seq,
                    mode = activeMode,
                    textSha256 = textSha,
                    timestampSec = nowSec,
                )
                val sigB64 = keyStore.signPayloadB64(sigBytes)
                val envelope = JsonObject(
                    mapOf(
                        "type" to JsonPrimitive("text_turn"),
                        "session_id" to JsonPrimitive(boundSid),
                        "turn_id" to JsonPrimitive(turnId),
                        "monotonic_seq" to JsonPrimitive(seq),
                        "mode" to JsonPrimitive(activeMode),
                        "ts" to JsonPrimitive(nowSec),
                        "text" to JsonPrimitive(text),
                        "watch_sig" to JsonPrimitive(sigB64),
                    )
                ).toString()
                if (!sendAuthenticatedOnly(envelope)) {
                    val liveAgain = synchronized(connLock) {
                        if (connState == ConnState.AUTHENTICATED && activeWs != null) {
                            true
                        } else {
                            if (SystemClock.elapsedRealtime() - createdElapsedMs <= 45_000L) {
                                pendingUnsignedTurn = PendingTurn.Text(text, createdElapsedMs)
                            }
                            false
                        }
                    }
                    if (liveAgain && allowRetry) {
                        shouldRetryNow = true
                    } else if (!liveAgain) {
                        needReconnect = true
                    }
                }
            }
        }.onFailure { err ->
            WatchStateStore.update { it.copy(status = "Idle", lastError = "Sign error: ${err.message}") }
        }
        if (shouldRetryNow) {
            signAndSendTextTurn(text, createdElapsedMs, allowRetry = false)
        } else if (needReconnect) {
            ensureConnected()
        }
    }

    private fun applySessionsSnapshot(body: JsonObject, resetRev: Boolean = false) {
        val rev = body["rev"]?.jsonPrimitive?.longOrNull ?: 0L
        val liveEl = body["live"] as? JsonArray
        val hasHistoryKey = body.containsKey("history")
        val histEl = body["history"] as? JsonArray
        val liveList = if (liveEl != null) {
            runCatching {
                ProtocolCrypto.json.decodeFromJsonElement(ListSerializer(LiveSessionInfo.serializer()), liveEl)
            }.getOrDefault(emptyList())
        } else null
        val histList = if (hasHistoryKey && histEl != null) {
            runCatching {
                ProtocolCrypto.json.decodeFromJsonElement(ListSerializer(HistorySessionInfo.serializer()), histEl)
            }.getOrDefault(emptyList())
        } else null
        val activeSid = body["active_session_id"]?.jsonPrimitive?.contentOrNull ?: ""

        WatchStateStore.update { s ->
            if (!resetRev && rev > 0L && s.lastSessionsRev > 0L && rev < s.lastSessionsRev) {
                return@update s
            }
            val newLive = liveList ?: s.liveSessions
            val newHist = histList ?: s.historySessions
            val resolvedActive = activeSid.ifBlank {
                newLive.firstOrNull { it.sessionId == s.activeSessionId }?.sessionId
                    ?: newLive.firstOrNull { it.mode == "chat" }?.sessionId
                    ?: newLive.firstOrNull()?.sessionId
                    ?: ""
            }
            val activeObj = newLive.firstOrNull { it.sessionId == resolvedActive }
            val updatedMap = buildMap {
                for (item in newLive) {
                    put(item.mode, item.sessionId)
                }
            }
            val nextMode = activeObj?.mode ?: if (newLive.isEmpty()) "chat" else s.mode
            val clearOfflineErr = activeObj != null && (
                s.lastError.contains("session offline", ignoreCase = true) ||
                    s.lastError.contains("session_offline", ignoreCase = true)
                )
            val nextCleared = mutableMapOf<String, Set<Pair<String, String>>>()
            val nextConvs = buildMap<String, SessionConversation> {
                // Keep cached turns only for still-live sessions, hydrating from Host snapshot cleanly.
                for (item in newLive) {
                    val existing = s.sessionConversations[item.sessionId]
                    val clearedForSid = s.clearedHostSnapshots[item.sessionId].orEmpty()
                    val hostPair = item.lastTranscript to item.lastReply
                    val hostClearedByUser = hostPair in clearedForSid
                    val hostHasText = (item.lastTranscript.isNotBlank() || item.lastReply.isNotBlank()) && !hostClearedByUser
                    if (hostClearedByUser) {
                        nextCleared[item.sessionId] = clearedForSid
                    }
                    val activelyStreamingThis = item.sessionId == s.activeSessionId &&
                        s.status in setOf("Thinking", "Speaking", "Working") &&
                        existing != null &&
                        (existing.transcript.isNotBlank() || existing.reply.isNotBlank())
                    val resolvedConv = when {
                        activelyStreamingThis -> existing
                        hostHasText -> SessionConversation(
                            transcript = item.lastTranscript,
                            reply = item.lastReply,
                            replyTurnId = if (existing?.reply == item.lastReply) existing.replyTurnId else "",
                            replyLang = item.lastReplyLang.ifBlank { "en-US" },
                        )
                        hostClearedByUser -> SessionConversation()
                        existing != null && !resetRev -> existing
                        else -> SessionConversation()
                    }
                    put(item.sessionId, resolvedConv)
                }
            }
            val switchedSession = resolvedActive != s.activeSessionId
            val finishedStarting = s.startingSessionTitle.isNotBlank() && activeObj != null
            val activeIdle = s.status !in setOf("Thinking", "Speaking", "Working")
            val activeConv = if (resolvedActive.isNotBlank()) {
                nextConvs[resolvedActive] ?: SessionConversation()
            } else {
                SessionConversation()
            }
            val shouldApplyActiveConv = switchedSession || finishedStarting || resetRev || resolvedActive.isBlank() ||
                (s.lastTranscript.isBlank() && s.lastReply.isBlank()) ||
                (activeIdle && (activeConv.transcript.isNotBlank() || activeConv.reply.isNotBlank()))
            val stillInLive = s.deletingSessionId.isNotBlank() && newLive.any { it.sessionId == s.deletingSessionId }
            val stillInHist = s.deletingSessionId.isNotBlank() && newHist.any { it.claudeSessionId == s.deletingSessionId }
            val nextDeletingId = if (resetRev || (!stillInLive && !stillInHist)) "" else s.deletingSessionId
            s.copy(
                activeSessionId = resolvedActive,
                mode = nextMode,
                liveSessions = newLive,
                historySessions = newHist,
                lastSessionsRev = if (rev > 0L) rev else if (resetRev) 0L else s.lastSessionsRev,
                startingSessionTitle = if (activeObj != null) "" else s.startingSessionTitle,
                deletingSessionId = nextDeletingId,
                sessionIdsByMode = updatedMap,
                sessionConversations = nextConvs,
                clearedHostSnapshots = nextCleared,
                lastTranscript = if (shouldApplyActiveConv) activeConv.transcript else s.lastTranscript,
                lastReply = if (shouldApplyActiveConv) activeConv.reply else s.lastReply,
                lastReplyTurnId = if (shouldApplyActiveConv) activeConv.replyTurnId else s.lastReplyTurnId,
                lastReplyLang = if (shouldApplyActiveConv) activeConv.replyLang.ifBlank { "en-US" } else s.lastReplyLang,
                liveToolWhisper = if (switchedSession || finishedStarting || resolvedActive.isBlank()) "" else s.liveToolWhisper,
                lastError = if (clearOfflineErr) "" else s.lastError,
            )
        }
    }

    fun ensureConnected() {
        scope.launch(Dispatchers.IO) {
            ensureConnectedBlocking()
        }
    }

    /**
     * Explicit user-triggered reconnect (Settings -> Reconnect / offline error tap):
     * cancels any stale TCP socket or backoff timer and immediately connects fresh.
     */
    fun forceReconnect() {
        scope.launch(Dispatchers.IO) {
            if (pairingInProgress || pairingWs != null || WatchStateStore.state.value.pendingPairing != null) {
                return@launch
            }
            val paired = keyStore.isPaired()
            val unlocked = keyStore.isUnlocked()
            var staleWs: WebSocket? = null
            synchronized(connLock) {
                if (pairingInProgress || pairingWs != null || WatchStateStore.state.value.pendingPairing != null) {
                    return@launch
                }
                if (!paired) {
                    WatchStateStore.update { it.copy(paired = false, connected = false, status = "Not Paired") }
                    return@launch
                }
                if (!unlocked) {
                    WatchStateStore.update { it.copy(connected = false, status = "Locked") }
                    return@launch
                }
                reconnectJob?.cancel()
                reconnectJob = null
                authTimeoutJob?.cancel()
                authTimeoutJob = null
                backoffMs = 2_500L
                staleWs = activeWs
                activeWs = null
                activeE2ee = null
                pendingE2ee = null
                authGeneration++
                connState = ConnState.DISCONNECTED
                connectNextEndpointLocked()
            }
            staleWs?.cancel()
        }
    }

    private fun ensureConnectedBlocking() {
        // Never evict an active pairing WebSocket on wrist-raise onResume()!
        if (pairingInProgress || pairingWs != null || WatchStateStore.state.value.pendingPairing != null) {
            return
        }
        val paired = keyStore.isPaired()
        val unlocked = keyStore.isUnlocked()
        var pauseReason: String? = null
        synchronized(connLock) {
            if (pairingInProgress || pairingWs != null || WatchStateStore.state.value.pendingPairing != null) {
                return
            }
            if (!paired) {
                WatchStateStore.update { it.copy(paired = false, connected = false, status = "Not Paired") }
                return
            }
            if (!unlocked) {
                WatchStateStore.update { it.copy(connected = false, status = "Locked") }
                pauseReason = "locked"
            } else {
                when (connState) {
                    ConnState.AUTHENTICATED, ConnState.CONNECTING, ConnState.AUTHENTICATING -> {
                        if (activeWs != null) return
                    }
                    ConnState.WAIT_PEER -> {
                        // Do NOT kill an initial Relay handshake waiting for ws_auth_challenge!
                        // Only re-probe when authTimeoutJob == null (after peer_offline).
                        if (activeWs != null && authTimeoutJob != null) return
                        authGeneration++
                        activeWs?.cancel()
                        activeWs = null
                        connState = ConnState.DISCONNECTED
                    }
                    ConnState.DISCONNECTED -> Unit
                }
                connectNextEndpointLocked()
            }
        }
        pauseReason?.let { onConversationPauseRequired?.invoke(it) }
    }

    fun disconnect() {
        val wsToClose: WebSocket?
        synchronized(connLock) {
            reconnectJob?.cancel()
            reconnectJob = null
            authTimeoutJob?.cancel()
            authTimeoutJob = null
            authGeneration++
            connState = ConnState.DISCONNECTED
            activeE2ee = null
            pendingE2ee = null
            activeEndpoint = null
            pendingUnsignedTurn = null
            wsToClose = activeWs
            activeWs = null
            WatchStateStore.update {
                it.copy(
                    connected = false,
                    e2eeActive = false,
                    status = "Idle",
                    startingSessionTitle = "",
                    conversationMode = false,
                    convArming = false,
                    submittingRequestId = null,
                )
            }
        }
        wsToClose?.close(1000, "user_disconnect")
        onConversationPauseRequired?.invoke("disconnect")
        WatchStateStore.refreshComplication(appContext)
    }

    fun clearPendingCard(requestId: String) {
        cancelApprovalNotification()
        WatchStateStore.update { s ->
            if (s.pendingCard?.requestId == requestId) {
                s.copy(pendingCard = null, submittingRequestId = null, phoneHandoffFailed = false, status = "Idle")
            } else s
        }
    }

    /**
     * Fail-closed atomic send under `txSendLock -> connLock`:
     * NEVER transmits plaintext JSON when `ep == null || ep.isRelay` and `e2ee == null`,
     * and strictly preserves AES-GCM `txSeq` wire order.
     */
    private fun transmitJson(ws: WebSocket, jsonPayload: String): Boolean = synchronized(txSendLock) {
        val e2ee: E2eeSession?
        val ep: EndpointSpec?
        synchronized(connLock) {
            if (ws !== activeWs || connState != ConnState.AUTHENTICATED) return false
            e2ee = activeE2ee
            ep = activeEndpoint
        }
        return if (e2ee != null) {
            val encrypted = runCatching { e2ee.encryptText(jsonPayload) }.getOrNull() ?: return false
            ws.send(ByteString.of(*encrypted))
        } else {
            if (ep == null || ep.isRelay) return false
            ws.send(jsonPayload)
        }
    }

    fun sendAuthenticatedOnly(jsonPayload: String): Boolean {
        val ws = synchronized(connLock) {
            if (connState == ConnState.AUTHENTICATED) activeWs else null
        } ?: return false
        return transmitJson(ws, jsonPayload)
    }

    private fun endpoints(): List<EndpointSpec> {
        val list = mutableListOf<EndpointSpec>()
        if (keyStore.hasValidLan()) {
            list.add(EndpointSpec("Wi-Fi", keyStore.lanUrl, isRelay = false, roomId = "direct"))
        }
        if (keyStore.hasValidRelay()) {
            list.add(EndpointSpec("Relay", keyStore.relayUrl, isRelay = true, roomId = keyStore.relayRoomId()))
        }
        return list
    }

    private fun isValidWssUrl(url: String): Boolean {
        if (!url.startsWith("wss://", ignoreCase = true)) return false
        val asHttps = url.replaceFirst(Regex("^wss://", RegexOption.IGNORE_CASE), "https://")
        return asHttps.toHttpUrlOrNull() != null
    }

    private fun armAuthTimeoutLocked(ws: WebSocket, ep: EndpointSpec, timeoutMs: Long) {
        authTimeoutJob?.cancel()
        authTimeoutJob = scope.launch {
            delay(timeoutMs)
            var timedOutWs: WebSocket? = null
            var pauseReason: String? = null
            synchronized(connLock) {
                if (ws === activeWs && connState != ConnState.AUTHENTICATED) {
                    // Tear down atomically & increment endpointIndex ONCE (never double-skip LAN->Relay!)
                    timedOutWs = ws
                    activeWs = null
                    connState = ConnState.DISCONNECTED
                    activeE2ee = null
                    pendingE2ee = null
                    authGeneration++
                    authTimeoutJob = null
                    endpointIndex = (endpointIndex + 1) and 0x7FFFFFFF
                    val hadFastLanFailover = !ep.isRelay && endpoints().size > 1
                    WatchStateStore.update {
                        it.copy(
                            connected = false,
                            e2eeActive = false,
                            status = if (hadFastLanFailover) "Switching to Relay..." else "Offline",
                            startingSessionTitle = if (hadFastLanFailover) it.startingSessionTitle else "",
                            conversationMode = if (hadFastLanFailover) it.conversationMode else false,
                            convArming = false,
                            submittingRequestId = null,
                            lastError = if (hadFastLanFailover) "" else "Connection timed out",
                        )
                    }
                    if (!hadFastLanFailover) {
                        pauseReason = "auth_timeout"
                    }
                    if (keyStore.isUnlocked() && !pairingInProgress && pairingWs == null) {
                        if (hadFastLanFailover) {
                            connectNextEndpointLocked()
                        } else {
                            scheduleReconnectLocked()
                        }
                    }
                }
            }
            // ws.cancel() immediately aborts DNS/TLS/Upgrade & dead TCP (unlike ws.close() 60s hang!)
            timedOutWs?.cancel()
            pauseReason?.let { onConversationPauseRequired?.invoke(it) }
            if (timedOutWs != null) WatchStateStore.refreshComplication(appContext)
        }
    }

    private fun connectNextEndpointLocked() {
        if (!keyStore.isUnlocked()) {
            connState = ConnState.DISCONNECTED
            WatchStateStore.update { it.copy(connected = false, status = "Locked") }
            return
        }
        val eps = endpoints()
        if (eps.isEmpty()) {
            connState = ConnState.DISCONNECTED
            WatchStateStore.update { it.copy(connected = false, lastError = "No valid LAN or Relay endpoint") }
            return
        }
        val idx = (endpointIndex and 0x7FFFFFFF) % eps.size
        val ep = eps[idx]
        if (!isValidWssUrl(ep.url)) {
            connState = ConnState.DISCONNECTED
            WatchStateStore.update { it.copy(connected = false, lastError = "Malformed wss:// URL") }
            return
        }

        authGeneration++
        connState = ConnState.CONNECTING
        activeE2ee = null
        pendingE2ee = null
        activeEndpoint = ep
        authTimeoutJob?.cancel()

        val client = if (ep.isRelay) {
            buildRelayClient()
        } else {
            val timeoutMs = if (eps.size > 1) 500L else 4_000L
            buildPinnedClient(expectedSpkiSha256Hex = keyStore.pinnedTlsSha256, connectTimeoutMs = timeoutMs, onSpkiSha = null)
        }

        WatchStateStore.update {
            it.copy(status = "Connecting (${ep.label})", activeEndpointLabel = ep.label, e2eeActive = false, lastError = "")
        }
        val reqBuilder = Request.Builder().url(ep.url)
        if (ep.isRelay) {
            val subproto = E2eeSession.buildRelaySubprotocol(keyStore.relayGateSecret, ep.roomId, "watch")
            reqBuilder.header("Sec-WebSocket-Protocol", subproto)
        }
        val ws = client.newWebSocket(reqBuilder.build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    connState = if (ep.isRelay) ConnState.WAIT_PEER else ConnState.AUTHENTICATING
                    WatchStateStore.update { it.copy(status = if (ep.isRelay) "Waiting for PC..." else "Authenticating...") }
                    armAuthTimeoutLocked(webSocket, ep, if (ep.isRelay) 10_000L else 5_000L)
                }
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                val e2ee = synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    activeE2ee ?: pendingE2ee
                } ?: return
                val decryptedJson = runCatching { e2ee.decryptText(bytes.toByteArray()) }.getOrElse {
                    WatchStateStore.update { s -> s.copy(lastError = "E2EE decrypt failed") }
                    webSocket.close(4005, "e2ee_decrypt_failed")
                    return
                }
                handleAuthenticatedChannelMessage(webSocket, decryptedJson, ep)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                if (ep.isRelay && text.contains("\"relay_event\"")) {
                    val ev = runCatching {
                        ProtocolCrypto.json.decodeFromString<JsonObject>(text)["relay_event"]?.jsonPrimitive?.contentOrNull
                    }.getOrNull()
                    if (ev == "peer_offline") {
                        val matched = synchronized(connLock) {
                            if (webSocket !== activeWs) {
                                false
                            } else {
                                authGeneration++
                                connState = ConnState.WAIT_PEER
                                activeE2ee = null
                                pendingE2ee = null
                                authTimeoutJob?.cancel()
                                authTimeoutJob = null
                                true
                            }
                        }
                        if (!matched) return
                        WatchStateStore.update {
                            it.copy(
                                connected = false,
                                e2eeActive = false,
                                status = "PC Offline",
                                startingSessionTitle = "",
                                conversationMode = false,
                                convArming = false,
                                submittingRequestId = null,
                            )
                        }
                        onConversationPauseRequired?.invoke("peer_offline")
                        WatchStateStore.refreshComplication(appContext)
                        return
                    }
                    if (ev == "peer_ready") return
                }
                val rejectPlaintext = synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    activeE2ee != null
                }
                if (rejectPlaintext) {
                    WatchStateStore.update { it.copy(lastError = "Rejected unencrypted frame") }
                    webSocket.close(4005, "plaintext_rejected")
                    return
                }
                handleAuthenticatedChannelMessage(webSocket, text, ep)
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(1000, null)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                var wasActive = false
                synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    wasActive = true
                    activeWs = null
                    authGeneration++
                    connState = ConnState.DISCONNECTED
                    activeE2ee = null
                    pendingE2ee = null
                    authTimeoutJob?.cancel()
                    authTimeoutJob = null
                    WatchStateStore.update {
                        it.copy(
                            connected = false,
                            e2eeActive = false,
                            status = if (code == 4003 || code == 4004) "Auth Required" else "Idle",
                            startingSessionTitle = "",
                            conversationMode = false,
                            convArming = false,
                            submittingRequestId = null,
                        )
                    }
                    val nonRetryable = code == 4003 || code == 4004 || reason in NON_RETRYABLE_REASONS
                    if (!nonRetryable && keyStore.isUnlocked() && !pairingInProgress && pairingWs == null) {
                        scheduleReconnectLocked()
                    }
                }
                if (wasActive) {
                    onConversationPauseRequired?.invoke("closed")
                    WatchStateStore.refreshComplication(appContext)
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                var pauseReason: String? = null
                var wasActive = false
                synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    wasActive = true
                    activeWs = null
                    authGeneration++
                    connState = ConnState.DISCONNECTED
                    activeE2ee = null
                    pendingE2ee = null
                    authTimeoutJob?.cancel()
                    authTimeoutJob = null
                    endpointIndex = (endpointIndex + 1) and 0x7FFFFFFF
                    val hadFastLanFailover = !ep.isRelay && endpoints().size > 1
                    WatchStateStore.update {
                        it.copy(
                            connected = false,
                            e2eeActive = false,
                            status = if (hadFastLanFailover) "Switching to Relay..." else "Offline",
                            startingSessionTitle = if (hadFastLanFailover) it.startingSessionTitle else "",
                            conversationMode = if (hadFastLanFailover) it.conversationMode else false,
                            convArming = false,
                            submittingRequestId = null,
                            lastError = if (hadFastLanFailover) "" else (t.message ?: "Link lost"),
                        )
                    }
                    if (!hadFastLanFailover) {
                        pauseReason = "offline"
                    }
                    if (keyStore.isUnlocked() && !pairingInProgress && pairingWs == null) {
                        if (hadFastLanFailover) {
                            connectNextEndpointLocked()
                        } else {
                            scheduleReconnectLocked()
                        }
                    }
                }
                pauseReason?.let { onConversationPauseRequired?.invoke(it) }
                if (wasActive) WatchStateStore.refreshComplication(appContext)
            }
        })
        activeWs = ws
        armAuthTimeoutLocked(ws, ep, if (ep.isRelay) 12_000L else 6_000L)
    }

    private fun scheduleReconnectLocked() {
        reconnectJob?.cancel()
        val delayMs = backoffMs
        backoffMs = (backoffMs * 2L).coerceAtMost(30_000L)
        reconnectJob = scope.launch {
            delay(delayMs)
            synchronized(connLock) {
                if (activeWs == null && !pairingInProgress && pairingWs == null && keyStore.isPaired() && keyStore.isUnlocked()) {
                    connectNextEndpointLocked()
                }
            }
        }
    }

    private fun handleAuthenticatedChannelMessage(ws: WebSocket, rawJson: String, ep: EndpointSpec) {
        val body = keyStore.verifyAndAdvanceHostEnvelope(rawJson)
        if (body == null) {
            WatchStateStore.update { it.copy(lastError = "Rejected unverified/replayed host frame") }
            return
        }

        val type = body["type"]?.jsonPrimitive?.contentOrNull ?: return
        when (type) {
            "ws_auth_challenge" -> {
                val authNonce = body["auth_nonce_b64"]?.jsonPrimitive?.contentOrNull ?: return
                val hostEphPub = body["host_eph_pub_b64"]?.jsonPrimitive?.contentOrNull ?: ""
                val pathId = body["path_id"]?.jsonPrimitive?.contentOrNull ?: if (ep.isRelay) "relay" else "lan"
                val roomId = body["room_id"]?.jsonPrimitive?.contentOrNull ?: ep.roomId
                val advLanUrl = body["lan_url"]?.jsonPrimitive?.contentOrNull ?: ""
                val advLanTls = body["lan_tls_spki_sha256"]?.jsonPrimitive?.contentOrNull ?: ""
                if (advLanUrl.isNotBlank() && advLanTls.length == 64) {
                    keyStore.updateAdvertisedLan(advLanUrl, advLanTls)
                }

                // Immediately mark AUTHENTICATING & capture authGeneration so stale coroutines or ensureConnected cannot interfere!
                val myGen = synchronized(connLock) {
                    if (ws !== activeWs) return
                    connState = ConnState.AUTHENTICATING
                    pendingE2ee = null
                    ++authGeneration
                }

                scope.launch(Dispatchers.IO) {
                    runCatching {
                        val nowSec = System.currentTimeMillis() / 1000L
                        val hostPub = keyStore.pinnedHostPubSpkiB64 ?: error("Missing pinned host key")
                        val watchPub = keyStore.activeWatchPubSpkiB64()

                        if (hostEphPub.isNotBlank()) {
                            val (myEphPriv, myEphPubB64) = E2eeSession.generateEphemeralKeyPair()
                            val session: E2eeSession
                            val authMsg: String
                            try {
                                val sigBytes = E2eeSession.e2eeWsAuthSigningBytes(
                                    authNonceB64 = authNonce,
                                    watchId = keyStore.watchId,
                                    timestampSec = nowSec,
                                    pathId = pathId,
                                    roomId = roomId,
                                    hostEphPubB64 = hostEphPub,
                                    watchEphPubB64 = myEphPubB64,
                                )
                                val sig = keyStore.signPayloadB64(sigBytes)
                                session = E2eeSession.establish(
                                    role = "watch",
                                    myEphPriv = myEphPriv,
                                    myEphPubB64 = myEphPubB64,
                                    peerEphPubB64 = hostEphPub,
                                    pathId = pathId,
                                    roomId = roomId,
                                    hostPubSpkiB64 = hostPub,
                                    watchPubSpkiB64 = watchPub,
                                )
                                authMsg = JsonObject(
                                    mapOf(
                                        "type" to JsonPrimitive("ws_auth"),
                                        "watch_id" to JsonPrimitive(keyStore.watchId),
                                        "ts" to JsonPrimitive(nowSec),
                                        "watch_eph_pub_b64" to JsonPrimitive(myEphPubB64),
                                        "watch_sig" to JsonPrimitive(sig),
                                        "caps" to JsonArray(listOf(JsonPrimitive("notify_ack"))),
                                    )
                                ).toString()
                            } finally {
                                myEphPriv.fill(0)
                            }
                            // Acquire txSendLock -> connLock so no stale encrypted frame interleaves after ws_auth!
                            synchronized(txSendLock) {
                                val valid = synchronized(connLock) {
                                    if (ws !== activeWs || authGeneration != myGen) {
                                        false
                                    } else {
                                        pendingE2ee = session
                                        true
                                    }
                                }
                                if (valid) ws.send(authMsg)
                            }
                        } else {
                            if (ep.isRelay) error("Relay host missing X25519 key")
                            val sigBytes = ProtocolCrypto.wsAuthSigningBytes(authNonce, keyStore.watchId, nowSec)
                            val sig = keyStore.signPayloadB64(sigBytes)
                            val authMsg = JsonObject(
                                mapOf(
                                    "type" to JsonPrimitive("ws_auth"),
                                    "watch_id" to JsonPrimitive(keyStore.watchId),
                                    "ts" to JsonPrimitive(nowSec),
                                    "watch_sig" to JsonPrimitive(sig),
                                    "caps" to JsonArray(listOf(JsonPrimitive("notify_ack"))),
                                )
                            ).toString()
                            synchronized(txSendLock) {
                                val valid = synchronized(connLock) { ws === activeWs && authGeneration == myGen }
                                if (valid) ws.send(authMsg)
                            }
                        }
                    }.onFailure { err ->
                        val shouldClose = synchronized(connLock) {
                            if (ws !== activeWs || authGeneration != myGen) {
                                false
                            } else {
                                activeWs = null
                                connState = ConnState.DISCONNECTED
                                pendingE2ee = null
                                activeE2ee = null
                                authTimeoutJob?.cancel()
                                authTimeoutJob = null
                                true
                            }
                        }
                        if (shouldClose) {
                            WatchStateStore.update { it.copy(connected = false, e2eeActive = false, lastError = "Unlock watch: ${err.message}") }
                            ws.close(1000, "auth_sign_failed")
                        }
                    }
                }
                return
            }
            "ws_auth_ok" -> {
                val hostTs = body["ts"]?.jsonPrimitive?.longOrNull ?: 0L
                if (hostTs > 0L) {
                    authHostTsSec = hostTs
                    authElapsedMs = SystemClock.elapsedRealtime()
                }
                val advLanUrl = body["lan_url"]?.jsonPrimitive?.contentOrNull ?: ""
                val advLanTls = body["lan_tls_spki_sha256"]?.jsonPrimitive?.contentOrNull ?: ""
                if (advLanUrl.isNotBlank() && advLanTls.length == 64) {
                    keyStore.updateAdvertisedLan(advLanUrl, advLanTls)
                }
                val isE2ee: Boolean
                val queuedTurn: PendingTurn?
                synchronized(connLock) {
                    if (ws !== activeWs) return
                    activeE2ee = pendingE2ee ?: activeE2ee
                    pendingE2ee = null
                    isE2ee = activeE2ee != null
                    connState = ConnState.AUTHENTICATED
                    backoffMs = 2_500L
                    authTimeoutJob?.cancel()
                    authTimeoutJob = null
                    queuedTurn = pendingUnsignedTurn
                    pendingUnsignedTurn = null
                }
                tts.resetEpochOnConnect()
                WatchStateStore.update {
                    it.copy(
                        paired = true,
                        connected = true,
                        e2eeActive = isE2ee,
                        status = "Idle",
                        startingSessionTitle = "",
                        activeEndpointLabel = if (isE2ee) "${ep.label} E2EE" else ep.label,
                        lastError = "",
                    )
                }
                applySessionsSnapshot(body, resetRev = true)
                WatchStateStore.refreshComplication(appContext)

                if (queuedTurn != null && (SystemClock.elapsedRealtime() - queuedTurn.createdElapsedMs) <= 45_000L) {
                    scope.launch(Dispatchers.IO) {
                        when (queuedTurn) {
                            is PendingTurn.Voice -> signAndSendVoiceTurn(queuedTurn.framedOpus, queuedTurn.createdElapsedMs)
                            is PendingTurn.Text -> signAndSendTextTurn(queuedTurn.text, queuedTurn.createdElapsedMs)
                        }
                    }
                }
                return
            }
        }

        if (!isAuthenticated()) return

        when (type) {
            "turn_ack" -> {
                val transcript = body["transcript"]?.jsonPrimitive?.contentOrNull ?: ""
                val sid = body["session_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val msgMode = body["mode"]?.jsonPrimitive?.contentOrNull ?: ""
                // Do NOT touch lastReplyTurnId here! Turn 2's first tts_chunk must see turnId != lastReplyTurnId
                // so it cleanly replaces Turn 1's response instead of concatenating onto it!
                WatchStateStore.update { s ->
                    val updatedMap = if (sid.isNotBlank() && msgMode in VALID_MODES) {
                        s.sessionIdsByMode + (msgMode to sid)
                    } else s.sessionIdsByMode
                    val targetSid = sid.ifBlank { s.activeSessionId() }
                    val isForActive = targetSid.isBlank() || targetSid == s.activeSessionId()
                    val prevConv = s.sessionConversations[targetSid] ?: SessionConversation()
                    val updatedConvs = if (targetSid.isNotBlank()) {
                        s.sessionConversations + (targetSid to prevConv.copy(transcript = transcript))
                    } else s.sessionConversations
                    val fgsMode = if (s.conversationMode) PttForegroundService.MODE_CONVERSATION else PttForegroundService.MODE_WORKING
                    PttForegroundService.extendIfRunning(appContext, fgsMode, resetTurnTimer = false)
                    s.copy(
                        status = if (isForActive) "Thinking" else s.status,
                        sessionIdsByMode = updatedMap,
                        sessionConversations = updatedConvs,
                        clearedHostSnapshots = if (targetSid.isNotBlank()) s.clearedHostSnapshots - targetSid else s.clearedHostSnapshots,
                        lastTranscript = if (isForActive) transcript else s.lastTranscript,
                        liveToolWhisper = if (isForActive) "" else s.liveToolWhisper,
                        lastError = if (isForActive) "" else s.lastError,
                    )
                }
            }
            "tts_chunk" -> {
                val text = body["text"]?.jsonPrimitive?.contentOrNull?.trim() ?: ""
                val lang = body["lang"]?.jsonPrimitive?.contentOrNull ?: "en-US"
                val turnId = body["turn_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val turnEpoch = body["turn_epoch"]?.jsonPrimitive?.longOrNull ?: 0L
                val isFinal = body["final"]?.jsonPrimitive?.booleanOrNull ?: false
                val isWhisper = body["is_whisper"]?.jsonPrimitive?.booleanOrNull ?: false
                val sid = body["session_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val msgMode = body["mode"]?.jsonPrimitive?.contentOrNull ?: ""

                val snapBefore = WatchStateStore.state.value
                val activeBefore = snapBefore.activeSessionId()
                val shouldSpeak = sid.isBlank() || activeBefore.isBlank() || sid == activeBefore
                if (shouldSpeak) {
                    val fgsMode = if (snapBefore.conversationMode) PttForegroundService.MODE_CONVERSATION else PttForegroundService.MODE_PLAYBACK
                    PttForegroundService.extendIfRunning(appContext, fgsMode)
                }

                WatchStateStore.update { s ->
                    val updatedMap = if (sid.isNotBlank() && msgMode in VALID_MODES) {
                        s.sessionIdsByMode + (msgMode to sid)
                    } else s.sessionIdsByMode
                    val curActive = s.activeSessionId()
                    val targetSid = sid.ifBlank { curActive }
                    val isForActive = targetSid.isBlank() || curActive.isBlank() || targetSid == curActive
                    if (isWhisper) {
                        s.copy(
                            sessionIdsByMode = updatedMap,
                            liveToolWhisper = if (isForActive) text.ifBlank { s.liveToolWhisper } else s.liveToolWhisper,
                        )
                    } else {
                        val prevConv = s.sessionConversations[targetSid] ?: SessionConversation(
                            transcript = if (isForActive) s.lastTranscript else "",
                            reply = if (isForActive) s.lastReply else "",
                            replyTurnId = if (isForActive) s.lastReplyTurnId else "",
                            replyLang = if (isForActive) s.lastReplyLang else "en-US",
                        )
                        val nextReply = if (text.isBlank()) {
                            prevConv.reply
                        } else if (turnId.isNotBlank() && turnId == prevConv.replyTurnId && prevConv.reply.isNotBlank()) {
                            if (prevConv.reply.endsWith(text)) prevConv.reply else "${prevConv.reply} $text"
                        } else {
                            text
                        }
                        val nextTurnId = if (turnId.isNotBlank()) turnId else ""
                        val updatedConvs = if (targetSid.isNotBlank()) {
                            s.sessionConversations + (
                                targetSid to prevConv.copy(
                                    reply = nextReply,
                                    replyTurnId = nextTurnId,
                                    replyLang = lang,
                                )
                            )
                        } else s.sessionConversations
                        s.copy(
                            status = if (!isForActive) s.status else if (s.pendingCard != null) s.status else if (s.muted) "Idle" else "Speaking",
                            sessionIdsByMode = updatedMap,
                            sessionConversations = updatedConvs,
                            clearedHostSnapshots = if (targetSid.isNotBlank() && text.isNotBlank()) s.clearedHostSnapshots - targetSid else s.clearedHostSnapshots,
                            lastReply = if (isForActive) nextReply else s.lastReply,
                            lastReplyTurnId = if (isForActive) nextTurnId else s.lastReplyTurnId,
                            lastReplyLang = if (isForActive) lang else s.lastReplyLang,
                            liveToolWhisper = if (isForActive) "" else s.liveToolWhisper,
                            lastError = if (isForActive) "" else s.lastError,
                        )
                    }
                }
                if (text.isNotBlank() && shouldSpeak) {
                    tts.enqueueChunk(
                        turnId = turnId,
                        turnEpoch = turnEpoch,
                        langTag = lang,
                        text = text,
                        isFinal = isFinal,
                        isWhisper = isWhisper,
                    )
                }
            }
            "sessions_update" -> {
                applySessionsSnapshot(body, resetRev = false)
            }
            "session_deleted" -> {
                val deletedId = body["target_id"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val deletedActive = deletedId.isNotBlank() && deletedId == WatchStateStore.state.value.activeSessionId()
                if (deletedActive) {
                    tts.bargeInStop()
                }
                WatchStateStore.update { s ->
                    val wasActive = deletedId.isNotBlank() && deletedId == s.activeSessionId()
                    val clearPending = s.pendingCard != null && s.pendingCard.sessionId == deletedId
                    s.copy(
                        deletingSessionId = if (s.deletingSessionId == deletedId || deletedId.isBlank()) "" else s.deletingSessionId,
                        status = if (wasActive) "Idle" else s.status,
                        lastTranscript = if (wasActive) "" else s.lastTranscript,
                        lastReply = if (wasActive) "" else s.lastReply,
                        lastReplyTurnId = if (wasActive) "" else s.lastReplyTurnId,
                        lastReplyLang = if (wasActive) "en-US" else s.lastReplyLang,
                        liveToolWhisper = if (wasActive) "" else s.liveToolWhisper,
                        pendingCard = if (clearPending) null else s.pendingCard,
                        submittingRequestId = if (clearPending) null else s.submittingRequestId,
                        lastError = "",
                    )
                }
            }
            "session_starting" -> {
                val title = body["title"]?.jsonPrimitive?.contentOrNull ?: "Starting..."
                tts.bargeInStop()
                WatchStateStore.update {
                    it.copy(
                        status = "Idle",
                        startingSessionTitle = title,
                        lastTranscript = "",
                        lastReply = "",
                        lastReplyTurnId = "",
                        lastReplyLang = "en-US",
                        liveToolWhisper = "",
                        lastError = "",
                    )
                }
            }
            "approval_card" -> {
                val card = runCatching {
                    ProtocolCrypto.json.decodeFromJsonElement(ApprovalCardModel.serializer(), body)
                }.getOrNull() ?: return
                val nowSec = System.currentTimeMillis() / 1000L
                if (card.expiresAt <= nowSec + 5L) return
                val msgMode = body["mode"]?.jsonPrimitive?.contentOrNull ?: "code"
                WatchStateStore.update { s ->
                    val updatedMap = if (card.sessionId.isNotBlank() && msgMode in VALID_MODES) {
                        s.sessionIdsByMode + (msgMode to card.sessionId)
                    } else s.sessionIdsByMode
                    s.copy(
                        status = "Approval!",
                        sessionIdsByMode = updatedMap,
                        pendingCard = card,
                        conversationMode = false,
                        convArming = false,
                        submittingRequestId = null,
                        phoneHandoffFailed = false,
                        lastError = "",
                    )
                }
                onConversationPauseRequired?.invoke("approval_card")
                val notifyId = body["notify_id"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val pushFallback = body["push_fallback"]?.jsonPrimitive?.booleanOrNull ?: false
                val envTs = body["ts"]?.jsonPrimitive?.longOrNull ?: 0L
                val staleSuppressed = pushFallback && isStaleReplay(envTs)
                if (isActivelyViewing()) {
                    if (!staleSuppressed) {
                        vibrateForeground(VibrationEffect.createWaveform(longArrayOf(0, 140, 80, 140, 80, 180), -1))
                    }
                    sendNotifyAck(notifyId, delivered = !staleSuppressed)
                } else if (staleSuppressed) {
                    // ntfy already mirrored a wake ping; skip duplicate tray card & buzz!
                    sendNotifyAck(notifyId, delivered = false)
                } else {
                    val posted = postNotification(
                        channelId = ALERT_CHANNEL_ID,
                        notifId = ALERT_NOTIF_ID,
                        title = if (card.allowPermitted) "Approve ${card.toolName}?" else "Review ${card.toolName} on Phone",
                        body = card.relativePath.ifBlank { card.reason },
                    )
                    sendNotifyAck(notifyId, delivered = posted)
                }
            }
            "card_cancel" -> {
                val reqId = body["request_id"]?.jsonPrimitive?.contentOrNull ?: ""
                cancelApprovalNotification()
                WatchStateStore.update { s ->
                    if (s.pendingCard?.requestId == reqId) {
                        s.copy(pendingCard = null, submittingRequestId = null, phoneHandoffFailed = false, status = "Working")
                    } else s
                }
            }
            "decision_ack" -> {
                val reqId = body["request_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val dec = body["decision"]?.jsonPrimitive?.contentOrNull ?: ""
                val newExp = body["expires_at"]?.jsonPrimitive?.longOrNull
                cancelApprovalNotification()
                WatchStateStore.update { s ->
                    if (dec == "hold" && s.pendingCard?.requestId == reqId && newExp != null) {
                        s.copy(
                            pendingCard = s.pendingCard.copy(expiresAt = newExp),
                            submittingRequestId = null,
                            status = "Parked (Hold)",
                        )
                    } else if (s.pendingCard?.requestId == reqId) {
                        s.copy(pendingCard = null, submittingRequestId = null, phoneHandoffFailed = false, status = "Working")
                    } else s.copy(submittingRequestId = null)
                }
            }
            "reply_audio" -> {
                val text = body["text"]?.jsonPrimitive?.contentOrNull ?: ""
                val opusB64 = body["opus_b64"]?.jsonPrimitive?.contentOrNull ?: ""
                val sid = body["session_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val msgMode = body["mode"]?.jsonPrimitive?.contentOrNull ?: ""
                val snapBefore = WatchStateStore.state.value
                val fgsMode = if (snapBefore.conversationMode) PttForegroundService.MODE_CONVERSATION else PttForegroundService.MODE_PLAYBACK
                PttForegroundService.extendIfRunning(appContext, fgsMode)
                WatchStateStore.update { s ->
                    val updatedMap = if (sid.isNotBlank() && msgMode in VALID_MODES) {
                        s.sessionIdsByMode + (msgMode to sid)
                    } else s.sessionIdsByMode
                    val curActive = s.activeSessionId()
                    val targetSid = sid.ifBlank { curActive }
                    val isForActive = targetSid.isBlank() || curActive.isBlank() || targetSid == curActive
                    val prevConv = s.sessionConversations[targetSid] ?: SessionConversation()
                    val updatedConvs = if (targetSid.isNotBlank() && text.isNotBlank()) {
                        s.sessionConversations + (targetSid to prevConv.copy(reply = text, replyTurnId = ""))
                    } else s.sessionConversations
                    s.copy(
                        status = if (!isForActive) s.status else if (s.pendingCard != null) s.status else "Speaking",
                        sessionIdsByMode = updatedMap,
                        sessionConversations = updatedConvs,
                        clearedHostSnapshots = if (targetSid.isNotBlank() && text.isNotBlank()) s.clearedHostSnapshots - targetSid else s.clearedHostSnapshots,
                        lastReply = if (isForActive) text.ifBlank { s.lastReply } else s.lastReply,
                        lastReplyTurnId = if (isForActive) "" else s.lastReplyTurnId,
                        liveToolWhisper = if (isForActive) "" else s.liveToolWhisper,
                    )
                }
                vibrateShort()
                if (!WatchStateStore.state.value.muted && opusB64.isNotBlank()) {
                    val opusBytes = runCatching { Base64.getDecoder().decode(opusB64) }.getOrNull()
                    if (opusBytes != null) {
                        scope.launch(audio.playbackDispatcher) {
                            audio.playFramedOpusOnSpeaker(opusBytes)
                            WatchStateStore.update { s ->
                                if (s.status == "Speaking") s.copy(status = "Idle") else s
                            }
                            tts.markTurnFinalized()
                            WatchStateStore.refreshComplication(appContext)
                        }
                    }
                } else if (!WatchStateStore.state.value.muted && text.isNotBlank()) {
                    tts.enqueueChunk(turnEpoch = 0L, langTag = "en-US", text = text, isFinal = true)
                } else {
                    WatchStateStore.update { s -> if (s.status == "Speaking") s.copy(status = "Idle") else s }
                    tts.markTurnFinalized()
                }
            }
            "session_status" -> {
                val st = body["state"]?.jsonPrimitive?.contentOrNull ?: "Idle"
                val sid = body["session_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val msgMode = body["mode"]?.jsonPrimitive?.contentOrNull ?: ""
                val summary = body["summary"]?.jsonPrimitive?.contentOrNull ?: ""
                WatchStateStore.update { s ->
                    val updatedMap = if (sid.isNotBlank() && msgMode in VALID_MODES) {
                        s.sessionIdsByMode + (msgMode to sid)
                    } else s.sessionIdsByMode
                    val curActive = s.activeSessionId()
                    val targetSid = sid.ifBlank { curActive }
                    val isForActive = targetSid.isBlank() || curActive.isBlank() || targetSid == curActive
                    val nextStatus = when {
                        !isForActive -> s.status
                        s.pendingCard != null -> s.status
                        st.equals("idle", ignoreCase = true) && tts.isSpeaking() -> "Speaking"
                        else -> st.replaceFirstChar(Char::uppercase)
                    }
                    val updateReply = st == "notification" && summary.isNotBlank()
                    val updatedConvs = if (updateReply && targetSid.isNotBlank()) {
                        val prevConv = s.sessionConversations[targetSid] ?: SessionConversation()
                        s.sessionConversations + (targetSid to prevConv.copy(reply = summary, replyTurnId = ""))
                    } else s.sessionConversations
                    s.copy(
                        status = nextStatus,
                        sessionIdsByMode = updatedMap,
                        sessionConversations = updatedConvs,
                        liveToolWhisper = if (isForActive && st.equals("idle", ignoreCase = true)) "" else s.liveToolWhisper,
                        lastReply = if (isForActive && updateReply) summary else s.lastReply,
                        lastReplyTurnId = if (isForActive && updateReply) "" else s.lastReplyTurnId,
                    )
                }
                if (st.equals("idle", ignoreCase = true)) {
                    tts.markTurnFinalized()
                }
                val notifyKind = body["notify"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val notifyId = body["notify_id"]?.jsonPrimitive?.contentOrNull.orEmpty()
                val durSec = body["dur_s"]?.jsonPrimitive?.longOrNull ?: 0L
                val pushFallback = body["push_fallback"]?.jsonPrimitive?.booleanOrNull ?: false
                val envTs = body["ts"]?.jsonPrimitive?.longOrNull ?: 0L
                val staleSuppressed = pushFallback && isStaleReplay(envTs)
                when (notifyKind) {
                    "done" -> {
                        val snapNow = WatchStateStore.state.value
                        if (isActivelyViewing()) {
                            if (!staleSuppressed) {
                                if (durSec >= 10L) {
                                    vibrateForeground(VibrationEffect.createWaveform(longArrayOf(0, 50, 70, 110), -1))
                                } else if (snapNow.muted) {
                                    vibrateForeground(VibrationEffect.createPredefined(VibrationEffect.EFFECT_CLICK))
                                }
                            }
                            sendNotifyAck(notifyId, delivered = !staleSuppressed)
                        } else if (staleSuppressed) {
                            // ntfy already mirrored a wake ping; skip duplicate tray card & buzz!
                            sendNotifyAck(notifyId, delivered = false)
                        } else {
                            val posted = postNotification(
                                channelId = COMPLETION_CHANNEL_ID,
                                notifId = COMPLETION_NOTIF_ID,
                                title = "Task complete",
                                body = "Check Claude Watch",
                            )
                            sendNotifyAck(notifyId, delivered = posted)
                        }
                    }
                    "attention" -> {
                        if (isActivelyViewing()) {
                            if (!staleSuppressed) {
                                vibrateForeground(VibrationEffect.createWaveform(longArrayOf(0, 120, 80, 120), -1))
                            }
                            sendNotifyAck(notifyId, delivered = !staleSuppressed)
                        } else if (staleSuppressed) {
                            sendNotifyAck(notifyId, delivered = false)
                        } else {
                            val posted = postNotification(
                                channelId = ALERT_CHANNEL_ID,
                                notifId = ATTENTION_NOTIF_ID,
                                title = "Claude needs attention",
                                body = summary.ifBlank { "Check Claude Watch" },
                            )
                            sendNotifyAck(notifyId, delivered = posted)
                        }
                    }
                }
            }
            "session_detached" -> {
                val matched = synchronized(connLock) {
                    if (ws !== activeWs) {
                        false
                    } else {
                        authGeneration++
                        connState = ConnState.DISCONNECTED
                        activeE2ee = null
                        pendingE2ee = null
                        activeWs = null
                        true
                    }
                }
                if (!matched) return
                ws.close(1000, "idle_detach")
                WatchStateStore.update {
                    it.copy(
                        connected = false,
                        e2eeActive = false,
                        status = "Idle (Detached)",
                        startingSessionTitle = "",
                        deletingSessionId = "",
                        conversationMode = false,
                        convArming = false,
                        pendingCard = null,
                        submittingRequestId = null,
                    )
                }
                onConversationPauseRequired?.invoke("detached")
            }
            "error" -> {
                val code = body["code"]?.jsonPrimitive?.contentOrNull ?: "error"
                if (code == "watch_replaced") {
                    val toClose = synchronized(connLock) {
                        if (ws === activeWs) {
                            authGeneration++
                            connState = ConnState.DISCONNECTED
                            activeE2ee = null
                            pendingE2ee = null
                            activeWs = null
                            ws
                        } else null
                    }
                    toClose?.close(4004, "watch_replaced")
                    WatchStateStore.update {
                        it.copy(
                            connected = false,
                            e2eeActive = false,
                            status = "Auth Required",
                            startingSessionTitle = "",
                            deletingSessionId = "",
                            conversationMode = false,
                            convArming = false,
                            lastError = "Replaced by another Watch",
                        )
                    }
                    onConversationPauseRequired?.invoke("watch_replaced")
                    WatchStateStore.refreshComplication(appContext)
                    return
                }
                val clearCard = code == "no_matching_slot" || code == "approval_expired" || code == "toctou_failed"
                val clearStart = code == "session_offline" || code.startsWith("spawn_failed") || code.startsWith("resume_failed") || code == "session_start_timeout" || code == "history_not_found"
                val isDeleteError = code == "session_open_elsewhere" ||
                    code == "session_protected" ||
                    code == "session_not_found" ||
                    code == "session_stop_failed" ||
                    code == "trash_failed" ||
                    code == "invalid_session_action"
                WatchStateStore.update { s ->
                    val resetStatus = if (!isDeleteError && (s.status == "Sending" || s.status == "Thinking")) "Idle" else s.status
                    s.copy(
                        status = resetStatus,
                        startingSessionTitle = if (clearStart) "" else s.startingSessionTitle,
                        deletingSessionId = "",
                        pendingCard = if (clearCard) null else s.pendingCard,
                        submittingRequestId = null,
                        liveToolWhisper = if (isDeleteError) s.liveToolWhisper else "",
                        lastError = friendlyHostError(code),
                    )
                }
                if (
                    code == "session_offline" ||
                    code == "session_mode_mismatch" ||
                    code == "session_open_elsewhere" ||
                    code == "session_not_found"
                ) {
                    sendSessionsRefresh()
                }
                if (code == "empty_transcript") {
                    onEmptyTranscript?.invoke()
                } else if (!isDeleteError) {
                    onConversationPauseRequired?.invoke("host_error:$code")
                }
            }
        }
        WatchStateStore.refreshComplication(appContext)
    }

    private fun friendlyHostError(code: String): String = when {
        code == "empty_transcript" -> "Didn't catch that"
        code == "session_offline" -> "Session offline — tap top pill"
        code == "session_start_timeout" -> "Session start timed out"
        code == "session_open_elsewhere" -> "Open on PC — close there first"
        code == "session_protected" -> "Active on PC — close there first"
        code == "session_not_found" -> "Session already removed"
        code == "session_stop_failed" -> "Couldn't stop session"
        code == "trash_failed" -> "Couldn't move to trash"
        code == "invalid_session_action" -> "Update PC claude-watch to v1.2+"
        code == "max_in_flight_reached" -> "Still finishing previous turn"
        code == "cooldown_active" || code == "inter_turn_cooldown_active" -> "One moment..."
        code == "stt_failed" -> "Speech recognition error"
        else -> "Host: $code"
    }

    // --- Interactive On-Wrist 6-Digit Pairing ---

    fun startInteractivePairing(endpointInput: String, relayGateSecret: String, pairCode: String) {
        val rawEp = endpointInput.trim()
        val gateSecret = relayGateSecret.trim()
        val isRelay = rawEp.contains("/r/") || gateSecret.isNotBlank()
        val normalizedUrl = if (isRelay) normalizeRelayWss(rawEp) else normalizeLanWss(rawEp)

        if (!isValidWssUrl(normalizedUrl) || pairCode.length != 6 || !pairCode.all(Char::isDigit)) {
            WatchStateStore.update { it.copy(lastError = "Enter valid Relay/LAN URL and 6-digit code") }
            return
        }
        val relayRoom = if (isRelay) {
            val idx = normalizedUrl.trimEnd('/').indexOf("/r/")
            if (idx >= 0) normalizedUrl.trimEnd('/').substring(idx + 3) else ""
        } else ""
        if (isRelay && (relayRoom.length < 8 || gateSecret.isBlank())) {
            WatchStateStore.update { it.copy(lastError = "Relay needs .../r/<room> and Gate Key") }
            return
        }

        // Prevent concurrent pairing runs and keep ensureConnected() from opening a competing Relay WS!
        cancelPairing()
        synchronized(pairingLock) { pairingInProgress = true }
        disconnect()

        WatchStateStore.update { it.copy(status = "Generating key...", lastError = "") }

        val job = scope.launch(Dispatchers.IO) {
            val stagingPair = runCatching {
                val localAttest = ByteArray(32).also { SecureRandom().nextBytes(it) }
                keyStore.generateStagingPairingKey(localAttest)
            }.getOrElse { err ->
                synchronized(pairingLock) { pairingInProgress = false }
                WatchStateStore.update { it.copy(status = "Idle", lastError = err.message ?: "Unlock watch to pair") }
                return@launch
            }
            val (stagingAlias, watchPub) = stagingPair

            var observedTlsSpkiSha = if (isRelay) "relay" else ""
            val client = if (isRelay) {
                buildRelayClient()
            } else {
                buildPinnedClient(expectedSpkiSha256Hex = null, connectTimeoutMs = 6_000L) { observedTlsSpkiSha = it }
            }
            WatchStateStore.update { it.copy(status = "Fetching host key...", lastError = "") }

            val reqBuilder = Request.Builder().url(normalizedUrl)
            if (isRelay) {
                val subproto = E2eeSession.buildRelaySubprotocol(gateSecret, relayRoom, "watch")
                reqBuilder.header("Sec-WebSocket-Protocol", subproto)
            }
            synchronized(pairingLock) {
                if (!pairingInProgress) return@launch
                pairingWs = client.newWebSocket(reqBuilder.build(), object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        val valid = synchronized(pairingLock) { webSocket === pairingWs }
                        if (!valid) return
                        val initMsg = JsonObject(
                            mapOf(
                                "type" to JsonPrimitive("pair_init"),
                                "pair_code" to JsonPrimitive(pairCode),
                                "watch_id" to JsonPrimitive(keyStore.watchId),
                                "watch_pub_spki_b64" to JsonPrimitive(watchPub),
                            )
                        ).toString()
                        webSocket.send(initMsg)
                    }

                    override fun onMessage(webSocket: WebSocket, text: String) {
                        val valid = synchronized(pairingLock) { webSocket === pairingWs }
                        if (!valid) return
                        if (isRelay && text.contains("\"relay_event\"")) {
                            val ev = runCatching {
                                ProtocolCrypto.json.decodeFromString<JsonObject>(text)["relay_event"]?.jsonPrimitive?.contentOrNull
                            }.getOrNull()
                            if (ev == "peer_offline") {
                                WatchStateStore.update { it.copy(status = "Idle", lastError = "PC offline — start daemon first") }
                                cancelPairing()
                            }
                            return
                        }
                        val env = runCatching { ProtocolCrypto.json.decodeFromString<HostSignedEnvelope>(text) }.getOrNull() ?: return
                        val type = env.body["type"]?.jsonPrimitive?.contentOrNull
                        val nowSec = System.currentTimeMillis() / 1000L
                        when (type) {
                            "pair_challenge" -> {
                                val nonceB64 = env.body["challenge_nonce_b64"]?.jsonPrimitive?.contentOrNull ?: return
                                val hostPub = env.body["host_pub_spki_b64"]?.jsonPrimitive?.contentOrNull ?: return
                                val signedTlsSha = env.body["tls_spki_sha256"]?.jsonPrimitive?.contentOrNull ?: ""
                                val advLanUrl = env.body["lan_url"]?.jsonPrimitive?.contentOrNull ?: ""
                                val advLanTls = env.body["lan_tls_spki_sha256"]?.jsonPrimitive?.contentOrNull ?: ""
                                val hostSas = env.body["sas"]?.jsonPrimitive?.contentOrNull ?: ""
                                val reqHostConfirm = env.body["require_host_confirm"]?.jsonPrimitive?.booleanOrNull ?: true

                                if (ProtocolCrypto.verifyHostEnvelope(text, hostPub, nowSec = nowSec) == null) {
                                    WatchStateStore.update { it.copy(lastError = "Bad or stale host challenge") }
                                    cancelPairing()
                                    return
                                }
                                if (!isRelay) {
                                    if (observedTlsSpkiSha.length != 64 || !signedTlsSha.equals(observedTlsSpkiSha, ignoreCase = true)) {
                                        WatchStateStore.update { it.copy(lastError = "TLS MITM detected! Channel mismatch") }
                                        cancelPairing()
                                        return
                                    }
                                } else if (!signedTlsSha.equals("relay", ignoreCase = true)) {
                                    WatchStateStore.update { it.copy(lastError = "Relay channel mismatch") }
                                    cancelPairing()
                                    return
                                }

                                val localSas = ProtocolCrypto.computeSasCode(nonceB64, hostPub, watchPub, observedTlsSpkiSha)
                                if (hostSas.isNotBlank() && localSas != hostSas) {
                                    WatchStateStore.update { it.copy(lastError = "SAS mismatch — aborting") }
                                    cancelPairing()
                                    return
                                }
                                val tlsFp80 = if (isRelay) "E2EE RELAY" else ProtocolCrypto.fingerprint80(observedTlsSpkiSha, isHex = true)
                                val hostFp80 = ProtocolCrypto.fingerprint80(hostPub, isHex = false)
                                WatchStateStore.update {
                                    it.copy(
                                        status = "Verify SAS",
                                        pendingPairing = PendingPairingConfirmation(
                                            lanUrl = if (isRelay) advLanUrl else normalizedUrl,
                                            relayUrl = if (isRelay) normalizedUrl else "",
                                            relayGateSecret = if (isRelay) gateSecret else "",
                                            isRelayPairing = isRelay,
                                            tlsSha256 = observedTlsSpkiSha,
                                            lanTlsSha256 = if (isRelay) advLanTls else observedTlsSpkiSha,
                                            tlsFp80 = tlsFp80,
                                            hostPubSpkiB64 = hostPub,
                                            hostFp80 = hostFp80,
                                            challengeNonceB64 = nonceB64,
                                            sasCode = localSas,
                                            stagingAlias = stagingAlias,
                                            watchPubSpkiB64 = watchPub,
                                            replacingExisting = keyStore.isPaired(),
                                            requireHostConfirm = reqHostConfirm,
                                            awaitingHostConfirm = false,
                                        ),
                                    )
                                }
                            }
                            "pair_waiting_host" -> {
                                WatchStateStore.update { s ->
                                    s.copy(
                                        status = "Confirm on PC...",
                                        pendingPairing = s.pendingPairing?.copy(awaitingHostConfirm = true),
                                    )
                                }
                            }
                            "pair_ok" -> {
                                val pending = WatchStateStore.state.value.pendingPairing ?: return
                                val verified = ProtocolCrypto.verifyHostEnvelope(text, pending.hostPubSpkiB64, nowSec = nowSec)
                                if (verified == null) {
                                    WatchStateStore.update { it.copy(lastError = "Invalid/stale pair_ok signature") }
                                    cancelPairing()
                                    return
                                }
                                val okWatchId = verified["watch_id"]?.jsonPrimitive?.contentOrNull
                                val okWatchPub = verified["watch_pub_spki_b64"]?.jsonPrimitive?.contentOrNull
                                val okNonce = verified["challenge_nonce_b64"]?.jsonPrimitive?.contentOrNull
                                val okTls = verified["tls_spki_sha256"]?.jsonPrimitive?.contentOrNull ?: ""
                                val okLanUrl = verified["lan_url"]?.jsonPrimitive?.contentOrNull?.takeIf { it.isNotBlank() } ?: pending.lanUrl
                                val okLanTls = verified["lan_tls_spki_sha256"]?.jsonPrimitive?.contentOrNull?.takeIf { it.length == 64 } ?: pending.lanTlsSha256
                                if (okWatchId != keyStore.watchId ||
                                    okWatchPub != pending.watchPubSpkiB64 ||
                                    okNonce != pending.challengeNonceB64 ||
                                    !okTls.equals(pending.tlsSha256, ignoreCase = true)
                                ) {
                                    WatchStateStore.update { it.copy(lastError = "Replayed or mismatched pair_ok") }
                                    cancelPairing()
                                    return
                                }

                                keyStore.commitPairing(
                                    newAlias = pending.stagingAlias,
                                    newLanUrl = okLanUrl,
                                    newRelayUrl = pending.relayUrl,
                                    newRelayGateSecret = pending.relayGateSecret,
                                    newTlsSha256 = okLanTls,
                                    newHostPubSpkiB64 = pending.hostPubSpkiB64,
                                )
                                cancelPairing()
                                synchronized(connLock) { backoffMs = 2_500L }
                                WatchStateStore.update {
                                    it.copy(paired = true, status = "Paired!", lastReply = "", lastReplyTurnId = "", lastError = "")
                                }
                                vibrateShort()
                                ensureConnected()
                            }
                            "error" -> {
                                val code = env.body["code"]?.jsonPrimitive?.contentOrNull ?: "pair_failed"
                                WatchStateStore.update { it.copy(status = "Idle", lastError = "Pair failed: $code") }
                                cancelPairing()
                            }
                        }
                    }

                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        webSocket.close(1000, null)
                    }

                    override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                        val matched = synchronized(pairingLock) {
                            if (webSocket === pairingWs) {
                                pairingWs = null
                                pairingInProgress = false
                                true
                            } else false
                        }
                        if (matched && WatchStateStore.state.value.pendingPairing != null) {
                            WatchStateStore.update { it.copy(status = "Idle", pendingPairing = null, lastError = "Pairing closed ($reason)") }
                        }
                    }

                    override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                        val matched = synchronized(pairingLock) { webSocket === pairingWs }
                        if (!matched) return
                        WatchStateStore.update { it.copy(status = "Idle", lastError = "Pair conn error: ${t.message}") }
                        cancelPairing()
                    }
                })
            }
        }
        synchronized(pairingLock) { pairingJob = job }
    }

    fun confirmPendingPairing() {
        val pending = WatchStateStore.state.value.pendingPairing ?: return
        val ws = synchronized(pairingLock) { pairingWs } ?: run {
            WatchStateStore.update { it.copy(lastError = "Pairing link closed; retry") }
            cancelPairing()
            return
        }
        scope.launch(Dispatchers.IO) {
            runCatching {
                val ackBytes = ProtocolCrypto.pairingAckBytes(
                    challengeNonceB64 = pending.challengeNonceB64,
                    watchId = keyStore.watchId,
                    watchPubSpkiB64 = pending.watchPubSpkiB64,
                    tlsSpkiSha256 = pending.tlsSha256,
                )
                val sig = keyStore.signWithAliasB64(pending.stagingAlias, ackBytes)
                val msg = JsonObject(
                    mapOf(
                        "type" to JsonPrimitive("pair_complete"),
                        "challenge_nonce_b64" to JsonPrimitive(pending.challengeNonceB64),
                        "watch_id" to JsonPrimitive(keyStore.watchId),
                        "watch_pub_spki_b64" to JsonPrimitive(pending.watchPubSpkiB64),
                        "watch_sig" to JsonPrimitive(sig),
                    )
                ).toString()
                WatchStateStore.update { s ->
                    s.copy(
                        status = if (pending.requireHostConfirm) "Confirm on PC..." else "Finishing...",
                        pendingPairing = s.pendingPairing?.copy(awaitingHostConfirm = true),
                    )
                }
                ws.send(msg)
            }.onFailure { err ->
                WatchStateStore.update { it.copy(lastError = "Sign error: ${err.message}") }
                cancelPairing()
            }
        }
    }

    fun cancelPairing() {
        val wsToClose: WebSocket?
        val jobToCancel: Job?
        synchronized(pairingLock) {
            pairingInProgress = false
            wsToClose = pairingWs
            pairingWs = null
            jobToCancel = pairingJob
            pairingJob = null
        }
        jobToCancel?.cancel()
        wsToClose?.close(1000, "cancel")
        WatchStateStore.update { it.copy(pendingPairing = null) }
    }

    private fun normalizeLanWss(input: String): String {
        val trimmed = input.trim()
        return when {
            trimmed.startsWith("wss://", ignoreCase = true) -> trimmed
            trimmed.contains(":") -> "wss://$trimmed"
            else -> "wss://$trimmed:8765"
        }
    }

    private fun normalizeRelayWss(input: String): String {
        val trimmed = input.trim().trimEnd('/')
        return when {
            trimmed.startsWith("wss://", ignoreCase = true) -> trimmed
            trimmed.startsWith("https://", ignoreCase = true) ->
                trimmed.replaceFirst(Regex("^https://", RegexOption.IGNORE_CASE), "wss://")
            else -> "wss://$trimmed"
        }
    }

    private fun buildRelayClient(): OkHttpClient = baseClient

    private fun buildPinnedClient(
        expectedSpkiSha256Hex: String?,
        connectTimeoutMs: Long,
        onSpkiSha: ((String) -> Unit)?,
    ): OkHttpClient {
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull() ?: throw CertificateException("Missing server cert")
                val spkiDer = leaf.publicKey.encoded
                val actual = MessageDigest.getInstance("SHA-256")
                    .digest(spkiDer)
                    .joinToString("") { String.format(Locale.ROOT, "%02x", it) }
                onSpkiSha?.invoke(actual)
                if (expectedSpkiSha256Hex != null && !actual.equals(expectedSpkiSha256Hex, ignoreCase = true)) {
                    throw CertificateException("TLS SPKI SHA-256 pin mismatch")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val sslContext = SSLContext.getInstance("TLSv1.3").apply {
            init(null, arrayOf<TrustManager>(trustManager), SecureRandom())
        }
        return baseClient.newBuilder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .hostnameVerifier { _, _ -> true }
            .connectTimeout(connectTimeoutMs, TimeUnit.MILLISECONDS)
            .build()
    }

    private fun vibrateShort() {
        runCatching {
            val vm = appContext.getSystemService(VibratorManager::class.java)
            vm.defaultVibrator.vibrate(VibrationEffect.createOneShot(60, VibrationEffect.DEFAULT_AMPLITUDE))
        }
    }

    private fun vibrateForeground(effect: VibrationEffect) {
        runCatching {
            val vm = appContext.getSystemService(VibratorManager::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val attrs = VibrationAttributes.Builder()
                    .setUsage(VibrationAttributes.USAGE_NOTIFICATION)
                    .build()
                vm.defaultVibrator.vibrate(effect, attrs)
            } else {
                vm.defaultVibrator.vibrate(effect)
            }
        }
    }

    private fun ensureNotificationChannel(nm: NotificationManager, channelId: String) {
        if (nm.getNotificationChannel(channelId) != null) return
        val channel = when (channelId) {
            COMPLETION_CHANNEL_ID -> NotificationChannel(
                COMPLETION_CHANNEL_ID,
                "Claude Watch Completions",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 50, 70, 110)
            }
            else -> NotificationChannel(
                ALERT_CHANNEL_ID,
                "Claude Watch Approvals",
                NotificationManager.IMPORTANCE_HIGH,
            )
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotificationOpenIntent(requestCode: Int): PendingIntent {
        val intent = Intent(appContext, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return runCatching {
                val opts = ActivityOptions.makeBasic()
                    .setPendingIntentCreatorBackgroundActivityStartMode(
                        ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED
                    )
                    .toBundle()
                PendingIntent.getActivity(appContext, requestCode, intent, flags, opts)
            }.getOrElse {
                PendingIntent.getActivity(appContext, requestCode, intent, flags)
            }
        }
        return PendingIntent.getActivity(appContext, requestCode, intent, flags)
    }

    /**
     * Post a DND-respecting, VISIBILITY_PRIVATE Wear OS notification.
     * Returns true ONLY if notifications & the target channel are enabled (never checks DND interruptionFilter).
     */
    private fun postNotification(
        channelId: String,
        notifId: Int,
        title: String,
        body: String,
        silent: Boolean = false,
    ): Boolean {
        val nm = appContext.getSystemService(NotificationManager::class.java)
        ensureNotificationChannel(nm, channelId)
        val ch = nm.getNotificationChannel(channelId)
        val enabled = nm.areNotificationsEnabled() && (ch == null || ch.importance != NotificationManager.IMPORTANCE_NONE)
        if (!enabled) return false

        val openIntent = buildNotificationOpenIntent(notifId)
        val publicVersion = NotificationCompat.Builder(appContext, channelId)
            .setSmallIcon(R.drawable.ic_complication_claude)
            .setContentTitle("Claude Watch")
            .setContentText("Check Watch")
            .build()
        val notif = NotificationCompat.Builder(appContext, channelId)
            .setSmallIcon(R.drawable.ic_complication_claude)
            .setContentTitle(title)
            .setContentText(body)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .setSilent(silent)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        return runCatching {
            nm.notify(notifId, notif)
            true
        }.getOrDefault(false)
    }

    companion object {
        private const val ALERT_CHANNEL_ID = "cw_alerts"
        private const val COMPLETION_CHANNEL_ID = "cw_completions"
        private const val ALERT_NOTIF_ID = 2002
        private const val COMPLETION_NOTIF_ID = 2003
        private const val ATTENTION_NOTIF_ID = 2004
        private val VALID_MODES = setOf("code", "chat")
        private val NON_RETRYABLE_REASONS = setOf(
            "idle_detach",
            "user_disconnect",
            "auth_failed",
            "auth_sign_failed",
            "watch_replaced",
        )

        @Volatile
        private var instance: WatchSocketClient? = null

        fun getInstance(context: Context): WatchSocketClient =
            instance ?: synchronized(this) {
                instance ?: WatchSocketClient(context.applicationContext).also { instance = it }
            }
    }
}
