package com.claudewatch.wear

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.VibrationEffect
import android.os.VibratorManager
import androidx.core.app.NotificationCompat
import com.claudewatch.shared.ApprovalCardModel
import com.claudewatch.shared.HostSignedEnvelope
import com.claudewatch.shared.ProtocolCrypto
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Locale
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Direct Standalone Galaxy Watch -> Workstation pinned TLS 1.3 WebSocket client (ZERO phone companion app!).
 *
 * Hardened against all Round 1 & Round 2 audit findings:
 * - Pins TLS certificate SPKI SHA-256 strictly (survives yearly cert renewal without breaking Watch pin).
 * - Channel-bound 6-digit pairing: sends watch_id + watch_pub in pair_init, checks Host-signed tls_spki_sha256
 *   against observed TLS SPKI, displays 80-bit TLS & Host fingerprints + mutual 6-digit SAS, waits for Host [y/N],
 *   and validates pair_ok echoes challenge_nonce_b64 + watch_pub + tls_spki_sha256 with nowSec freshness.
 * - Gates ALL application messages on `authenticated == true`, never queues time-critical approval decisions
 *   while offline, pauses reconnects when Watch is locked/off-wrist or auth failed (no battery drain loop),
 *   applies exponential backoff + 5s auth failover timeout, and tracks session_ids strictly per mode.
 */
class WatchSocketClient private constructor(private val appContext: Context) {

    private val exceptionHandler = CoroutineExceptionHandler { _, t ->
        WatchStateStore.update { it.copy(lastError = t.message ?: "Background error") }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + exceptionHandler)
    private val keyStore = WatchKeyStoreManager(appContext)
    private val audio = WatchAudioPipeline.getInstance(appContext)
    private val outboundQueue = ConcurrentLinkedQueue<String>()
    private val connLock = Any()

    @Volatile
    private var activeWs: WebSocket? = null
    @Volatile
    private var activeClient: OkHttpClient? = null
    @Volatile
    private var authenticated: Boolean = false
    private var endpointIndex = 0
    private var backoffMs = 3_000L
    private var reconnectJob: Job? = null
    private var authTimeoutJob: Job? = null

    // Pairing session state (only live during explicit user-initiated pairing)
    @Volatile
    private var pairingWs: WebSocket? = null
    @Volatile
    private var pairingClient: OkHttpClient? = null

    fun ensureConnected() {
        synchronized(connLock) {
            if (!keyStore.isPaired()) {
                WatchStateStore.update { it.copy(paired = false, connected = false, status = "Not Paired") }
                return
            }
            if (!keyStore.isUnlocked()) {
                WatchStateStore.update { it.copy(connected = false, status = "Locked") }
                return
            }
            if (activeWs != null) return
            connectNextEndpointLocked()
        }
    }

    fun disconnect() {
        synchronized(connLock) {
            reconnectJob?.cancel()
            reconnectJob = null
            authTimeoutJob?.cancel()
            authTimeoutJob = null
            authenticated = false
            activeWs?.close(1000, "user_disconnect")
            activeWs = null
            activeClient?.dispatcher?.executorService?.shutdown()
            activeClient = null
            WatchStateStore.update { it.copy(connected = false, status = "Idle", submittingRequestId = null) }
        }
    }

    fun clearPendingCard(requestId: String) {
        WatchStateStore.update { s ->
            if (s.pendingCard?.requestId == requestId) {
                s.copy(pendingCard = null, submittingRequestId = null, status = "Idle")
            } else s
        }
    }

    /** Send time-critical frames (like signed approval decisions) ONLY when live & authenticated; never queue offline. */
    fun sendAuthenticatedOnly(jsonPayload: String): Boolean {
        if (!keyStore.isPaired() || !authenticated) return false
        val ws = activeWs ?: return false
        return ws.send(jsonPayload)
    }

    /** Send or queue non-approval frames (like PTT turns) and trigger reconnect if needed. */
    fun sendOrQueue(jsonPayload: String): Boolean {
        if (!keyStore.isPaired()) return false
        val ws = activeWs
        if (ws != null && authenticated && ws.send(jsonPayload)) {
            return true
        }
        if (outboundQueue.size >= 16) outboundQueue.poll()
        outboundQueue.add(jsonPayload)
        ensureConnected()
        return true
    }

    private fun endpoints(): List<Pair<String, String>> {
        val list = mutableListOf<Pair<String, String>>()
        if (keyStore.lanUrl.isNotBlank()) list.add("Wi-Fi" to keyStore.lanUrl)
        if (keyStore.tailscaleUrl.isNotBlank()) list.add("Phone/TS" to keyStore.tailscaleUrl)
        return list
    }

    private fun isValidWssUrl(url: String): Boolean {
        if (!url.startsWith("wss://", ignoreCase = true)) return false
        val asHttps = url.replaceFirst(Regex("^wss://", RegexOption.IGNORE_CASE), "https://")
        return asHttps.toHttpUrlOrNull() != null
    }

    private fun connectNextEndpointLocked() {
        if (!keyStore.isUnlocked()) {
            WatchStateStore.update { it.copy(connected = false, status = "Locked") }
            return
        }
        val eps = endpoints()
        if (eps.isEmpty() || keyStore.pinnedTlsSha256.length != 64) {
            WatchStateStore.update { it.copy(connected = false, lastError = "Invalid host endpoint/TLS pin") }
            return
        }
        val idx = (endpointIndex and 0x7FFFFFFF) % eps.size
        val (label, url) = eps[idx]
        if (!isValidWssUrl(url)) {
            WatchStateStore.update { it.copy(connected = false, lastError = "Malformed wss:// URL") }
            return
        }

        authenticated = false
        authTimeoutJob?.cancel()
        val client = buildPinnedClient(expectedSpkiSha256Hex = keyStore.pinnedTlsSha256, onSpkiSha = null)
        activeClient?.dispatcher?.executorService?.shutdown()
        activeClient = client

        WatchStateStore.update { it.copy(status = "Connecting ($label)", activeEndpointLabel = label, lastError = "") }
        val req = Request.Builder().url(url).build()
        val ws = client.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    WatchStateStore.update { it.copy(status = "Authenticating...") }
                    authTimeoutJob?.cancel()
                    authTimeoutJob = scope.launch {
                        delay(5_000L)
                        synchronized(connLock) {
                            if (webSocket === activeWs && !authenticated) {
                                endpointIndex = (endpointIndex + 1) and 0x7FFFFFFF
                                webSocket.close(1000, "auth_stall")
                            }
                        }
                    }
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                if (webSocket !== activeWs) return
                handleAuthenticatedChannelMessage(webSocket, text, label)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    activeWs = null
                    authenticated = false
                    authTimeoutJob?.cancel()
                    authTimeoutJob = null
                    WatchStateStore.update {
                        it.copy(
                            connected = false,
                            status = if (code == 4003 || code == 4004) "Auth Required" else "Idle",
                            submittingRequestId = null,
                        )
                    }
                    WatchStateStore.refreshComplication(appContext)
                    val nonRetryable = code == 4003 || code == 4004 || reason in NON_RETRYABLE_REASONS
                    if (!nonRetryable && keyStore.isUnlocked()) {
                        scheduleReconnectLocked()
                    }
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                synchronized(connLock) {
                    if (webSocket !== activeWs) return
                    activeWs = null
                    authenticated = false
                    authTimeoutJob?.cancel()
                    authTimeoutJob = null
                    endpointIndex = (endpointIndex + 1) and 0x7FFFFFFF
                    WatchStateStore.update {
                        it.copy(
                            connected = false,
                            status = "Offline",
                            submittingRequestId = null,
                            lastError = t.message ?: "Link lost",
                        )
                    }
                    WatchStateStore.refreshComplication(appContext)
                    if (keyStore.isUnlocked()) {
                        scheduleReconnectLocked()
                    }
                }
            }
        })
        activeWs = ws
    }

    private fun scheduleReconnectLocked() {
        reconnectJob?.cancel()
        val delayMs = backoffMs
        backoffMs = (backoffMs * 2L).coerceAtMost(30_000L)
        reconnectJob = scope.launch {
            delay(delayMs)
            synchronized(connLock) {
                if (activeWs == null && keyStore.isPaired() && keyStore.isUnlocked()) {
                    connectNextEndpointLocked()
                }
            }
        }
    }

    private fun handleAuthenticatedChannelMessage(ws: WebSocket, rawJson: String, label: String) {
        val body = keyStore.verifyAndAdvanceHostEnvelope(rawJson)
        if (body == null) {
            WatchStateStore.update { it.copy(lastError = "Rejected unverified/replayed host frame") }
            return
        }

        val type = body["type"]?.jsonPrimitive?.contentOrNull ?: return
        when (type) {
            "ws_auth_challenge" -> {
                val authNonce = body["auth_nonce_b64"]?.jsonPrimitive?.contentOrNull ?: return
                runCatching {
                    val nowSec = System.currentTimeMillis() / 1000L
                    val sigBytes = ProtocolCrypto.wsAuthSigningBytes(authNonce, keyStore.watchId, nowSec)
                    val sig = keyStore.signPayloadB64(sigBytes)
                    val authMsg = JsonObject(
                        mapOf(
                            "type" to JsonPrimitive("ws_auth"),
                            "watch_id" to JsonPrimitive(keyStore.watchId),
                            "ts" to JsonPrimitive(nowSec),
                            "watch_sig" to JsonPrimitive(sig),
                        )
                    ).toString()
                    ws.send(authMsg)
                }.onFailure { err ->
                    WatchStateStore.update { it.copy(lastError = "Unlock watch: ${err.message}") }
                    ws.close(1000, "auth_sign_failed")
                }
                return
            }
            "ws_auth_ok" -> {
                synchronized(connLock) {
                    authenticated = true
                    backoffMs = 3_000L
                    authTimeoutJob?.cancel()
                    authTimeoutJob = null
                }
                WatchStateStore.update {
                    it.copy(paired = true, connected = true, status = "Idle", activeEndpointLabel = label, lastError = "")
                }
                while (true) {
                    val queued = outboundQueue.peek() ?: break
                    if (!ws.send(queued)) break
                    outboundQueue.poll()
                }
                WatchStateStore.refreshComplication(appContext)
                return
            }
        }

        // Reject ALL application-layer messages until ws_auth_ok completes!
        if (!authenticated) return

        when (type) {
            "turn_ack" -> {
                val transcript = body["transcript"]?.jsonPrimitive?.contentOrNull ?: ""
                val sid = body["session_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val msgMode = body["mode"]?.jsonPrimitive?.contentOrNull ?: ""
                WatchStateStore.update { s ->
                    val updatedMap = if (sid.isNotBlank() && msgMode in VALID_MODES) {
                        s.sessionIdsByMode + (msgMode to sid)
                    } else s.sessionIdsByMode
                    s.copy(status = "Thinking", sessionIdsByMode = updatedMap, lastTranscript = transcript, lastError = "")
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
                        submittingRequestId = null,
                        lastError = "",
                    )
                }
                vibrateAlert()
                postAlertNotification(
                    title = if (card.allowPermitted) "Approve ${card.toolName}?" else "Review ${card.toolName} on Phone",
                    body = card.relativePath.ifBlank { card.reason },
                )
            }
            "card_cancel" -> {
                val reqId = body["request_id"]?.jsonPrimitive?.contentOrNull ?: ""
                WatchStateStore.update { s ->
                    if (s.pendingCard?.requestId == reqId) {
                        s.copy(pendingCard = null, submittingRequestId = null, status = "Working")
                    } else s
                }
            }
            "decision_ack" -> {
                val reqId = body["request_id"]?.jsonPrimitive?.contentOrNull ?: ""
                WatchStateStore.update { s ->
                    if (s.pendingCard?.requestId == reqId) {
                        s.copy(pendingCard = null, submittingRequestId = null, status = "Working")
                    } else s.copy(submittingRequestId = null)
                }
            }
            "reply_audio" -> {
                val text = body["text"]?.jsonPrimitive?.contentOrNull ?: ""
                val opusB64 = body["opus_b64"]?.jsonPrimitive?.contentOrNull ?: ""
                val sid = body["session_id"]?.jsonPrimitive?.contentOrNull ?: ""
                val msgMode = body["mode"]?.jsonPrimitive?.contentOrNull ?: ""
                // NEVER wipe pendingCard on reply_audio!
                WatchStateStore.update { s ->
                    val updatedMap = if (sid.isNotBlank() && msgMode in VALID_MODES) {
                        s.sessionIdsByMode + (msgMode to sid)
                    } else s.sessionIdsByMode
                    s.copy(
                        status = if (s.pendingCard != null) s.status else "Speaking",
                        sessionIdsByMode = updatedMap,
                        lastReply = text,
                    )
                }
                vibrateShort()
                if (!WatchStateStore.state.value.muted && opusB64.isNotBlank()) {
                    val opusBytes = runCatching { Base64.getDecoder().decode(opusB64) }.getOrNull()
                    if (opusBytes != null) {
                        // Single-thread serialized playback dispatcher eliminates concurrent AudioTrack races!
                        scope.launch(audio.playbackDispatcher) {
                            audio.playFramedOpusOnSpeaker(opusBytes)
                            WatchStateStore.update { s ->
                                if (s.status == "Speaking") s.copy(status = "Idle") else s
                            }
                            WatchStateStore.refreshComplication(appContext)
                        }
                    }
                } else {
                    WatchStateStore.update { s -> if (s.status == "Speaking") s.copy(status = "Idle") else s }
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
                    s.copy(
                        status = if (s.pendingCard != null) s.status else st.replaceFirstChar(Char::uppercase),
                        sessionIdsByMode = updatedMap,
                        lastReply = if (st == "notification" && summary.isNotBlank()) summary else s.lastReply,
                    )
                }
            }
            "session_detached" -> {
                WatchStateStore.update { it.copy(connected = false, status = "Idle (Detached)", pendingCard = null, submittingRequestId = null) }
            }
            "error" -> {
                val code = body["code"]?.jsonPrimitive?.contentOrNull ?: "error"
                WatchStateStore.update { it.copy(submittingRequestId = null, lastError = "Host: $code") }
            }
        }
        WatchStateStore.refreshComplication(appContext)
    }

    // --- Interactive On-Wrist 6-Digit Pairing + Channel-Bound TLS SPKI + Mutual 6-Digit SAS ---

    fun startInteractivePairing(hostIpPort: String, tailscaleIpPort: String, pairCode: String) {
        val lanUrl = normalizeWss(hostIpPort)
        val tsUrl = if (tailscaleIpPort.isNotBlank()) normalizeWss(tailscaleIpPort) else ""
        if (!isValidWssUrl(lanUrl) || pairCode.length != 6 || !pairCode.all(Char::isDigit)) {
            WatchStateStore.update { it.copy(lastError = "Enter valid IP:Port and 6-digit code") }
            return
        }
        cancelPairing()

        // Generate staging hardware-backed ECDSA P-256 keypair BEFORE pair_init so Host can display live SAS immediately!
        val stagingPair = runCatching {
            val localAttest = ByteArray(32).also { SecureRandom().nextBytes(it) }
            keyStore.generateStagingPairingKey(localAttest)
        }.getOrElse { err ->
            WatchStateStore.update { it.copy(lastError = err.message ?: "Unlock watch to pair") }
            return
        }
        val (stagingAlias, watchPub) = stagingPair

        var observedTlsSpkiSha = ""
        val client = buildPinnedClient(expectedSpkiSha256Hex = null) { observedTlsSpkiSha = it }
        pairingClient = client
        WatchStateStore.update { it.copy(status = "Fetching host key...", lastError = "") }

        val req = Request.Builder().url(lanUrl).build()
        pairingWs = client.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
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
                if (webSocket !== pairingWs) return
                val env = runCatching { ProtocolCrypto.json.decodeFromString<HostSignedEnvelope>(text) }.getOrNull() ?: return
                val type = env.body["type"]?.jsonPrimitive?.contentOrNull
                val nowSec = System.currentTimeMillis() / 1000L
                when (type) {
                    "pair_challenge" -> {
                        val nonceB64 = env.body["challenge_nonce_b64"]?.jsonPrimitive?.contentOrNull ?: return
                        val hostPub = env.body["host_pub_spki_b64"]?.jsonPrimitive?.contentOrNull ?: return
                        val signedTlsSha = env.body["tls_spki_sha256"]?.jsonPrimitive?.contentOrNull ?: ""
                        val hostSas = env.body["sas"]?.jsonPrimitive?.contentOrNull ?: ""
                        val reqHostConfirm = env.body["require_host_confirm"]?.jsonPrimitive?.booleanOrNull ?: true

                        // 1. Verify Host-signed envelope with 60s timestamp freshness
                        if (ProtocolCrypto.verifyHostEnvelope(text, hostPub, nowSec = nowSec) == null) {
                            WatchStateStore.update { it.copy(lastError = "Bad or stale host challenge") }
                            cancelPairing()
                            return
                        }
                        // 2. Strict TLS channel binding: abort immediately if observed TLS SPKI != Host-signed tls_spki_sha256!
                        if (observedTlsSpkiSha.length != 64 || !signedTlsSha.equals(observedTlsSpkiSha, ignoreCase = true)) {
                            WatchStateStore.update { it.copy(lastError = "TLS MITM detected! Channel mismatch") }
                            cancelPairing()
                            return
                        }
                        // 3. Independently compute channel-bound 6-digit SAS and verify parity
                        val localSas = ProtocolCrypto.computeSasCode(nonceB64, hostPub, watchPub, observedTlsSpkiSha)
                        if (hostSas.isNotBlank() && localSas != hostSas) {
                            WatchStateStore.update { it.copy(lastError = "SAS mismatch — aborting") }
                            cancelPairing()
                            return
                        }
                        val tlsFp80 = ProtocolCrypto.fingerprint80(observedTlsSpkiSha, isHex = true)
                        val hostFp80 = ProtocolCrypto.fingerprint80(hostPub, isHex = false)
                        WatchStateStore.update {
                            it.copy(
                                status = "Verify SAS",
                                pendingPairing = PendingPairingConfirmation(
                                    lanUrl = lanUrl,
                                    tailscaleUrl = tsUrl,
                                    tlsSha256 = observedTlsSpkiSha,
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
                        // Verify Host signature WITH freshness AND strict echo of nonce, watch_id, watch_pub, tls_spki_sha256!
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
                        if (okWatchId != keyStore.watchId ||
                            okWatchPub != pending.watchPubSpkiB64 ||
                            okNonce != pending.challengeNonceB64 ||
                            !okTls.equals(pending.tlsSha256, ignoreCase = true)
                        ) {
                            WatchStateStore.update { it.copy(lastError = "Replayed or mismatched pair_ok") }
                            cancelPairing()
                            return
                        }

                        // Clear stale outbound messages signed under old key before switching!
                        outboundQueue.clear()
                        keyStore.commitPairing(
                            newAlias = pending.stagingAlias,
                            newLanUrl = pending.lanUrl,
                            newTailscaleUrl = pending.tailscaleUrl,
                            newTlsSha256 = pending.tlsSha256,
                            newHostPubSpkiB64 = pending.hostPubSpkiB64,
                        )
                        cancelPairing()
                        synchronized(connLock) { backoffMs = 3_000L }
                        WatchStateStore.update {
                            it.copy(paired = true, status = "Paired!", lastReply = "Paired! Tap Speak.", lastError = "")
                        }
                        vibrateShort()
                        disconnect()
                        ensureConnected()
                    }
                    "error" -> {
                        val code = env.body["code"]?.jsonPrimitive?.contentOrNull ?: "pair_failed"
                        WatchStateStore.update { it.copy(status = "Idle", lastError = "Pair failed: $code") }
                        cancelPairing()
                    }
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                if (webSocket !== pairingWs) return
                WatchStateStore.update { it.copy(status = "Idle", lastError = "Pair conn error: ${t.message}") }
                cancelPairing()
            }
        })
    }

    fun confirmPendingPairing() {
        val pending = WatchStateStore.state.value.pendingPairing ?: return
        val ws = pairingWs ?: run {
            WatchStateStore.update { it.copy(lastError = "Pairing link closed; retry") }
            cancelPairing()
            return
        }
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

    fun cancelPairing() {
        pairingWs?.close(1000, "cancel")
        pairingWs = null
        pairingClient?.dispatcher?.executorService?.shutdown()
        pairingClient = null
        WatchStateStore.update { it.copy(pendingPairing = null) }
    }

    private fun normalizeWss(input: String): String {
        val trimmed = input.trim()
        return when {
            trimmed.startsWith("wss://", ignoreCase = true) -> trimmed
            trimmed.contains(":") -> "wss://$trimmed"
            else -> "wss://$trimmed:8765"
        }
    }

    private fun buildPinnedClient(
        expectedSpkiSha256Hex: String?,
        onSpkiSha: ((String) -> Unit)?,
    ): OkHttpClient {
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull() ?: throw CertificateException("Missing server cert")
                // Pin SPKI SHA-256 (SubjectPublicKeyInfo DER) so yearly cert renewal with same key never breaks pin!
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
        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .hostnameVerifier { _, _ -> true } // SPKI SHA-256 pinned strictly above (channel-bound during pairing)
            .connectTimeout(6, TimeUnit.SECONDS)
            .pingInterval(25, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .build()
    }

    private fun vibrateShort() {
        runCatching {
            val vm = appContext.getSystemService(VibratorManager::class.java)
            vm.defaultVibrator.vibrate(VibrationEffect.createOneShot(60, VibrationEffect.DEFAULT_AMPLITUDE))
        }
    }

    private fun vibrateAlert() {
        runCatching {
            val vm = appContext.getSystemService(VibratorManager::class.java)
            vm.defaultVibrator.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 120, 80, 120), -1))
        }
    }

    private fun postAlertNotification(title: String, body: String) {
        val nm = appContext.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(ALERT_CHANNEL_ID, "Claude Watch Approvals", NotificationManager.IMPORTANCE_HIGH)
        )
        val openIntent = PendingIntent.getActivity(
            appContext,
            0,
            Intent(appContext, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notif = NotificationCompat.Builder(appContext, ALERT_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(title)
            .setContentText(body)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openIntent)
            .build()
        runCatching { nm.notify(ALERT_NOTIF_ID, notif) }
    }

    companion object {
        private const val ALERT_CHANNEL_ID = "cw_alerts"
        private const val ALERT_NOTIF_ID = 2002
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
