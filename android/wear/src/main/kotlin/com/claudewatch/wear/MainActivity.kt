package com.claudewatch.wear

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.wear.compose.foundation.lazy.ScalingLazyColumn
import androidx.wear.compose.material.Button
import androidx.wear.compose.material.ButtonDefaults
import androidx.wear.compose.material.Chip
import androidx.wear.compose.material.ChipDefaults
import androidx.wear.compose.material.MaterialTheme
import androidx.wear.compose.material.Scaffold
import androidx.wear.compose.material.Text
import androidx.wear.compose.material.TimeText
import androidx.wear.remote.interactions.RemoteActivityHelper
import com.claudewatch.shared.ApprovalCardModel
import com.claudewatch.shared.ProtocolCrypto
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.util.Base64
import java.util.UUID

class MainActivity : ComponentActivity() {

    private lateinit var audioPipeline: WatchAudioPipeline
    private lateinit var keyStoreManager: WatchKeyStoreManager
    private lateinit var socketClient: WatchSocketClient
    private lateinit var remoteActivityHelper: RemoteActivityHelper

    private val permissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        if (results[Manifest.permission.RECORD_AUDIO] == false) {
            WatchStateStore.update { it.copy(lastError = "Mic permission required for PTT") }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        audioPipeline = WatchAudioPipeline.getInstance(this)
        keyStoreManager = WatchKeyStoreManager(this)
        socketClient = WatchSocketClient.getInstance(this)
        remoteActivityHelper = RemoteActivityHelper(this)

        requestRequiredPermissions()

        WatchStateStore.update {
            it.copy(paired = keyStoreManager.isPaired())
        }
        if (keyStoreManager.isPaired() && keyStoreManager.isUnlocked()) {
            socketClient.ensureConnected()
        }

        setContent {
            MaterialTheme {
                val ui by WatchStateStore.state.collectAsState()
                val micLevel by audioPipeline.micLevel.collectAsState()
                val speakerLevel by audioPipeline.speakerLevel.collectAsState()
                var showPairScreen by remember { mutableStateOf(!keyStoreManager.isPaired()) }

                // Only dismiss pairing flow AFTER pair_ok commits pairing (never prematurely on Confirm tap!)
                LaunchedEffect(ui.paired, ui.pendingPairing) {
                    if (ui.paired && ui.pendingPairing == null && ui.status == "Paired!") {
                        showPairScreen = false
                    }
                }

                Scaffold(timeText = { TimeText() }) {
                    val pendingPair = ui.pendingPairing
                    val card = ui.pendingCard
                    when {
                        pendingPair != null -> PairingVerifyScreen(
                            pending = pendingPair,
                            onConfirm = { socketClient.confirmPendingPairing() },
                            onCancel = { socketClient.cancelPairing() },
                        )
                        showPairScreen -> PairingEntryScreen(
                            initialLan = keyStoreManager.lanUrl.removePrefix("wss://"),
                            initialTs = keyStoreManager.tailscaleUrl.removePrefix("wss://"),
                            errorText = ui.lastError,
                            onStartPair = { lan, ts, code -> socketClient.startInteractivePairing(lan, ts, code) },
                            onBack = { if (keyStoreManager.isPaired()) showPairScreen = false },
                            canGoBack = keyStoreManager.isPaired(),
                        )
                        card != null -> ApprovalCardScreen(
                            card = card,
                            isSubmitting = ui.submittingRequestId == card.requestId,
                            errorText = ui.lastError,
                            onDecision = { decision -> submitSignedDecision(card, decision) },
                            onOpenOnPhone = { url -> openOnPairedPhone(url) },
                            onExpired = { reqId -> socketClient.clearPendingCard(reqId) },
                        )
                        else -> MainVoiceScreen(
                            ui = ui,
                            micLevel = micLevel,
                            speakerLevel = speakerLevel,
                            onTogglePtt = { togglePushToTalk() },
                            onToggleMode = {
                                WatchStateStore.update { s ->
                                    s.copy(mode = if (s.mode == "code") "chat" else "code")
                                }
                            },
                            onToggleMute = {
                                audioPipeline.stopPlayback()
                                WatchStateStore.update { s -> s.copy(muted = !s.muted) }
                            },
                            onOpenPair = { showPairScreen = true },
                        )
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (keyStoreManager.isPaired() && keyStoreManager.isUnlocked()) {
            socketClient.ensureConnected()
        }
    }

    private fun requestRequiredPermissions() {
        val needed = mutableListOf<String>()
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.RECORD_AUDIO)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        if (needed.isNotEmpty()) {
            permissionsLauncher.launch(needed.toTypedArray())
        }
    }

    private fun togglePushToTalk() {
        val current = WatchStateStore.state.value
        if (current.isRecording) {
            audioPipeline.stopRecording()
            return
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            requestRequiredPermissions()
            return
        }
        if (!keyStoreManager.isWristLockSecure() || !keyStoreManager.isUnlocked()) {
            WatchStateStore.update { it.copy(lastError = "Unlock watch on wrist first") }
            return
        }

        // Single-tap barge-in: stop singleton speaker TTS immediately before opening mic
        audioPipeline.stopPlayback()
        socketClient.ensureConnected()
        PttForegroundService.startFromVisibleActivity(this)
        WatchStateStore.update { it.copy(isRecording = true, status = "Listening", lastError = "") }
        WatchStateStore.refreshComplication(this)

        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val framedOpus = audioPipeline.recordFramedOpus(maxDurationMs = 45_000L)
                PttForegroundService.stop(this@MainActivity)
                WatchStateStore.update { it.copy(isRecording = false, status = "Sending") }

                val nowSec = System.currentTimeMillis() / 1000L
                val turnId = "w-${UUID.randomUUID().toString().take(8)}"
                val seq = keyStoreManager.nextMonotonicSeq()
                val snap = WatchStateStore.state.value
                val boundSid = snap.activeSessionId()
                val opusSha = ProtocolCrypto.sha256Hex(framedOpus)
                val sigBytes = ProtocolCrypto.pttSigningBytes(
                    sessionId = boundSid,
                    turnId = turnId,
                    monotonicSeq = seq,
                    mode = snap.mode,
                    opusAudioSha256 = opusSha,
                    timestampSec = nowSec,
                )
                val sigB64 = keyStoreManager.signPayloadB64(sigBytes)
                val envelope = JsonObject(
                    mapOf(
                        "type" to JsonPrimitive("ptt_turn"),
                        "session_id" to JsonPrimitive(boundSid),
                        "turn_id" to JsonPrimitive(turnId),
                        "monotonic_seq" to JsonPrimitive(seq),
                        "mode" to JsonPrimitive(snap.mode),
                        "ts" to JsonPrimitive(nowSec),
                        "opus_b64" to JsonPrimitive(Base64.getEncoder().encodeToString(framedOpus)),
                        "watch_sig" to JsonPrimitive(sigB64),
                    )
                ).toString()

                if (!socketClient.sendOrQueue(envelope)) {
                    WatchStateStore.update { it.copy(status = "Idle", lastError = "Not paired") }
                }
            } catch (e: Exception) {
                PttForegroundService.stop(this@MainActivity)
                WatchStateStore.update { it.copy(isRecording = false, status = "Idle", lastError = e.message ?: "Audio error") }
            } finally {
                WatchStateStore.refreshComplication(this@MainActivity)
            }
        }
    }

    private fun submitSignedDecision(card: ApprovalCardModel, decision: String) {
        if (decision == "allow" && !card.allowPermitted) return
        if (WatchStateStore.state.value.submittingRequestId == card.requestId) return
        val nowSec = System.currentTimeMillis() / 1000L
        if (decision == "allow" && nowSec > (card.expiresAt - 5L)) {
            WatchStateStore.update { it.copy(pendingCard = null, submittingRequestId = null, status = "Idle", lastError = "Approval timed out") }
            return
        }
        WatchStateStore.update { it.copy(submittingRequestId = card.requestId, lastError = "") }

        lifecycleScope.launch(Dispatchers.IO) {
            runCatching {
                val seq = keyStoreManager.nextMonotonicSeq()
                val sigBytes = ProtocolCrypto.decisionSigningBytes(
                    sessionId = card.sessionId,
                    requestId = card.requestId,
                    monotonicSeq = seq,
                    toolName = card.toolName,
                    canonicalArgsHash = card.canonicalArgsSha256,
                    expiresAt = card.expiresAt,
                    decision = decision,
                )
                val sigB64 = keyStoreManager.signPayloadB64(sigBytes)
                val payload = JsonObject(
                    mapOf(
                        "type" to JsonPrimitive("decision"),
                        "session_id" to JsonPrimitive(card.sessionId),
                        "request_id" to JsonPrimitive(card.requestId),
                        "monotonic_seq" to JsonPrimitive(seq),
                        "decision" to JsonPrimitive(decision),
                        "watch_sig" to JsonPrimitive(sigB64),
                    )
                ).toString()
                // Never queue time-critical decisions offline (prevents button deadlock!)
                val sent = socketClient.sendAuthenticatedOnly(payload)
                if (!sent) {
                    socketClient.ensureConnected()
                    WatchStateStore.update { it.copy(submittingRequestId = null, lastError = "Offline — reconnect & retry") }
                }
            }.onFailure { err ->
                WatchStateStore.update { it.copy(submittingRequestId = null, lastError = "Sign error: ${err.message}") }
            }
            WatchStateStore.refreshComplication(this@MainActivity)
        }
    }

    private fun openOnPairedPhone(url: String) {
        val target = url.ifBlank { "https://claude.ai/code" }
        val uri = runCatching { Uri.parse(target) }.getOrNull()
        // Strictly restrict remote launch to official https://claude.ai/* authority (blocks user@claude.ai:port)
        val safeUri = if (uri != null && uri.scheme == "https" && uri.authority == "claude.ai") {
            uri
        } else {
            Uri.parse("https://claude.ai/code")
        }
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW)
                .addCategory(Intent.CATEGORY_BROWSABLE)
                .setData(safeUri)
            val future = remoteActivityHelper.startRemoteActivity(intent)
            future.addListener(
                {
                    runCatching { future.get() }
                        .onSuccess {
                            WatchStateStore.update { it.copy(status = "Reviewing on Phone", lastError = "") }
                        }
                        .onFailure { err ->
                            WatchStateStore.update { it.copy(lastError = "Phone handoff failed: ${err.message}") }
                        }
                },
                ContextCompat.getMainExecutor(this),
            )
        }.onFailure { err ->
            WatchStateStore.update { it.copy(lastError = "Phone handoff failed: ${err.message}") }
        }
    }

    override fun onDestroy() {
        audioPipeline.stopRecording()
        PttForegroundService.stop(this)
        super.onDestroy()
    }
}

@Composable
private fun MainVoiceScreen(
    ui: WatchUiState,
    micLevel: Float,
    speakerLevel: Float,
    onTogglePtt: () -> Unit,
    onToggleMode: () -> Unit,
    onToggleMute: () -> Unit,
    onOpenPair: () -> Unit,
) {
    val logoMotion = when {
        ui.isRecording -> LogoMotionState.LISTENING
        ui.status.equals("Speaking", ignoreCase = true) -> LogoMotionState.SPEAKING
        ui.status.equals("Sending", ignoreCase = true) ||
            ui.status.equals("Thinking", ignoreCase = true) ||
            ui.status.equals("Working", ignoreCase = true) -> LogoMotionState.THINKING
        else -> LogoMotionState.IDLE
    }
    val activeAudioLevel = when (logoMotion) {
        LogoMotionState.LISTENING -> micLevel
        LogoMotionState.SPEAKING -> speakerLevel
        else -> 0f
    }
    val actionHint = when (logoMotion) {
        LogoMotionState.LISTENING -> "Tap to Send"
        LogoMotionState.THINKING -> "${ui.status}..."
        LogoMotionState.SPEAKING -> "Tap to Interrupt"
        LogoMotionState.IDLE -> "Tap to Speak"
    }

    ScalingLazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
            .padding(horizontal = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        item {
            val connTag = if (ui.connected) "● ${ui.activeEndpointLabel}" else "○ Offline"
            Text(
                text = "${ui.status} · $connTag",
                fontSize = 11.sp,
                color = if (ui.isRecording) Color(0xFFFF6B6B) else if (ui.connected) Color(0xFFE08362) else Color(0xFF90A4AE),
                fontWeight = FontWeight.SemiBold,
            )
        }
        item {
            ClaudeWatchLogoButton(
                motionState = logoMotion,
                audioLevel = activeAudioLevel,
                connected = ui.connected,
                onClick = onTogglePtt,
                size = 94.dp,
            )
        }
        item {
            Text(
                text = actionHint,
                fontSize = 10.sp,
                color = if (ui.isRecording) Color(0xFFFF8A80) else Color(0xFFD7CCC8),
                fontWeight = FontWeight.Medium,
            )
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Chip(
                    onClick = onToggleMode,
                    label = { Text(if (ui.mode == "code") "Code" else "Chat", fontSize = 11.sp) },
                    colors = ChipDefaults.secondaryChipColors(),
                    modifier = Modifier.height(30.dp),
                )
                Chip(
                    onClick = onToggleMute,
                    label = { Text(if (ui.muted) "Muted" else "Spkr", fontSize = 11.sp) },
                    colors = ChipDefaults.secondaryChipColors(),
                    modifier = Modifier.height(30.dp),
                )
            }
        }
        item {
            Text(
                text = ui.lastError.ifBlank { ui.lastReply },
                fontSize = 11.sp,
                color = if (ui.lastError.isNotBlank()) Color(0xFFFFAB91) else Color.White,
                textAlign = TextAlign.Center,
                maxLines = 4,
                overflow = TextOverflow.Ellipsis,
            )
        }
        item {
            Chip(
                onClick = onOpenPair,
                label = { Text("Host / Pair", fontSize = 10.sp) },
                colors = ChipDefaults.secondaryChipColors(),
                modifier = Modifier.height(30.dp),
            )
        }
    }
}

@Composable
private fun PairingEntryScreen(
    initialLan: String,
    initialTs: String,
    errorText: String,
    onStartPair: (String, String, String) -> Unit,
    onBack: () -> Unit,
    canGoBack: Boolean,
) {
    var lan by remember { mutableStateOf(initialLan.ifBlank { "192.168.1.50:8765" }) }
    var ts by remember { mutableStateOf(initialTs) }
    var code by remember { mutableStateOf("") }

    ScalingLazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
            .padding(horizontal = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        item { Text("Pair Workstation", fontSize = 13.sp, fontWeight = FontWeight.Bold, color = Color(0xFFE08362)) }
        item { Text("Home Wi-Fi IP:Port", fontSize = 10.sp, color = Color(0xFFB0BEC5)) }
        item { CompactWatchField(value = lan, onValueChange = { lan = it }) }
        item { Text("6-Digit Pair Code", fontSize = 10.sp, color = Color(0xFFB0BEC5)) }
        item { CompactWatchField(value = code, onValueChange = { code = it.filter(Char::isDigit).take(6) }) }
        item { Text("Tailscale IP (Optional)", fontSize = 10.sp, color = Color(0xFFB0BEC5)) }
        item { CompactWatchField(value = ts, onValueChange = { ts = it }) }
        if (errorText.isNotBlank()) {
            item { Text(errorText, fontSize = 10.sp, color = Color(0xFFFF8A80), textAlign = TextAlign.Center) }
        }
        item {
            Chip(
                onClick = { onStartPair(lan, ts, code) },
                label = { Text("Connect & Verify", fontSize = 11.sp) },
                colors = ChipDefaults.primaryChipColors(backgroundColor = Color(0xFFD97757)),
                modifier = Modifier.fillMaxWidth().height(36.dp),
            )
        }
        if (canGoBack) {
            item {
                Chip(
                    onClick = onBack,
                    label = { Text("Cancel", fontSize = 11.sp) },
                    colors = ChipDefaults.secondaryChipColors(),
                    modifier = Modifier.fillMaxWidth().height(34.dp),
                )
            }
        }
    }
}

@Composable
private fun CompactWatchField(value: String, onValueChange: (String) -> Unit) {
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        textStyle = TextStyle(color = Color.White, fontSize = 12.sp, fontFamily = FontFamily.Monospace),
        cursorBrush = SolidColor(Color(0xFFE08362)),
        modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF263238))
            .padding(horizontal = 8.dp, vertical = 6.dp),
    )
}

@Composable
private fun PairingVerifyScreen(
    pending: PendingPairingConfirmation,
    onConfirm: () -> Unit,
    onCancel: () -> Unit,
) {
    val sasFormatted = if (pending.sasCode.length == 6) {
        "${pending.sasCode.substring(0, 3)}-${pending.sasCode.substring(3)}"
    } else pending.sasCode

    ScalingLazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
            .padding(horizontal = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        item {
            Text(
                text = if (pending.replacingExisting) "REPLACE HOST?" else "VERIFY SAS",
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                color = Color(0xFFFFD54F),
            )
        }
        item {
            Text(
                text = "SAS: $sasFormatted",
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                color = Color(0xFF81C784),
            )
        }
        item {
            Text(
                text = "TLS: ${pending.tlsFp80}",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                color = Color.White,
                textAlign = TextAlign.Center,
            )
        }
        item {
            Text(
                text = "Host: ${pending.hostFp80}",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                color = Color(0xFFB0BEC5),
                textAlign = TextAlign.Center,
            )
        }
        if (pending.awaitingHostConfirm) {
            item {
                Text(
                    text = "Confirm [y] on PC...",
                    fontSize = 11.sp,
                    color = Color(0xFFE08362),
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = onCancel,
                    colors = ButtonDefaults.buttonColors(backgroundColor = Color(0xFFB71C1C)),
                    modifier = Modifier.weight(1f).height(38.dp),
                ) { Text("No", fontSize = 11.sp) }
                Button(
                    onClick = onConfirm,
                    enabled = !pending.awaitingHostConfirm,
                    colors = ButtonDefaults.buttonColors(backgroundColor = Color(0xFF2E7D32)),
                    modifier = Modifier.weight(1f).height(38.dp),
                ) { Text(if (pending.awaitingHostConfirm) "..." else "Confirm", fontSize = 11.sp) }
            }
        }
    }
}

@Composable
private fun ApprovalCardScreen(
    card: ApprovalCardModel,
    isSubmitting: Boolean,
    errorText: String,
    onDecision: (String) -> Unit,
    onOpenOnPhone: (String) -> Unit,
    onExpired: (String) -> Unit,
) {
    // Stamp monotonic on-screen render time (NOT background arrival time!) with >=1500ms floor
    val firstSeenElapsedMs = remember(card.requestId) { SystemClock.elapsedRealtime() }
    val guardMs = card.tapGuardMs.coerceAtLeast(1500L)
    var nowElapsedMs by remember(card.requestId) { mutableLongStateOf(firstSeenElapsedMs) }
    var nowWallSec by remember(card.requestId) { mutableLongStateOf(System.currentTimeMillis() / 1000L) }

    LaunchedEffect(card.requestId) {
        while (true) {
            nowElapsedMs = SystemClock.elapsedRealtime()
            nowWallSec = System.currentTimeMillis() / 1000L
            if (nowWallSec > card.expiresAt) {
                onExpired(card.requestId)
                break
            }
            delay(200L)
        }
    }
    val tapGuardPassed = (nowElapsedMs - firstSeenElapsedMs) >= guardMs
    val secsLeft = ((card.expiresAt - 5L) - nowWallSec).coerceAtLeast(0L)

    ScalingLazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
            .padding(horizontal = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        item {
            val header = if (card.allowPermitted) {
                val ow = if (card.isOverwrite) " OVERWRITE" else ""
                "TIER 1$ow · ${card.toolName} (${secsLeft}s)"
            } else {
                "TIER 2 · BLOCKED"
            }
            Text(
                text = header,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                color = if (card.allowPermitted) Color(0xFFFFD54F) else Color(0xFFFF5252),
            )
        }
        // Full path with NO maxLines/ellipsis truncation (ScalingLazyColumn scrolls cleanly!)
        item {
            Text(
                text = card.relativePath.ifBlank { "${card.toolName}: ${card.reason}" },
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                color = Color.White,
                textAlign = TextAlign.Center,
            )
        }
        if (errorText.isNotBlank()) {
            item { Text(errorText, fontSize = 10.sp, color = Color(0xFFFF8A80), textAlign = TextAlign.Center) }
        }
        if (card.allowPermitted) {
            item {
                Text(
                    text = "+${card.addedLines}/-${card.removedLines} · #${card.argsSha256Short}",
                    fontSize = 10.sp,
                    color = Color(0xFFB0BEC5),
                )
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { onDecision("deny") },
                        enabled = !isSubmitting,
                        colors = ButtonDefaults.buttonColors(backgroundColor = Color(0xFFB71C1C)),
                        modifier = Modifier.weight(1f).height(40.dp),
                    ) { Text("Deny", fontSize = 11.sp) }

                    Button(
                        onClick = { onDecision("allow") },
                        enabled = !isSubmitting && tapGuardPassed && secsLeft > 0L,
                        colors = ButtonDefaults.buttonColors(backgroundColor = Color(0xFF2E7D32)),
                        modifier = Modifier.weight(1f).height(40.dp),
                    ) { Text(if (isSubmitting) "..." else if (tapGuardPassed) "Allow" else "Wait", fontSize = 11.sp) }
                }
            }
        } else {
            item {
                Chip(
                    onClick = { onOpenOnPhone(card.remoteUrl) },
                    label = { Text("Open on Phone", fontSize = 11.sp) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = Color(0xFFD97757)),
                    modifier = Modifier.fillMaxWidth().height(38.dp),
                )
            }
            item {
                Chip(
                    onClick = { onDecision("deny") },
                    enabled = !isSubmitting,
                    label = { Text("Deny from Watch", fontSize = 11.sp) },
                    colors = ChipDefaults.secondaryChipColors(),
                    modifier = Modifier.fillMaxWidth().height(36.dp),
                )
            }
        }
        item { Spacer(Modifier.height(6.dp)) }
    }
}
