package com.claudewatch.wear

import android.Manifest
import android.app.RemoteInput
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.VibratorManager
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.wear.compose.foundation.lazy.ScalingLazyColumn
import androidx.wear.compose.foundation.lazy.rememberScalingLazyListState
import androidx.wear.compose.foundation.rememberSwipeToDismissBoxState
import androidx.wear.compose.foundation.rotary.RotaryScrollableDefaults
import androidx.wear.compose.foundation.rotary.rotaryScrollable
import androidx.wear.compose.material.Button
import androidx.wear.compose.material.ButtonDefaults
import androidx.wear.compose.material.Chip
import androidx.wear.compose.material.ChipDefaults
import androidx.wear.compose.material.MaterialTheme
import androidx.wear.compose.material.PositionIndicator
import androidx.wear.compose.material.Scaffold
import androidx.wear.compose.material.SwipeToDismissBox
import androidx.wear.compose.material.Text
import androidx.wear.compose.material.TimeText
import androidx.wear.compose.material.TimeTextDefaults
import androidx.wear.compose.material.dialog.Dialog
import androidx.wear.compose.material.scrollAway
import androidx.wear.input.RemoteInputIntentHelper
import androidx.wear.remote.interactions.RemoteActivityHelper
import com.claudewatch.shared.ApprovalCardModel
import com.claudewatch.shared.HistorySessionInfo
import com.claudewatch.shared.LiveSessionInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Flagship Warm Obsidian & Terracotta color system (unanimous 3-agent Wear OS Designer Panel).
 */
private object CwColors {
    val Canvas = Color(0xFF000000)
    val CardTop = Color(0xFF181614)
    val CardBottom = Color(0xFF11100E)
    val CardSubtle = Color(0xFF141311)
    val Pill = Color(0xFF171614)
    val PillActive = Color(0xFF231B17)
    val Hairline = Color(0xFF2B2825)
    val Terracotta = Color(0xFFD97757)
    val TerracottaHi = Color(0xFFE89272)
    val TerracottaDim = Color(0xFF331F18)
    val TextPrimary = Color(0xFFF5F1EB)
    val TextSecondary = Color(0xFFB3ABA2)
    val TextTertiary = Color(0xFF78716A)
    val ListeningCoral = Color(0xFFEF5B44)
    val ConnectedGreen = Color(0xFF6FCF97)
    val WorkingAmber = Color(0xFFE6B86A)
    val ErrorSoft = Color(0xFFFF9B85)
    val DangerBg = Color(0xFF8C2323)
    val AllowBg = Color(0xFF266838)
}

private data class WatchMetrics(
    val pillHeight: Dp,
    val pillMaxWidth: Dp,
    val orbSize: Dp,
    val cardWidth: Dp,
    val cardHeight: Dp,
    val cardRadius: Dp,
    val cardMaxLines: Int,
    val dockHeight: Dp,
    val dockWidth: Dp,
    val bottomSafeChin: Dp,
    val topSafeInset: Dp,
)

@Composable
private fun rememberWatchMetrics(): WatchMetrics {
    val widthDp = LocalConfiguration.current.screenWidthDp
    return remember(widthDp) {
        when {
            widthDp < 220 -> WatchMetrics(
                pillHeight = 20.dp,
                pillMaxWidth = 118.dp,
                orbSize = 60.dp,
                cardWidth = 148.dp,
                cardHeight = 44.dp,
                cardRadius = 16.dp,
                cardMaxLines = 2,
                dockHeight = 26.dp,
                dockWidth = 96.dp,
                bottomSafeChin = 13.dp,
                topSafeInset = 21.dp,
            )
            widthDp < 238 -> WatchMetrics(
                pillHeight = 22.dp,
                pillMaxWidth = 134.dp,
                orbSize = 70.dp,
                cardWidth = 172.dp,
                cardHeight = 54.dp,
                cardRadius = 19.dp,
                cardMaxLines = 3,
                dockHeight = 28.dp,
                dockWidth = 112.dp,
                bottomSafeChin = 15.dp,
                topSafeInset = 23.dp,
            )
            else -> WatchMetrics(
                pillHeight = 24.dp,
                pillMaxWidth = 146.dp,
                orbSize = 76.dp,
                cardWidth = 184.dp,
                cardHeight = 56.dp,
                cardRadius = 22.dp,
                cardMaxLines = 3,
                dockHeight = 30.dp,
                dockWidth = 120.dp,
                bottomSafeChin = 17.dp,
                topSafeInset = 25.dp,
            )
        }
    }
}

private enum class WatchOverlay {
    NONE,
    RESPONSE_READER,
    SESSIONS,
    SETTINGS,
    PAIRING,
}

class MainActivity : ComponentActivity() {

    private lateinit var audioPipeline: WatchAudioPipeline
    private lateinit var ttsManager: WatchTtsManager
    private lateinit var keyStoreManager: WatchKeyStoreManager
    private lateinit var socketClient: WatchSocketClient
    private lateinit var remoteActivityHelper: RemoteActivityHelper

    @Volatile
    private var pendingSteerCard: ApprovalCardModel? = null
    @Volatile
    private var activeOverlay: WatchOverlay = WatchOverlay.NONE
    @Volatile
    private var consecutiveEmptyCount: Int = 0
    private var activeRecordJob: Job? = null
    private var convArmJob: Job? = null
    private var armingProgressState by mutableFloatStateOf(0f)
    private var pairedChecked by mutableStateOf(false)
    private var handoffRequestId by mutableStateOf<String?>(null)

    private lateinit var turnFinishedCb: (String) -> Unit
    private lateinit var convPauseCb: (String) -> Unit
    private lateinit var emptyTranscriptCb: () -> Unit
    private lateinit var serviceStoppedCb: () -> Unit

    private val permissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        if (results[Manifest.permission.RECORD_AUDIO] == false) {
            WatchStateStore.update { it.copy(lastError = "Mic permission required") }
        }
    }

    private val remoteInputLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        val steerCard = pendingSteerCard
        pendingSteerCard = null
        val data = res.data ?: return@registerForActivityResult
        val bundle = RemoteInput.getResultsFromIntent(data) ?: return@registerForActivityResult
        val text = bundle.getCharSequence(REMOTE_INPUT_KEY)?.toString()?.trim().orEmpty()
        if (text.isEmpty()) return@registerForActivityResult

        if (steerCard != null) {
            if (WatchStateStore.state.value.pendingCard?.requestId != steerCard.requestId) {
                return@registerForActivityResult
            }
            submitSignedDecision(
                card = steerCard,
                decision = "deny",
                reason = "User steered from Watch instead of Bash: $text",
            )
        } else {
            submitSignedTextTurn(text)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        audioPipeline = WatchAudioPipeline.getInstance(this)
        ttsManager = WatchTtsManager.getInstance(this).also { it.warmUp() }
        keyStoreManager = WatchKeyStoreManager(this)
        socketClient = WatchSocketClient.getInstance(this)
        remoteActivityHelper = RemoteActivityHelper(this)

        requestRequiredPermissions()

        // Wire Hands-Free Conversation Mode callbacks (always dispatch UI work onto main thread!)
        turnFinishedCb = { _ ->
            runOnUiThread {
                if (!isDestroyed) {
                    consecutiveEmptyCount = 0
                    maybeScheduleNextConversationTurn()
                }
            }
        }
        convPauseCb = { reason ->
            runOnUiThread {
                if (!isDestroyed) pauseConversationMode(reason, showNote = false)
            }
        }
        emptyTranscriptCb = {
            runOnUiThread {
                if (!isDestroyed) handleEmptyTranscript()
            }
        }
        serviceStoppedCb = {
            runOnUiThread {
                if (!isDestroyed) pauseConversationMode("service_stopped", showNote = false)
            }
        }
        ttsManager.onTurnPlaybackFinished = turnFinishedCb
        socketClient.onConversationPauseRequired = convPauseCb
        socketClient.onEmptyTranscript = emptyTranscriptCb
        PttForegroundService.onServiceAutoStopped = serviceStoppedCb

        // Mirror VAD phase into UI state cleanly
        lifecycleScope.launch {
            audioPipeline.vadPhase.collect { phase ->
                WatchStateStore.update { s -> if (s.vadPhase != phase) s.copy(vadPhase = phase) else s }
            }
        }

        // Check pairing status off main thread
        lifecycleScope.launch(Dispatchers.IO) {
            val paired = keyStoreManager.isPaired()
            val unlocked = if (paired) keyStoreManager.isUnlocked() else false
            WatchStateStore.update { it.copy(paired = paired) }
            runOnUiThread {
                if (!isDestroyed) pairedChecked = true
            }
            if (paired && unlocked) {
                socketClient.ensureConnected()
            }
        }

        setContent {
            MaterialTheme {
                val ui by WatchStateStore.state.collectAsState()
                val micLevelState = audioPipeline.micLevel.collectAsState()
                val speakerLevelState = audioPipeline.speakerLevel.collectAsState()

                if (!pairedChecked) {
                    Box(modifier = Modifier.fillMaxSize().background(CwColors.Canvas))
                    return@MaterialTheme
                }

                var overlay by remember {
                    mutableStateOf(if (ui.paired) WatchOverlay.NONE else WatchOverlay.PAIRING)
                }

                // Keep Watch display awake for active mic/speech/approvals/reader; cap Sending/Thinking/Working at 20s
                // so multi-minute tasks never drain OLED or expose text on wrist (FGS OngoingActivity keeps socket alive!).
                val waitingForAgent = ui.status in WAITING_TURN_STATUSES
                var waitScreenAwake by remember { mutableStateOf(false) }
                LaunchedEffect(waitingForAgent) {
                    if (waitingForAgent) {
                        waitScreenAwake = true
                        delay(20_000L)
                        waitScreenAwake = false
                    } else {
                        waitScreenAwake = false
                    }
                }
                val keepScreenAwake = ui.isRecording ||
                    ui.convArming ||
                    ui.pendingCard != null ||
                    ui.pendingPairing != null ||
                    overlay == WatchOverlay.RESPONSE_READER ||
                    ui.status == "Speaking" ||
                    waitScreenAwake
                DisposableEffect(keepScreenAwake) {
                    if (keepScreenAwake) {
                        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    }
                    onDispose {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    }
                }

                LaunchedEffect(overlay) {
                    activeOverlay = overlay
                    if (overlay != WatchOverlay.NONE) {
                        if (ui.conversationMode) {
                            pauseConversationMode("overlay_opened", showNote = false)
                        } else if (audioPipeline.isRecording()) {
                            audioPipeline.stopRecording(abort = true)
                        }
                    }
                }

                LaunchedEffect(ui.paired, ui.pendingPairing) {
                    if (ui.paired && ui.pendingPairing == null && overlay == WatchOverlay.PAIRING) {
                        overlay = WatchOverlay.NONE
                    } else if (!ui.paired && ui.pendingPairing == null && overlay == WatchOverlay.NONE) {
                        overlay = WatchOverlay.PAIRING
                    }
                }

                LaunchedEffect(ui.pendingCard?.requestId) {
                    if (handoffRequestId != null && ui.pendingCard?.requestId != handoffRequestId) {
                        handoffRequestId = null
                    }
                }

                LaunchedEffect(ui.lastTranscript, ui.lastReply) {
                    if (ui.lastTranscript.isNotBlank() || ui.lastReply.isNotBlank()) {
                        consecutiveEmptyCount = 0
                    }
                }

                val pendingPair = ui.pendingPairing
                val card = ui.pendingCard

                when {
                    pendingPair != null -> {
                        Scaffold(timeText = { CwTimeText() }) {
                            PairingVerifyScreen(
                                pending = pendingPair,
                                onConfirm = { socketClient.confirmPendingPairing() },
                                onCancel = { socketClient.cancelPairing() },
                            )
                        }
                    }
                    card != null -> {
                        Scaffold(timeText = { CwTimeText() }) {
                            ApprovalCardScreen(
                                card = card,
                                isSubmitting = ui.submittingRequestId == card.requestId,
                                isOpeningOnPhone = handoffRequestId == card.requestId,
                                phoneHandoffFailed = ui.phoneHandoffFailed,
                                errorText = ui.lastError,
                                onDecision = { dec, reason -> submitSignedDecision(card, dec, reason) },
                                onSayInstead = {
                                    pendingSteerCard = card
                                    launchRemoteInput("Say alternative (Cloud ASR)")
                                },
                                onOpenOnPhone = { url -> openOnPairedPhone(card, url) },
                                onExpired = { reqId -> socketClient.clearPendingCard(reqId) },
                            )
                        }
                    }
                    overlay == WatchOverlay.PAIRING -> {
                        OverlayContainer(
                            canDismiss = ui.paired,
                            onDismiss = { overlay = WatchOverlay.NONE },
                        ) {
                            Scaffold(timeText = { CwTimeText() }) {
                                PairingEntryScreen(
                                    initialEndpoint = keyStoreManager.relayUrl.ifBlank {
                                        BuildConfig.DEFAULT_RELAY_URL.ifBlank { keyStoreManager.lanUrl.removePrefix("wss://") }
                                    },
                                    initialGateKey = keyStoreManager.relayGateSecret.ifBlank { BuildConfig.DEFAULT_RELAY_GATE_KEY },
                                    errorText = ui.lastError,
                                    onStartPair = { ep, gate, code -> socketClient.startInteractivePairing(ep, gate, code) },
                                    onBack = { if (ui.paired) overlay = WatchOverlay.NONE },
                                    canGoBack = ui.paired,
                                )
                            }
                        }
                    }
                    overlay == WatchOverlay.RESPONSE_READER -> {
                        OverlayContainer(
                            canDismiss = true,
                            onDismiss = { overlay = WatchOverlay.NONE },
                        ) {
                            ResponseReaderScreen(
                                ui = ui,
                                onReplay = { replayLastResponse() },
                                onReply = {
                                    activeOverlay = WatchOverlay.NONE
                                    overlay = WatchOverlay.NONE
                                    startVoiceTurn(autoVad = WatchStateStore.state.value.conversationMode)
                                },
                                onClear = {
                                    vibrateTick()
                                    socketClient.clearActiveConversation()
                                    activeOverlay = WatchOverlay.NONE
                                    overlay = WatchOverlay.NONE
                                },
                            )
                        }
                    }
                    overlay == WatchOverlay.SESSIONS -> {
                        OverlayContainer(
                            canDismiss = true,
                            onDismiss = { overlay = WatchOverlay.NONE },
                        ) {
                            SessionsScreen(
                                ui = ui,
                                onNewChat = {
                                    socketClient.sendSessionAction("new_chat", "chat", "chat")
                                    overlay = WatchOverlay.NONE
                                },
                                onSelectLive = { live ->
                                    socketClient.sendSessionAction("select", live.sessionId, live.mode)
                                    overlay = WatchOverlay.NONE
                                },
                                onResumeHistory = { hist ->
                                    socketClient.sendSessionAction("resume", hist.claudeSessionId, hist.mode)
                                    overlay = WatchOverlay.NONE
                                },
                                onConfirmDelete = { targetId ->
                                    vibrateTick()
                                    socketClient.sendSessionAction("delete", targetId, "")
                                },
                                onHapticConfirm = { vibrateHeavyClick() },
                                onHapticRefused = { vibrateRefused() },
                                onRefresh = { socketClient.sendSessionsRefresh() },
                            )
                        }
                    }
                    overlay == WatchOverlay.SETTINGS -> {
                        OverlayContainer(
                            canDismiss = true,
                            onDismiss = { overlay = WatchOverlay.NONE },
                        ) {
                            SettingsScreen(
                                ui = ui,
                                onToggleMute = { toggleMute() },
                                onTestSound = {
                                    WatchStateStore.update { it.copy(muted = false, lastError = "") }
                                    ttsManager.runSelfTest()
                                },
                                onOptInRemoteText = {
                                    pendingSteerCard = null
                                    overlay = WatchOverlay.NONE
                                    launchRemoteInput("Type or dictate")
                                },
                                onReconnect = {
                                    socketClient.forceReconnect()
                                    overlay = WatchOverlay.NONE
                                },
                                onOpenPair = { overlay = WatchOverlay.PAIRING },
                            )
                        }
                    }
                    else -> {
                        MainVoiceScreen(
                            ui = ui,
                            micLevelProvider = { micLevelState.value },
                            speakerLevelProvider = { speakerLevelState.value },
                            armingProgress = armingProgressState,
                            onOpenSessions = {
                                socketClient.sendSessionsRefresh()
                                overlay = WatchOverlay.SESSIONS
                            },
                            onTapOrb = { handleOrbTap() },
                            onTapResponseCard = {
                                if (ui.isRecording) {
                                    // Keep active PTT turn on screen
                                } else if (ui.lastError.isNotBlank() && ui.lastReply.isBlank()) {
                                    WatchStateStore.update { it.copy(lastError = "") }
                                    socketClient.forceReconnect()
                                } else if (ui.lastReply.isNotBlank() || ui.lastTranscript.isNotBlank()) {
                                    overlay = WatchOverlay.RESPONSE_READER
                                }
                            },
                            onToggleConversationMode = { toggleConversationMode() },
                            onOpenSettings = { overlay = WatchOverlay.SETTINGS },
                        )
                    }
                }
            }
        }

        handleVoiceCommandIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleVoiceCommandIntent(intent)
    }

    private fun handleVoiceCommandIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VOICE_COMMAND) {
            lifecycleScope.launch {
                delay(200L)
                if (!WatchStateStore.state.value.isRecording && WatchStateStore.state.value.paired) {
                    startVoiceTurn(autoVad = true)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        socketClient.setActivityResumed(true)
        socketClient.clearAlertNotifications()
        ttsManager.warmUp()
        lifecycleScope.launch(Dispatchers.IO) {
            if (keyStoreManager.isPaired() && keyStoreManager.isUnlocked()) {
                socketClient.ensureConnected()
            }
        }
    }

    override fun onPause() {
        socketClient.setActivityResumed(false)
        super.onPause()
    }

    // --- Hands-Free Conversation Mode & Push-to-Talk Controller ---

    private fun handleOrbTap() {
        val cur = WatchStateStore.state.value
        if (cur.isRecording) {
            // Manual early send (works in both PTT and Live mode!)
            audioPipeline.stopRecording(abort = false)
            return
        }
        // Cancel any pending re-arming countdown and start speaking right now (instant <20ms barge-in).
        // Both normal orb tap (one-shot) and Live mode auto-send on silence while still allowing tap-to-send-now!
        convArmJob?.cancel()
        convArmJob = null
        armingProgressState = 0f
        WatchStateStore.update { it.copy(convArming = false) }
        startVoiceTurn(autoVad = true)
    }

    private fun toggleConversationMode() {
        val cur = WatchStateStore.state.value
        if (cur.conversationMode) {
            pauseConversationMode("user_toggle", showNote = false)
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
        // Enabling Live mode unmutes speaker cleanly so conversation flows naturally
        consecutiveEmptyCount = 0
        WatchStateStore.update {
            it.copy(conversationMode = true, muted = false, convArming = false, lastError = "")
        }
        vibrateTick()
        WatchStateStore.refreshComplication(this)
        if (!cur.isRecording && !ttsManager.isSpeaking()) {
            startVoiceTurn(autoVad = true)
        }
    }

    private fun handleEmptyTranscript() {
        val cur = WatchStateStore.state.value
        if (!cur.conversationMode) return
        consecutiveEmptyCount += 1
        if (consecutiveEmptyCount < 2) {
            maybeScheduleNextConversationTurn()
        } else {
            consecutiveEmptyCount = 0
            pauseConversationMode("empty_transcript", showNote = true)
        }
    }

    private fun pauseConversationMode(reason: String, showNote: Boolean) {
        consecutiveEmptyCount = 0
        convArmJob?.cancel()
        convArmJob = null
        armingProgressState = 0f
        val wasRecording = audioPipeline.isRecording()
        if (wasRecording && reason != "manual_send") {
            audioPipeline.stopRecording(abort = true)
        }
        WatchStateStore.update { s ->
            if (!s.conversationMode && !s.convArming) s
            else s.copy(
                conversationMode = false,
                convArming = false,
                status = if (s.isRecording) "Idle" else s.status,
                lastError = if (showNote) "Live paused (no speech)" else s.lastError,
            )
        }
        if (!ttsManager.isSpeaking() && !audioPipeline.isRecording()) {
            PttForegroundService.stop(this)
        }
        WatchStateStore.refreshComplication(this)
    }

    private fun canAutoRelisten(s: WatchUiState): Boolean =
        s.conversationMode &&
            s.connected &&
            !s.muted &&
            s.pendingCard == null &&
            s.pendingPairing == null &&
            !s.isRecording &&
            activeRecordJob?.isActive != true &&
            activeOverlay == WatchOverlay.NONE &&
            !audioPipeline.isRecording() &&
            !ttsManager.isSpeaking() &&
            keyStoreManager.isUnlocked() &&
            s.status !in ACTIVE_TURN_STATUSES

    /**
     * Echo-safe auto-re-listen: waits 380ms for acoustic room/speaker decay (rendering a subtle
     * clockwise arc on the hero orb), fires a silent EFFECT_TICK haptic, waits 40ms for chassis
     * settle, then opens the VAD-powered microphone automatically (ZERO audible pre-mic chime!).
     */
    private fun maybeScheduleNextConversationTurn() {
        if (!canAutoRelisten(WatchStateStore.state.value)) return
        convArmJob?.cancel()
        convArmJob = lifecycleScope.launch {
            WatchStateStore.update { it.copy(convArming = true) }
            var shouldStart = false
            try {
                val totalDecayMs = 380L
                val steps = 12
                for (i in 1..steps) {
                    if (!canAutoRelisten(WatchStateStore.state.value)) {
                        return@launch
                    }
                    armingProgressState = i.toFloat() / steps.toFloat()
                    delay(totalDecayMs / steps)
                }
                // Silent haptic cue + 70ms chassis settle so vibration doesn't bleed into AudioRecord calibration!
                vibrateTick()
                delay(70L)
                shouldStart = canAutoRelisten(WatchStateStore.state.value)
            } finally {
                armingProgressState = 0f
                WatchStateStore.update { if (it.convArming) it.copy(convArming = false) else it }
            }
            if (shouldStart) {
                startVoiceTurn(autoVad = true)
            }
        }
    }

    private fun startVoiceTurn(autoVad: Boolean) {
        if (audioPipeline.isRecording() || activeRecordJob?.isActive == true) return
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            requestRequiredPermissions()
            return
        }
        if (!keyStoreManager.isWristLockSecure() || !keyStoreManager.isUnlocked()) {
            WatchStateStore.update { it.copy(lastError = "Unlock watch on wrist first") }
            return
        }

        // <20ms local barge-in: stop Watch native TTS AND any Opus track immediately before opening mic!
        audioPipeline.stopPlayback()
        val cancelledTid = ttsManager.bargeInStop()
        socketClient.sendTtsCancel(cancelledTid)

        socketClient.ensureConnected()
        val isLive = WatchStateStore.state.value.conversationMode
        val fgsMode = if (isLive) PttForegroundService.MODE_CONVERSATION else PttForegroundService.MODE_MIC
        val fgsOk = PttForegroundService.startFromVisibleActivity(this, fgsMode)
        if (!fgsOk && isLive && !PttForegroundService.isMicTypeActive) {
            // Android 15 blocked background mic FGS start; gently pause Live mode until user wakes screen
            pauseConversationMode("fgs_blocked", showNote = false)
            return
        }

        WatchStateStore.update { it.copy(isRecording = true, status = "Listening", lastError = "") }
        WatchStateStore.refreshComplication(this)

        activeRecordJob?.cancel()
        activeRecordJob = lifecycleScope.launch(Dispatchers.IO) {
            try {
                val result = audioPipeline.recordFramedOpus(
                    maxDurationMs = 45_000L,
                    autoVadStop = autoVad,
                    silenceHangoverMs = 900L,
                    noSpeechTimeoutMs = if (isLive) 9_000L else 7_000L,
                    minSpeechMs = 300L,
                )
                when (result.stopReason) {
                    RecordingStopReason.ABORTED -> {
                        WatchStateStore.update { it.copy(isRecording = false, status = "Idle") }
                        if (!WatchStateStore.state.value.conversationMode) {
                            PttForegroundService.stop(this@MainActivity)
                        }
                    }
                    RecordingStopReason.VAD_NO_SPEECH_TIMEOUT -> {
                        val wasLive = WatchStateStore.state.value.conversationMode
                        WatchStateStore.update {
                            it.copy(
                                isRecording = false,
                                conversationMode = false,
                                convArming = false,
                                status = "Idle",
                                lastError = if (wasLive) "Live paused (no speech)" else "No speech heard",
                            )
                        }
                        PttForegroundService.stop(this@MainActivity)
                    }
                    else -> {
                        if (result.framedOpus.isEmpty()) {
                            WatchStateStore.update { it.copy(isRecording = false, status = "Idle") }
                            if (!WatchStateStore.state.value.conversationMode) {
                                PttForegroundService.stop(this@MainActivity)
                            }
                            return@launch
                        }
                        val nextFgsMode = if (WatchStateStore.state.value.conversationMode) {
                            PttForegroundService.MODE_CONVERSATION
                        } else {
                            PttForegroundService.MODE_WORKING
                        }
                        PttForegroundService.extendIfRunning(this@MainActivity, nextFgsMode, resetTurnTimer = true)
                        WatchStateStore.update { it.copy(isRecording = false, status = "Sending") }
                        socketClient.submitVoiceTurn(result.framedOpus)
                    }
                }
            } catch (e: Exception) {
                PttForegroundService.stop(this@MainActivity)
                WatchStateStore.update {
                    it.copy(
                        isRecording = false,
                        conversationMode = false,
                        convArming = false,
                        status = "Idle",
                        lastError = e.message ?: "Audio error",
                    )
                }
            } finally {
                WatchStateStore.refreshComplication(this@MainActivity)
            }
        }
    }

    private fun replayLastResponse() {
        val snap = WatchStateStore.state.value
        val text = snap.lastReply.trim()
        if (text.isEmpty()) return
        audioPipeline.stopPlayback()
        ttsManager.bargeInStop()
        WatchStateStore.update { it.copy(muted = false, lastError = "") }
        PttForegroundService.startFromVisibleActivity(this, PttForegroundService.MODE_PLAYBACK)
        ttsManager.enqueueChunk(
            turnId = "replay-${SystemClock.elapsedRealtime()}",
            turnEpoch = 0L,
            langTag = snap.lastReplyLang.ifBlank { "en-US" },
            text = text,
            isFinal = true,
            isWhisper = true, // Never trigger conversation auto-re-listen from manual replay
        )
    }

    private fun toggleMute() {
        val nextMuted = !WatchStateStore.state.value.muted
        audioPipeline.stopPlayback()
        val cancelled = ttsManager.bargeInStop()
        socketClient.sendTtsCancel(cancelled)
        if (nextMuted) {
            pauseConversationMode("muted", showNote = false)
        }
        WatchStateStore.update { s -> s.copy(muted = nextMuted) }
    }

    private fun launchRemoteInput(label: String) {
        runCatching {
            val remoteInputs = listOf(
                RemoteInput.Builder(REMOTE_INPUT_KEY)
                    .setLabel(label)
                    .build()
            )
            val intent = RemoteInputIntentHelper.createActionRemoteInputIntent()
            RemoteInputIntentHelper.putRemoteInputsExtra(intent, remoteInputs)
            remoteInputLauncher.launch(intent)
        }.onFailure { err ->
            WatchStateStore.update { it.copy(lastError = "Input error: ${err.message}") }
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

    private fun submitSignedTextTurn(text: String) {
        if (!keyStoreManager.isWristLockSecure() || !keyStoreManager.isUnlocked()) {
            WatchStateStore.update { it.copy(lastError = "Unlock watch on wrist first") }
            return
        }
        audioPipeline.stopPlayback()
        val cancelledTid = ttsManager.bargeInStop()
        socketClient.sendTtsCancel(cancelledTid)
        PttForegroundService.startFromVisibleActivity(
            this,
            PttForegroundService.MODE_WORKING,
            resetTurnTimer = true,
        )
        WatchStateStore.update { it.copy(status = "Sending", lastError = "") }
        socketClient.submitTextTurn(text)
    }

    private fun submitSignedDecision(card: ApprovalCardModel, decision: String, reason: String = "") {
        if (decision == "allow" && !card.allowPermitted) return
        if (WatchStateStore.state.value.submittingRequestId == card.requestId) return
        val nowSec = System.currentTimeMillis() / 1000L
        if (decision == "allow" && nowSec > (card.expiresAt - 5L)) {
            WatchStateStore.update { it.copy(pendingCard = null, submittingRequestId = null, status = "Idle", lastError = "Approval timed out") }
            return
        }
        WatchStateStore.update { it.copy(submittingRequestId = card.requestId, lastError = "") }
        socketClient.submitSignedDecision(card = card, decision = decision, reason = reason)
    }

    /**
     * [A7-B6] fix: wait for `startRemoteActivity` `.onSuccess` BEFORE releasing the PreToolUse
     * long-poll with `"ask"` (and pass `reason = "opened_on_phone"` for managed PTY safety!).
     */
    private fun openOnPairedPhone(card: ApprovalCardModel, url: String) {
        if (handoffRequestId == card.requestId || WatchStateStore.state.value.submittingRequestId == card.requestId) return
        handoffRequestId = card.requestId
        val target = url.ifBlank { "https://claude.ai/code" }
        val uri = runCatching { Uri.parse(target) }.getOrNull()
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
                    if (handoffRequestId == card.requestId) handoffRequestId = null
                    if (WatchStateStore.state.value.pendingCard?.requestId != card.requestId) return@addListener
                    runCatching { future.get() }
                        .onSuccess {
                            WatchStateStore.update { it.copy(status = "Reviewing on Phone", phoneHandoffFailed = false, lastError = "") }
                            if (!card.allowPermitted) {
                                submitSignedDecision(card, "ask", "opened_on_phone")
                            }
                        }
                        .onFailure {
                            WatchStateStore.update {
                                it.copy(phoneHandoffFailed = true, lastError = "Phone unreachable — choose action")
                            }
                        }
                },
                ContextCompat.getMainExecutor(this),
            )
        }.onFailure {
            if (handoffRequestId == card.requestId) handoffRequestId = null
            WatchStateStore.update {
                it.copy(phoneHandoffFailed = true, lastError = "Phone unreachable — choose action")
            }
        }
    }

    private fun vibrateTick() {
        runCatching {
            val vm = getSystemService(VibratorManager::class.java)
            vm.defaultVibrator.vibrate(VibrationEffect.createPredefined(VibrationEffect.EFFECT_TICK))
        }
    }

    private fun vibrateHeavyClick() {
        runCatching {
            val vm = getSystemService(VibratorManager::class.java)
            vm.defaultVibrator.vibrate(VibrationEffect.createPredefined(VibrationEffect.EFFECT_HEAVY_CLICK))
        }
    }

    private fun vibrateRefused() {
        runCatching {
            val vm = getSystemService(VibratorManager::class.java)
            vm.defaultVibrator.vibrate(VibrationEffect.createWaveform(longArrayOf(0, 28, 45, 28), -1))
        }
    }

    override fun onDestroy() {
        if (::turnFinishedCb.isInitialized && ttsManager.onTurnPlaybackFinished === turnFinishedCb) {
            ttsManager.onTurnPlaybackFinished = null
        }
        if (::convPauseCb.isInitialized && socketClient.onConversationPauseRequired === convPauseCb) {
            socketClient.onConversationPauseRequired = null
        }
        if (::emptyTranscriptCb.isInitialized && socketClient.onEmptyTranscript === emptyTranscriptCb) {
            socketClient.onEmptyTranscript = null
        }
        if (::serviceStoppedCb.isInitialized && PttForegroundService.onServiceAutoStopped === serviceStoppedCb) {
            PttForegroundService.onServiceAutoStopped = null
        }
        convArmJob?.cancel()
        convArmJob = null
        activeRecordJob?.cancel()
        activeRecordJob = null
        armingProgressState = 0f
        audioPipeline.stopRecording(abort = true)
        PttForegroundService.stop(this)
        WatchStateStore.update { s ->
            s.copy(
                isRecording = false,
                conversationMode = false,
                convArming = false,
                status = if (s.isRecording || s.status == "Listening") "Idle" else s.status,
            )
        }
        WatchStateStore.refreshComplication(applicationContext)
        super.onDestroy()
    }

    companion object {
        private const val REMOTE_INPUT_KEY = "cw_remote_text"
        private val ACTIVE_TURN_STATUSES = setOf("Sending", "Thinking", "Working", "Speaking")
        private val WAITING_TURN_STATUSES = setOf("Sending", "Thinking", "Working")
    }
}

@Composable
private fun CwTimeText(modifier: Modifier = Modifier) {
    TimeText(
        modifier = modifier,
        timeTextStyle = TimeTextDefaults.timeTextStyle(
            color = CwColors.TextTertiary,
            fontSize = 11.sp,
        ).copy(fontWeight = FontWeight.Medium),
    )
}

@Composable
private fun OverlayContainer(
    canDismiss: Boolean,
    onDismiss: () -> Unit,
    content: @Composable () -> Unit,
) {
    BackHandler(enabled = canDismiss, onBack = onDismiss)
    if (canDismiss) {
        val state = rememberSwipeToDismissBoxState()
        SwipeToDismissBox(
            state = state,
            onDismissed = onDismiss,
        ) { isBackground ->
            if (isBackground) {
                Box(modifier = Modifier.fillMaxSize().background(CwColors.Canvas))
            } else {
                content()
            }
        }
    } else {
        content()
    }
}

/**
 * Fixed, non-scrolling 4-band Voice Home designed by the 3-agent Wear OS Designer Panel.
 *
 * Band 1: Session Pill (dot + clean label + mute glyph + chevron -> Sessions)
 * Band 2: Hero ClaudeWatchLogoButton (completely empty flanks!)
 * Band 3: Bezel-hugging Response Text Card (waveform / thinking / tail-anchored response -> Full Reader)
 * Band 4: Bottom Dock ([Live pill | Settings gear])
 */
@Composable
private fun MainVoiceScreen(
    ui: WatchUiState,
    micLevelProvider: () -> Float,
    speakerLevelProvider: () -> Float,
    armingProgress: Float,
    onOpenSessions: () -> Unit,
    onTapOrb: () -> Unit,
    onTapResponseCard: () -> Unit,
    onToggleConversationMode: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    val metrics = rememberWatchMetrics()

    val logoMotion = when {
        ui.isRecording -> LogoMotionState.LISTENING
        ui.status.equals("Speaking", ignoreCase = true) -> LogoMotionState.SPEAKING
        ui.status.equals("Sending", ignoreCase = true) ||
            ui.status.equals("Thinking", ignoreCase = true) ||
            ui.status.equals("Working", ignoreCase = true) -> LogoMotionState.THINKING
        ui.conversationMode && ui.connected -> LogoMotionState.CONV_LIVE
        else -> LogoMotionState.IDLE
    }
    val activeAudioProvider: () -> Float = when (logoMotion) {
        LogoMotionState.LISTENING -> micLevelProvider
        LogoMotionState.SPEAKING -> speakerLevelProvider
        else -> ({ 0f })
    }

    val activeLive = ui.activeLiveSession()
    val dotColor = when {
        !ui.connected -> CwColors.TextTertiary
        ui.startingSessionTitle.isNotBlank() || ui.status.startsWith("Connecting") -> CwColors.WorkingAmber
        else -> CwColors.ConnectedGreen
    }
    val sessionLabel = when {
        !ui.connected -> if (ui.status.startsWith("Connecting") || ui.status.startsWith("Waiting") || ui.status.startsWith("Switching")) {
            "Connecting"
        } else "Offline"
        ui.startingSessionTitle.isNotBlank() -> ui.startingSessionTitle.take(14)
        activeLive != null -> activeLive.title.ifBlank { activeLive.project }.ifBlank {
            if (activeLive.mode == "chat") "Chat" else "Code"
        }
        else -> "Chat"
    }

    val cardBorderColor = when {
        ui.lastError.isNotBlank() -> CwColors.ErrorSoft.copy(alpha = 0.55f)
        ui.isRecording -> CwColors.ListeningCoral.copy(alpha = 0.55f)
        logoMotion == LogoMotionState.SPEAKING || ui.convArming -> CwColors.Terracotta.copy(alpha = 0.55f)
        else -> CwColors.Hairline
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(CwColors.Canvas),
    ) {
        CwTimeText(modifier = Modifier.align(Alignment.TopCenter))

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(top = metrics.topSafeInset, bottom = metrics.bottomSafeChin),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            // Band 1: Clean Top Session Pill
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp),
                modifier = Modifier
                    .height(metrics.pillHeight)
                    .widthIn(max = metrics.pillMaxWidth)
                    .clip(CircleShape)
                    .background(CwColors.Pill)
                    .border(0.75.dp, CwColors.Hairline, CircleShape)
                    .clickable(onClick = onOpenSessions)
                    .padding(horizontal = 9.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(dotColor),
                )
                Text(
                    text = sessionLabel,
                    color = if (ui.connected) CwColors.TextPrimary else CwColors.TextSecondary,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (ui.muted) {
                    SpeakerMutedIcon(color = CwColors.TerracottaHi, size = 9.dp)
                }
                ChevronDownIcon(color = CwColors.TextTertiary, size = 8.dp)
            }

            // Band 2: Hero Claude Watch Medallion (Empty Flanks!)
            ClaudeWatchLogoButton(
                motionState = logoMotion,
                audioLevelProvider = activeAudioProvider,
                connected = ui.connected,
                onClick = onTapOrb,
                size = metrics.orbSize,
                armingProgress = armingProgress,
            )

            // Band 3: Bezel-Hugging Dedicated Response Text Card (tap -> Full Response Reader)
            Box(
                modifier = Modifier
                    .width(metrics.cardWidth)
                    .height(metrics.cardHeight)
                    .clip(RoundedCornerShape(metrics.cardRadius))
                    .background(
                        Brush.verticalGradient(listOf(CwColors.CardTop, CwColors.CardBottom))
                    )
                    .border(0.75.dp, cardBorderColor, RoundedCornerShape(metrics.cardRadius))
                    .clickable(onClick = onTapResponseCard)
                    .padding(horizontal = 11.dp, vertical = 4.dp),
            ) {
                when {
                    ui.isRecording -> {
                        Row(
                            modifier = Modifier.fillMaxSize(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            LiveMicWaveformBars(
                                levelProvider = micLevelProvider,
                                color = CwColors.ListeningCoral,
                            )
                            Column(verticalArrangement = Arrangement.Center) {
                                val title = when {
                                    ui.conversationMode && ui.vadPhase == VadPhase.CALIBRATING -> "Ready…"
                                    ui.conversationMode && ui.vadPhase == VadPhase.WAITING_SPEECH -> "Speak now…"
                                    ui.conversationMode -> "Listening · Live"
                                    else -> "Listening…"
                                }
                                Text(
                                    text = title,
                                    color = CwColors.TextPrimary,
                                    fontSize = 11.5.sp,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = if (ui.conversationMode) "Auto-sends on pause" else "Tap emblem to send",
                                    color = CwColors.TextTertiary,
                                    fontSize = 9.5.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                    ui.convArming -> {
                        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            Text(
                                text = "Listening next…",
                                color = CwColors.TerracottaHi,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }
                    ui.lastError.isNotBlank() -> {
                        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.CenterStart) {
                            Text(
                                text = ui.lastError,
                                color = CwColors.ErrorSoft,
                                fontSize = 11.sp,
                                lineHeight = 14.sp,
                                maxLines = metrics.cardMaxLines,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    logoMotion == LogoMotionState.THINKING -> {
                        Column(
                            modifier = Modifier.fillMaxSize(),
                            verticalArrangement = Arrangement.Center,
                        ) {
                            if (ui.lastTranscript.isNotBlank()) {
                                Text(
                                    text = ui.lastTranscript,
                                    color = CwColors.TextSecondary,
                                    fontSize = 10.sp,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Text(
                                text = ui.liveToolWhisper.ifBlank { "${ui.status}…" },
                                color = CwColors.WorkingAmber,
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    ui.lastReply.isNotBlank() -> {
                        // Tail-anchored preview while speaking so live streaming stays legible
                        val displayReply = if (logoMotion == LogoMotionState.SPEAKING && ui.lastReply.length > 96) {
                            "…" + ui.lastReply.takeLast(92).trimStart()
                        } else {
                            ui.lastReply
                        }
                        Box(modifier = Modifier.fillMaxSize()) {
                            Text(
                                text = displayReply,
                                color = CwColors.TextPrimary,
                                fontSize = 11.5.sp,
                                lineHeight = 14.5.sp,
                                maxLines = metrics.cardMaxLines,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier
                                    .align(Alignment.CenterStart)
                                    .padding(end = 10.dp),
                            )
                            ChevronRightIcon(
                                color = CwColors.TextTertiary,
                                size = 9.dp,
                                modifier = Modifier.align(Alignment.CenterEnd),
                            )
                        }
                    }
                    else -> {
                        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            Text(
                                text = when {
                                    !ui.connected -> "Connecting to PC…"
                                    ui.conversationMode -> "Live mode ready"
                                    else -> "Tap emblem to speak"
                                },
                                color = CwColors.TextTertiary,
                                fontSize = 11.sp,
                                textAlign = TextAlign.Center,
                                maxLines = 2,
                            )
                        }
                    }
                }
            }

            // Band 4: Bottom Dock ([Live Pill | Settings Gear])
            Row(
                modifier = Modifier
                    .width(metrics.dockWidth)
                    .height(metrics.dockHeight),
                horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val liveBg = if (ui.conversationMode) CwColors.Terracotta else CwColors.Pill
                val liveBorder = if (ui.conversationMode) CwColors.TerracottaHi else CwColors.Hairline
                val liveFg = if (ui.conversationMode) Color(0xFF140C09) else CwColors.TextPrimary

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally),
                    modifier = Modifier
                        .weight(1f)
                        .height(metrics.dockHeight)
                        .clip(CircleShape)
                        .background(liveBg)
                        .border(0.75.dp, liveBorder, CircleShape)
                        .clickable(onClick = onToggleConversationMode)
                        .padding(horizontal = 10.dp),
                ) {
                    WaveformIcon(color = liveFg, size = 12.dp)
                    Text(
                        text = if (ui.conversationMode) "Live" else "Live",
                        color = liveFg,
                        fontSize = 11.sp,
                        fontWeight = if (ui.conversationMode) FontWeight.Bold else FontWeight.Medium,
                        maxLines = 1,
                    )
                }

                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(metrics.dockHeight)
                        .clip(CircleShape)
                        .background(CwColors.Pill)
                        .border(0.75.dp, CwColors.Hairline, CircleShape)
                        .clickable(onClick = onOpenSettings),
                ) {
                    GearIcon(color = CwColors.TextSecondary, size = 13.dp)
                }
            }
        }
    }
}

/**
 * Full Response Reader with Wear OS rotating-bezel / RSB `rotaryScrollable`, `PositionIndicator`,
 * `TimeText.scrollAway`, YOU/CLAUDE cards, and Replay + Reply actions.
 */
@Composable
private fun ResponseReaderScreen(
    ui: WatchUiState,
    onReplay: () -> Unit,
    onReply: () -> Unit,
    onClear: () -> Unit,
) {
    val scrollState = rememberScrollState()
    val focusRequester = remember { FocusRequester() }

    LaunchedEffect(Unit) {
        focusRequester.requestFocus()
    }

    Scaffold(
        timeText = { CwTimeText(modifier = Modifier.scrollAway(scrollState)) },
        positionIndicator = { PositionIndicator(scrollState = scrollState) },
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(CwColors.Canvas)
                .rotaryScrollable(
                    behavior = RotaryScrollableDefaults.behavior(scrollState),
                    focusRequester = focusRequester,
                )
                .verticalScroll(scrollState)
                .padding(horizontal = 16.dp, vertical = 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "RESPONSE",
                color = CwColors.Terracotta,
                fontSize = 9.5.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.1.sp,
            )

            if (ui.lastTranscript.isNotBlank()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(CwColors.CardSubtle)
                        .border(0.75.dp, CwColors.Hairline, RoundedCornerShape(12.dp))
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = "YOU",
                        color = CwColors.TextTertiary,
                        fontSize = 8.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        letterSpacing = 0.8.sp,
                    )
                    Text(
                        text = ui.lastTranscript,
                        color = CwColors.TextSecondary,
                        fontSize = 11.5.sp,
                        lineHeight = 15.sp,
                    )
                }
            }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(Brush.verticalGradient(listOf(CwColors.CardTop, CwColors.CardBottom)))
                    .border(0.75.dp, CwColors.Hairline, RoundedCornerShape(14.dp))
                    .padding(horizontal = 11.dp, vertical = 9.dp),
                verticalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                Text(
                    text = "CLAUDE",
                    color = CwColors.TerracottaHi,
                    fontSize = 8.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.8.sp,
                )
                Text(
                    text = ui.lastReply.ifBlank { "No response yet." },
                    color = CwColors.TextPrimary,
                    fontSize = 13.sp,
                    lineHeight = 18.sp,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterHorizontally),
                    modifier = Modifier
                        .weight(1f)
                        .height(34.dp)
                        .clip(CircleShape)
                        .background(CwColors.Pill)
                        .border(0.75.dp, CwColors.Hairline, CircleShape)
                        .clickable(onClick = onReplay),
                ) {
                    PlayIcon(color = CwColors.TextPrimary, size = 10.dp)
                    Text("Replay", color = CwColors.TextPrimary, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterHorizontally),
                    modifier = Modifier
                        .weight(1f)
                        .height(34.dp)
                        .clip(CircleShape)
                        .background(CwColors.Terracotta)
                        .clickable(onClick = onReply),
                ) {
                    MicIcon(color = Color(0xFF140C09), size = 11.dp)
                    Text("Reply", color = Color(0xFF140C09), fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
            }

            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .height(30.dp)
                    .clip(CircleShape)
                    .background(CwColors.CardSubtle)
                    .border(0.75.dp, CwColors.Hairline, CircleShape)
                    .clickable(onClick = onClear)
                    .padding(horizontal = 18.dp),
            ) {
                Text(
                    text = "Clear",
                    color = CwColors.TextSecondary,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.Medium,
                )
            }

            Spacer(Modifier.height(14.dp))
        }
    }
}

@Composable
private fun SettingsScreen(
    ui: WatchUiState,
    onToggleMute: () -> Unit,
    onTestSound: () -> Unit,
    onOptInRemoteText: () -> Unit,
    onReconnect: () -> Unit,
    onOpenPair: () -> Unit,
) {
    val listState = rememberScalingLazyListState()
    Scaffold(
        timeText = { CwTimeText(modifier = Modifier.scrollAway(listState)) },
        positionIndicator = { PositionIndicator(scalingLazyListState = listState) },
    ) {
        ScalingLazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxSize()
                .background(CwColors.Canvas),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 26.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            item {
                Text(
                    text = "SETTINGS",
                    color = CwColors.Terracotta,
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.1.sp,
                )
            }
            item {
                val linkLabel = if (ui.connected) {
                    ui.activeEndpointLabel.ifBlank { "Connected" }
                } else {
                    ui.status.ifBlank { "Offline" }
                }
                Chip(
                    onClick = onReconnect,
                    label = { Text(linkLabel, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    secondaryLabel = { Text(if (ui.connected) "Tap to refresh link" else "Tap to reconnect", fontSize = 9.5.sp, color = CwColors.TextSecondary) },
                    colors = ChipDefaults.primaryChipColors(
                        backgroundColor = CwColors.CardTop,
                        contentColor = if (ui.connected) CwColors.ConnectedGreen else CwColors.WorkingAmber,
                    ),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            item {
                Chip(
                    onClick = onToggleMute,
                    label = { Text("Watch Speaker", fontSize = 11.sp, fontWeight = FontWeight.Medium) },
                    secondaryLabel = { Text(if (ui.muted) "Muted" else "On", fontSize = 9.5.sp, color = if (ui.muted) CwColors.ErrorSoft else CwColors.ConnectedGreen) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.CardTop, contentColor = CwColors.TextPrimary),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            item {
                Chip(
                    onClick = onOptInRemoteText,
                    label = { Text("Type / Dictate", fontSize = 11.sp, fontWeight = FontWeight.Medium) },
                    secondaryLabel = { Text("Cloud keyboard input", fontSize = 9.5.sp, color = CwColors.TextSecondary) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.CardTop, contentColor = CwColors.TextPrimary),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            item {
                Chip(
                    onClick = onTestSound,
                    label = { Text("Test Sound", fontSize = 11.sp, fontWeight = FontWeight.Medium) },
                    secondaryLabel = { Text("Play chime + voice check", fontSize = 9.5.sp, color = CwColors.TextSecondary) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.CardTop, contentColor = CwColors.TerracottaHi),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            item {
                Chip(
                    onClick = onOpenPair,
                    label = { Text("Pair / Switch PC", fontSize = 11.sp, fontWeight = FontWeight.Medium) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.Pill, contentColor = CwColors.TextSecondary),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth().height(38.dp),
                )
            }
            item {
                Text(
                    text = "v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE})",
                    color = CwColors.TextTertiary,
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(top = 2.dp),
                )
            }
        }
    }
}

private data class DeletePromptTarget(
    val targetId: String,
    val title: String,
    val isLive: Boolean,
    val isProtected: Boolean,
    val protectedReason: String = "",
)

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun SessionRowPill(
    backgroundColor: Color,
    borderColor: Color,
    enabled: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(50)
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .alpha(if (enabled) 1f else 0.55f)
            .clip(shape)
            .background(backgroundColor, shape)
            .border(BorderStroke(0.75.dp, borderColor), shape)
            .combinedClickable(
                enabled = enabled,
                role = Role.Button,
                onLongClickLabel = "Delete session",
                onClick = onClick,
                onLongClick = onLongClick,
            )
            .padding(horizontal = 14.dp, vertical = 7.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        content()
    }
}

@Composable
private fun SessionsScreen(
    ui: WatchUiState,
    onNewChat: () -> Unit,
    onSelectLive: (LiveSessionInfo) -> Unit,
    onResumeHistory: (HistorySessionInfo) -> Unit,
    onConfirmDelete: (String) -> Unit,
    onHapticConfirm: () -> Unit,
    onHapticRefused: () -> Unit,
    onRefresh: () -> Unit,
) {
    val listState = rememberScalingLazyListState()
    var deletePrompt by remember { mutableStateOf<DeletePromptTarget?>(null) }

    Scaffold(
        timeText = { CwTimeText(modifier = Modifier.scrollAway(listState)) },
        positionIndicator = { PositionIndicator(scalingLazyListState = listState) },
    ) {
        ScalingLazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxSize()
                .background(CwColors.Canvas),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 26.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            item(key = "hdr:title") {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(
                        text = "SESSIONS",
                        fontSize = 9.5.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.1.sp,
                        color = CwColors.Terracotta,
                    )
                    Text(
                        text = "Hold session to trash",
                        fontSize = 8.5.sp,
                        color = CwColors.TextTertiary,
                    )
                }
            }
            if (ui.lastError.isNotBlank()) {
                item(key = "hdr:error") {
                    Text(
                        text = ui.lastError,
                        fontSize = 9.5.sp,
                        color = CwColors.ErrorSoft,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                }
            }
            item(key = "act:new_chat") {
                Chip(
                    onClick = onNewChat,
                    label = { Text("+ New Chat", fontSize = 11.sp, fontWeight = FontWeight.Bold) },
                    colors = ChipDefaults.primaryChipColors(
                        backgroundColor = CwColors.Terracotta,
                        contentColor = Color(0xFF140C09),
                    ),
                    modifier = Modifier.fillMaxWidth().height(36.dp),
                )
            }
            if (ui.liveSessions.isNotEmpty()) {
                item(key = "hdr:live") {
                    Text(
                        text = "LIVE ON PC",
                        fontSize = 8.5.sp,
                        letterSpacing = 0.8.sp,
                        color = CwColors.TextTertiary,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                for (live in ui.liveSessions) {
                    val isActive = live.sessionId == ui.activeSessionId()
                    val isDeleting = ui.deletingSessionId == live.sessionId
                    item(key = "live:${live.sessionId}") {
                        SessionRowPill(
                            backgroundColor = if (isActive) CwColors.PillActive else CwColors.CardTop,
                            borderColor = if (isActive) CwColors.Terracotta.copy(alpha = 0.6f) else CwColors.Hairline,
                            enabled = !isDeleting,
                            onClick = { onSelectLive(live) },
                            onLongClick = {
                                if (ui.deletingSessionId.isNotBlank()) return@SessionRowPill
                                val label = live.title.ifBlank { live.project }
                                if (!live.isBg) {
                                    onHapticRefused()
                                    deletePrompt = DeletePromptTarget(
                                        targetId = live.sessionId,
                                        title = label,
                                        isLive = true,
                                        isProtected = true,
                                        protectedReason = "Active on PC — close terminal first",
                                    )
                                } else {
                                    onHapticConfirm()
                                    deletePrompt = DeletePromptTarget(
                                        targetId = live.sessionId,
                                        title = label,
                                        isLive = true,
                                        isProtected = false,
                                    )
                                }
                            },
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                val badge = if (live.mode == "chat") "Chat" else "Code · ${live.project}"
                                val activeTag = if (isActive) " · Active" else ""
                                val pcTag = if (!live.isBg) " · On PC" else ""
                                Text(
                                    text = "● $badge$activeTag$pcTag",
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = if (isActive) CwColors.ConnectedGreen else CwColors.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = if (isDeleting) "Moving to trash…" else live.title.ifBlank { live.project },
                                    fontSize = 9.5.sp,
                                    color = if (isDeleting) CwColors.ErrorSoft else CwColors.TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
            if (ui.historySessions.isNotEmpty()) {
                item(key = "hdr:hist") {
                    Text(
                        text = "RECENT (RESUME)",
                        fontSize = 8.5.sp,
                        letterSpacing = 0.8.sp,
                        color = CwColors.TextTertiary,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                for (hist in ui.historySessions) {
                    val isDeleting = ui.deletingSessionId == hist.claudeSessionId
                    item(key = "hist:${hist.claudeSessionId}") {
                        SessionRowPill(
                            backgroundColor = CwColors.CardSubtle,
                            borderColor = CwColors.Hairline,
                            enabled = !isDeleting,
                            onClick = { onResumeHistory(hist) },
                            onLongClick = {
                                if (ui.deletingSessionId.isNotBlank()) return@SessionRowPill
                                if (hist.isOpenElsewhere) {
                                    onHapticRefused()
                                    deletePrompt = DeletePromptTarget(
                                        targetId = hist.claudeSessionId,
                                        title = hist.title,
                                        isLive = false,
                                        isProtected = true,
                                        protectedReason = "Active on PC — close terminal first",
                                    )
                                } else {
                                    onHapticConfirm()
                                    deletePrompt = DeletePromptTarget(
                                        targetId = hist.claudeSessionId,
                                        title = hist.title,
                                        isLive = false,
                                        isProtected = false,
                                    )
                                }
                            },
                        ) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                val modeTag = if (hist.mode == "chat") "Chat" else hist.project
                                val forkTag = if (hist.isOpenElsewhere) " · Fork" else ""
                                Text(
                                    text = "$modeTag · ${hist.ageLabel}$forkTag",
                                    fontSize = 10.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = CwColors.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = if (isDeleting) "Moving to trash…" else hist.title,
                                    fontSize = 9.5.sp,
                                    color = if (isDeleting) CwColors.ErrorSoft else CwColors.TextSecondary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
            item(key = "act:refresh") {
                Chip(
                    onClick = onRefresh,
                    label = { Text("Refresh List", fontSize = 10.5.sp, color = CwColors.TextSecondary) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.Pill, contentColor = CwColors.TextSecondary),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth().height(34.dp),
                )
            }
        }
    }

    Dialog(
        showDialog = deletePrompt != null,
        onDismissRequest = { deletePrompt = null },
    ) {
        val target = deletePrompt
        if (target != null) {
            var trashReady by remember(target.targetId) { mutableStateOf(false) }
            LaunchedEffect(target.targetId) {
                if (!target.isProtected) {
                    delay(300L)
                    trashReady = true
                }
            }
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(CwColors.Canvas)
                    .padding(horizontal = 14.dp, vertical = 22.dp),
                contentAlignment = Alignment.Center,
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (target.isProtected) {
                        Text(
                            text = "PROTECTED",
                            fontSize = 9.5.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 1.sp,
                            color = CwColors.WorkingAmber,
                        )
                        Text(
                            text = target.title,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = CwColors.TextPrimary,
                            textAlign = TextAlign.Center,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = target.protectedReason,
                            fontSize = 9.5.sp,
                            color = CwColors.TextSecondary,
                            textAlign = TextAlign.Center,
                            maxLines = 2,
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Button(
                            onClick = { deletePrompt = null },
                            shape = RoundedCornerShape(50),
                            colors = ButtonDefaults.buttonColors(
                                backgroundColor = CwColors.Pill,
                                contentColor = CwColors.TextPrimary,
                            ),
                            modifier = Modifier
                                .width(88.dp)
                                .height(38.dp)
                                .border(0.75.dp, CwColors.Hairline, RoundedCornerShape(50)),
                        ) {
                            Text("OK", fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                        }
                    } else {
                        Text(
                            text = "MOVE TO TRASH?",
                            fontSize = 9.5.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 1.sp,
                            color = CwColors.ErrorSoft,
                        )
                        Text(
                            text = target.title,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = CwColors.TextPrimary,
                            textAlign = TextAlign.Center,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = if (target.isLive) "Stops session · Recoverable on PC" else "Recoverable on PC",
                            fontSize = 9.sp,
                            color = CwColors.TextTertiary,
                            textAlign = TextAlign.Center,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth().height(40.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Button(
                                onClick = { deletePrompt = null },
                                shape = RoundedCornerShape(50),
                                colors = ButtonDefaults.buttonColors(
                                    backgroundColor = CwColors.Pill,
                                    contentColor = CwColors.TextPrimary,
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(40.dp)
                                    .border(0.75.dp, CwColors.Hairline, RoundedCornerShape(50)),
                            ) {
                                Text("Cancel", fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
                            }
                            Button(
                                onClick = {
                                    if (trashReady) {
                                        val confirmedId = target.targetId
                                        deletePrompt = null
                                        onConfirmDelete(confirmedId)
                                    }
                                },
                                enabled = trashReady,
                                shape = RoundedCornerShape(50),
                                colors = ButtonDefaults.buttonColors(
                                    backgroundColor = CwColors.DangerBg,
                                    contentColor = CwColors.TextPrimary,
                                    disabledBackgroundColor = CwColors.DangerBg.copy(alpha = 0.45f),
                                    disabledContentColor = CwColors.TextSecondary,
                                ),
                                modifier = Modifier.weight(1f).height(40.dp),
                            ) {
                                Text("Trash", fontSize = 10.5.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PairingEntryScreen(
    initialEndpoint: String,
    initialGateKey: String,
    errorText: String,
    onStartPair: (String, String, String) -> Unit,
    onBack: () -> Unit,
    canGoBack: Boolean,
) {
    var endpoint by remember { mutableStateOf(initialEndpoint) }
    var gateKey by remember { mutableStateOf(initialGateKey) }
    var code by remember { mutableStateOf("") }

    val prefilledRelay = initialEndpoint.contains("/r/") && initialGateKey.isNotBlank()

    ScalingLazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(CwColors.Canvas)
            .padding(horizontal = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        item { Text("PAIR PC", fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp, color = CwColors.Terracotta) }
        if (prefilledRelay) {
            item { Text("Relay Pre-Filled ✓", fontSize = 10.sp, color = CwColors.ConnectedGreen, fontWeight = FontWeight.SemiBold) }
        }
        item { Text("6-Digit Pair Code", fontSize = 10.sp, color = CwColors.TextSecondary) }
        item {
            CompactWatchField(
                value = code,
                onValueChange = { code = it.filter(Char::isDigit).take(6) },
                numeric = true,
            )
        }
        if (errorText.isNotBlank()) {
            item { Text(errorText, fontSize = 10.sp, color = CwColors.ErrorSoft, textAlign = TextAlign.Center) }
        }
        item {
            Chip(
                onClick = { onStartPair(endpoint, gateKey, code) },
                label = { Text("Connect & Verify", fontSize = 11.sp, fontWeight = FontWeight.Bold) },
                colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.Terracotta, contentColor = Color(0xFF140C09)),
                modifier = Modifier.fillMaxWidth().height(36.dp),
            )
        }
        item { Text("Relay URL or LAN IP:Port", fontSize = 9.5.sp, color = CwColors.TextTertiary) }
        item { CompactWatchField(value = endpoint, onValueChange = { endpoint = it }) }
        item { Text("Relay Gate Key (Blank=LAN)", fontSize = 9.5.sp, color = CwColors.TextTertiary) }
        item { CompactWatchField(value = gateKey, onValueChange = { gateKey = it }) }
        if (canGoBack) {
            item {
                Chip(
                    onClick = onBack,
                    label = { Text("Cancel", fontSize = 10.5.sp) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.Pill, contentColor = CwColors.TextSecondary),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth().height(34.dp),
                )
            }
        }
    }
}

@Composable
private fun CompactWatchField(
    value: String,
    onValueChange: (String) -> Unit,
    numeric: Boolean = false,
) {
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        singleLine = true,
        keyboardOptions = KeyboardOptions(
            keyboardType = if (numeric) KeyboardType.Number else KeyboardType.Uri,
        ),
        textStyle = TextStyle(color = CwColors.TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace),
        cursorBrush = SolidColor(CwColors.Terracotta),
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(CwColors.CardTop)
            .border(0.75.dp, CwColors.Hairline, RoundedCornerShape(10.dp))
            .padding(horizontal = 9.dp, vertical = 7.dp),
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
            .background(CwColors.Canvas)
            .padding(horizontal = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        item {
            Text(
                text = if (pending.replacingExisting) "REPLACE PC?" else "VERIFY SAS",
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 0.8.sp,
                color = CwColors.WorkingAmber,
            )
        }
        item {
            Text(
                text = sasFormatted,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                color = CwColors.ConnectedGreen,
            )
        }
        item {
            Text(
                text = "Link: ${pending.tlsFp80}",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                color = CwColors.TextPrimary,
                textAlign = TextAlign.Center,
            )
        }
        item {
            Text(
                text = "Host: ${pending.hostFp80}",
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                color = CwColors.TextSecondary,
                textAlign = TextAlign.Center,
            )
        }
        if (pending.awaitingHostConfirm) {
            item {
                Text(
                    text = "Confirm [y] on PC…",
                    fontSize = 11.sp,
                    color = CwColors.TerracottaHi,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = onCancel,
                    colors = ButtonDefaults.buttonColors(backgroundColor = CwColors.DangerBg),
                    modifier = Modifier.weight(1f).height(38.dp),
                ) { Text("No", fontSize = 11.sp) }
                Button(
                    onClick = onConfirm,
                    enabled = !pending.awaitingHostConfirm,
                    colors = ButtonDefaults.buttonColors(backgroundColor = CwColors.AllowBg),
                    modifier = Modifier.weight(1f).height(38.dp),
                ) { Text(if (pending.awaitingHostConfirm) "…" else "Confirm", fontSize = 11.sp) }
            }
        }
    }
}

@Composable
private fun ApprovalCardScreen(
    card: ApprovalCardModel,
    isSubmitting: Boolean,
    isOpeningOnPhone: Boolean,
    phoneHandoffFailed: Boolean,
    errorText: String,
    onDecision: (String, String) -> Unit,
    onSayInstead: () -> Unit,
    onOpenOnPhone: (String) -> Unit,
    onExpired: (String) -> Unit,
) {
    val firstSeenElapsedMs = remember(card.requestId) { SystemClock.elapsedRealtime() }
    val guardMs = card.tapGuardMs.coerceAtLeast(1500L)
    var nowElapsedMs by remember(card.requestId) { mutableLongStateOf(firstSeenElapsedMs) }
    var nowWallSec by remember(card.requestId) { mutableLongStateOf(System.currentTimeMillis() / 1000L) }

    LaunchedEffect(card.requestId, card.expiresAt) {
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
            .background(CwColors.Canvas)
            .padding(horizontal = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        item {
            val header = if (card.allowPermitted) {
                val ow = if (card.isOverwrite) " OVERWRITE" else ""
                "TIER 1$ow · ${card.toolName} (${secsLeft}s)"
            } else {
                "TIER 2 · REVIEW ON PHONE"
            }
            Text(
                text = header,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                color = if (card.allowPermitted) CwColors.WorkingAmber else CwColors.ListeningCoral,
            )
        }
        item {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(CwColors.CardTop)
                    .border(0.75.dp, CwColors.Hairline, RoundedCornerShape(12.dp))
                    .padding(horizontal = 9.dp, vertical = 7.dp),
            ) {
                Text(
                    text = card.relativePath.ifBlank { "${card.toolName}: ${card.reason}" },
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = CwColors.TextPrimary,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
        if (errorText.isNotBlank()) {
            item { Text(errorText, fontSize = 10.sp, color = CwColors.ErrorSoft, textAlign = TextAlign.Center) }
        }
        if (card.allowPermitted) {
            item {
                Text(
                    text = "+${card.addedLines}/-${card.removedLines} · #${card.argsSha256Short}",
                    fontSize = 10.sp,
                    color = CwColors.TextSecondary,
                )
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { onDecision("deny", "Denied on Galaxy Watch") },
                        enabled = !isSubmitting,
                        colors = ButtonDefaults.buttonColors(backgroundColor = CwColors.DangerBg),
                        modifier = Modifier.weight(1f).height(40.dp),
                    ) { Text("Deny", fontSize = 11.sp) }

                    Button(
                        onClick = { onDecision("allow", "") },
                        enabled = !isSubmitting && tapGuardPassed && secsLeft > 0L,
                        colors = ButtonDefaults.buttonColors(backgroundColor = CwColors.AllowBg),
                        modifier = Modifier.weight(1f).height(40.dp),
                    ) { Text(if (isSubmitting) "…" else if (tapGuardPassed) "Allow" else "Wait", fontSize = 11.sp) }
                }
            }
            if (card.supportsDeskEscape) {
                item {
                    Chip(
                        onClick = { onDecision("ask", "Answer at Desk") },
                        enabled = !isSubmitting,
                        label = { Text("Answer at Desk", fontSize = 10.sp) },
                        colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.Pill, contentColor = CwColors.TextSecondary),
                        border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                        modifier = Modifier.fillMaxWidth().height(32.dp),
                    )
                }
            }
        } else {
            if (!phoneHandoffFailed) {
                item {
                    Chip(
                        onClick = { onOpenOnPhone(card.remoteUrl) },
                        enabled = !isSubmitting && !isOpeningOnPhone,
                        label = { Text(if (isOpeningOnPhone) "Opening…" else "Open on Phone", fontSize = 11.sp, fontWeight = FontWeight.Bold) },
                        colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.Terracotta, contentColor = Color(0xFF140C09)),
                        modifier = Modifier.fillMaxWidth().height(36.dp),
                    )
                }
            }
            item {
                Chip(
                    onClick = {
                        onDecision(
                            "deny",
                            "Deferred from Watch: note shell/Tier-2 step in checklist, continue safe read-only or Tier-1 work, and re-request at desk.",
                        )
                    },
                    enabled = !isSubmitting,
                    label = { Text("Skip & Keep Coding", fontSize = 10.sp) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.CardTop, contentColor = CwColors.TextPrimary),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth().height(34.dp),
                )
            }
            item {
                Chip(
                    onClick = onSayInstead,
                    enabled = !isSubmitting,
                    label = { Text("Say Instead", fontSize = 10.sp) },
                    colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.CardTop, contentColor = CwColors.TextPrimary),
                    border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                    modifier = Modifier.fillMaxWidth().height(34.dp),
                )
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                    Chip(
                        onClick = { onDecision("hold", "Parked for desk/phone") },
                        enabled = !isSubmitting,
                        label = { Text("Hold", fontSize = 10.sp) },
                        colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.Pill, contentColor = CwColors.TextSecondary),
                        border = ChipDefaults.chipBorder(BorderStroke(0.75.dp, CwColors.Hairline)),
                        modifier = Modifier.weight(1f).height(34.dp),
                    )
                    Chip(
                        onClick = { onDecision("deny", "Denied from Galaxy Watch") },
                        enabled = !isSubmitting,
                        label = { Text("Deny", fontSize = 10.sp) },
                        colors = ChipDefaults.primaryChipColors(backgroundColor = CwColors.DangerBg, contentColor = CwColors.TextPrimary),
                        modifier = Modifier.weight(1f).height(34.dp),
                    )
                }
            }
        }
        item { Spacer(Modifier.height(6.dp)) }
    }
}
