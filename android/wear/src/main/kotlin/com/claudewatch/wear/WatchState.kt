package com.claudewatch.wear

import android.content.ComponentName
import android.content.Context
import androidx.wear.watchface.complications.datasource.ComplicationDataSourceUpdateRequester
import com.claudewatch.shared.ApprovalCardModel
import com.claudewatch.shared.HistorySessionInfo
import com.claudewatch.shared.LiveSessionInfo
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

data class PendingPairingConfirmation(
    val lanUrl: String,
    val relayUrl: String,
    val relayGateSecret: String,
    val isRelayPairing: Boolean,
    val tlsSha256: String,
    val lanTlsSha256: String,
    val tlsFp80: String,
    val hostPubSpkiB64: String,
    val hostFp80: String,
    val challengeNonceB64: String,
    val sasCode: String,
    val stagingAlias: String,
    val watchPubSpkiB64: String,
    val replacingExisting: Boolean,
    val requireHostConfirm: Boolean = true,
    val awaitingHostConfirm: Boolean = false,
)

data class SessionConversation(
    val transcript: String = "",
    val reply: String = "",
    val replyTurnId: String = "",
    val replyLang: String = "en-US",
)

data class WatchUiState(
    val paired: Boolean = false,
    val connected: Boolean = false,
    val e2eeActive: Boolean = false,
    val activeEndpointLabel: String = "",
    val status: String = "Idle",
    val mode: String = "chat", // "code" | "chat"
    val muted: Boolean = false,
    val isRecording: Boolean = false,
    val conversationMode: Boolean = false,
    val convArming: Boolean = false,
    val vadPhase: VadPhase = VadPhase.IDLE,
    val activeSessionId: String = "",
    val liveSessions: List<LiveSessionInfo> = emptyList(),
    val historySessions: List<HistorySessionInfo> = emptyList(),
    val lastSessionsRev: Long = 0L,
    val startingSessionTitle: String = "",
    val deletingSessionId: String = "",
    val sessionIdsByMode: Map<String, String> = emptyMap(),
    val sessionConversations: Map<String, SessionConversation> = emptyMap(),
    val clearedHostSnapshots: Map<String, Set<Pair<String, String>>> = emptyMap(),
    val lastTranscript: String = "",
    val lastReply: String = "",
    val lastReplyTurnId: String = "",
    val lastReplyLang: String = "en-US",
    val liveToolWhisper: String = "",
    val pendingCard: ApprovalCardModel? = null,
    val submittingRequestId: String? = null,
    val pendingSteerRequestId: String? = null,
    val phoneHandoffFailed: Boolean = false,
    val pendingPairing: PendingPairingConfirmation? = null,
    val lastError: String = "",
) {
    fun activeLiveSession(): LiveSessionInfo? {
        if (activeSessionId.isNotBlank()) {
            liveSessions.firstOrNull { it.sessionId == activeSessionId }?.let { return it }
        }
        return liveSessions.firstOrNull { it.mode == mode } ?: liveSessions.firstOrNull()
    }

    fun activeSessionId(): String = activeLiveSession()?.sessionId ?: (sessionIdsByMode[mode] ?: "")

    fun activeMode(): String = activeLiveSession()?.mode ?: mode
}

object WatchStateStore {
    private val _state = MutableStateFlow(WatchUiState())
    val state: StateFlow<WatchUiState> = _state

    fun update(transform: (WatchUiState) -> WatchUiState) {
        _state.update(transform)
    }

    fun complicationShortLabel(): String {
        val s = _state.value
        return when {
            s.pendingCard != null -> "Appr!"
            s.isRecording -> "Listen"
            s.status.equals("Sending", ignoreCase = true) -> "Send"
            s.status.equals("Speaking", ignoreCase = true) -> "Speak"
            s.status.equals("Thinking", ignoreCase = true) || s.status.equals("Working", ignoreCase = true) -> "Work"
            s.conversationMode && s.connected -> "Live"
            s.connected -> "Ready"
            else -> "Idle"
        }
    }

    fun refreshComplication(context: Context) {
        runCatching {
            val requester = ComplicationDataSourceUpdateRequester.create(
                context,
                ComponentName(context, WatchComplicationService::class.java),
            )
            requester.requestUpdateAll()
        }
    }
}
