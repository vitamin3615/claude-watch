package com.claudewatch.wear

import android.content.ComponentName
import android.content.Context
import androidx.wear.watchface.complications.datasource.ComplicationDataSourceUpdateRequester
import com.claudewatch.shared.ApprovalCardModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

data class PendingPairingConfirmation(
    val lanUrl: String,
    val tailscaleUrl: String,
    val tlsSha256: String,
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

data class WatchUiState(
    val paired: Boolean = false,
    val connected: Boolean = false,
    val activeEndpointLabel: String = "",
    val status: String = "Idle",
    val mode: String = "code", // "code" | "chat"
    val muted: Boolean = false,
    val isRecording: Boolean = false,
    val sessionIdsByMode: Map<String, String> = emptyMap(),
    val lastTranscript: String = "",
    val lastReply: String = "Tap Speak to talk to Claude",
    val pendingCard: ApprovalCardModel? = null,
    val submittingRequestId: String? = null,
    val pendingPairing: PendingPairingConfirmation? = null,
    val lastError: String = "",
) {
    fun activeSessionId(): String = sessionIdsByMode[mode] ?: ""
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
            s.status.equals("Thinking", ignoreCase = true) || s.status.equals("Working", ignoreCase = true) -> "Work"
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
