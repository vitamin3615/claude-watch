package com.claudewatch.wear

import android.app.ActivityOptions
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.wear.ongoing.OngoingActivity
import androidx.wear.ongoing.Status

/**
 * Wear OS 5/6 (`targetSdk=35`) active-turn & Hands-Free Conversation Foreground Service
 * with Wear OS `OngoingActivity`.
 *
 * v0.3.4 hardened:
 * - Strictly satisfies Android 12-15 `startForegroundService()` -> `startForeground()` contract
 *   even if `FOREGROUND_SERVICE_TYPE_MICROPHONE` fails from background (falls back to `MEDIA_PLAYBACK`
 *   before stopping, completely eliminating `ForegroundServiceDidNotStartInTimeException`!).
 * - Avoids redundant `startForegroundService()` / `startForeground()` re-entry when already in foreground
 *   with the required FGS type (prevents background Live-mode FGS kills on Galaxy Watch screen-off).
 * - Auto-stop checks `isRecording() || isPlaying() || isSpeaking()` before tearing down.
 */
class PttForegroundService : Service() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private var inForeground: Boolean = false
    private var workingSinceElapsedMs: Long = 0L

    private val idleStopRunnable = object : Runnable {
        override fun run() {
            val audio = WatchAudioPipeline.getInstance(applicationContext)
            val tts = WatchTtsManager.getInstance(applicationContext)
            if (audio.isRecording() || audio.isPlaying() || tts.isSpeaking()) {
                mainHandler.postDelayed(this, 30_000L)
                return
            }
            val ui = WatchStateStore.state.value
            val isWaitingForAgent = ui.status in WORKING_WAIT_STATUSES || ui.pendingCard != null
            if (isWaitingForAgent) {
                val nowElapsed = SystemClock.elapsedRealtime()
                if (workingSinceElapsedMs == 0L) {
                    workingSinceElapsedMs = nowElapsed
                }
                val elapsed = nowElapsed - workingSinceElapsedMs
                if (elapsed < MAX_WORKING_WAIT_MS) {
                    val nextDelay = minOf(30_000L, (MAX_WORKING_WAIT_MS - elapsed).coerceAtLeast(1_000L))
                    mainHandler.postDelayed(this, nextDelay)
                    return
                }
            }
            workingSinceElapsedMs = 0L
            isRunning = false
            isMicTypeActive = false
            onServiceAutoStopped?.invoke()
            stopSelf()
        }
    }

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Claude Watch Active Turn", NotificationManager.IMPORTANCE_LOW)
        )
    }

    private fun buildTouchPendingIntent(): PendingIntent {
        val launchIntent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return runCatching {
                val opts = ActivityOptions.makeBasic()
                    .setPendingIntentCreatorBackgroundActivityStartMode(
                        ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED
                    )
                    .toBundle()
                PendingIntent.getActivity(this, 0, launchIntent, flags, opts)
            }.getOrElse {
                PendingIntent.getActivity(this, 0, launchIntent, flags)
            }
        }
        return PendingIntent.getActivity(this, 0, launchIntent, flags)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val mode = intent?.getStringExtra(EXTRA_MODE) ?: MODE_MIC
        val resetTurnTimer = intent?.getBooleanExtra(EXTRA_RESET_TURN_TIMER, false) ?: false
        val wantMic = mode == MODE_MIC || mode == MODE_CONVERSATION
        val statusText = when (mode) {
            MODE_CONVERSATION -> "Live conversation..."
            MODE_PLAYBACK -> "Claude speaking..."
            MODE_WORKING -> "Claude working..."
            else -> "Listening..."
        }
        val touchIntent = buildTouchPendingIntent()
        val notifBuilder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Claude Watch")
            .setContentText(statusText)
            .setSmallIcon(R.drawable.ic_complication_claude)
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_TRANSPORT)
            .setContentIntent(touchIntent)

        runCatching {
            val ongoingStatus = Status.Builder().addTemplate(statusText).build()
            val ongoing = OngoingActivity.Builder(applicationContext, NOTIF_ID, notifBuilder)
                .setStaticIcon(R.drawable.ic_complication_claude)
                .setTouchIntent(touchIntent)
                .setStatus(ongoingStatus)
                .build()
            ongoing.apply(applicationContext)
        }

        val notif = notifBuilder.build()

        // Downgrade MICROPHONE -> MEDIA_PLAYBACK when PTT stops so One UI Watch clears the mic indicator!
        if (inForeground && isMicTypeActive && !wantMic) {
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK)
                } else {
                    startForeground(NOTIF_ID, notif)
                }
                isMicTypeActive = false
            }.onFailure {
                runCatching { getSystemService(NotificationManager::class.java).notify(NOTIF_ID, notif) }
            }
            rescheduleAutoStop(mode, resetTurnTimer = resetTurnTimer)
            return START_NOT_STICKY
        }

        // Already running in foreground with compatible FGS type: just update notification & timer!
        if (inForeground && (!wantMic || isMicTypeActive)) {
            runCatching {
                getSystemService(NotificationManager::class.java).notify(NOTIF_ID, notif)
            }
            rescheduleAutoStop(mode, resetTurnTimer = resetTurnTimer)
            return START_NOT_STICKY
        }

        val startedOk = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val fgType = if (wantMic) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE or ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
                } else {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK
                }
                startForeground(NOTIF_ID, notif, fgType)
            } else {
                startForeground(NOTIF_ID, notif)
            }
            inForeground = true
            isRunning = true
            isMicTypeActive = wantMic
            true
        }.getOrDefault(false)

        if (!startedOk) {
            if (!inForeground) {
                // CRITICAL Android 15 fix: satisfy startForegroundService() contract with MEDIA_PLAYBACK
                // before stopping so the system NEVER throws ForegroundServiceDidNotStartInTimeException!
                runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK)
                    } else {
                        startForeground(NOTIF_ID, notif)
                    }
                    inForeground = true
                }
                isRunning = false
                isMicTypeActive = false
                onServiceAutoStopped?.invoke()
                stopSelf()
            } else {
                // Already in MEDIA_PLAYBACK foreground; failed to upgrade to MICROPHONE from background.
                // Keep active TTS playback alive and signal Live mode to pause cleanly!
                isMicTypeActive = false
                onServiceAutoStopped?.invoke()
            }
            return START_NOT_STICKY
        }

        rescheduleAutoStop(mode, resetTurnTimer = resetTurnTimer)
        return START_NOT_STICKY
    }

    private fun rescheduleAutoStop(mode: String, resetTurnTimer: Boolean = false) {
        mainHandler.removeCallbacks(idleStopRunnable)
        if (mode == MODE_WORKING) {
            if (resetTurnTimer || workingSinceElapsedMs == 0L) {
                workingSinceElapsedMs = SystemClock.elapsedRealtime()
            }
        } else {
            workingSinceElapsedMs = 0L
        }
        val keepAliveMs = when (mode) {
            MODE_CONVERSATION -> 120_000L
            MODE_WORKING -> 30_000L
            MODE_PLAYBACK -> 45_000L
            else -> 60_000L
        }
        mainHandler.postDelayed(idleStopRunnable, keepAliveMs)
    }

    override fun onDestroy() {
        mainHandler.removeCallbacks(idleStopRunnable)
        workingSinceElapsedMs = 0L
        inForeground = false
        isRunning = false
        isMicTypeActive = false
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHANNEL_ID = "cw_ptt_mic"
        private const val NOTIF_ID = 2001
        private const val EXTRA_MODE = "mode"
        private const val EXTRA_RESET_TURN_TIMER = "reset_turn_timer"
        private const val MAX_WORKING_WAIT_MS = 300_000L // Hard 5-minute battery ceiling; >5m hands off to ntfy
        private val WORKING_WAIT_STATUSES = setOf("Sending", "Thinking", "Working")
        const val MODE_MIC = "mic"
        const val MODE_PLAYBACK = "playback"
        const val MODE_WORKING = "working"
        const val MODE_CONVERSATION = "conversation"

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var isMicTypeActive: Boolean = false
            private set

        @Volatile
        var onServiceAutoStopped: (() -> Unit)? = null

        fun startFromVisibleActivity(
            context: Context,
            mode: String = MODE_MIC,
            resetTurnTimer: Boolean = false,
        ): Boolean {
            val wantMic = mode == MODE_MIC || mode == MODE_CONVERSATION
            if (isRunning && (!wantMic || isMicTypeActive)) {
                extendIfRunning(context, mode, resetTurnTimer = resetTurnTimer)
                return true
            }
            return runCatching {
                val intent = Intent(context, PttForegroundService::class.java)
                    .putExtra(EXTRA_MODE, mode)
                    .putExtra(EXTRA_RESET_TURN_TIMER, resetTurnTimer)
                context.startForegroundService(intent)
                true
            }.getOrDefault(false)
        }

        /** Safely refresh keep-alive if FGS is already running (never crashes from background on API 35). */
        fun extendIfRunning(context: Context, mode: String, resetTurnTimer: Boolean = false) {
            if (!isRunning) return
            runCatching {
                val intent = Intent(context, PttForegroundService::class.java)
                    .putExtra(EXTRA_MODE, mode)
                    .putExtra(EXTRA_RESET_TURN_TIMER, resetTurnTimer)
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            isRunning = false
            isMicTypeActive = false
            runCatching {
                context.stopService(Intent(context, PttForegroundService::class.java))
            }
        }
    }
}
