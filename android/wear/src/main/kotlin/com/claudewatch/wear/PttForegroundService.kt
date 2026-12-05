package com.claudewatch.wear

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat

/**
 * Android 14/15 (Wear OS 5/6) compliant microphone Foreground Service.
 * Started STRICTLY from visible TOP MainActivity during PTT and stopped cleanly via context.stopService().
 */
class PttForegroundService : Service() {

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, "Claude Watch Voice PTT", NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notif = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Claude Watch")
            .setContentText("Listening (Push-to-Talk)...")
            .setSmallIcon(android.R.drawable.ic_btn_speak_now)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHANNEL_ID = "cw_ptt_mic"
        private const val NOTIF_ID = 2001

        fun startFromVisibleActivity(context: Context) {
            context.startForegroundService(Intent(context, PttForegroundService::class.java))
        }

        fun stop(context: Context) {
            // Use stopService (NEVER startService(ACTION_STOP) which throws IllegalStateException in background!)
            context.stopService(Intent(context, PttForegroundService::class.java))
        }
    }
}
