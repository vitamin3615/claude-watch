package com.claudewatch.wear

import android.app.Application

/**
 * Application entrypoint that pre-warms Wear OS native TextToSpeech (`com.google.android.tts`)
 * at process start so the first spoken Claude sentence has ~80-180ms TTFA (eliminating 2-10s cold boot).
 */
class ClaudeWatchApp : Application() {
    override fun onCreate() {
        super.onCreate()
        WatchTtsManager.getInstance(this).warmUp()
    }
}
