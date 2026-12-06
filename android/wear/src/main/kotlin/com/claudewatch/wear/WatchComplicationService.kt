package com.claudewatch.wear

import android.app.ActivityOptions
import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import androidx.wear.watchface.complications.data.ComplicationData
import androidx.wear.watchface.complications.data.ComplicationType
import androidx.wear.watchface.complications.data.LongTextComplicationData
import androidx.wear.watchface.complications.data.MonochromaticImage
import androidx.wear.watchface.complications.data.MonochromaticImageComplicationData
import androidx.wear.watchface.complications.data.PlainComplicationText
import androidx.wear.watchface.complications.data.ShortTextComplicationData
import androidx.wear.watchface.complications.data.SmallImage
import androidx.wear.watchface.complications.data.SmallImageComplicationData
import androidx.wear.watchface.complications.data.SmallImageType
import androidx.wear.watchface.complications.datasource.ComplicationRequest
import androidx.wear.watchface.complications.datasource.SuspendingComplicationDataSourceService

/**
 * Watch Face Format compliant push Complication supporting all major One UI Watch 6 / Wear OS 5+
 * slot types (SHORT_TEXT, LONG_TEXT, ICON / MONOCHROMATIC_IMAGE, SMALL_IMAGE) with 1-tap launch.
 */
class WatchComplicationService : SuspendingComplicationDataSourceService() {

    override fun getPreviewData(type: ComplicationType): ComplicationData? =
        runCatching { buildForType(type, label = "Ready", includeTapAction = false) }.getOrNull()

    override suspend fun onComplicationRequest(request: ComplicationRequest): ComplicationData? =
        runCatching {
            buildForType(
                request.complicationType,
                label = WatchStateStore.complicationShortLabel(),
                includeTapAction = true,
            )
        }.getOrNull()

    private fun buildTapPendingIntent(): PendingIntent {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            return runCatching {
                val opts = ActivityOptions.makeBasic()
                    .setPendingIntentCreatorBackgroundActivityStartMode(
                        ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED
                    )
                    .toBundle()
                PendingIntent.getActivity(this, 101, intent, flags, opts)
            }.getOrElse {
                PendingIntent.getActivity(this, 101, intent, flags)
            }
        }
        return PendingIntent.getActivity(this, 101, intent, flags)
    }

    private fun buildForType(
        type: ComplicationType,
        label: String,
        includeTapAction: Boolean,
    ): ComplicationData? {
        val tapIntent = if (includeTapAction) buildTapPendingIntent() else null
        val desc = PlainComplicationText.Builder("Claude Watch: $label").build()
        val monoIcon = Icon.createWithResource(this, R.drawable.ic_complication_claude)
        val monoImage = MonochromaticImage.Builder(monoIcon)
            .setAmbientImage(monoIcon)
            .build()

        return when (type) {
            ComplicationType.SHORT_TEXT -> ShortTextComplicationData.Builder(
                text = PlainComplicationText.Builder(label).build(),
                contentDescription = desc,
            )
                .setTitle(PlainComplicationText.Builder("Claude").build())
                .setMonochromaticImage(monoImage)
                .setTapAction(tapIntent)
                .build()

            ComplicationType.LONG_TEXT -> LongTextComplicationData.Builder(
                text = PlainComplicationText.Builder("Claude Watch · $label").build(),
                contentDescription = desc,
            )
                .setMonochromaticImage(monoImage)
                .setTapAction(tapIntent)
                .build()

            ComplicationType.MONOCHROMATIC_IMAGE -> MonochromaticImageComplicationData.Builder(
                monochromaticImage = monoImage,
                contentDescription = desc,
            )
                .setTapAction(tapIntent)
                .build()

            ComplicationType.SMALL_IMAGE -> SmallImageComplicationData.Builder(
                smallImage = SmallImage.Builder(
                    Icon.createWithResource(this, R.drawable.ic_complication_small_color),
                    SmallImageType.ICON,
                )
                    .setAmbientImage(monoIcon)
                    .build(),
                contentDescription = desc,
            )
                .setTapAction(tapIntent)
                .build()

            else -> null
        }
    }
}
