import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

val localPairProps = Properties().apply {
    val f = file("local_pair.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
fun escapeBuildConfig(raw: String): String =
    "\"" + raw.trim().replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "com.claudewatch.wear"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.claudewatch.watch"
        minSdk = 30
        targetSdk = 35
        versionCode = 14
        versionName = "1.2.0"
        buildConfigField("String", "DEFAULT_RELAY_URL", escapeBuildConfig(localPairProps.getProperty("relay_url", "")))
        buildConfigField("String", "DEFAULT_RELAY_GATE_KEY", escapeBuildConfig(localPairProps.getProperty("relay_gate_key", "")))
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(project(":shared"))
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.wear.compose:compose-foundation:1.4.0")
    implementation("androidx.wear.compose:compose-material:1.4.0")
    implementation("androidx.wear.watchface:watchface-complications-data-source-ktx:1.2.1")
    implementation("androidx.wear:wear-ongoing:1.0.0")
    implementation("androidx.wear:wear-remote-interactions:1.0.0")
    implementation("androidx.wear:wear-input:1.2.0-alpha02")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}
