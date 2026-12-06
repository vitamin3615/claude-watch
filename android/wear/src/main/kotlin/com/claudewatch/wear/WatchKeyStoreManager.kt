package com.claudewatch.wear

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.claudewatch.shared.ProtocolCrypto
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID

/**
 * Hardened Hardware-Backed AndroidKeyStore ECDSA P-256 manager (Standalone Galaxy Watch).
 *
 * - Process-wide synchronized monotonic sequence persisted synchronously via .commit().
 * - Persists lastHostBootId & lastHostSeq via .commit() to block Host->Watch replays.
 * - Generates pending pairing keys under a staging alias so an aborted pairing never bricks existing keys.
 * - Stores dual endpoints (Home Wi-Fi lanUrl + optional Tailscale/BT-proxied tailscaleUrl) + pinned TLS SHA-256.
 * - Enforces setUnlockedDeviceRequired(true) + KeyguardManager.isDeviceSecure() without a 900s PIN timer.
 */
class WatchKeyStoreManager(context: Context) {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences("cw_watch_standalone_v2", Context.MODE_PRIVATE)
    private val keyguard = appContext.getSystemService(KeyguardManager::class.java)

    val watchId: String
        get() = synchronized(LOCK) {
            prefs.getString(KEY_WATCH_ID, null) ?: run {
                val id = "galaxy-watch-${UUID.randomUUID().toString().take(8)}"
                prefs.edit().putString(KEY_WATCH_ID, id).commit()
                id
            }
        }

    var activeKeyAlias: String
        get() = prefs.getString(KEY_ACTIVE_ALIAS, ALIAS_A) ?: ALIAS_A
        private set(v) { prefs.edit().putString(KEY_ACTIVE_ALIAS, v).commit() }

    var lanUrl: String
        get() = prefs.getString(KEY_LAN_URL, "") ?: ""
        set(v) { prefs.edit().putString(KEY_LAN_URL, v.trim()).commit() }

    var relayUrl: String
        get() = prefs.getString(KEY_RELAY_URL, "") ?: ""
        set(v) { prefs.edit().putString(KEY_RELAY_URL, v.trim()).commit() }

    var relayGateSecret: String
        get() = prefs.getString(KEY_RELAY_GATE_SECRET, "") ?: ""
        set(v) { prefs.edit().putString(KEY_RELAY_GATE_SECRET, v.trim()).commit() }

    fun relayRoomId(): String {
        val u = relayUrl.trim().trimEnd('/')
        val idx = u.indexOf("/r/")
        return if (idx >= 0) u.substring(idx + 3) else ""
    }

    var pinnedTlsSha256: String
        get() = prefs.getString(KEY_TLS_SHA, "") ?: ""
        set(v) { prefs.edit().putString(KEY_TLS_SHA, v.lowercase().trim()).commit() }

    var pinnedHostPubSpkiB64: String?
        get() = prefs.getString(KEY_HOST_PUB, null)
        set(v) { prefs.edit().putString(KEY_HOST_PUB, v).commit() }

    fun hasValidRelay(): Boolean = relayUrl.startsWith("wss://", ignoreCase = true) && relayRoomId().length >= 8 && relayGateSecret.isNotBlank()

    fun hasValidLan(): Boolean = lanUrl.startsWith("wss://", ignoreCase = true) && pinnedTlsSha256.length == 64

    fun hasActiveSigningKey(): Boolean = runCatching {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        ks.containsAlias(activeKeyAlias)
    }.getOrDefault(false)

    fun isPaired(): Boolean =
        !pinnedHostPubSpkiB64.isNullOrBlank() &&
            (hasValidRelay() || hasValidLan()) &&
            hasActiveSigningKey()

    fun isWristLockSecure(): Boolean = keyguard.isDeviceSecure

    fun isUnlocked(): Boolean = !keyguard.isDeviceLocked

    fun nextMonotonicSeq(): Long = synchronized(LOCK) {
        val next = prefs.getLong(KEY_MONOTONIC_SEQ, 0L) + 1L
        prefs.edit().putLong(KEY_MONOTONIC_SEQ, next).commit()
        next
    }

    fun stagingKeyAlias(): String = if (activeKeyAlias == ALIAS_A) ALIAS_B else ALIAS_A

    /**
     * Generate a new hardware-backed ECDSA P-256 keypair in a staging alias (never destroys active key until confirmed).
     */
    fun generateStagingPairingKey(challengeNonceBytes: ByteArray): Pair<String, String> = synchronized(LOCK) {
        check(isWristLockSecure()) { "Enable a Galaxy Watch PIN/pattern screen lock first." }
        check(isUnlocked()) { "Unlock your Galaxy Watch on your wrist first." }
        require(challengeNonceBytes.size in 16..128) { "Invalid pairing challenge length." }

        val alias = stagingKeyAlias()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }

        fun buildSpec(strongBox: Boolean, withAttestation: Boolean): KeyGenParameterSpec =
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUnlockedDeviceRequired(true)
                .apply {
                    if (withAttestation) setAttestationChallenge(challengeNonceBytes)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(strongBox)
                }
                .build()

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val kp = try {
            kpg.initialize(buildSpec(strongBox = true, withAttestation = true))
            kpg.generateKeyPair()
        } catch (_: StrongBoxUnavailableException) {
            try {
                kpg.initialize(buildSpec(strongBox = false, withAttestation = true))
                kpg.generateKeyPair()
            } catch (_: ProviderException) {
                kpg.initialize(buildSpec(strongBox = false, withAttestation = false))
                kpg.generateKeyPair()
            }
        } catch (_: ProviderException) {
            kpg.initialize(buildSpec(strongBox = false, withAttestation = false))
            kpg.generateKeyPair()
        }

        val pubB64 = Base64.getEncoder().encodeToString(kp.public.encoded)
        alias to pubB64
    }

    fun signWithAliasB64(alias: String, payload: ByteArray): String {
        check(isWristLockSecure() && isUnlocked()) { "Watch must be unlocked on wrist to sign." }
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val priv = ks.getKey(alias, null) as? PrivateKey ?: error("Key alias missing.")
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(priv)
            update(payload)
        }.sign()
        return Base64.getEncoder().encodeToString(sig)
    }

    fun signPayloadB64(payload: ByteArray): String = signWithAliasB64(activeKeyAlias, payload)

    fun activeWatchPubSpkiB64(): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val cert = ks.getCertificate(activeKeyAlias) ?: error("Active watch certificate missing.")
        return Base64.getEncoder().encodeToString(cert.publicKey.encoded)
    }

    fun commitPairing(
        newAlias: String,
        newLanUrl: String,
        newRelayUrl: String,
        newRelayGateSecret: String,
        newTlsSha256: String,
        newHostPubSpkiB64: String,
    ) = synchronized(LOCK) {
        val oldAlias = activeKeyAlias
        prefs.edit()
            .putString(KEY_ACTIVE_ALIAS, newAlias)
            .putString(KEY_LAN_URL, newLanUrl.trim())
            .putString(KEY_RELAY_URL, newRelayUrl.trim())
            .putString(KEY_RELAY_GATE_SECRET, newRelayGateSecret.trim())
            .putString(KEY_TLS_SHA, newTlsSha256.lowercase().trim())
            .putString(KEY_HOST_PUB, newHostPubSpkiB64)
            .putLong(KEY_MONOTONIC_SEQ, 0L)
            .putString(KEY_LAST_HOST_BOOT, "")
            .putLong(KEY_LAST_HOST_SEQ, 0L)
            .commit()
        if (oldAlias != newAlias) {
            runCatching {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                if (ks.containsAlias(oldAlias)) ks.deleteEntry(oldAlias)
            }
        }
    }

    fun updateAdvertisedLan(newLanUrl: String, newLanTlsSha256: String) = synchronized(LOCK) {
        if (newLanUrl.startsWith("wss://", ignoreCase = true) && newLanTlsSha256.length == 64) {
            prefs.edit()
                .putString(KEY_LAN_URL, newLanUrl.trim())
                .putString(KEY_TLS_SHA, newLanTlsSha256.lowercase().trim())
                .commit()
        }
    }

    fun verifyAndAdvanceHostEnvelope(rawJson: String): JsonObject? = synchronized(LOCK) {
        val hostPub = pinnedHostPubSpkiB64 ?: return null
        val lastBoot = prefs.getString(KEY_LAST_HOST_BOOT, "") ?: ""
        val lastSeq = prefs.getLong(KEY_LAST_HOST_SEQ, 0L)
        val nowSec = System.currentTimeMillis() / 1000L

        val body = ProtocolCrypto.verifyHostEnvelope(
            rawJson = rawJson,
            pinnedHostPubSpkiB64 = hostPub,
            nowSec = nowSec,
            lastBootId = lastBoot,
            lastHostSeq = lastSeq,
        ) ?: return null

        val bootId = body["host_boot_id"]?.jsonPrimitive?.contentOrNull ?: return null
        val hSeq = body["host_seq"]?.jsonPrimitive?.longOrNull ?: return null
        prefs.edit()
            .putString(KEY_LAST_HOST_BOOT, bootId)
            .putLong(KEY_LAST_HOST_SEQ, hSeq)
            .commit()
        body
    }

    companion object {
        private val LOCK = Any()
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val ALIAS_A = "claude_watch_ecdsa_p256_a"
        private const val ALIAS_B = "claude_watch_ecdsa_p256_b"
        private const val KEY_ACTIVE_ALIAS = "active_alias"
        private const val KEY_WATCH_ID = "watch_id"
        private const val KEY_LAN_URL = "lan_url"
        private const val KEY_RELAY_URL = "relay_url"
        private const val KEY_RELAY_GATE_SECRET = "relay_gate_secret"
        private const val KEY_TLS_SHA = "pinned_tls_sha256"
        private const val KEY_HOST_PUB = "pinned_host_pub_spki_b64"
        private const val KEY_MONOTONIC_SEQ = "monotonic_seq"
        private const val KEY_LAST_HOST_BOOT = "last_host_boot_id"
        private const val KEY_LAST_HOST_SEQ = "last_host_seq"
    }
}
