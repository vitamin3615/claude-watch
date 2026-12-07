package com.claudewatch.shared

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale

@Serializable
data class HostSignedEnvelope(
    val body: JsonObject,
    @SerialName("host_sig") val hostSig: String,
)

@Serializable
data class LiveSessionInfo(
    @SerialName("session_id") val sessionId: String,
    val mode: String, // "code" | "chat"
    val title: String,
    val project: String = "",
    val state: String = "idle",
    @SerialName("is_bg") val isBg: Boolean = false,
    @SerialName("last_transcript") val lastTranscript: String = "",
    @SerialName("last_reply") val lastReply: String = "",
    @SerialName("last_reply_lang") val lastReplyLang: String = "en-US",
)

@Serializable
data class HistorySessionInfo(
    @SerialName("claude_session_id") val claudeSessionId: String,
    val mode: String, // "code" | "chat"
    val title: String,
    val project: String = "",
    @SerialName("age_label") val ageLabel: String = "",
    @SerialName("is_open_elsewhere") val isOpenElsewhere: Boolean = false,
)

@Serializable
data class ApprovalCardModel(
    @SerialName("session_id") val sessionId: String,
    @SerialName("request_id") val requestId: String,
    val tier: String,
    @SerialName("tool_name") val toolName: String,
    val reason: String = "",
    @SerialName("relative_path") val relativePath: String = "",
    @SerialName("added_lines") val addedLines: Int = 0,
    @SerialName("removed_lines") val removedLines: Int = 0,
    @SerialName("is_overwrite") val isOverwrite: Boolean = false,
    @SerialName("args_sha256_short") val argsSha256Short: String = "",
    @SerialName("canonical_args_sha256") val canonicalArgsSha256: String = "",
    @SerialName("expires_at") val expiresAt: Long,
    @SerialName("tap_guard_ms") val tapGuardMs: Long = 1500,
    @SerialName("allow_permitted") val allowPermitted: Boolean = false,
    @SerialName("supports_desk_escape") val supportsDeskEscape: Boolean = false,
    @SerialName("remote_url") val remoteUrl: String = "https://claude.ai/code",
)

object ProtocolCrypto {
    val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

    // Exact NIST P-256 (secp256r1) order n
    private val P256_ORDER = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { String.format(Locale.ROOT, "%02x", it) }
    }

    /** Return 80-bit (20 uppercase hex char) grouped fingerprint: XXXX-XXXX-XXXX-XXXX-XXXX. */
    fun fingerprint80(value: String, isHex: Boolean = false): String {
        val hex = if (isHex) {
            value.uppercase(Locale.ROOT)
        } else {
            sha256Hex(value.toByteArray(StandardCharsets.US_ASCII)).uppercase(Locale.ROOT)
        }
        val h20 = hex.take(20)
        return h20.chunked(4).joinToString("-")
    }

    /** 6-digit channel-bound Short Authentication String binding nonce + Host_PK + Watch_PK + TLS SPKI. */
    fun computeSasCode(
        nonceB64: String,
        hostPubSpkiB64: String,
        watchPubSpkiB64: String,
        tlsSpkiSha256: String = "",
    ): String {
        validatePipeField("nonceB64", nonceB64)
        validatePipeField("hostPubSpkiB64", hostPubSpkiB64)
        validatePipeField("watchPubSpkiB64", watchPubSpkiB64)
        validatePipeField("tlsSpkiSha256", tlsSpkiSha256)
        val normTls = tlsSpkiSha256.lowercase(Locale.ROOT)
        val material = "claude-watch-v1|sas|$nonceB64|$hostPubSpkiB64|$watchPubSpkiB64|$normTls"
            .toByteArray(StandardCharsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256").digest(material)
        val unsigned = ByteBuffer.wrap(digest, 0, 4).int.toLong() and 0xFFFFFFFFL
        return String.format(Locale.ROOT, "%06d", unsigned % 1_000_000L)
    }

    private fun validatePipeField(name: String, value: String) {
        require(!value.contains('|')) { "Pipe delimiter prohibited in $name" }
        var i = 0
        while (i < value.length) {
            val ch = value[i]
            require(ch.code >= 0x20) { "Control character prohibited in $name" }
            if (Character.isHighSurrogate(ch)) {
                require(i + 1 < value.length && Character.isLowSurrogate(value[i + 1])) {
                    "Unpaired high surrogate prohibited in $name"
                }
                i += 2
                continue
            }
            require(!Character.isLowSurrogate(ch)) { "Unpaired low surrogate prohibited in $name" }
            i++
        }
    }

    fun decisionSigningBytes(
        sessionId: String,
        requestId: String,
        monotonicSeq: Long,
        toolName: String,
        canonicalArgsHash: String,
        expiresAt: Long,
        decision: String,
    ): ByteArray {
        require(decision == "allow" || decision == "deny" || decision == "ask" || decision == "hold")
        validatePipeField("sessionId", sessionId)
        validatePipeField("requestId", requestId)
        validatePipeField("toolName", toolName)
        validatePipeField("canonicalArgsHash", canonicalArgsHash)
        return (
            "claude-watch-v1|decision|$sessionId|$requestId|$monotonicSeq|" +
                "$toolName|$canonicalArgsHash|$expiresAt|$decision"
            ).toByteArray(StandardCharsets.UTF_8)
    }

    fun pttSigningBytes(
        sessionId: String,
        turnId: String,
        monotonicSeq: Long,
        mode: String,
        opusAudioSha256: String,
        timestampSec: Long,
    ): ByteArray {
        require(mode == "code" || mode == "chat")
        validatePipeField("sessionId", sessionId)
        validatePipeField("turnId", turnId)
        validatePipeField("opusAudioSha256", opusAudioSha256)
        return (
            "claude-watch-v1|ptt|$sessionId|$turnId|$monotonicSeq|" +
                "$mode|$opusAudioSha256|$timestampSec"
            ).toByteArray(StandardCharsets.UTF_8)
    }

    fun textTurnSigningBytes(
        sessionId: String,
        turnId: String,
        monotonicSeq: Long,
        mode: String,
        textSha256: String,
        timestampSec: Long,
    ): ByteArray {
        require(mode == "code" || mode == "chat")
        validatePipeField("sessionId", sessionId)
        validatePipeField("turnId", turnId)
        validatePipeField("textSha256", textSha256)
        return (
            "claude-watch-v2|text|$sessionId|$turnId|$monotonicSeq|" +
                "$mode|$textSha256|$timestampSec"
            ).toByteArray(StandardCharsets.UTF_8)
    }

    fun sessionActionSigningBytes(
        action: String,
        targetId: String,
        mode: String,
        monotonicSeq: Long,
        timestampSec: Long,
    ): ByteArray {
        require(action == "select" || action == "resume" || action == "new_chat" || action == "delete")
        require(mode == "code" || mode == "chat" || mode.isEmpty())
        if (action == "delete") {
            require(mode.isEmpty()) { "delete session action requires empty mode" }
        }
        validatePipeField("targetId", targetId)
        return "claude-watch-v2|session|$action|$targetId|$mode|$monotonicSeq|$timestampSec"
            .toByteArray(StandardCharsets.UTF_8)
    }

    fun wsAuthSigningBytes(authNonceB64: String, watchId: String, timestampSec: Long): ByteArray {
        validatePipeField("authNonceB64", authNonceB64)
        validatePipeField("watchId", watchId)
        return "claude-watch-v1|ws-auth|$authNonceB64|$watchId|$timestampSec"
            .toByteArray(StandardCharsets.UTF_8)
    }

    fun pairingAckBytes(
        challengeNonceB64: String,
        watchId: String,
        watchPubSpkiB64: String,
        tlsSpkiSha256: String = "",
    ): ByteArray {
        validatePipeField("challengeNonceB64", challengeNonceB64)
        validatePipeField("watchId", watchId)
        validatePipeField("watchPubSpkiB64", watchPubSpkiB64)
        validatePipeField("tlsSpkiSha256", tlsSpkiSha256)
        val normTls = tlsSpkiSha256.lowercase(Locale.ROOT)
        return "claude-watch-v1|pair-ack|$challengeNonceB64|$watchId|$watchPubSpkiB64|$normTls"
            .toByteArray(StandardCharsets.UTF_8)
    }

    fun hostCardSigningBytes(body: JsonElement): ByteArray {
        val prefix = "claude-watch-v1|host-card|".toByteArray(StandardCharsets.UTF_8)
        val canonical = JcsCanonicalizer.canonicalBytes(body)
        return prefix + canonical
    }

    fun verifyEcdsaP256(spkiB64: String, payload: ByteArray, sigB64: String): Boolean = runCatching {
        val spkiBytes = Base64.getDecoder().decode(spkiB64)
        val sigBytes = Base64.getDecoder().decode(sigB64)
        val pubKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiBytes)) as ECPublicKey
        // Enforce strict NIST P-256 (secp256r1) curve
        if (pubKey.params.order != P256_ORDER || pubKey.params.curve.field.fieldSize != 256) {
            return false
        }
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pubKey)
        verifier.update(payload)
        verifier.verify(sigBytes)
    }.getOrDefault(false)

    /**
     * Fully exception-safe verification of a Host-signed envelope (never throws on \u0000 or malformed JSON).
     * Optionally checks timestamp freshness (<= 60s skew) and strictly increasing host_seq per host_boot_id.
     */
    fun verifyHostEnvelope(
        rawJson: String,
        pinnedHostPubSpkiB64: String,
        nowSec: Long? = null,
        lastBootId: String? = null,
        lastHostSeq: Long = 0L,
    ): JsonObject? = runCatching {
        val env = json.decodeFromString<HostSignedEnvelope>(rawJson)
        val ok = verifyEcdsaP256(pinnedHostPubSpkiB64, hostCardSigningBytes(env.body), env.hostSig)
        if (!ok) return null

        if (nowSec != null) {
            val ts = env.body["ts"]?.jsonPrimitive?.longOrNull ?: return null
            if (kotlin.math.abs(nowSec - ts) > 60L) return null
        }
        if (lastBootId != null) {
            val bootId = env.body["host_boot_id"]?.jsonPrimitive?.contentOrNull ?: return null
            val hSeq = env.body["host_seq"]?.jsonPrimitive?.longOrNull ?: return null
            if (bootId.isBlank() || hSeq <= 0L) return null
            if (bootId == lastBootId && hSeq <= lastHostSeq) return null
        }
        env.body
    }.getOrNull()
}
