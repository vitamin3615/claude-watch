package com.claudewatch.shared

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Per-connection X25519 + HKDF-SHA256 + AES-256-GCM E2EE session (bit-exact with host/claude_watch/e2ee.py).
 */
class E2eeSession(
    val role: String, // "watch" or "host"
    h2wKey: ByteArray,
    w2hKey: ByteArray,
    transcriptHash: ByteArray,
    val epoch: Int = 1,
) {
    private val txKey: SecretKeySpec
    private val rxKey: SecretKeySpec
    private val txDir: ByteArray
    private val rxDir: ByteArray
    private val transcriptPrefix: ByteArray = transcriptHash.copyOfRange(0, 8)
    private var txSeq: Long = 0L
    private var rxSeq: Long = 0L
    private val txLock = Any()
    private val rxLock = Any()

    init {
        require(role == "watch" || role == "host") { "Invalid E2EE role: $role" }
        require(h2wKey.size == 32 && w2hKey.size == 32) { "AES-256 keys must be 32 bytes" }
        require(transcriptHash.size == 32) { "Transcript hash must be 32 bytes" }
        if (role == "watch") {
            txKey = SecretKeySpec(w2hKey, "AES")
            rxKey = SecretKeySpec(h2wKey, "AES")
            txDir = DIR_W2H
            rxDir = DIR_H2W
        } else {
            txKey = SecretKeySpec(h2wKey, "AES")
            rxKey = SecretKeySpec(w2hKey, "AES")
            txDir = DIR_H2W
            rxDir = DIR_W2H
        }
    }

    fun encryptFrame(plaintext: ByteArray, flags: Byte = FLAG_JSON): ByteArray = synchronized(txLock) {
        require(txSeq < Long.MAX_VALUE) { "E2EE sequence counter exhausted" }
        txSeq += 1L
        val seq = txSeq
        val header = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN).apply {
            put(E2EE_MAGIC)
            put(flags)
            putInt(epoch)
            putLong(seq)
        }.array()
        val nonce = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).apply {
            put(txDir)
            putLong(seq)
        }.array()
        val aad = header + transcriptPrefix
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, txKey, GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        header + ct
    }

    fun encryptText(text: String): ByteArray = encryptFrame(text.toByteArray(StandardCharsets.UTF_8), FLAG_JSON)

    fun decryptFrame(frame: ByteArray): Triple<Byte, Int, ByteArray> = synchronized(rxLock) {
        require(frame.size >= HEADER_SIZE + 16) { "E2EE frame too short" }
        val bb = ByteBuffer.wrap(frame, 0, HEADER_SIZE).order(ByteOrder.BIG_ENDIAN)
        val magic = bb.get()
        require(magic == E2EE_MAGIC) { "Bad E2EE magic" }
        val flags = bb.get()
        val frameEpoch = bb.int
        require(frameEpoch == epoch) { "E2EE epoch mismatch ($frameEpoch != $epoch)" }
        val seq = bb.long
        require(seq > rxSeq) { "E2EE replay/out-of-order seq ($seq <= $rxSeq)" }

        val header = frame.copyOfRange(0, HEADER_SIZE)
        val ct = frame.copyOfRange(HEADER_SIZE, frame.size)
        val nonce = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).apply {
            put(rxDir)
            putLong(seq)
        }.array()
        val aad = header + transcriptPrefix

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, rxKey, GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val pt = cipher.doFinal(ct)
        rxSeq = seq
        Triple(flags, frameEpoch, pt)
    }

    fun decryptText(frame: ByteArray): String {
        val (flags, _, pt) = decryptFrame(frame)
        require(flags == FLAG_JSON) { "Expected JSON E2EE frame" }
        return String(pt, StandardCharsets.UTF_8)
    }

    companion object {
        const val E2EE_MAGIC: Byte = 0xE2.toByte()
        const val FLAG_JSON: Byte = 0x01
        const val FLAG_BINARY: Byte = 0x02
        const val HEADER_SIZE = 14
        private val DIR_H2W = byteArrayOf('H'.code.toByte(), '2'.code.toByte(), 'W'.code.toByte(), 0)
        private val DIR_W2H = byteArrayOf('W'.code.toByte(), '2'.code.toByte(), 'H'.code.toByte(), 0)

        fun generateEphemeralKeyPair(rng: SecureRandom = SecureRandom()): Pair<ByteArray, String> {
            val priv = X25519.generatePrivateKey(rng)
            val pub = X25519.publicFromPrivate(priv)
            return priv to Base64.getEncoder().encodeToString(pub)
        }

        fun establish(
            role: String,
            myEphPriv: ByteArray,
            myEphPubB64: String,
            peerEphPubB64: String,
            pathId: String,
            roomId: String,
            hostPubSpkiB64: String,
            watchPubSpkiB64: String,
            epoch: Int = 1,
        ): E2eeSession {
            val peerPub = Base64.getDecoder().decode(peerEphPubB64)
            require(peerPub.size == 32) { "Peer X25519 public key must be 32 bytes" }
            val shared = X25519.scalarMult(myEphPriv, peerPub)
            var h2w: ByteArray? = null
            var w2h: ByteArray? = null
            return try {
                require(!X25519.isAllZero(shared)) { "Rejected low-order X25519 point" }

                val hostEphB64 = if (role == "host") myEphPubB64 else peerEphPubB64
                val watchEphB64 = if (role == "host") peerEphPubB64 else myEphPubB64
                val transcript = computeTranscriptHash(
                    pathId = pathId,
                    roomId = roomId,
                    hostPubSpkiB64 = hostPubSpkiB64,
                    watchPubSpkiB64 = watchPubSpkiB64,
                    hostEphPubB64 = hostEphB64,
                    watchEphPubB64 = watchEphB64,
                )
                h2w = hkdfSha256(shared, transcript, "cw-v2|h2w".toByteArray(StandardCharsets.UTF_8), 32)
                w2h = hkdfSha256(shared, transcript, "cw-v2|w2h".toByteArray(StandardCharsets.UTF_8), 32)
                E2eeSession(role = role, h2wKey = h2w, w2hKey = w2h, transcriptHash = transcript, epoch = epoch)
            } finally {
                shared.fill(0)
                h2w?.fill(0)
                w2h?.fill(0)
            }
        }

        fun computeTranscriptHash(
            pathId: String,
            roomId: String,
            hostPubSpkiB64: String,
            watchPubSpkiB64: String,
            hostEphPubB64: String,
            watchEphPubB64: String,
        ): ByteArray {
            for (v in listOf(pathId, roomId, hostPubSpkiB64, watchPubSpkiB64, hostEphPubB64, watchEphPubB64)) {
                require(!v.contains('|')) { "Pipe delimiter prohibited in E2EE transcript" }
            }
            val material = "cw-v2-e2ee|$pathId|$roomId|$hostPubSpkiB64|$watchPubSpkiB64|$hostEphPubB64|$watchEphPubB64"
                .toByteArray(StandardCharsets.UTF_8)
            return MessageDigest.getInstance("SHA-256").digest(material)
        }

        fun e2eeWsAuthSigningBytes(
            authNonceB64: String,
            watchId: String,
            timestampSec: Long,
            pathId: String,
            roomId: String,
            hostEphPubB64: String,
            watchEphPubB64: String,
        ): ByteArray {
            for (v in listOf(authNonceB64, watchId, pathId, roomId, hostEphPubB64, watchEphPubB64)) {
                require(!v.contains('|')) { "Pipe delimiter prohibited" }
            }
            return (
                "claude-watch-v2|e2ee-auth|$authNonceB64|$watchId|$timestampSec|" +
                    "$pathId|$roomId|$hostEphPubB64|$watchEphPubB64"
                ).toByteArray(StandardCharsets.UTF_8)
        }

        fun buildRelaySubprotocol(
            gateSecret: String,
            roomId: String,
            role: String = "watch",
            nowSec: Long = System.currentTimeMillis() / 1000L,
        ): String {
            require(role == "watch" || role == "host")
            require(gateSecret.isNotBlank() && roomId.isNotBlank())
            val tsMin = nowSec / 60L
            val mac = Mac.getInstance("HmacSHA256").apply {
                init(SecretKeySpec(gateSecret.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
            }.doFinal("$roomId|$role|$tsMin".toByteArray(StandardCharsets.UTF_8))
            val hex = mac.joinToString("") { String.format(Locale.ROOT, "%02x", it) }
            return "cw-v2.$role.$tsMin.$hex"
        }

        fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
            require(length in 1..255 * 32)
            val prk = hmacSha256(salt, ikm)
            val out = ByteArray(length)
            var t = ByteArray(0)
            try {
                var offset = 0
                var counter = 1
                while (offset < length) {
                    val input = ByteArray(t.size + info.size + 1)
                    System.arraycopy(t, 0, input, 0, t.size)
                    System.arraycopy(info, 0, input, t.size, info.size)
                    input[input.size - 1] = counter.toByte()
                    t = hmacSha256(prk, input)
                    val take = minOf(t.size, length - offset)
                    System.arraycopy(t, 0, out, offset, take)
                    offset += take
                    counter++
                }
                return out
            } finally {
                prk.fill(0)
                t.fill(0)
            }
        }

        private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        }
    }
}
