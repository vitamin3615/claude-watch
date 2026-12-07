package com.claudewatch.shared

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class SharedProtocolTest {

    @Test
    fun jcsCanonicalNormalizesNumbersAndMatchesPython() {
        val raw = """{"b":2.0,"c":-0.0,"d":0.0001,"e":1e-5,"f":1e-7,"g":12345678.5,"h":1796423331.5,"a":{"z":true,"m":[3,1,2]}}"""
        val canonical = String(JcsCanonicalizer.canonicalBytes(raw), Charsets.UTF_8)
        assertEquals(
            """{"a":{"m":[3,1,2],"z":true},"b":2,"c":0,"d":0.0001,"e":0.00001,"f":1e-7,"g":12345678.5,"h":1796423331.5}""",
            canonical,
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun jcsRejectsNulByte() {
        JcsCanonicalizer.canonicalBytes("""{"k":"a\u0000b"}""")
    }

    @Test
    fun verifyHostEnvelopeNeverCrashesOnNulAndEnforcesHostSeqAndFreshness() {
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val hostKp = kpg.generateKeyPair()
        val hostPubB64 = Base64.getEncoder().encodeToString(hostKp.public.encoded)

        // Pre-auth NUL byte attack must return null cleanly (never throw!)
        assertNull(ProtocolCrypto.verifyHostEnvelope("""{"body":{"type":"pair_ok","k":"\u0000"},"host_sig":"AAAA"}""", hostPubB64))

        val now = 1_800_000_000L
        val body = JsonObject(
            mapOf(
                "type" to JsonPrimitive("approval_card"),
                "ts" to JsonPrimitive(now),
                "host_boot_id" to JsonPrimitive("boot1"),
                "host_seq" to JsonPrimitive(5),
                "relative_path" to JsonPrimitive("src/main.py"),
            )
        )
        val sig = Signature.getInstance("SHA256withECDSA").run {
            initSign(hostKp.private)
            update(ProtocolCrypto.hostCardSigningBytes(body))
            Base64.getEncoder().encodeToString(sign())
        }
        val validJson = Json.encodeToString(HostSignedEnvelope.serializer(), HostSignedEnvelope(body, sig))

        // Valid fresh seq > 4 passes
        assertNotNull(ProtocolCrypto.verifyHostEnvelope(validJson, hostPubB64, nowSec = now + 10, lastBootId = "boot1", lastHostSeq = 4))
        // Replay seq <= 5 rejected
        assertNull(ProtocolCrypto.verifyHostEnvelope(validJson, hostPubB64, nowSec = now + 10, lastBootId = "boot1", lastHostSeq = 5))
        // Stale >60s rejected
        assertNull(ProtocolCrypto.verifyHostEnvelope(validJson, hostPubB64, nowSec = now + 120, lastBootId = "boot1", lastHostSeq = 4))
        // Tampered file path rejected
        assertNull(ProtocolCrypto.verifyHostEnvelope(validJson.replace("src/main.py", "README.md"), hostPubB64))
    }

    @Test
    fun verifyEcdsaRejectsNonP256CurveAndPipeInjection() {
        val kpg384 = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }
        val kp384 = kpg384.generateKeyPair()
        val pub384 = Base64.getEncoder().encodeToString(kp384.public.encoded)
        val data = "hello".toByteArray()
        val sig384 = Signature.getInstance("SHA256withECDSA").run {
            initSign(kp384.private); update(data); Base64.getEncoder().encodeToString(sign())
        }
        assertFalse(ProtocolCrypto.verifyEcdsaP256(pub384, data, sig384))

        var threw = false
        try {
            ProtocolCrypto.decisionSigningBytes("a|b", "c", 1, "Edit", "0".repeat(64), 1000, "allow")
        } catch (_: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
    }

    @Test
    fun opusFramerRoundTripAndMaxBytesCap() {
        val frames = listOf(byteArrayOf(1, 2, 3), byteArrayOf(4, 5))
        val packed = OpusFramer.pack(frames, startSeq = 0xFFFF)
        val unpacked = OpusFramer.unpack(packed)
        assertEquals(2, unpacked.size)
        assertArrayEquals(frames[0], unpacked[0])
        assertArrayEquals(frames[1], unpacked[1])

        var capThrew = false
        try {
            OpusFramer.pack(frames, maxBytes = 8)
        } catch (_: IllegalArgumentException) {
            capThrew = true
        }
        assertTrue(capThrew)
    }

    @Test
    fun sasCodeBindsTlsSpkiAndIsAsciiUnderArabicLocale() {
        val prev = java.util.Locale.getDefault()
        try {
            java.util.Locale.setDefault(java.util.Locale("ar", "EG"))
            val sas1 = ProtocolCrypto.computeSasCode("nonce", "hostPub", "watchPub", "a".repeat(64))
            val sas2 = ProtocolCrypto.computeSasCode("nonce", "hostPub", "watchPub", "b".repeat(64))
            assertEquals(6, sas1.length)
            assertTrue(sas1.all { it in '0'..'9' }) // Strictly ASCII digits even on Arabic locale!
            assertFalse(sas1 == sas2) // Channel-bound to TLS SPKI SHA-256!
            val fp80 = ProtocolCrypto.fingerprint80("0123456789abcdef0123456789abcdef", isHex = true)
            assertEquals("0123-4567-89AB-CDEF-0123", fp80)
        } finally {
            java.util.Locale.setDefault(prev)
        }
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { String.format(java.util.Locale.ROOT, "%02x", it) }

    @Test
    fun x25519MatchesRfc7748AndBitExactPythonE2eeVectors() {
        // Official RFC 7748 Section 6.1 vectors
        val alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val bobPriv = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val alicePub = X25519.publicFromPrivate(alicePriv)
        val bobPub = X25519.publicFromPrivate(bobPriv)
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", bytesToHex(alicePub))
        assertEquals("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bytesToHex(bobPub))
        val shared = X25519.scalarMult(bobPriv, alicePub)
        assertEquals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", bytesToHex(shared))

        // Bit-exact Python <-> Kotlin E2eeSession vector check
        val alicePubB64 = Base64.getEncoder().encodeToString(alicePub)
        val bobPubB64 = Base64.getEncoder().encodeToString(bobPub)
        val watchSession = E2eeSession.establish(
            role = "watch",
            myEphPriv = bobPriv,
            myEphPubB64 = bobPubB64,
            peerEphPubB64 = alicePubB64,
            pathId = "relay",
            roomId = "room_alpha_01",
            hostPubSpkiB64 = "HOST_SPKI_VEC",
            watchPubSpkiB64 = "WATCH_SPKI_VEC",
        )
        // Decrypt frame encrypted in Python host/claude_watch/e2ee.py
        val pyH2wFrame = Base64.getDecoder().decode(
            "4gEAAAABAAAAAAAAAAHw2OTHm4R9vqyZby7FggqP2TicK9iL0ahsmXgBKanJKWwUrBlck1kbXEC0eg1g+NrwsUtDGaIrOsZmzw=="
        )
        assertEquals("""{"type":"tts_chunk","text":"你好 Claude"}""", watchSession.decryptText(pyH2wFrame))

        // Replay same seq=1 frame must fail!
        var replayFailed = false
        try {
            watchSession.decryptText(pyH2wFrame)
        } catch (_: Exception) {
            replayFailed = true
        }
        assertTrue(replayFailed)

        // Encrypt in Kotlin and match Python's exact deterministic AES-GCM output!
        val ktW2hFrame = watchSession.encryptText("""{"type":"ping"}""")
        assertEquals(
            "4gEAAAABAAAAAAAAAAGbD7mS9utIAX3B4BhnVhAkcyBTBGQrppWPVqSqWUvk",
            Base64.getEncoder().encodeToString(ktW2hFrame),
        )

        // Edge relay HMAC subprotocol matches Python + JS bit-for-bit!
        val gateToken = E2eeSession.buildRelaySubprotocol(
            gateSecret = "test-gate-secret-1234",
            roomId = "room_alpha_01",
            role = "watch",
            nowSec = 29900000L * 60L + 10L,
        )
        assertEquals(
            "cw-v2.watch.29900000.553e2290d85ab544b894c8b116c54f627ac86710f70bb0711f530b7d02a0d934",
            gateToken,
        )

        val sessBytes = ProtocolCrypto.sessionActionSigningBytes(
            action = "resume",
            targetId = "0980b192-b0fa-41ac-8140-8e488dd20073",
            mode = "chat",
            monotonicSeq = 7L,
            timestampSec = 1796574400L,
        )
        assertEquals(
            "claude-watch-v2|session|resume|0980b192-b0fa-41ac-8140-8e488dd20073|chat|7|1796574400",
            String(sessBytes, java.nio.charset.StandardCharsets.UTF_8),
        )

        val delBytes = ProtocolCrypto.sessionActionSigningBytes(
            action = "delete",
            targetId = "0980b192-b0fa-41ac-8140-8e488dd20073",
            mode = "",
            monotonicSeq = 9L,
            timestampSec = 1796574500L,
        )
        assertEquals(
            "claude-watch-v2|session|delete|0980b192-b0fa-41ac-8140-8e488dd20073||9|1796574500",
            String(delBytes, java.nio.charset.StandardCharsets.UTF_8),
        )

        var badDelMode = false
        try {
            ProtocolCrypto.sessionActionSigningBytes(
                action = "delete",
                targetId = "0980b192-b0fa-41ac-8140-8e488dd20073",
                mode = "chat",
                monotonicSeq = 10L,
                timestampSec = 1796574501L,
            )
        } catch (_: IllegalArgumentException) {
            badDelMode = true
        }
        assertTrue(badDelMode)
    }

    @Test
    fun liveSessionInfoDecodesPerSessionConversationWithDefaults() {
        val withConv = ProtocolCrypto.json.decodeFromString(
            LiveSessionInfo.serializer(),
            """{"session_id":"cw-1","mode":"chat","title":"Weather","last_transcript":"Weather?","last_reply":"Sunny","last_reply_lang":"en-US"}""",
        )
        assertEquals("Weather?", withConv.lastTranscript)
        assertEquals("Sunny", withConv.lastReply)
        assertEquals("en-US", withConv.lastReplyLang)

        val legacy = ProtocolCrypto.json.decodeFromString(
            LiveSessionInfo.serializer(),
            """{"session_id":"cw-2","mode":"chat","title":"New Chat"}""",
        )
        assertEquals("", legacy.lastTranscript)
        assertEquals("", legacy.lastReply)
        assertEquals("en-US", legacy.lastReplyLang)
    }
}
