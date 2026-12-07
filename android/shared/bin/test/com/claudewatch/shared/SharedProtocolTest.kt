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
}
