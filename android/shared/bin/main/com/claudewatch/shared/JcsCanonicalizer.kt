package com.claudewatch.shared

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.math.BigDecimal
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.Locale

/**
 * Hardened RFC 8785 (JCS) canonical serializer matching host/claude_watch/crypto.py byte-for-byte.
 * - Rejects NUL bytes, unpaired UTF-16 surrogates, and NaN/Infinity.
 * - Implements RFC 8785 §3.2.2.3 (ECMAScript Number.toString) for exact Python<->Kotlin float parity.
 * - Normalizes -0.0 -> 0 and integer-valued IEEE 754 doubles (e.g. 1.0 -> 1).
 * - Sorts object keys by UTF-16 code units.
 */
object JcsCanonicalizer {
    private val json = Json { ignoreUnknownKeys = true }

    fun canonicalBytes(element: JsonElement): ByteArray {
        val sb = StringBuilder()
        writeElement(element, sb)
        val encoder = StandardCharsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val bb = encoder.encode(CharBuffer.wrap(sb))
        val out = ByteArray(bb.remaining())
        bb.get(out)
        return out
    }

    fun canonicalBytes(rawJson: String): ByteArray = canonicalBytes(json.parseToJsonElement(rawJson))

    private fun writeElement(el: JsonElement, sb: StringBuilder) {
        when (el) {
            is JsonNull -> sb.append("null")
            is JsonPrimitive -> {
                if (el.isString) {
                    writeJsonString(el.content, sb)
                } else {
                    val raw = el.content
                    if (raw == "true" || raw == "false") {
                        sb.append(raw)
                    } else {
                        sb.append(canonicalNumber(raw))
                    }
                }
            }
            is JsonArray -> {
                sb.append('[')
                el.forEachIndexed { idx, item ->
                    if (idx > 0) sb.append(',')
                    writeElement(item, sb)
                }
                sb.append(']')
            }
            is JsonObject -> {
                sb.append('{')
                val sortedKeys = el.keys.sorted()
                sortedKeys.forEachIndexed { idx, key ->
                    if (idx > 0) sb.append(',')
                    writeJsonString(key, sb)
                    sb.append(':')
                    writeElement(el.getValue(key), sb)
                }
                sb.append('}')
            }
        }
    }

    internal fun canonicalNumber(raw: String): String {
        val d = raw.toDoubleOrNull() ?: throw IllegalArgumentException("Invalid JSON number: $raw")
        require(!d.isNaN() && !d.isInfinite()) { "NaN/Infinity prohibited in RFC 8785 JCS" }
        if (d == 0.0) return "0"
        // Fast exact path for 64-bit integers
        raw.toLongOrNull()?.let { return it.toString() }
        // Integer-valued IEEE 754 doubles within safe ES6 non-exponential range
        if (d % 1.0 == 0.0 && kotlin.math.abs(d) < 1e21) {
            return BigDecimal.valueOf(d).toBigInteger().toString()
        }
        // RFC 8785 §3.2.2.3 (ECMAScript Number.toString) matching Python _format_jcs_float
        val sign = if (d < 0.0) "-" else ""
        val bd = BigDecimal.valueOf(kotlin.math.abs(d)).stripTrailingZeros()
        val digits = bd.unscaledValue().toString()
        val k = digits.length
        val n = k - bd.scale() // value = 0.<digits> * 10^n
        return when {
            k in 1..n && n <= 21 -> sign + digits + "0".repeat(n - k)
            n in 1..21 -> sign + digits.substring(0, n) + "." + digits.substring(n)
            n in -5..0 -> sign + "0." + "0".repeat(-n) + digits
            else -> {
                val mant = if (k == 1) digits else "${digits[0]}.${digits.substring(1)}"
                val eVal = n - 1
                val eSign = if (eVal >= 0) "+" else "-"
                "$sign${mant}e$eSign${kotlin.math.abs(eVal)}"
            }
        }
    }

    private fun writeJsonString(s: String, sb: StringBuilder) {
        sb.append('"')
        var i = 0
        while (i < s.length) {
            val ch = s[i]
            require(ch != '\u0000') { "NUL byte prohibited in JCS" }
            if (Character.isHighSurrogate(ch)) {
                require(i + 1 < s.length && Character.isLowSurrogate(s[i + 1])) {
                    "Unpaired high UTF-16 surrogate prohibited in JCS"
                }
                sb.append(ch).append(s[i + 1])
                i += 2
                continue
            }
            require(!Character.isLowSurrogate(ch)) { "Unpaired low UTF-16 surrogate prohibited in JCS" }
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
            i++
        }
        sb.append('"')
    }
}
