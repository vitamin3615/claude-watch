package com.claudewatch.shared

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Explicit [uint16_be len][uint16_be seq][raw 20ms Opus payload] framer matching host/claude_watch/speech.py.
 * Enforces identical 2 MiB ceiling on BOTH pack() and unpack().
 */
object OpusFramer {
    const val HEADER_BYTES = 4
    const val MAX_SINGLE_FRAME_BYTES = 1500
    const val MAX_TOTAL_FRAMES = 6000
    const val MAX_TOTAL_BYTES = 2 * 1024 * 1024

    fun pack(frames: List<ByteArray>, startSeq: Int = 0, maxBytes: Int = MAX_TOTAL_BYTES): ByteArray {
        require(frames.isNotEmpty() && frames.size <= MAX_TOTAL_FRAMES) { "Invalid Opus frame count: ${frames.size}" }
        val out = ByteArrayOutputStream()
        val hdr = ByteBuffer.allocate(HEADER_BYTES).order(ByteOrder.BIG_ENDIAN)
        frames.forEachIndexed { idx, frame ->
            require(frame.isNotEmpty() && frame.size <= MAX_SINGLE_FRAME_BYTES) {
                "Invalid Opus frame length: ${frame.size}"
            }
            require(out.size() + HEADER_BYTES + frame.size <= maxBytes) {
                "Framed Opus stream exceeds $maxBytes bytes"
            }
            hdr.clear()
            hdr.putShort(frame.size.toShort())
            hdr.putShort(((startSeq + idx) and 0xFFFF).toShort())
            out.write(hdr.array())
            out.write(frame)
        }
        return out.toByteArray()
    }

    fun unpack(framed: ByteArray, maxBytes: Int = MAX_TOTAL_BYTES): List<ByteArray> {
        require(framed.isNotEmpty() && framed.size <= maxBytes) { "Invalid framed stream size: ${framed.size}" }
        val frames = mutableListOf<ByteArray>()
        var pos = 0
        var expectedSeq: Int? = null
        val buf = ByteBuffer.wrap(framed).order(ByteOrder.BIG_ENDIAN)

        while (pos < framed.size) {
            require(pos + HEADER_BYTES <= framed.size) { "Truncated Opus frame header" }
            val len = buf.getShort(pos).toInt() and 0xFFFF
            val seq = buf.getShort(pos + 2).toInt() and 0xFFFF
            pos += HEADER_BYTES
            require(len in 1..MAX_SINGLE_FRAME_BYTES) { "Invalid Opus frame len: $len" }
            require(pos + len <= framed.size) { "Truncated Opus frame payload" }
            if (expectedSeq != null) {
                require(seq == expectedSeq) { "Out-of-order Opus seq: got $seq expected $expectedSeq" }
            }
            expectedSeq = (seq + 1) and 0xFFFF
            frames.add(framed.copyOfRange(pos, pos + len))
            pos += len
            require(frames.size <= MAX_TOTAL_FRAMES) { "Exceeded max frame count" }
        }
        return frames
    }
}
