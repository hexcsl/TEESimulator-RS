package org.matrix.TEESimulator.pki

import java.security.cert.Certificate
import java.security.cert.X509Certificate
import org.matrix.TEESimulator.util.toHex

/**
 * What a Google RKP-issued keybox certificate states about the device it was provisioned for.
 *
 * RKP (Remote Key Provisioning) embeds a small CBOR map in certificate extension
 * 1.3.6.1.4.1.11129.2.1.30. It carries the manufacturer and build fingerprint of the device the
 * batch key was issued to, the verified-boot verdict and hash seen at provisioning, and an
 * approximate count of certificates issued to that device in the last 30 days — a documented
 * abuse signal offered to relying parties. A keybox from another (or shared) device is still
 * cryptographically valid, but attesting this device's own identity/boot hash under it leaves two
 * contradictory halves in the same certificate chain.
 *
 * Only decoding and logging live here; no key material is touched.
 */
data class KeyboxProvisioning(
    /** Documented key 1: approximate certificates issued to the device in the last 30 days. */
    val certificatesIssued30d: Long?,
    /** Key 3: manufacturer name (RKP form). */
    val manufacturer: String?,
    /** Key 5.1: verified-boot verdict at provisioning (e.g. APPROVED / NOT_APPROVED). */
    val bootVerdict: String?,
    /** Key 5.3: build verdict at provisioning. */
    val buildVerdict: String?,
    /** Key 5.2: verified-boot hash the keybox was provisioned with, when approved. */
    val verifiedBootHash: ByteArray?,
    /** Key 5.4: build fingerprint the keybox was provisioned with, when approved. */
    val buildFingerprint: String?,
    /** Key 4: validated attested entity (STRONG_BOX / TEE), when present. */
    val attestedEntity: String?,
    /** Everything decoded, for diagnostics. Keys not documented are preserved by number. */
    val raw: Map<Any?, Any?>,
) {
    private fun fingerprintParts(): List<String>? {
        val head = buildFingerprint?.substringBefore(':') ?: return null
        val parts = head.split('/')
        return if (parts.size >= 3) parts else null
    }

    val identityBrand: String?
        get() = fingerprintParts()?.getOrNull(0)
    val identityProduct: String?
        get() = fingerprintParts()?.getOrNull(1)
    val identityDevice: String?
        get() = fingerprintParts()?.getOrNull(2)

    fun summary(): String =
        "certsIssued30d=${certificatesIssued30d ?: "?"}, " +
            "manufacturer=${manufacturer ?: "?"}, " +
            "bootVerdict=${bootVerdict ?: "?"}, " +
            "buildVerdict=${buildVerdict ?: "?"}, " +
            "fingerprint=${buildFingerprint ?: "none"}, " +
            "verifiedBootHash=${verifiedBootHash?.toHex() ?: "none"}, " +
            "attestedEntity=${attestedEntity ?: "?"}"
}

/** Decodes the RKP provisioningInfo extension without external CBOR dependencies. */
object KeyboxProvisioningParser {
    private const val OID_PROVISIONING = "1.3.6.1.4.1.11129.2.1.30"

    fun parse(certificates: List<Certificate>): KeyboxProvisioning? {
        for (certificate in certificates) {
            val x509 = certificate as? X509Certificate ?: continue
            val encoded = runCatching { x509.getExtensionValue(OID_PROVISIONING) }.getOrNull()
                ?: continue
            val cbor = unwrapOctetStrings(encoded) ?: continue
            val decoded =
                runCatching { Cbor.decode(cbor) }.getOrNull() as? Map<*, *> ?: continue
            parseMap(decoded)?.let { return it }
        }
        return null
    }

    private fun parseMap(root: Map<*, *>): KeyboxProvisioning? {
        val map = root.entries.associate { (k, v) -> k to v }
        if (map.isEmpty()) return null

        fun value(key: Long): Any? = map[key] ?: map[key.toInt()] ?: map[key.toString()]
        fun asMap(v: Any?): Map<*, *>? = v as? Map<*, *>

        val validated = asMap(value(5L))
        fun validatedValue(key: Long): Any? {
            val m = validated ?: return null
            return m[key] ?: m[key.toInt()] ?: m[key.toString()]
        }

        val hash =
            (validatedValue(2L) as? ByteArray)?.takeIf {
                it.size == 32 && it.any { byte -> byte != 0.toByte() }
            }
        val fingerprint =
            (validatedValue(4L) as? String)?.trim()?.takeIf { it.isNotEmpty() }

        return KeyboxProvisioning(
            certificatesIssued30d = (value(1L) as? Number)?.toLong(),
            manufacturer = (value(3L) as? String)?.trim()?.takeIf { it.isNotEmpty() },
            bootVerdict = (validatedValue(1L) as? String)?.trim()?.takeIf { it.isNotEmpty() },
            buildVerdict = (validatedValue(3L) as? String)?.trim()?.takeIf { it.isNotEmpty() },
            verifiedBootHash = hash,
            buildFingerprint = fingerprint,
            attestedEntity = (value(4L) as? String)?.trim()?.takeIf { it.isNotEmpty() },
            raw = map,
        )
    }

    /** Strips up to two ASN.1 OCTET STRING wrappers around the CBOR map. */
    private fun unwrapOctetStrings(bytes: ByteArray): ByteArray? {
        var current = bytes
        repeat(2) {
            if (current.isEmpty() || (current[0].toInt() and 0xFF) != 0x04) return current
            current = readTlvContent(current) ?: return current
        }
        return current
    }

    private fun readTlvContent(bytes: ByteArray): ByteArray? {
        if (bytes.size < 2) return null
        var index = 1
        val first = bytes[index++].toInt() and 0xFF
        val length: Int
        if (first < 0x80) {
            length = first
        } else {
            val count = first and 0x7F
            if (count == 0 || count > 4 || index + count > bytes.size) return null
            var parsed = 0
            repeat(count) { parsed = (parsed shl 8) or (bytes[index++].toInt() and 0xFF) }
            length = parsed
        }
        if (length < 0 || index + length > bytes.size) return null
        return bytes.copyOfRange(index, index + length)
    }

    /** Minimal CBOR reader for uint/nint/bytes/text/array/map/tag/simple values. */
    private object Cbor {
        fun decode(bytes: ByteArray): Any? {
            val reader = Reader(bytes)
            return reader.read()
        }

        private class Reader(private val bytes: ByteArray) {
            private var pos = 0

            fun read(): Any? {
                val initial = readU8()
                val major = initial ushr 5
                val additional = initial and 0x1F
                val argument =
                    when {
                        additional < 24 -> additional.toLong()
                        additional == 24 -> readU8().toLong()
                        additional == 25 -> readUnsigned(2)
                        additional == 26 -> readUnsigned(4)
                        additional == 27 -> readUnsigned(8)
                        else -> throw IllegalArgumentException("unsupported CBOR additional info $additional")
                    }

                return when (major) {
                    0 -> argument
                    1 -> -1L - argument
                    2 -> readBytes(argument.toInt())
                    3 -> String(readBytes(argument.toInt()), Charsets.UTF_8)
                    4 -> {
                        val list = ArrayList<Any?>(argument.toInt())
                        repeat(argument.toInt()) { list.add(read()) }
                        list
                    }
                    5 -> {
                        val map = LinkedHashMap<Any?, Any?>()
                        repeat(argument.toInt()) {
                            val key = read()
                            val value = read()
                            map[key] = value
                        }
                        map
                    }
                    6 -> read() // tag number is in argument; return tagged content
                    7 ->
                        when (argument) {
                            20L -> false
                            21L -> true
                            22L, 23L -> null
                            else -> argument
                        }
                    else -> null
                }
            }

            private fun readU8(): Int {
                if (pos >= bytes.size) throw IllegalArgumentException("truncated CBOR")
                return bytes[pos++].toInt() and 0xFF
            }

            private fun readUnsigned(count: Int): Long {
                var value = 0L
                repeat(count) { value = (value shl 8) or readU8().toLong() }
                return value
            }

            private fun readBytes(count: Int): ByteArray {
                if (count < 0 || pos + count > bytes.size) {
                    throw IllegalArgumentException("truncated CBOR byte string")
                }
                return bytes.copyOfRange(pos, pos + count).also { pos += count }
            }
        }
    }
}
