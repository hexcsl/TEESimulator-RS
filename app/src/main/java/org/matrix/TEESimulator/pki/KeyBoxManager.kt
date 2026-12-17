package org.matrix.TEESimulator.pki

import android.os.Build
import android.security.keystore.KeyProperties
import java.io.File
import java.io.StringReader
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.util.concurrent.ConcurrentHashMap
import org.matrix.TEESimulator.config.ConfigurationManager.CONFIG_PATH
import org.matrix.TEESimulator.logging.SystemLogger
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParserFactory

/**
 * Manages the loading, parsing, and caching of attestation key stores from XML files.
 *
 * This object is the sole authority for accessing the cryptographic keys and certificates used to
 * sign simulated attestations. It is designed to be highly efficient and robust, parsing each key
 * store file only once and handling common structural variations found in real-world keybox files.
 *
 * The core design principles are:
 * 1. Efficiency through Single-Pass Parsing: Each XML file is read from disk and parsed in a single
 *    forward pass. The results are cached in memory. Subsequent requests for keys from the same
 *    file are served instantly from the cache.
 * 2. Robustness over Strictness: The parser does not rely on rigid structural tags like
 *    `<NumberOfKeyboxes>`. Instead, it discovers and iterates through all `<Key>` tags it finds,
 *    making it resilient to different file layouts.
 * 3. Clear Naming Convention: To avoid confusion, "Key Store" refers to the entire XML file, while
 *    "KeyBox" refers to the data class containing a single `(KeyPair, CertificateChain)` tuple,
 *    which is the cryptographic entity we care about.
 */
object KeyBoxManager {

    // The in-memory cache.
    // Key: The file name of the key store (e.g., "keybox.xml").
    // Value: A map of all keys found in that file, keyed by their algorithm name (e.g., "EC",
    // "RSA").
    private val keyStoreCache = ConcurrentHashMap<String, Map<String, KeyBox>>()

    // RKP provisioningInfo (OID 1.3.6.1.4.1.11129.2.1.30) decoded once per keybox file. Null is
    // remembered separately because ConcurrentHashMap does not accept null values.
    private val provisioningCache = ConcurrentHashMap<String, KeyboxProvisioning>()
    private val provisioningMisses = ConcurrentHashMap.newKeySet<String>()
    private val provisioningLogged = ConcurrentHashMap.newKeySet<String>()
    private val sharedStrongBoxWarned = ConcurrentHashMap.newKeySet<String>()

    /**
     * Retrieves a specific attestation key (KeyPair and Certificate Chain) for a given algorithm
     * from a specified key store file.
     *
     * This is the primary public API. It transparently handles caching, loading, and parsing.
     *
     * @param keyStoreFileName The name of the XML file (e.g., "aosp_keybox.xml").
     * @param algorithm The algorithm name (e.g., "EC" or "RSA").
     * @return The requested [KeyBox], or `null` if the file doesn't exist or doesn't contain a key
     *   for the specified algorithm.
     */
    fun getAttestationKey(keyStoreFileName: String, algorithm: String): KeyBox? {
        // Atomically get the parsed key map for the file from the cache.
        // If it's not in the cache, the `getOrPut` block is executed to parse and store it.
        val keyMap = loadKeyMap(keyStoreFileName)
        val keyBox = keyMap[algorithm]
        if (keyBox != null) {
            // Surface attestation cert serials on every fetch so a revoked/leaked keybox is
            // obvious from logcat alone -- Google's CRL and Duck's "mass abuse" check both match
            // by certificate serial (lowercase hex). Logged here rather than at parse time because
            // the parse is cached and would emit at most once per boot.
            val serials =
                keyBox.certificates.joinToString(", ") { cert ->
                    (cert as? X509Certificate)?.serialNumber?.toString(16) ?: "?"
                }
            SystemLogger.info(
                "Using $algorithm keybox $keyStoreFileName; attestation cert serials (hex): $serials"
            )
            logProvisioningOnce(keyStoreFileName)
        }
        return keyBox
    }

    /**
     * Retrieves any usable attestation key from a key store file, preferring EC.
     *
     * EC is the modern device-attestation key type and validly signs a leaf carrying either an EC
     * or an RSA subject key. This is the fail-safe used when no algorithm-matching key exists, so
     * patching can still re-root the chain under the keybox instead of leaking the device's real
     * attestation.
     *
     * @param keyStoreFileName The name of the XML file (e.g., "keybox.xml").
     * @return The preferred [KeyBox], or `null` if the file contains no usable key.
     */
    fun getAnyAttestationKey(keyStoreFileName: String): KeyBox? {
        val keyMap = loadKeyMap(keyStoreFileName)
        if (keyMap.isNotEmpty()) logProvisioningOnce(keyStoreFileName)
        return keyMap[KeyProperties.KEY_ALGORITHM_EC] ?: keyMap.values.firstOrNull()
    }

    /**
     * Returns what the RKP provisioningInfo extension in [keyStoreFileName] says about the device
     * the keybox was issued to, or null for factory keyboxes / keyboxes without the extension.
     * Parsed once per file and invalidated together with the key cache.
     */
    fun getProvisioning(keyStoreFileName: String): KeyboxProvisioning? {
        provisioningCache[keyStoreFileName]?.let { return it }
        if (provisioningMisses.contains(keyStoreFileName)) return null
        val keyMap = loadKeyMap(keyStoreFileName)
        val certificates = keyMap.values.flatMap { it.certificates }
        if (certificates.isEmpty()) {
            provisioningMisses.add(keyStoreFileName)
            return null
        }
        val parsed = KeyboxProvisioningParser.parse(certificates)
        if (parsed != null) provisioningCache[keyStoreFileName] = parsed
        else provisioningMisses.add(keyStoreFileName)
        return parsed
    }

    /** Verified-boot hash stated by the keybox's RKP provisioningInfo, when present. */
    fun getProvisioningBootHash(keyStoreFileName: String): ByteArray? =
        getProvisioning(keyStoreFileName)?.verifiedBootHash

    private fun logProvisioningOnce(keyStoreFileName: String) {
        if (!provisioningLogged.add(keyStoreFileName)) return
        val provisioning = getProvisioning(keyStoreFileName) ?: return
        SystemLogger.info("Keybox $keyStoreFileName RKP provisioningInfo: ${provisioning.summary()}")
        val mismatches = buildList {
            provisioning.manufacturer?.let {
                if (!it.equals(Build.MANUFACTURER, ignoreCase = true)) {
                    add("manufacturer='$it' vs device='${Build.MANUFACTURER}'")
                }
            }
            provisioning.identityBrand?.let {
                if (!it.equals(Build.BRAND, ignoreCase = true)) {
                    add("brand='$it' vs device='${Build.BRAND}'")
                }
            }
            provisioning.identityProduct?.let {
                if (!it.equals(Build.PRODUCT, ignoreCase = true)) {
                    add("product='$it' vs device='${Build.PRODUCT}'")
                }
            }
            provisioning.identityDevice?.let {
                if (!it.equals(Build.DEVICE, ignoreCase = true)) {
                    add("device='$it' vs device='${Build.DEVICE}'")
                }
            }
        }
        if (mismatches.isNotEmpty()) {
            SystemLogger.warning(
                "Keybox $keyStoreFileName was provisioned for a different device identity " +
                    "(${mismatches.joinToString("; ")}); attesting this device under it leaves a " +
                    "cross-device tell visible in its RKP certificate"
            )
        }
        provisioning.certificatesIssued30d?.let { count ->
            if (count >= 10) {
                SystemLogger.warning(
                    "Keybox $keyStoreFileName reports $count certificates issued in the last 30 " +
                        "days (Google abuse signal; shared/public RKP keyboxes are usually rejected)"
                )
            }
        }
        provisioning.bootVerdict?.let { verdict ->
            if (!verdict.equals("APPROVED", ignoreCase = true)) {
                SystemLogger.warning(
                    "Keybox $keyStoreFileName RKP provisioningInfo records verified-boot verdict " +
                        "'$verdict' at issuance"
                )
            }
        }
    }

    /**
     * Warn once when a StrongBox key is signed by a keybox whose batch certificate names the TEE
     * level. Hardware provisions the two levels with separate batch keys, so the leaf's issuer
     * (TEE) and its attestation record (StrongBox) then contradict each other.
     */
    fun warnSharedStrongBoxKeybox(keyStoreFileName: String) {
        if (!sharedStrongBoxWarned.add(keyStoreFileName)) return
        SystemLogger.warning(
            "StrongBox key uses shared keybox '$keyStoreFileName' (issuer names TEE, record says " +
                "StrongBox). Provide keybox_strongbox.xml or enable strongbox_force_broken to " +
                "avoid this impossible combination."
        )
    }

    /**
     * Returns the parsed keys of a key store file, cached. An empty result (file missing, read
     * mid-write, or no parsable key) is not cached: otherwise one bad read stuck as "No usable
     * attestation key" (-75) until the next FileObserver event or engine restart.
     */
    private fun loadKeyMap(keyStoreFileName: String): Map<String, KeyBox> {
        keyStoreCache[keyStoreFileName]?.let { return it }
        val parsed = parseKeyStoreFile(keyStoreFileName)
        if (parsed.isNotEmpty()) keyStoreCache[keyStoreFileName] = parsed
        return parsed
    }

    /**
     * Removes the cached data for a specific key store file.
     *
     * Calling this will force the file to be re-read and re-parsed from disk the next time
     * [getAttestationKey] is called for this filename.
     *
     * @param keyStoreFileName The name of the file to remove from the cache (e.g., "keybox.xml").
     */
    fun invalidateCache(keyStoreFileName: String) {
        provisioningCache.remove(keyStoreFileName)
        provisioningMisses.remove(keyStoreFileName)
        provisioningLogged.remove(keyStoreFileName)
        sharedStrongBoxWarned.remove(keyStoreFileName)
        // ConcurrentHashMap.remove returns the value if it existed, or null if it didn't.
        if (keyStoreCache.remove(keyStoreFileName) != null) {
            SystemLogger.info("Invalidated cache for key store file: $keyStoreFileName")
        } else {
            SystemLogger.debug(
                "Requested cache invalidation for '$keyStoreFileName', but it was not loaded."
            )
        }
    }

    /**
     * Reads and parses an entire key store XML file, extracting all valid keys. This function is
     * called only once per file name.
     *
     * @param fileName The name of the XML file to parse.
     * @return A map of all successfully parsed keys from the file, keyed by algorithm.
     */
    private fun parseKeyStoreFile(fileName: String): Map<String, KeyBox> {
        val filePath = File(CONFIG_PATH, fileName)
        SystemLogger.info("Parsing new key store file: ${filePath.absolutePath}")

        if (!filePath.exists()) {
            SystemLogger.error("Key store file not found: ${filePath.absolutePath}")
            return emptyMap()
        }

        return try {
            val xmlContent = filePath.readText().trimStart('\uFEFF', '\uFFFE', ' ')
            parseKeysFromXml(xmlContent)
        } catch (e: Exception) {
            SystemLogger.error("Fatal error parsing key store file '$fileName'", e)
            emptyMap()
        }
    }

    /**
     * The core single-pass XML parser. It iterates through the XML stream once, using a state
     * machine to collect the data for each `<Key>` entry.
     *
     * @param xmlContent The raw XML string.
     * @return A map of algorithm names to their corresponding [KeyBox] objects.
     */
    private fun parseKeysFromXml(xmlContent: String): Map<String, KeyBox> {
        val foundKeys = mutableMapOf<String, KeyBox>()
        val parser =
            XmlPullParserFactory.newInstance().newPullParser().apply {
                setInput(StringReader(xmlContent))
            }

        // State variables for the current <Key> being parsed.
        var currentAlgorithm: String? = null
        var currentPrivateKeyPem: String? = null
        val currentCertificatePems = mutableListOf<String>()
        var isInsidePrivateKeyTag = false
        var isInsideCertificateTag = false

        var eventType = parser.eventType
        while (eventType != XmlPullParser.END_DOCUMENT) {
            when (eventType) {
                XmlPullParser.START_TAG -> {
                    when (parser.name) {
                        // When we enter a <Key> tag, we read its algorithm and reset state.
                        "Key" -> {
                            currentAlgorithm = parser.getAttributeValue(null, "algorithm")
                            currentPrivateKeyPem = null
                            currentCertificatePems.clear()
                        }
                        "PrivateKey" -> isInsidePrivateKeyTag = true
                        "Certificate" -> isInsideCertificateTag = true
                    }
                }

                XmlPullParser.TEXT -> {
                    // If we find text content, we check our state to see where it belongs.
                    if (parser.isWhitespace) {
                        eventType = parser.next()
                        continue
                    }
                    when {
                        isInsidePrivateKeyTag -> currentPrivateKeyPem = parser.text
                        isInsideCertificateTag -> currentCertificatePems.add(parser.text)
                    }
                }

                XmlPullParser.END_TAG -> {
                    when (parser.name) {
                        "PrivateKey" -> isInsidePrivateKeyTag = false
                        "Certificate" -> isInsideCertificateTag = false

                        // The </Key> tag is our trigger to finalize and store the KeyBox.
                        "Key" -> {
                            // Use runCatching to ensure one malformed key doesn't stop the whole
                            // process.
                            runCatching {
                                    val xmlAlgorithm = currentAlgorithm
                                    val keyPem = currentPrivateKeyPem
                                    if (
                                        xmlAlgorithm != null &&
                                            keyPem != null &&
                                            currentCertificatePems.isNotEmpty()
                                    ) {
                                        val parsedPair =
                                            (CertificateHelper.parsePemKeyPair(keyPem)
                                                    as CertificateHelper.OperationResult.Success)
                                                .data
                                        val certificates =
                                            currentCertificatePems.map {
                                                (CertificateHelper.parsePemCertificate(it)
                                                        as
                                                        CertificateHelper.OperationResult.Success)
                                                    .data
                                            }
                                        // A PKCS#8 private key comes back without its public half;
                                        // the first certificate of the entry is the attestation
                                        // key's own cert, so take the public key from there.
                                        val keyPair =
                                            if (parsedPair.public != null) parsedPair
                                            else
                                                java.security.KeyPair(
                                                    certificates.first().publicKey,
                                                    parsedPair.private,
                                                )

                                        // Derive the TRUE algorithm from the key object itself.
                                        // This is our source of truth.
                                        val derivedAlgorithm =
                                            when (keyPair.private) {
                                                is RSAPrivateKey -> KeyProperties.KEY_ALGORITHM_RSA
                                                is ECPrivateKey -> KeyProperties.KEY_ALGORITHM_EC
                                                else ->
                                                    throw IllegalArgumentException(
                                                        "Unsupported key type found: ${keyPair.private.javaClass.name}"
                                                    )
                                            }

                                        // Normalize the algorithm from the XML tag to compare it
                                        // fairly with the derived algorithm.
                                        val normalizedXmlAlgorithm =
                                            when {
                                                xmlAlgorithm.contains("RSA", ignoreCase = true) ==
                                                    true -> KeyProperties.KEY_ALGORITHM_RSA
                                                xmlAlgorithm.contains("EC", ignoreCase = true) ==
                                                    true -> KeyProperties.KEY_ALGORITHM_EC
                                                else -> xmlAlgorithm
                                            }

                                        // Warn the user if the XML tag was misleading.
                                        if (normalizedXmlAlgorithm != derivedAlgorithm) {
                                            SystemLogger.warning(
                                                "Key algorithm mismatch in XML file. Tag said '$xmlAlgorithm' but key is actually '$derivedAlgorithm'. Using the correct derived algorithm."
                                            )
                                        }

                                        if (foundKeys.containsKey(derivedAlgorithm)) {
                                            SystemLogger.warning(
                                                "Duplicate key found for algorithm '$derivedAlgorithm'. The later one in the file will be used."
                                            )
                                        }
                                        foundKeys[derivedAlgorithm] = KeyBox(keyPair, certificates)
                                    }
                                }
                                .onFailure {
                                    SystemLogger.error(
                                        "Failed to parse a <Key> entry for algorithm '$currentAlgorithm'",
                                        it,
                                    )
                                }
                        }
                    }
                }
            }
            eventType = parser.next()
        }
        SystemLogger.info("Finished parsing, found ${foundKeys.size} valid keys.")
        return foundKeys
    }
}
