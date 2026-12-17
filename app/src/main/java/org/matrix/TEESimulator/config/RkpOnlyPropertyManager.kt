package org.matrix.TEESimulator.config

import android.os.SystemProperties
import java.io.File
import org.matrix.TEESimulator.logging.SystemLogger

/**
 * Deletes the vendor `remote_provisioning.*.rkp_only` switches while the simulator is active.
 *
 * These two properties decide whether keystore2 may fall back to a batch attestation key or insists
 * on RKP keys only. Unset is read as false by keystore2 and by our hook, so deleting them lets the
 * keybox path work without leaving the suspicious `true -> false` flipped reading. They are plain
 * (non-persist) properties, so a reboot or removing the module restores the vendor defaults.
 *
 * OnePlus Android 16 vendor props re-apply them every boot (and occasionally later); the daemon
 * therefore deletes at start and re-checks periodically. Ported from JingMatrix/TEESimulator
 * commit f3fbd12.
 */
object RkpOnlyPropertyManager {
    private val PROPERTIES =
        listOf("remote_provisioning.tee.rkp_only", "remote_provisioning.strongbox.rkp_only")
    private val ORIGINAL_FILE = File("/data/adb/tricky_store/rkp_only_original.txt")
    private const val WATCH_INTERVAL_MS = 30_000L

    @Synchronized
    fun apply() {
        for (name in PROPERTIES) {
            val value = runCatching { SystemProperties.get(name, "") }.getOrDefault("")
            if (value.isEmpty() || !isEnabledValue(value)) continue
            recordOriginal(name, value)
            if (deleteProperty(name)) {
                SystemLogger.info("RkpOnly: deleted $name (was '$value') so keybox fallback is reachable")
            } else {
                SystemLogger.warning("RkpOnly: failed to delete $name (was '$value')")
            }
        }
    }

    fun startWatch() {
        Thread(
                {
                    while (true) {
                        val slept = runCatching { Thread.sleep(WATCH_INTERVAL_MS) }.isSuccess
                        if (!slept) break
                        runCatching { apply() }
                    }
                },
                "RkpOnlyWatch",
            )
            .apply { isDaemon = true }
            .start()
    }

    private fun isEnabledValue(value: String): Boolean =
        value.equals("true", ignoreCase = true) ||
            value.equals("on", ignoreCase = true) ||
            value.equals("yes", ignoreCase = true) ||
            value == "1"

    private fun deleteProperty(name: String): Boolean {
        val commands =
            listOf(
                arrayOf("resetprop", "--delete", name),
                arrayOf("resetprop", "-d", name),
            )
        for (command in commands) {
            val exit =
                runCatching {
                        val process = Runtime.getRuntime().exec(command)
                        process.waitFor()
                    }
                    .getOrDefault(-1)
            if (exit == 0) return true
        }
        return false
    }

    private fun recordOriginal(name: String, value: String) {
        runCatching {
            val existing = if (ORIGINAL_FILE.isFile) ORIGINAL_FILE.readLines() else emptyList()
            if (existing.none { it.startsWith("$name=") }) {
                ORIGINAL_FILE.parentFile?.mkdirs()
                ORIGINAL_FILE.appendText("$name=$value\n")
            }
        }
    }
}
