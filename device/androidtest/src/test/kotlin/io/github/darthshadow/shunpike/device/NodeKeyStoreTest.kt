package io.github.darthshadow.shunpike.device

import android.security.keystore.KeyPermanentlyInvalidatedException
import java.io.File
import java.security.ProviderException
import java.security.Security
import java.security.UnrecoverableKeyException
import javax.crypto.BadPaddingException
import javax.crypto.IllegalBlockSizeException
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

private const val STEPS = 4

// What Android's Keystore cipher throws from doFinal when nothing shows that the key is lost: IllegalBlockSizeException
// for every error without a case of its own, and BadPaddingException for a refused argument. A failed tag is an
// AEADBadTagException, which the sequences that replace the Keystore key get from the real cipher.
private val DECRYPT_FAILURES = listOf(IllegalBlockSizeException(), BadPaddingException())

/**
 * Every sequence of [STEPS] events on one key file, followed by a load, on Android's own AtomicFile of each API level.
 * The Keystore is a stand-in with JVM AES keys, because there is no Android Keystore off a device, and a
 * [FailingDecryption] stands for a Keystore that fails between the lookup and the end of a decryption.
 *
 * The reference says what a load may answer: the key of the last save that returned, as long as the Keystore key that
 * sealed it can still be used. A save that failed or died changes nothing.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [24, 36], shadows = [FaultingAtomicFile::class])
class NodeKeyStoreTest {
    @get:Rule
    val folder = TemporaryFolder()

    @Test
    fun everySequenceKeepsTheStoredKey() {
        val dir = folder.newFolder()
        forEverySequence(Event.entries, STEPS) { Run(dir, it).run() }
    }

    private enum class Event(val fault: Fault = Fault.NONE) {
        SAVE,
        SAVE_WRITE_FAILS(Fault.WRITE_FAILS),
        SAVE_DIES_WRITING(Fault.DIES_WRITING),
        SAVE_CREATE_FILE_FAILS(Fault.CREATE_FAILS),
        SAVE_DIES_CREATING_FILE(Fault.DIES_CREATING),
        SAVE_DIES_BEFORE_COMMIT(Fault.DIES_BEFORE_COMMIT),
        SAVE_KEYSTORE_DOWN,
        LOAD,
        LOAD_KEYSTORE_DOWN,
        KEY_REMOVED,
        KEY_INVALID_AT_LOOKUP,
        KEY_INVALID_AT_USE,
        LOAD_DECRYPT_FAILS,
    }

    private class Run(dir: File, private val history: List<Event>) {
        private val keystore = FakeKeystore()
        private val file: File

        // The reference. A key is named by the step that saved it.
        private var stored: Int? = null
        private var sealedBy = 0

        // While no save has returned, a key that was fully written by a save that died may turn up.
        private val unfinished = mutableListOf<Pair<Int, Int>>()

        private var trace = ""

        init {
            dir.listFiles()?.forEach { check(it.delete()) }
            file = File(dir, "node-key.bin")
        }

        fun run() {
            for ((index, event) in history.withIndex()) {
                trace = history.subList(0, index + 1).toString()
                when (event) {
                    Event.LOAD -> load()
                    Event.LOAD_KEYSTORE_DOWN -> load(keystoreDown = true)
                    Event.LOAD_DECRYPT_FAILS -> DECRYPT_FAILURES.forEach { load(decryptFailure = it) }
                    Event.KEY_REMOVED -> keystore.remove()
                    Event.KEY_INVALID_AT_LOOKUP -> keystore.invalidAtLookup = true
                    Event.KEY_INVALID_AT_USE -> keystore.invalidAtUse = true
                    else -> save(event, index + 1)
                }
            }
            trace = (history + Event.LOAD).toString()
            load()
        }

        private fun save(event: Event, label: Int) {
            val usableBefore = keystore.usable()
            keystore.down = event == Event.SAVE_KEYSTORE_DOWN
            FaultingAtomicFile.fault = event.fault
            val failure = runCatching { NodeKeyStore(file, keystore).save(key(label)) }.exceptionOrNull()
            FaultingAtomicFile.fault = Fault.NONE
            FaultingAtomicFile.opened?.close()
            keystore.down = false

            val want = when {
                event == Event.SAVE_KEYSTORE_DOWN -> NodeKeyStoreException::class.java
                event.fault == Fault.NONE -> null
                event.fault == Fault.CREATE_FAILS || event.fault == Fault.WRITE_FAILS -> NodeKeyStoreException::class.java
                else -> Crash::class.java
            }
            assertEquals("$trace: the save ended with $failure", want, failure?.javaClass)
            if (usableBefore != null) {
                assertEquals("$trace: a usable Keystore key must be kept", usableBefore, keystore.usable())
            }
            if (want == null) {
                stored = label
                sealedBy = checkNotNull(keystore.usable())
                unfinished.clear()
            } else if (event.fault == Fault.DIES_BEFORE_COMMIT && stored == null) {
                unfinished.add(label to checkNotNull(keystore.usable()))
            }
        }

        private fun load(keystoreDown: Boolean = false, decryptFailure: Exception? = null) {
            // A key that is gone or invalidated never gets as far as decrypting, so only a usable one meets the failure.
            val failing = decryptFailure?.takeIf { keystore.usable() != null }?.let(::FailingDecryption)
            failing?.let { Security.insertProviderAt(it, 1) }
            keystore.down = keystoreDown
            val result = runCatching { NodeKeyStore(file, keystore).load() }
            keystore.down = false
            failing?.let { Security.removeProvider(it.name) }
            val got = result.fold(
                { bytes -> if (bytes == null) NO_KEY else describe(bytes) },
                { if (it is NodeKeyStoreException) STORE_ERROR else it.toString() },
            )

            val committed = stored
            val wanted = when {
                committed != null && (keystoreDown || failing != null) -> listOf(STORE_ERROR)
                committed != null -> listOf(if (sealedBy == keystore.usable()) "key $committed" else NO_KEY)
                // With nothing stored, a half-written file may be there or not, so the Keystore may be asked or not.
                keystoreDown || failing != null -> listOf(NO_KEY, STORE_ERROR)
                else -> listOf(NO_KEY) + unfinished.filter { it.second == keystore.usable() }.map { "key ${it.first}" }
            }
            val how = decryptFailure?.let { " failing with ${it.javaClass.simpleName}" }.orEmpty()
            assertTrue("$trace$how: want ${wanted.joinToString(" or ")}, got $got", got in wanted)
        }
    }

    /** The Keystore with at most one key, numbered in the order the keys were made. */
    private class FakeKeystore : NodeKeyStore.KeyAccess {
        private var current: Int? = null
        private var made = 0
        var invalidAtLookup = false
        var invalidAtUse = false
        var down = false

        fun usable(): Int? = current.takeUnless { invalidAtLookup || invalidAtUse }

        fun remove() {
            current = null
            invalidAtLookup = false
            invalidAtUse = false
        }

        override fun existing(): SecretKey? {
            // Android reports a failing Keystore service this way, with no invalidation in the cause chain.
            if (down) throw UnrecoverableKeyException("the Keystore service failed")
            val id = current ?: return null
            if (invalidAtLookup) {
                throw UnrecoverableKeyException("invalidated").initCause(KeyPermanentlyInvalidatedException())
            }
            return if (invalidAtUse) InvalidatedKey else aes(id)
        }

        override fun create(): SecretKey {
            if (down) throw ProviderException("the Keystore service failed")
            remove()
            made++
            current = made
            return aes(made)
        }

        private fun aes(id: Int): SecretKey = SecretKeySpec(ByteArray(32) { id.toByte() }, "AES")
    }

    /** A key that the lookup still hands out, and that fails when a cipher takes it. */
    private object InvalidatedKey : SecretKey {
        override fun getAlgorithm() = "AES"

        override fun getFormat() = "RAW"

        override fun getEncoded(): ByteArray = throw KeyPermanentlyInvalidatedException()
    }

    private companion object {
        const val NO_KEY = "no key"
        const val STORE_ERROR = "the store error"

        fun key(label: Int) = ByteArray(32) { label.toByte() }

        fun describe(bytes: ByteArray): String {
            val label = bytes.firstOrNull()?.toInt() ?: return "an empty key"
            return if (bytes.contentEquals(key(label))) "key $label" else "a damaged key"
        }
    }
}
