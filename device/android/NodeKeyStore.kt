package io.github.darthshadow.shunpike.device

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.IllegalBlockSizeException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** A store call failed for a reason that may pass. The stored key, if any, is untouched. */
class NodeKeyStoreException(message: String, cause: Throwable) : Exception(message, cause)

/**
 * Keeps a device's node private key for one server and one account, named by the app's opaque [storageKey].
 *
 * [storageKey] is any string of 1 to 1024 bytes of UTF-8; the characters do not matter, because only its SHA-256 (lowercase
 * hex) is used: the file is `shunpike-node-key-<hex>.bin` and the Keystore alias is `shunpike-node-key.<hex>`. Another
 * [storageKey] never reads this one's key; the same one always does. An invalid [storageKey] throws
 * [IllegalArgumentException].
 *
 * The key sits in a file under the app's no-backup folder, encrypted with an Android Keystore key, so it never goes to
 * a backup and the file alone is useless. [load] returns null when no key is stored and when the stored key is
 * permanently lost: a Keystore key that is gone (`getKey` returns null) or invalidated (a
 * [KeyPermanentlyInvalidatedException], alone or as the cause of an [UnrecoverableKeyException]), or a file that no
 * longer decrypts. The caller then lets the core make a new key and saves it. Every other Keystore or I/O error, an
 * [UnrecoverableKeyException] with any other cause included, throws [NodeKeyStoreException] and leaves the file alone,
 * because the key may still be there when the error passes: Android's Keystore reports a transient service error
 * from `getKey` as an [UnrecoverableKeyException], and `containsAlias` answers false for it, so the store never asks
 * `containsAlias`.
 */
class NodeKeyStore internal constructor(private val file: File, private val keys: KeyAccess) {
    constructor(context: Context, storageKey: String) : this(
        File(context.noBackupFilesDir, "$PREFIX-${digest(storageKey)}.bin"),
        AndroidKeys("$PREFIX.${digest(storageKey)}"),
    )

    /** Returns the stored key, or null when there is none or it is permanently lost. */
    @Throws(NodeKeyStoreException::class)
    fun load(): ByteArray? {
        val sealed = try {
            if (!file.exists()) return null
            AtomicFile(file).readFully()
        } catch (e: IOException) {
            throw NodeKeyStoreException("the node key file cannot be read", e)
        }
        if (sealed.size < 1 + IV_LEN + TAG_LEN || sealed[0] != VERSION) return null
        val secret = try {
            keys.existing() ?: return null
        } catch (e: Exception) {
            if (permanentlyLost(e)) return null
            throw NodeKeyStoreException("the Keystore cannot be read", e)
        }
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(TAG_LEN * 8, sealed, 1, IV_LEN))
            cipher.updateAAD(aad())
            cipher.doFinal(sealed, 1 + IV_LEN, sealed.size - 1 - IV_LEN)
        } catch (e: Exception) {
            if (permanentlyLost(e)) null else throw NodeKeyStoreException("the node key cannot be decrypted", e)
        }
    }

    /** Stores [key], replacing any earlier one. A lost Keystore key is made again first. */
    @Throws(NodeKeyStoreException::class)
    fun save(key: ByteArray) {
        val secret = try {
            try {
                keys.existing() ?: keys.create()
            } catch (e: Exception) {
                if (!permanentlyLost(e)) throw e
                keys.create()
            }
        } catch (e: Exception) {
            throw NodeKeyStoreException("the Keystore key cannot be made", e)
        }
        val sealed = try {
            try {
                seal(secret, key)
            } catch (e: KeyPermanentlyInvalidatedException) {
                // The Keystore key was invalidated after the lookup that found it: make a new one and seal once more.
                seal(keys.create(), key)
            }
        } catch (e: Exception) {
            throw NodeKeyStoreException("the node key cannot be encrypted", e)
        }
        val atomic = AtomicFile(file)
        val out = try {
            atomic.startWrite()
        } catch (e: IOException) {
            throw NodeKeyStoreException("the node key file cannot be written", e)
        }
        try {
            out.write(sealed)
            // AtomicFile.finishWrite only logs a failed sync and still commits, so the sync is checked here first.
            out.flush()
            out.fd.sync()
            atomic.finishWrite(out)
        } catch (e: IOException) {
            atomic.failWrite(out)
            throw NodeKeyStoreException("the node key file cannot be written", e)
        }
    }

    private fun seal(secret: SecretKey, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secret)
        cipher.updateAAD(aad())
        return byteArrayOf(VERSION) + cipher.iv + cipher.doFinal(key)
    }

    // The file name binds the ciphertext to this store, so a file copied over another store's fails to decrypt.
    private fun aad(): ByteArray = file.name.toByteArray(Charsets.UTF_8)

    /** The Keystore key that seals the file. */
    internal interface KeyAccess {
        /** The key, or null when it does not exist. Throws when it exists and cannot be used. */
        fun existing(): SecretKey?

        /** Makes a new key, replacing any earlier one. */
        fun create(): SecretKey
    }

    private class AndroidKeys(private val alias: String) : KeyAccess {
        private fun store(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

        // getKey returns null for a missing alias. containsAlias answers false when the Keystore service fails, which would
        // read a transient error as a missing key.
        override fun existing(): SecretKey? = store().getKey(alias, null) as SecretKey?

        override fun create(): SecretKey {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            generator.init(spec)
            return generator.generateKey()
        }
    }

    private companion object {
        const val PREFIX = "shunpike-node-key"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION: Byte = 1
        const val IV_LEN = 12
        const val TAG_LEN = 16
        const val MAX_STORAGE_KEY = 1024
        const val MAX_CAUSE_DEPTH = 8

        /**
         * The failures that mean the stored key will never decrypt again, and nothing else. An [UnrecoverableKeyException] counts
         * only when a [KeyPermanentlyInvalidatedException] is in its cause chain: the Keystore wraps its transient errors in it too.
         */
        fun permanentlyLost(e: Exception): Boolean = when (e) {
            is KeyPermanentlyInvalidatedException,
            is AEADBadTagException,
            is BadPaddingException,
            is IllegalBlockSizeException,
            -> true
            is UnrecoverableKeyException -> generateSequence<Throwable>(e) { it.cause?.takeIf { c -> c !== it } }
                .take(MAX_CAUSE_DEPTH)
                .any { it is KeyPermanentlyInvalidatedException }
            else -> false
        }

        /** The lowercase SHA-256 hex of [storageKey]'s UTF-8 bytes: the one name that the file and the Keystore alias share. */
        fun digest(storageKey: String): String {
            val bytes = storageKey.toByteArray(Charsets.UTF_8)
            require(bytes.isNotEmpty() && bytes.size <= MAX_STORAGE_KEY) { "the storage key is 1 to $MAX_STORAGE_KEY bytes of UTF-8" }
            return MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        }
    }
}
