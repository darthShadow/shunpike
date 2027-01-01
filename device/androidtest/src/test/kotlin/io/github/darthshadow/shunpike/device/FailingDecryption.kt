package io.github.darthshadow.shunpike.device

import java.security.AlgorithmParameters
import java.security.Key
import java.security.Provider
import java.security.SecureRandom
import java.security.spec.AlgorithmParameterSpec
import javax.crypto.CipherSpi

/**
 * An AES-GCM cipher that accepts any key and fails in doFinal with [failure], as Android's Keystore cipher does when the
 * Keystore fails after the lookup. Put ahead of every other provider, it is the cipher that the store gets.
 */
internal class FailingDecryption(failure: Exception) : Provider("failing-decryption", "1", "fails in doFinal") {
    init {
        putService(
            object : Provider.Service(this, "Cipher", "AES/GCM/NoPadding", Spi::class.java.name, null, null) {
                override fun newInstance(constructorParameter: Any?): Any = Spi(failure)
            },
        )
    }

    private class Spi(private val failure: Exception) : CipherSpi() {
        override fun engineSetMode(mode: String) = Unit

        override fun engineSetPadding(padding: String) = Unit

        override fun engineGetBlockSize() = 16

        override fun engineGetOutputSize(inputLen: Int) = inputLen

        override fun engineGetIV(): ByteArray? = null

        override fun engineGetParameters(): AlgorithmParameters? = null

        override fun engineInit(opmode: Int, key: Key, random: SecureRandom?) = Unit

        override fun engineInit(opmode: Int, key: Key, params: AlgorithmParameterSpec?, random: SecureRandom?) = Unit

        override fun engineInit(opmode: Int, key: Key, params: AlgorithmParameters?, random: SecureRandom?) = Unit

        override fun engineUpdateAAD(src: ByteArray, offset: Int, len: Int) = Unit

        override fun engineUpdate(input: ByteArray, inputOffset: Int, inputLen: Int): ByteArray = throw failure

        override fun engineUpdate(input: ByteArray, inputOffset: Int, inputLen: Int, output: ByteArray, outputOffset: Int): Int =
            throw failure

        override fun engineDoFinal(input: ByteArray?, inputOffset: Int, inputLen: Int): ByteArray = throw failure

        override fun engineDoFinal(input: ByteArray?, inputOffset: Int, inputLen: Int, output: ByteArray, outputOffset: Int): Int =
            throw failure
    }
}
