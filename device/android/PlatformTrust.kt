package io.github.darthshadow.shunpike.device

import android.net.http.X509TrustManagerExtensions
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Checks a server's certificate chain with the platform's trust, which is what the device core asks for on
 * Android when it dials a coordination or signaling server.
 *
 * Go's own roots are never consulted there: they miss updates delivered through the Conscrypt APEX, and they
 * include CAs that the user installed, which an app does not trust by default. The platform's default trust manager
 * applies the app's network security configuration, domain anchors included. [verify] asks it about the host that
 * the URL names, and the core checks the leaf's host name itself afterwards.
 */
class PlatformTrust @JvmOverloads constructor(
    private val extensions: X509TrustManagerExtensions = platformDefault(),
) {
    /**
     * Throws [CertificateException] unless the platform trusts [chainDER] for [host]. [host] is the host name of the
     * URL being dialed, an IP literal included. [chainDER] is the chain's DER certificates joined, leaf first.
     */
    @Throws(CertificateException::class)
    fun verify(host: String, chainDER: ByteArray) {
        if (host.isEmpty()) throw CertificateException("no host to verify the certificate for")
        val chain = parse(chainDER)
        if (chain.isEmpty()) throw CertificateException("the server sent no certificate")
        // The trust manager needs a key exchange name; the leaf's key type names one that every manager accepts.
        extensions.checkServerTrusted(chain.toTypedArray(), chain[0].publicKey.algorithm, host)
    }

    private fun parse(chainDER: ByteArray): List<X509Certificate> {
        val factory = CertificateFactory.getInstance("X.509")
        val input = BufferedInputStream(ByteArrayInputStream(chainDER))
        val chain = ArrayList<X509Certificate>()
        while (true) {
            input.mark(1)
            if (input.read() < 0) break
            input.reset()
            if (chain.size == MAX_CHAIN) throw CertificateException("the chain holds more than $MAX_CHAIN certificates")
            chain += factory.generateCertificate(input) as X509Certificate
        }
        return chain
    }

    private companion object {
        const val MAX_CHAIN = 16

        fun platformDefault(): X509TrustManagerExtensions {
            val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            factory.init(null as KeyStore?)
            val manager = factory.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
                ?: throw IllegalStateException("the platform has no default X509 trust manager")
            return X509TrustManagerExtensions(manager)
        }
    }
}
