package com.lanwan.sentinel.engine.mgmt

import android.annotation.SuppressLint
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Play-Safe Read-Only TLS Certificate & Protocol Diagnostic Probe Helper.
 *
 * Security invariants:
 * - Used EXCLUSIVELY for non-credentialed read-only TLS certificate inspection, protocol/cipher
 *   auditing (TLS 1.0/1.1 detection, expiry, RSA key length), and passive LAN device fingerprinting.
 * - NEVER used for authenticated router/API/cloud connections (those enforce strict platform CA
 *   trust or SHA-256 TOFU certificate pinning via [LanTlsPinning]).
 * - Evaluates real CA trust against Android/JVM's default [TrustManagerFactory] (`X509TrustManager`)
 *   and records (`caTrusted`, `caError`) without blocking metadata extraction on self-signed certs.
 * - Delegates `checkClientTrusted` cleanly to the platform default [X509TrustManager].
 */
object TlsAuditProbeHelper {

    @Volatile
    private var cachedDefaultTm: X509TrustManager? = null

    fun defaultX509TrustManager(): X509TrustManager? {
        cachedDefaultTm?.let { return it }
        return runCatching {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(null as KeyStore?)
            }
            tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
        }.getOrNull()?.also { cachedDefaultTm = it }
    }

    /**
     * Evaluates a peer X.509 certificate chain against [trustManager] (defaults to system/JVM CA store).
     * Returns `Pair(caTrusted, caError)`.
     */
    fun evaluateChainTrust(
        chain: Array<X509Certificate>?,
        authType: String = "RSA",
        trustManager: X509TrustManager? = defaultX509TrustManager()
    ): Pair<Boolean, String> {
        if (chain.isNullOrEmpty()) {
            return false to "Empty peer certificate chain"
        }
        val tm = trustManager ?: return false to "System X509TrustManager unavailable"
        return try {
            tm.checkServerTrusted(chain, authType.ifBlank { "RSA" })
            true to ""
        } catch (e: CertificateException) {
            false to (e.message?.trim()?.take(240)?.ifBlank { e::class.java.simpleName } ?: "Untrusted certificate")
        } catch (e: Exception) {
            false to (e.message?.trim()?.take(240)?.ifBlank { e::class.java.simpleName } ?: "CA trust check failed")
        }
    }

    class ReadOnlyAuditProbe internal constructor(
        val sslContext: SSLContext,
        private val recorder: AuditTrustRecorder
    ) {
        val caTrusted: Boolean get() = recorder.caTrusted
        val caError: String get() = recorder.caError
        val capturedChain: List<X509Certificate> get() = recorder.capturedChain
    }

    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    internal class AuditTrustRecorder(
        private val defaultTm: X509TrustManager?
    ) : X509TrustManager {
        @Volatile
        var caTrusted: Boolean = false
            private set

        @Volatile
        var caError: String = ""
            private set

        @Volatile
        var capturedChain: List<X509Certificate> = emptyList()
            private set

        override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {
            val tm = defaultTm ?: throw CertificateException("No default X509TrustManager for client check")
            tm.checkClientTrusted(chain, authType)
        }

        override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {
            capturedChain = chain?.toList().orEmpty()
            val (trusted, err) = evaluateChainTrust(chain, authType ?: "RSA", defaultTm)
            caTrusted = trusted
            caError = err
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> =
            defaultTm?.acceptedIssuers ?: emptyArray()
    }

    /**
     * Creates an isolated per-probe [ReadOnlyAuditProbe] backed by [TrustManagerFactory]'s default
     * [X509TrustManager] (or an explicit [customDefaultTrustManager] in tests).
     */
    fun createReadOnlyAuditProbe(
        customDefaultTrustManager: X509TrustManager? = null
    ): ReadOnlyAuditProbe {
        val effectiveTm = customDefaultTrustManager ?: defaultX509TrustManager()
        val recorder = AuditTrustRecorder(effectiveTm)
        val ctx = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(recorder), SecureRandom())
        }
        return ReadOnlyAuditProbe(ctx, recorder)
    }

    /** Convenience factory returning an inspection [SSLContext] for read-only audit sockets. */
    fun createInspectionSslContext(
        customDefaultTrustManager: X509TrustManager? = null
    ): SSLContext = createReadOnlyAuditProbe(customDefaultTrustManager).sslContext
}
