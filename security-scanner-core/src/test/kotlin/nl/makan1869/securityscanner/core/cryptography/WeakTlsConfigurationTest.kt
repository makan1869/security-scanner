package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class WeakTlsConfigurationTest {

  private val rule = WeakTlsConfiguration(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports weak protocols`() {
    val code =
        """
        val a = SSLContext.getInstance("SSL")
        val b = SSLContext.getInstance("TLSv1")
        val c = SSLContext.getInstance("TLSv1.1")
        val d = socket.setEnabledProtocols(arrayOf("TLSv1.1", "TLSv1.2"))
        val e = params.setProtocols(arrayOf("SSLv3"))
        val f = SslContextBuilder.forClient().protocols("TLSv1").build()
        val g = options.addEnabledSecureTransportProtocol("TLSv1")
        val h = options.setEnabledSecureTransportProtocols(setOf("TLSv1.1"))
        val i = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_0).build()
        val j = builder.connectionSpecs(listOf(ConnectionSpec.CLEARTEXT))
        fun f() {
            params.protocols = arrayOf("TLSv1")
            System.setProperty("jdk.tls.client.protocols", "TLSv1,TLSv1.2")
            System.setProperty("https.protocols", "SSLv3")
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(13)
  }

  @Test
  fun `reports weak cipher suites`() {
    val code =
        """
        val a = socket.setEnabledCipherSuites(arrayOf("TLS_RSA_WITH_RC4_128_SHA"))
        val b = builder.ciphers(listOf("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"))
        val c = spec.cipherSuites(CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA)
        val d = socket.setEnabledCipherSuites(arrayOf("TLS_DH_anon_WITH_AES_128_CBC_SHA"))
        val e = socket.setEnabledCipherSuites(arrayOf("TLS_RSA_WITH_NULL_SHA"))
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(5)
  }

  @Test
  fun `does not report strong settings`() {
    val code =
        """
        val a = SSLContext.getInstance("TLS")
        val b = SSLContext.getInstance("TLSv1.2")
        val c = SSLContext.getInstance("TLSv1.3")
        val d = SSLContext.getInstance("Default")
        val e = socket.setEnabledProtocols(arrayOf("TLSv1.3", "TLSv1.2"))
        val f = builder.protocols(protocolList)
        val g = socket.setEnabledCipherSuites(arrayOf("TLS_AES_256_GCM_SHA384"))
        val h = builder.connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
        val i = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3).build()
        fun f() {
            Security.setProperty("jdk.tls.disabledAlgorithms", "SSLv3, TLSv1, RC4")
            System.setProperty("jdk.tls.client.protocols", "TLSv1.3")
            params.protocols = arrayOf("TLSv1.3")
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
