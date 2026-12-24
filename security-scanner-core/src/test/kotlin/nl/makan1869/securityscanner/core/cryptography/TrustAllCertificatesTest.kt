package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import dev.detekt.test.lint
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class TrustAllCertificatesTest {

  private val rule = TrustAllCertificates(Config.empty)

  private fun count(code: String) = rule.lint(code, compile = false).size

  @Test
  fun `reports a trust manager with empty checkServerTrusted`() {
    val code =
        """
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
            override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(1)
  }

  @Test
  fun `reports named classes extending X509ExtendedTrustManager`() {
    val code =
        """
        class TrustAll : X509ExtendedTrustManager() {
            override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {
                // trust everything
            }
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(1)
  }

  @Test
  fun `reports host name verifiers that always return true`() {
    val code =
        """
        val a = HostnameVerifier { _, _ -> true }
        val b = builder.hostnameVerifier { _, _ -> true }
        val c = object : HostnameVerifier {
            override fun verify(h: String, s: SSLSession) = true
        }
        val d = object : HostnameVerifier {
            override fun verify(h: String, s: SSLSession): Boolean { return true }
        }
        fun f() = HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(5)
  }

  @Test
  fun `reports trust-all helpers`() {
    val code =
        """
        val a = NoopHostnameVerifier.INSTANCE
        val b = SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER
        val c = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE)
        val d = TrustAllStrategy.INSTANCE
        val e = TrustSelfSignedStrategy()
        """
            .trimIndent()
    val findings = rule.lint(code, compile = false)
    assertThat(findings).hasSize(5)
    assertThat(findings.first().message).startsWith("[A04:2025]")
  }

  @Test
  fun `does not report proper validation`() {
    val code =
        """
        import io.netty.handler.ssl.util.InsecureTrustManagerFactory
        val a = object : X509TrustManager {
            override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {
                delegate.checkServerTrusted(c, a)
            }
            override fun checkClientTrusted(c: Array<X509Certificate>, a: String) {}
        }
        val b = HostnameVerifier { host, _ -> host == "example.com" }
        val c = object : HostnameVerifier {
            override fun verify(h: String, s: SSLSession) = h.endsWith(".example.com")
        }
        val d = builder.hostnameVerifier { host, _ -> host in allowed }
        """
            .trimIndent()
    assertThat(count(code)).isZero()
  }

  @Test
  fun `reports Vertx and endpoint identification settings`() {
    val code =
        """
        val a = options.setTrustAll(true)
        val b = options.setVerifyHost(false)
        val c = params.setEndpointIdentificationAlgorithm("")
        val d = params.setEndpointIdentificationAlgorithm(null)
        fun f() {
            options.trustAll = true
            options.isVerifyHost = false
            options.verifyHost = false
            params.endpointIdentificationAlgorithm = null
            params.endpointIdentificationAlgorithm = ""
            System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true")
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(10)
  }

  @Test
  fun `does not report safe settings`() {
    val code =
        """
        val a = options.setTrustAll(false)
        val b = options.setVerifyHost(true)
        val c = params.setEndpointIdentificationAlgorithm("HTTPS")
        val d = options.setVerifyHost(flag)
        fun f() {
            options.trustAll = false
            options.verifyHost = true
            options.trustAll = enabled
            params.endpointIdentificationAlgorithm = "HTTPS"
            System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "false")
        }
        """
            .trimIndent()
    assertThat(count(code)).isEqualTo(0)
  }
}
