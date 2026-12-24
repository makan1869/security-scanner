package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.argumentStrings
import nl.makan1869.securityscanner.psi.assignedName
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.constantStrings
import nl.makan1869.securityscanner.psi.isStaticCall
import nl.makan1869.securityscanner.psi.referencedNames
import org.jetbrains.kotlin.psi.KtBinaryExpression
import org.jetbrains.kotlin.psi.KtCallExpression

/**
 * Reports weak TLS settings that appear as literals in the code. Examples are the protocols SSL,
 * SSLv3, TLSv1 and TLSv1.1, and cipher suites with NULL, EXPORT, RC4, DES, 3DES, anonymous key
 * exchange or MD5. The rule checks `SSLContext.getInstance`, `setEnabledProtocols`,
 * `SSLParameters.protocols`, Netty `protocols`, Vert.x secure transport protocols, OkHttp
 * `tlsVersions` and `connectionSpecs(ConnectionSpec.CLEARTEXT)`.
 *
 * It also checks the system properties `jdk.tls.client.protocols`, `jdk.tls.server.protocols` and
 * `https.protocols`. The rule does not report deny-lists such as `jdk.tls.disabledAlgorithms`. See
 * the OWASP Transport Layer Security Cheat Sheet. Use TLS 1.2 or TLS 1.3. Use modern AEAD cipher
 * suites.
 *
 * Noncompliant:
 * ```kotlin
 * val context = SSLContext.getInstance("TLSv1")
 * socket.setEnabledProtocols(arrayOf("TLSv1.1", "TLSv1.2"))
 * socket.setEnabledCipherSuites(arrayOf("TLS_RSA_WITH_RC4_128_SHA"))
 * System.setProperty("https.protocols", "SSLv3,TLSv1.2")
 * ```
 *
 * Compliant:
 * ```kotlin
 * val context = SSLContext.getInstance("TLSv1.3")
 * socket.setEnabledProtocols(arrayOf("TLSv1.3", "TLSv1.2"))
 * ```
 */
class WeakTlsConfiguration(config: Config) :
    SecurityRule(
        config,
        OwaspCategory.A04,
        "Do not use weak TLS protocols or cipher suites.",
    ) {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val problem = problemOf(expression) ?: return
    report(expression, problem)
  }

  override fun visitBinaryExpression(expression: KtBinaryExpression) {
    super.visitBinaryExpression(expression)
    if (
        expression.assignedName in PROTOCOL_PROPERTIES &&
            expression.right?.constantStrings().orEmpty().any(::isWeakProtocol)
    ) {
      report(expression, PROTOCOL_MESSAGE)
    }
  }

  private fun problemOf(call: KtCallExpression): String? {
    val name = call.calleeName ?: return null
    return when {
      call.isStaticCall("SSLContext", "getInstance") ->
          PROTOCOL_MESSAGE.takeIf {
            call.argument(0)?.constantStringValue()?.let(::isWeakProtocol) == true
          }
      call.isStaticCall("System", "setProperty") -> systemPropertyProblem(call)
      name in PROTOCOL_CALLS ->
          PROTOCOL_MESSAGE.takeIf { call.argumentStrings().any(::isWeakProtocol) }
      name == "tlsVersions" ->
          PROTOCOL_MESSAGE.takeIf {
            call.argumentStrings().any(::isWeakProtocol) ||
                call.valueArguments.any { argument ->
                  argument.getArgumentExpression()?.referencedNames().orEmpty().any {
                    it in WEAK_TLS_VERSIONS
                  }
                }
          }
      name in CIPHER_CALLS -> cipherProblem(call)
      name == "connectionSpecs" ->
          "ConnectionSpec.CLEARTEXT allows plain HTTP. Use only TLS connection specs."
              .takeIf {
                call.hasCleartextSpec()
              }
      else -> null
    }
  }

  private fun systemPropertyProblem(call: KtCallExpression): String? {
    val key = call.argument(0)?.constantStringValue()
    val value = call.argument(1)?.constantStringValue()
    return PROTOCOL_MESSAGE.takeIf {
      key in SYSTEM_PROPERTIES && value != null && value.split(',', ' ').any(::isWeakProtocol)
    }
  }

  private fun cipherProblem(call: KtCallExpression): String? {
    val names =
        call.argumentStrings() +
            call.argumentExpressions.flatMap { it.referencedNames() }.filter { it.isCipherName() }
    return "This cipher suite is weak. Use AEAD suites such as TLS_AES_256_GCM_SHA384."
        .takeIf { names.any(::isWeakCipher) }
  }

  private fun String.isCipherName() = startsWith("TLS_") || startsWith("SSL_")

  private fun KtCallExpression.hasCleartextSpec(): Boolean = argumentExpressions.any { argument ->
    argument.referencedNames().contains("CLEARTEXT") && argument.text.contains("ConnectionSpec")
  }

  private fun isWeakProtocol(value: String): Boolean = value.trim().uppercase() in WEAK_PROTOCOLS

  private fun isWeakCipher(value: String): Boolean =
      value.uppercase().let { upper -> WEAK_CIPHER_PARTS.any { it in upper } }

  private companion object {
    const val PROTOCOL_MESSAGE = "This TLS protocol is weak. Allow only TLSv1.2 and TLSv1.3."

    val WEAK_PROTOCOLS = setOf("SSL", "SSLV2", "SSLV3", "SSLV2HELLO", "TLSV1", "TLSV1.0", "TLSV1.1")

    val WEAK_TLS_VERSIONS = setOf("TLS_1_0", "TLS_1_1", "SSL_3_0")

    val PROTOCOL_CALLS =
        setOf(
            "setEnabledProtocols",
            "setProtocols",
            "protocols",
            "addEnabledSecureTransportProtocol",
            "setEnabledSecureTransportProtocols",
        )

    val PROTOCOL_PROPERTIES = setOf("protocols", "enabledSecureTransportProtocols")

    val CIPHER_CALLS = setOf("setEnabledCipherSuites", "ciphers", "cipherSuites")

    val SYSTEM_PROPERTIES =
        setOf("jdk.tls.client.protocols", "jdk.tls.server.protocols", "https.protocols")

    val WEAK_CIPHER_PARTS =
        listOf("_NULL_", "EXPORT", "_RC4_", "_DES_", "_3DES_", "DES_CBC", "_ANON_", "_MD5")
  }
}
