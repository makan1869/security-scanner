package nl.makan1869.securityscanner.core.misconfiguration

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argument
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.constantStringValue
import nl.makan1869.securityscanner.psi.findStaticCall
import nl.makan1869.securityscanner.psi.receiverParts
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtExpression

/**
 * Reports gRPC clients that use `usePlaintext()`. The call turns off TLS, so all data goes over the
 * network without encryption. The rule checks builders that start with `ManagedChannelBuilder`,
 * `NettyChannelBuilder` or `OkHttpChannelBuilder` and `forAddress` or `forTarget`. It does not
 * report the targets `localhost`, `127.0.0.1` and `::1`. `InProcessChannelBuilder` is not reported.
 * See the OWASP gRPC Security Cheat Sheet. Use TLS, or mutual TLS, for every channel that leaves
 * the host.
 *
 * Noncompliant:
 * ```kotlin
 * val channel = ManagedChannelBuilder.forAddress("payments.example.com", 443).usePlaintext().build()
 * ```
 *
 * Compliant:
 * ```kotlin
 * val channel = ManagedChannelBuilder.forAddress("payments.example.com", 443).useTransportSecurity().build()
 * val local = ManagedChannelBuilder.forAddress("localhost", 8080).usePlaintext().build()
 * ```
 */
class GrpcPlaintextTransport(config: Config) :
    SecurityRule(config, OwaspCategory.A02, "gRPC channels must use TLS, not plaintext.") {

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    if (expression.calleeName != "usePlaintext") return
    val parts = expression.receiverParts()
    val builder =
        BUILDERS.firstNotNullOfOrNull { parts.findStaticCall(it, "forAddress", "forTarget") }
            ?: return
    if (!isLocal(builder.argument(0))) {
      report(
          expression,
          "usePlaintext() turns off TLS for this gRPC channel; use TLS or mutual TLS.",
      )
    }
  }

  private fun isLocal(address: KtExpression?): Boolean {
    val call = address as? KtCallExpression
    val source = if (call?.calleeName == "InetSocketAddress") call.argument(0) else address
    val value = source?.constantStringValue() ?: return false
    return value.startsWith("unix:") || hostOf(value) in LOCAL_HOSTS
  }

  private fun hostOf(value: String): String {
    val target = value.substringAfterLast('/')
    return when {
      target.startsWith("[") -> target.substringAfter('[').substringBefore(']')
      target.count { it == ':' } == 1 -> target.substringBefore(':')
      else -> target
    }
  }

  private companion object {
    val BUILDERS = listOf("ManagedChannelBuilder", "NettyChannelBuilder", "OkHttpChannelBuilder")
    val LOCAL_HOSTS = setOf("localhost", "127.0.0.1", "::1")
  }
}
