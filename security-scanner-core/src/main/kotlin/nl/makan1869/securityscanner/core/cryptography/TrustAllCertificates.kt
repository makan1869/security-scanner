package nl.makan1869.securityscanner.core.cryptography

import dev.detekt.api.Config
import nl.makan1869.securityscanner.OwaspCategory
import nl.makan1869.securityscanner.SecurityRule
import nl.makan1869.securityscanner.psi.argumentExpressions
import nl.makan1869.securityscanner.psi.calleeName
import nl.makan1869.securityscanner.psi.isInImport
import nl.makan1869.securityscanner.psi.isTrueLiteral
import org.jetbrains.kotlin.psi.KtCallExpression
import org.jetbrains.kotlin.psi.KtClassOrObject
import org.jetbrains.kotlin.psi.KtLambdaExpression
import org.jetbrains.kotlin.psi.KtNamedFunction
import org.jetbrains.kotlin.psi.KtReturnExpression
import org.jetbrains.kotlin.psi.KtSimpleNameExpression
import org.jetbrains.kotlin.psi.KtUserType

/**
 * Reports code that disables TLS certificate or host name validation: trust managers with an empty
 * `checkServerTrusted`, host name verifiers that always return `true`, and the "trust everything"
 * helpers of Apache HttpClient and Netty (`NoopHostnameVerifier`, `TrustAllStrategy`,
 * `TrustSelfSignedStrategy`, `InsecureTrustManagerFactory`).
 *
 * Noncompliant:
 * ```kotlin
 * val trustManager = object : X509TrustManager {
 *   override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
 * }
 * val verifier = HostnameVerifier { _, _ -> true }
 * val ssl = SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE)
 * ```
 *
 * Compliant:
 * ```kotlin
 * val ssl = SslContextBuilder.forClient().build()
 * val client = OkHttpClient.Builder().sslSocketFactory(factory, trustManager).build()
 * ```
 */
class TrustAllCertificates(config: Config) :
    SecurityRule(config, OwaspCategory.A04, "TLS certificate validation must not be disabled.") {

  override fun visitClassOrObject(classOrObject: KtClassOrObject) {
    super.visitClassOrObject(classOrObject)
    val superTypes =
        classOrObject.superTypeListEntries.mapNotNull {
          (it.typeReference?.typeElement as? KtUserType)?.referencedName
        }
    classOrObject.declarations.filterIsInstance<KtNamedFunction>().forEach { function ->
      when {
        function.name == "checkServerTrusted" &&
            superTypes.any { it in TRUST_MANAGERS } &&
            function.hasEmptyBody() ->
            report(
                function,
                "checkServerTrusted is empty, so every server certificate is accepted; " +
                    "delegate to the default trust manager.",
            )
        function.name == "verify" &&
            "HostnameVerifier" in superTypes &&
            function.returnsOnlyTrue() ->
            report(
                function,
                "This HostnameVerifier accepts every host name; keep the default verifier.",
            )
      }
    }
  }

  override fun visitCallExpression(expression: KtCallExpression) {
    super.visitCallExpression(expression)
    val takesAcceptAllLambda =
        expression.argumentExpressions.any { it is KtLambdaExpression && it.returnsOnlyTrue() }
    if (takesAcceptAllLambda && expression.calleeName in VERIFIER_CALLS) {
      report(expression, "This host name verifier accepts every host name; keep the default one.")
    }
  }

  override fun visitSimpleNameExpression(expression: KtSimpleNameExpression) {
    super.visitSimpleNameExpression(expression)
    if (expression.getReferencedName() in INSECURE_TYPES && !expression.isInImport()) {
      report(
          expression,
          "${expression.getReferencedName()} disables TLS validation; " +
              "trust a proper certificate chain instead.",
      )
    }
  }

  private fun KtNamedFunction.hasEmptyBody(): Boolean =
      bodyBlockExpression?.statements?.isEmpty() == true

  private fun KtNamedFunction.returnsOnlyTrue(): Boolean {
    val body = bodyExpression ?: return false
    val statements = bodyBlockExpression?.statements ?: listOf(body)
    val only = statements.singleOrNull()
    return only?.isTrueLiteral() == true ||
        (only as? KtReturnExpression)?.returnedExpression?.isTrueLiteral() == true
  }

  private fun KtLambdaExpression.returnsOnlyTrue(): Boolean =
      bodyExpression?.statements?.singleOrNull()?.isTrueLiteral() == true

  private companion object {
    val TRUST_MANAGERS = setOf("X509TrustManager", "X509ExtendedTrustManager")

    val VERIFIER_CALLS =
        setOf(
            "HostnameVerifier",
            "hostnameVerifier",
            "setHostnameVerifier",
            "setDefaultHostnameVerifier",
        )

    val INSECURE_TYPES =
        setOf(
            "NoopHostnameVerifier",
            "ALLOW_ALL_HOSTNAME_VERIFIER",
            "AllowAllHostnameVerifier",
            "InsecureTrustManagerFactory",
            "TrustAllStrategy",
            "TrustSelfSignedStrategy",
        )
  }
}
